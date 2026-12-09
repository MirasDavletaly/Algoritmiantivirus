"""Поиск руткитов сравнением двух взглядов на одно и то же (cross-view, этап 7).

Руткит прячется, подменяя ответы, по которым программы видят систему: список процессов, содержимое папки,
разделы реестра. Обойти все пути сразу трудно, поэтому одно и то же читается двумя независимыми способами,
и расхождение — само по себе находка:
  * процессы: список ядра ↔ перебор всех номеров PID/TID и владельцы сетевых соединений;
  * перехваты (hooks): код ntdll/kernelbase/kernel32/… в памяти каждого процесса ↔ файл на диске;
    DLL в памяти ↔ список модулей загрузчика (DLL, спрятанные удалением из списков PEB);
  * службы: разделы реестра ↔ диспетчер служб (SCM);
  * задачи: реестр планировщика ↔ сам планировщик (COM) ↔ файлы задач;
  * файлы: индекс папки в MFT, прочитанный с диска напрямую ↔ просмотр папки через Windows (нужны права администратора);
  * реестр: файлы кустов с диска (с журналами) ↔ API реестра (нужны права администратора);
  * ядро — только если загружен свой драйвер avkm.sys (этап 15, ВМ): объекты драйверов и обработчики IRP ↔ список
    модулей ядра, callbacks уведомлений ↔ модули, процессы перебором PID в ядре ↔ список процессов.
Чего так не увидеть: руткит в ядре может подделать и чтение диска, и память процессов, и ответы драйвера —
против него надёжна только проверка с загрузочного носителя (этап 9). Модуль только читает.
"""
import bisect
import ctypes
import io
import logging
import msvcrt
import os
import struct
import time
from concurrent.futures import ThreadPoolExecutor
from ctypes import wintypes
from dataclasses import dataclass
from datetime import datetime
from functools import lru_cache

import pefile
import psutil

from . import cmdline, drivers, files, hive, kernel, memory, processes, rawdisk, trust, winapi
from .i18n import Texts, tr
from .models import ScanResult, Skipped
from .registry import LiveRegistry

log = logging.getLogger(__name__)

k32 = ctypes.WinDLL("kernel32", use_last_error=True)
psapi = ctypes.WinDLL("psapi", use_last_error=True)
H, DW = wintypes.HANDLE, wintypes.DWORD
k32.OpenProcess.argtypes = [DW, wintypes.BOOL, DW]
k32.OpenProcess.restype = H
k32.OpenThread.argtypes = [DW, wintypes.BOOL, DW]
k32.OpenThread.restype = H
k32.CloseHandle.argtypes = [H]
k32.GetExitCodeProcess.argtypes = [H, ctypes.POINTER(DW)]
k32.GetExitCodeThread.argtypes = [H, ctypes.POINTER(DW)]
k32.GetProcessIdOfThread.argtypes = [H]
k32.GetProcessIdOfThread.restype = DW
k32.WaitForSingleObject.argtypes = [H, DW]
k32.WaitForSingleObject.restype = DW
k32.QueryFullProcessImageNameW.argtypes = [H, DW, wintypes.LPWSTR, ctypes.POINTER(DW)]
psapi.QueryWorkingSetEx.argtypes = [H, ctypes.c_void_p, DW]

STILL_ACTIVE, WAIT_TIMEOUT = 259, 0x102
PROCESS_QUERY_LIMITED, SYNCHRONIZE, THREAD_QUERY_LIMITED = 0x1000, 0x00100000, 0x0800
RECHECK_FILES, RECHECK_REGISTRY = 3, 5          # секунд до повторной проверки расхождений с диском
HIVE_MAX = 2**30
HIDDEN_MAX = 20     # больше расхождений в одном кусте — скорее не применился журнал, чем 20 спрятанных разделов

# --- перехваты функций ---
WATCH = frozenset({"ntdll.dll", "kernelbase.dll", "kernel32.dll", "sechost.dll", "advapi32.dll", "amsi.dll"})
# Функции, через которые программы видят процессы, файлы, реестр, службы и соединения (имена без Nt/Zw)
HIDING = frozenset({"QuerySystemInformation", "QuerySystemInformationEx", "QueryDirectoryFile", "QueryDirectoryFileEx",
                    "EnumerateKey", "EnumerateValueKey", "DeviceIoControlFile", "ResumeThread", "OpenProcess",
                    "EnumServiceGroupW", "EnumServicesStatusExW", "EnumServicesStatusW", "RegEnumKeyExW",
                    "RegEnumValueW", "FindFirstFileExW", "FindNextFileW", "Process32FirstW", "Process32NextW"})
# Журнал событий ETW и проверка AMSI: их глушат, чтобы защита не видела действий
EVASION = frozenset({"EtwEventWrite", "EtwEventWriteFull", "EtwEventWriteEx", "EtwEventWriteTransfer",
                     "EtwEventWriteNoRegistration", "NtTraceEvent", "ZwTraceEvent", "AmsiScanBuffer",
                     "AmsiScanString", "AmsiOpenSession", "AmsiInitialize"})
# Функции отладки: их «ломают» античиты и защита от копирования — само по себе не признак
ANTIDEBUG = frozenset({"DbgBreakPoint", "DbgUserBreakPoint", "DbgUiRemoteBreakin", "DbgUiIssueRemoteBreakin"})
NAME_REACH = 64     # заплатка дальше от начала экспортируемой функции не приписывается ей по имени

# --- файлы ---
NTFS_META = frozenset({"$mft", "$mftmirr", "$logfile", "$volume", "$attrdef", "$bitmap", "$boot", "$badclus",
                       "$secure", "$upcase", "$extend", "."})

# --- реестр ---
SOFTWARE_KEYS = [(r"Microsoft\Windows\CurrentVersion\Run", 0), (r"Microsoft\Windows\CurrentVersion\RunOnce", 0),
                 (r"Microsoft\Windows\CurrentVersion\Policies\Explorer\Run", 0),
                 (r"WOW6432Node\Microsoft\Windows\CurrentVersion\Run", 0),
                 (r"WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce", 0),
                 (r"Microsoft\Windows\CurrentVersion\Uninstall", 0),
                 (r"Microsoft\Windows NT\CurrentVersion\Winlogon", 0), (r"Microsoft\Windows NT\CurrentVersion\Windows", 0),
                 (r"Microsoft\Windows NT\CurrentVersion\Image File Execution Options", 1),
                 (r"Microsoft\Windows NT\CurrentVersion\SilentProcessExit", 1),
                 (r"Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree", 4)]
USER_KEYS = [(r"Software\Microsoft\Windows\CurrentVersion\Run", 0), (r"Software\Microsoft\Windows\CurrentVersion\RunOnce", 0),
             (r"Software\Microsoft\Windows NT\CurrentVersion\Windows", 0),
             (r"Software\Microsoft\Windows NT\CurrentVersion\Winlogon", 0), ("Environment", 0),
             (r"Software\Microsoft\Windows\CurrentVersion\Uninstall", 0)]
TREE = r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree"
TASKS = TREE.rsplit("\\", 1)[0] + r"\Tasks"
SVC_TYPES = 0x0B | 0x30 | 0x50 | 0x60       # драйверы, службы Win32, службы пользователя (шаблоны)
# Снаружи (тесты) они видны как crossview.NEED_ADMIN, crossview.KERNEL_ROW — через __getattr__ ниже
TEXT = Texts({"NEED_ADMIN": ("не проверено: нужны права администратора", "not checked: administrator rights needed"),
              "KERNEL_ROW": ("Ядро (драйвер avkm)", "Kernel (avkm driver)")})
VERDICT = Texts({"legit": ("законный", "legitimate"), "suspicious": ("подозрительный", "suspicious")})


def __getattr__(name: str) -> str:
    """crossview.NEED_ADMIN и т. п. — текст на текущем языке в момент обращения."""
    if name in TEXT:
        return TEXT[name]
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def _row(check: str, how: str, count: str, hidden: int, status: str = "") -> dict:
    return {"check": check, "how": how, "count": count, "hidden": hidden,
            "status": status or (tr(f"найдено скрытых: {hidden}", f"hidden found: {hidden}") if hidden
                                 else tr("расхождений нет", "no mismatches"))}


def _finding(scanner, title: str, shown: str, file: str, head: list[str], forced, outs: list):
    """Находка по скрытому объекту. Если за ним стоит файл — он проверяется сканером (хеши, YARA, подпись)
    и его признаки входят в ту же находку."""
    out = files.inspect_file(scanner, file)[0] if file and os.path.isabs(file) else None
    if out is not None:
        outs.append(out)
    finding, _ = files.context_verdict(scanner, file if out and out.analysis else shown, out, [], forced)
    if finding:
        finding.module, finding.title, finding.path = "rootkit", title, shown
        finding.reasons[:0] = head + ([tr(f"Файл: {file}", f"File: {file}")] if file and file != shown else [])
    return finding


# ============================== процессы ==============================

def probe_pid(pid: int) -> str | None:
    """Процесс с этим номером: "alive" — работает, "exited" — завершён (объект ещё держат), "denied" — не открыть,
    None — такого нет."""
    h = k32.OpenProcess(PROCESS_QUERY_LIMITED, False, pid)
    if h:
        code = DW()
        ok = k32.GetExitCodeProcess(h, ctypes.byref(code))
        k32.CloseHandle(h)
        return "alive" if ok and code.value == STILL_ACTIVE else "exited"
    if ctypes.get_last_error() != 5:
        return None
    h = k32.OpenProcess(SYNCHRONIZE, False, pid)
    if not h:
        return "denied"
    try:
        return "alive" if k32.WaitForSingleObject(h, 0) == WAIT_TIMEOUT else "exited"
    finally:
        k32.CloseHandle(h)


def probe_tid(tid: int) -> tuple[int, bool] | None:
    """(PID владельца, поток работает) или None — потока нет или его не открыть."""
    h = k32.OpenThread(THREAD_QUERY_LIMITED, False, tid)
    if not h:
        return None
    try:
        code = DW()
        alive = bool(k32.GetExitCodeThread(h, ctypes.byref(code))) and code.value == STILL_ACTIVE
        return k32.GetProcessIdOfThread(h), alive
    finally:
        k32.CloseHandle(h)


def image_path(pid: int) -> str:
    h = k32.OpenProcess(PROCESS_QUERY_LIMITED, False, pid)
    if not h:
        return ""
    try:
        buf, n = ctypes.create_unicode_buffer(1024), DW(1024)
        return buf.value if k32.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(n)) else ""
    finally:
        k32.CloseHandle(h)


def find_hidden(before: dict[int, list[int]], relist, conns: list[tuple[int, str]],
                pid_probe=probe_pid, tid_probe=probe_tid) -> tuple[dict[int, list[str]], list[int]]:
    """before — {PID: [TID]} из списка ядра, relist() — тот же список, снятый заново; conns — [(PID, соединение)].
    → ({PID скрытого процесса: [как найден]}, [номера процессов вне списка, которые не удалось открыть]).

    Номера процессов и потоков берутся из одной таблицы ядра и кратны 4 — перебираются все до двойного
    максимума с запасом. Процесс, запущенный или завершившийся во время перебора, отсеивается повторным
    списком и повторной проверкой."""
    tids = {t for ts in before.values() for t in ts}
    top = max([0, *before, *tids]) * 2 + 65536
    found: dict[int, list[str]] = {}
    denied = []
    for n in range(8, top, 4):
        if n in before or n in tids:
            continue
        st = pid_probe(n)
        if st == "alive":
            found.setdefault(n, []).append(tr("открывается по номеру (OpenProcess), а в списке процессов его нет",
                                              "opens by its number (OpenProcess), but it is not in the process list"))
        elif st == "denied":
            denied.append(n)
        elif st is None and (r := tid_probe(n)) and r[1] and r[0] not in before:
            found.setdefault(r[0], []).append(tr(f"ему принадлежит работающий поток TID {n}, которого нет в списке потоков",
                                                 f"it owns a running thread TID {n} that is not in the thread list"))
    for pid, what in conns:
        if pid and pid not in before:
            found.setdefault(pid, []).append(tr(f"ему принадлежит сетевое соединение {what}",
                                                f"it owns the network connection {what}"))
    after = relist()
    hidden = {pid: how for pid, how in found.items() if pid not in after and pid_probe(pid) in ("alive", "denied")}
    return hidden, [n for n in denied if n not in after]


def _conn_text(c) -> str:
    text = f"{c.laddr.ip}:{c.laddr.port}" if c.laddr else "?"
    if c.raddr:
        text += f" → {c.raddr.ip}:{c.raddr.port}"
    return text + (f" ({c.status})" if c.status and c.status != "NONE" else " (UDP)")


def check_processes(scanner, admin: bool, outs: list):
    snap = lambda: {pid: v[3] for pid, v in memory.system_processes().items()}
    before = snap()
    findings, skipped, conns = [], [], []
    try:
        conns = [(c.pid, _conn_text(c)) for c in psutil.net_connections(kind="inet") if c.pid]
    except (psutil.Error, OSError) as e:
        skipped.append(Skipped(tr("сетевые соединения", "network connections"),
                               tr(f"список не получен: {e}", f"could not get the list: {e}")))
    hidden, denied = find_hidden(before, snap, conns)
    for pid, how in hidden.items():
        exe = image_path(pid)
        f = _finding(scanner, tr(f"Скрытый процесс {os.path.basename(exe) or '?'} (PID {pid})",
                                 f"Hidden process {os.path.basename(exe) or '?'} (PID {pid})"), exe or f"PID {pid}", exe,
                     [f"PID {pid}: " + "; ".join(how)],
                     [(80, tr("процесс работает, но не виден в списке процессов Windows (диспетчер задач, tasklist, "
                              "Process Explorer его не покажут) — его прячет руткит, перехватывающий "
                              "NtQuerySystemInformation или отцепивший процесс от списка ядра (DKOM)",
                              "the process is running but is not in the Windows process list (Task Manager, tasklist "
                              "and Process Explorer will not show it): it is hidden by a rootkit that hooks "
                              "NtQuerySystemInformation or has unlinked the process from the kernel list (DKOM)"))], outs)
        findings.append(f)
    if denied:
        skipped.append(Skipped(tr(f"процессы вне списка: {len(denied)} номер(ов)",
                                  f"processes outside the list: {len(denied)} number(s)"),
                               tr("не удалось открыть даже для проверки «работает ли»",
                                  'could not be opened even to check "is it running"') +
                               (tr(" (нужны права администратора); обычно это завершённые процессы, "
                                   "объекты которых ещё держит система",
                                   " (administrator rights needed); usually these are ended processes whose objects "
                                   "the system still holds") if not admin else "")))
    threads = sum(len(t) for t in before.values())
    row = _row(tr("Процессы", "Processes"),
               tr("список процессов ядра ↔ перебор всех PID и TID, владельцы сетевых соединений",
                  "kernel process list ↔ trying every PID and TID, owners of network connections"),
               tr(f"процессов {len(before)}, потоков {threads}, соединений {len(conns)}",
                  f"processes {len(before)}, threads {threads}, connections {len(conns)}"), len(hidden))
    return findings, [row], skipped


# ============================== перехваты и скрытые DLL ==============================

@dataclass(frozen=True)
class Image:
    imagebase: int
    is64: bool
    secs: tuple        # ((RVA, размер в памяти, смещение в файле, размер в файле), …) — исполняемые неизменяемые
    data: bytes
    relocs: list
    exports: list      # [(RVA, имя)] по возрастанию
    iat: tuple
    stamp: bytes       # TimeDateStamp + SizeOfImage — сверка, что в памяти та же версия файла


@lru_cache(maxsize=32)
def load_image(path: str) -> Image | None:
    try:
        with winapi.open_shared(files.to_long(path)) as f:
            data = f.read()
        pe = pefile.PE(data=data, fast_load=True)
        pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"]])
        relocs = sorted(processes.relocations(io.BytesIO(data), pe))
    except (OSError, pefile.PEFormatError, struct.error) as e:
        log.warning("Образ %s не прочитан: %s", path, e)
        return None
    secs = tuple((s.VirtualAddress, s.Misc_VirtualSize or s.SizeOfRawData, s.PointerToRawData, s.SizeOfRawData)
                 for s in pe.sections if s.Characteristics & processes.SCN_EXECUTE
                 and not s.Characteristics & processes.SCN_WRITE and s.Name.rstrip(b"\0") not in processes.LOADER_PATCHED)
    exp = getattr(pe, "DIRECTORY_ENTRY_EXPORT", None)
    names = {}
    for s in exp.symbols if exp else []:
        name = s.name.decode("ascii", "replace") if s.name else f"#{s.ordinal}"
        if any(va <= s.address < va + vs for va, vs, _, _ in secs) and \
                (s.address not in names or names[s.address].startswith("Zw")):   # NtX и ZwX — один адрес
            names[s.address] = name
    exports = sorted(names.items())
    iat = pe.OPTIONAL_HEADER.DATA_DIRECTORY[12]
    return Image(pe.OPTIONAL_HEADER.ImageBase, pe.FILE_HEADER.Machine == 0x8664, secs, data, relocs, exports,
                 (iat.VirtualAddress, iat.VirtualAddress + iat.Size), _stamp(data))


def _stamp(head: bytes) -> bytes:
    off = int.from_bytes(head[0x3C:0x40], "little") if len(head) >= 0x40 else 0
    return head[off + 8:off + 12] + head[off + 24 + 56:off + 24 + 60] if off and len(head) >= off + 84 else b""


def image_bytes(img: Image, rva: int, n: int) -> bytes:
    """Байты образа по RVA так, как загрузчик кладёт их в память (до применения поправок адресов)."""
    for va, vsize, ptr, raw in img.secs:
        if va <= rva < va + vsize:
            off = rva - va
            chunk = img.data[ptr + off:ptr + min(raw, off + n)] if off < raw else b""
            return chunk + bytes(n - len(chunk))
    return bytes(n)


def expected(img: Image, base: int, rva: int, n: int) -> bytearray:
    """Какими должны быть n байт кода по RVA в образе, загруженном по адресу base (с поправками адресов)."""
    exp = bytearray(image_bytes(img, rva, n))
    delta = base - img.imagebase
    if not delta:
        return exp
    for r, kind in img.relocs[bisect.bisect_left(img.relocs, (rva - 7, 0)):]:
        if r >= rva + n:
            break
        size = 8 if kind == 10 else 4
        if r + size <= rva:
            continue
        v = (int.from_bytes(image_bytes(img, r, size), "little") + delta) & ((1 << 8 * size) - 1)
        for i, b in enumerate(v.to_bytes(size, "little")):
            if rva <= r + i < rva + n:
                exp[r + i - rva] = b
    return exp


def working_set(h, addrs: list[int]) -> list[int] | None:
    """Атрибуты страниц (QueryWorkingSetEx). Бит 15 — страница общая: та же, что у всех процессов и в файле."""
    arr = (ctypes.c_uint64 * (2 * len(addrs)))()
    arr[0::2] = addrs
    return list(arr[1::2]) if psapi.QueryWorkingSetEx(h, arr, ctypes.sizeof(arr)) else None


def jump_target(code: bytes, addr: int, is64: bool, read) -> int | None:
    """Куда ведёт переход в начале code (по адресу addr): jmp rel32/rel8, jmp [mem], mov reg,imm + jmp reg,
    push imm + ret. read(адрес, размер) — для jmp [mem]. None — это не переход."""
    b = code
    if len(b) >= 5 and b[0] == 0xE9:
        return (addr + 5 + int.from_bytes(b[1:5], "little", signed=True)) & (2**64 - 1)
    if len(b) >= 2 and b[0] == 0xEB:
        return addr + 2 + int.from_bytes(b[1:2], "little", signed=True)
    if len(b) >= 6 and b[:2] == b"\xff\x25":
        disp = int.from_bytes(b[2:6], "little", signed=True)
        ptr = read(addr + 6 + disp if is64 else disp & 0xFFFFFFFF, 8 if is64 else 4)
        return int.from_bytes(ptr, "little") if ptr else None
    if len(b) >= 12 and b[:2] in (b"\x48\xb8", b"\x49\xba", b"\x49\xbb") and \
            (b[10:12] in (b"\xff\xe0", b"\x50\xc3") or b[10:13] in (b"\x41\xff\xe2", b"\x41\xff\xe3")):
        return int.from_bytes(b[2:10], "little")
    if len(b) >= 6 and b[0] == 0x68 and b[5] == 0xC3:
        return int.from_bytes(b[1:5], "little")
    if len(b) >= 7 and (b[0], b[5:7]) in ((0xB8, b"\xff\xe0"), (0xBA, b"\xff\xe2")):    # mov eax/edx + jmp eax/edx
        return int.from_bytes(b[1:5], "little")
    if len(b) >= 12 and b[0] == 0xB8:      # x86-заглушка вызова ядра: mov eax, номер; дальше — сам переход
        return jump_target(b[5:], addr + 5, is64, read)
    return None


def module_hooks(p: memory.Process, base: int, path: str, regions: list) -> list[dict] | str:
    """Изменения кода модуля в памяти процесса → [описание места]; строка — почему не проверен."""
    img = load_image(os.path.normcase(path))
    if img is None:
        return tr("файл модуля не прочитан", "the module file could not be read")
    if img.stamp and _stamp(p.read(base, 4096)) != img.stamp:
        return tr("файл на диске другой версии, чем в памяти (обновление ждёт перезагрузки)",
                  "the file on disk is a different version than in memory (an update is waiting for a restart)")
    pages = [(va + off, min(4096, vsize - off)) for va, vsize, _, _ in img.secs for off in range(0, vsize, 4096)]
    attrs = working_set(p.h, [base + rva for rva, _ in pages])
    if attrs is None:
        return tr("атрибуты страниц не получены", "could not get the page attributes")
    spots = []
    for (rva, n), attr in zip(pages, attrs):
        if attr >> 15 & 1:
            continue
        got = p.read(base + rva, n)
        exp = expected(img, base, rva, n)
        if len(got) != n or got == exp:
            continue
        last = None
        for i in range(n):
            if got[i] != exp[i] and not img.iat[0] <= rva + i < img.iat[1]:
                if last is not None and rva + i - last[1] <= 16:
                    last[1] = rva + i
                else:
                    last = [rva + i, rva + i]
                    spots.append(last)
    return [_describe(p, base, path, img, start, regions) for start, _ in spots]


def _describe(p, base, path, img: Image, start: int, regions) -> dict:
    k = bisect.bisect_right(img.exports, (start, "￿")) - 1
    export, off = (img.exports[k][1], start - img.exports[k][0]) if k >= 0 else ("", start)
    at = start - off if export and off < 16 else start           # заплатку ставят в начало функции
    code = p.read(base + at, 16)
    target, where, owner = jump_target(code, base + at, img.is64, p.read), "", ""
    for _ in range(4):           # переход → переходник в выделенной памяти → модуль-обработчик
        if target is None:
            break
        r = memory.find_region(regions, target)
        if r is None:
            where = "unallocated"
            break
        if r.type == memory.MEM_IMAGE:
            where, owner = "image", p.mapped_file(target)
            break
        where = "unbacked"
        nxt = jump_target(p.read(target, 16), target, img.is64, p.read)
        if nxt is None:
            owner = _thunk_owner(p, target, img.is64, regions)
            where = "image" if owner else where
            break
        target = nxt
    return {"module": os.path.basename(path), "path": path, "export": export if off < NAME_REACH else "",
            "fn": f"{os.path.basename(path)}!{export or hex(start)}" + (f"+0x{off:x}" if export and off else ""),
            "patch": code.hex(" "), "orig": bytes(expected(img, base, at, 16)).hex(" "),
            "target": target, "where": where, "owner": owner}


def _thunk_owner(p, addr: int, is64: bool, regions) -> str:
    """Модуль-обработчик за переходником в выделенной памяти, который не начинается с простого перехода
    (переходники песочницы Chromium в 32-битных процессах, защитных программ): единственный модуль, на чей
    исполняемый код указывают адреса в первых 64 байтах переходника. Системные библиотеки (WATCH) не в счёт —
    переходник обычно хранит и адрес возврата в исходную функцию. "" — не определить."""
    code, size, owners = p.read(addr, 64), 8 if is64 else 4, set()
    for i in range(len(code) - size + 1):
        ptr = int.from_bytes(code[i:i + size], "little")
        r = memory.find_region(regions, ptr) if ptr > 0x10000 else None
        if r is not None and r.type == memory.MEM_IMAGE and r.exec:
            owner = p.mapped_file(ptr)
            if owner and os.path.basename(owner).lower() not in WATCH:
                owners.add(owner)
    return owners.pop() if len(owners) == 1 else ""


def hidden_images(p: memory.Process, mods: list, regions: list) -> list[tuple[int, str, str]]:
    """Образы (MEM_IMAGE), которые исполняются, но которых нет в списке модулей загрузчика: [(адрес, файл, заметка)].
    Сборки .NET пропускаются: CLR отображает их в память сам, без загрузчика."""
    bases = {m[0] for m in mods}
    seen, out = set(), []
    for r in regions:
        if r.type != memory.MEM_IMAGE or not r.exec or not r.alloc or r.alloc in bases or r.alloc in seen:
            continue
        seen.add(r.alloc)
        head, note = p.read(r.alloc, 4096), ""
        if processes.is_pe_header(head):
            try:
                dirs = pefile.PE(data=head, fast_load=True).OPTIONAL_HEADER.DATA_DIRECTORY
                if len(dirs) > 14 and dirs[14].VirtualAddress:
                    continue
            except pefile.PEFormatError:
                pass
        else:
            note = tr("заголовок PE в памяти стёрт — так заметают следы загруженного кода",
                      "the PE header in memory is wiped, a way to cover the tracks of loaded code")
        out.append((r.alloc, p.mapped_file(r.alloc), note))
    if out:          # DLL могла догрузиться, пока шла проверка
        bases = {m[0] for m in p.modules()}
        out = [u for u in out if u[0] not in bases]
    return out


def inspect_process(pid: int, created: int) -> dict:
    """Перехваты и скрытые образы одного процесса. Бросает OSError, если процесс не открыть."""
    with memory.Process(pid, created) as p:
        mods, regions = p.modules(), p.regions()
        hooks, partial = [], []
        for base, _, path in mods:
            if os.path.basename(path).lower() not in WATCH:
                continue
            real = p.mapped_file(base) or path      # у WoW64 список загрузчика даёт System32 и для 32-битных DLL
            got = module_hooks(p, base, real, regions)
            if isinstance(got, str):
                partial.append(f"{os.path.basename(real)}: {got}")
            else:
                hooks += got
        # пустой список модулей бывает у процесса, который ещё запускается, — сравнивать не с чем
        unlinked = hidden_images(p, mods, regions) if mods else []
        return {"hooks": hooks, "unlinked": unlinked, "partial": partial}


def classify(h: dict, signature) -> tuple[int, str]:
    """Баллы и объяснение одного изменённого места. signature(путь) → подпись файла (trust.verify) или None."""
    fn = h["export"]
    base = fn[2:] if fn[:2] in ("Nt", "Zw") else fn
    if h["where"] == "image":
        t = signature(h["owner"])
        if t and t["status"] == "valid":
            return 0, tr(f"переход в подписанный модуль {h['owner']} ({t.get('signer', '')})",
                         f"jump into the signed module {h['owner']} ({t.get('signer', '')})")
        pts, text = 50, tr(f"переход в модуль без действительной подписи: {h['owner'] or '?'}",
                           f"jump into a module without a valid signature: {h['owner'] or '?'}")
    elif h["where"] == "unbacked":
        pts, text = 60, tr(f"переход в исполняемую память без файла на диске (0x{h['target']:x}) — внедрённый код",
                           f"jump into executable memory with no file on disk (0x{h['target']:x}): injected code")
    elif h["where"] == "unallocated":
        pts, text = 50, tr(f"переход по адресу 0x{h['target']:x}, где нет выделенной памяти",
                           f"jump to address 0x{h['target']:x}, where no memory is allocated")
    elif base in ANTIDEBUG:
        return 0, tr("изменена функция отладки — так защищаются от отладчика игры, античиты и защита от копирования",
                     "a debugging function is changed: games, anti-cheats and copy protection do this to block debuggers")
    elif fn in EVASION:
        pts, text = 60, tr("код функции заменён заглушкой — так отключают журнал событий ETW или проверку AMSI, "
                           "чтобы защита не видела действий программы",
                           "the function code is replaced with a stub: this is how ETW event logging or AMSI scanning "
                           "is turned off so that protection cannot see what the program does")
    else:
        pts, text = 20, tr("код функции изменён (не переход)", "the function code is changed (not a jump)")
    if base in HIDING:
        pts += 20
        text += tr("; через эту функцию программы видят процессы, файлы, реестр или соединения — её перехватывают, "
                   "чтобы прятать",
                   "; programs see processes, files, the registry or connections through this function, so it is "
                   "hooked to hide things")
    return pts, text


def check_memory(scanner, workers: int, admin: bool, outs: list):
    me = os.getpid()
    procs = memory.system_processes()
    targets = [(pid, v) for pid, v in procs.items() if pid not in (0, 4) and v[2].lower() not in processes.PSEUDO]

    def work(item):
        pid, (_, created, name, _) = item
        if memory.protection(pid):
            return None, "ppl"
        try:
            return inspect_process(pid, created), ""
        except OSError as e:
            return None, "denied" if e.winerror == 5 else "gone"
        except Exception:
            log.exception("Перехваты: внутренняя ошибка на PID %d", pid)
            return None, "error"

    with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="crossview") as pool:
        results = dict(zip([pid for pid, _ in targets], pool.map(work, targets)))

    signature = _signature_cache()          # подпись модуля, куда ведёт перехват

    findings, skipped, inventory = [], [], {}
    reasons = {"ppl": 0, "denied": 0, "gone": 0, "error": 0}
    hooked = unlinked_total = 0
    for pid, (r, why) in results.items():
        name = procs[pid][2]
        if why:
            reasons[why] += 1
            continue
        for part in r["partial"]:
            skipped.append(Skipped(f"{name} (PID {pid})", tr(f"перехваты проверены не во всех модулях — {part}",
                                                             f"hooks were not checked in all modules: {part}")))
        exe = image_path(pid)
        bad = []
        for h in r["hooks"]:
            pts, text = classify(h, signature)
            target = h["owner"] or (f"0x{h['target']:x}" if h["target"] is not None else
                                    tr("заплатка без перехода", "patch without a jump"))
            key = (name.lower(), h["fn"], os.path.normcase(target) if h["owner"] else h["where"] or "patch")
            row = inventory.setdefault(key, {"process": name, "pids": [], "function": h["fn"], "target": target,
                                             "verdict": VERDICT["suspicious" if pts else "legit"], "note": text})
            row["pids"].append(pid)
            if pts:
                bad.append((pts, h, text))
        if bad:
            hooked += 1
            pts = max(p for p, _, _ in bad)
            first = max(bad, key=lambda b: b[0])[1]
            head = [tr(f"{h['fn']}: {text}; байты в памяти {h['patch']}, в файле {h['orig']}",
                       f"{h['fn']}: {text}; bytes in memory {h['patch']}, in the file {h['orig']}") for _, h, text in bad[:10]]
            if len(bad) > 10:
                head.append(tr(f"… и ещё {len(bad) - 10} мест", f"… and {len(bad) - 10} more places"))
            if pid == me:
                head.insert(0, tr("Это процесс самого антивируса: проверки через API в нём ненадёжны — опирайтесь на "
                                  "сравнение с диском (файлы, реестр) и офлайн-проверку (этап 9)",
                                  "This is the antivirus's own process: checks through the API are unreliable in it. "
                                  "Rely on the comparison with the disk (files, registry) and the offline scan (stage 9)"))
            subject = first["owner"] if first["where"] == "image" else exe
            findings.append(_finding(scanner, tr(f"Перехват функций в процессе {name} (PID {pid})",
                                                 f"Function hooks in process {name} (PID {pid})"), exe or name,
                                     subject, head,
                                     [(pts, tr(f"код системных библиотек изменён в памяти процесса ({len(bad)} мест(а)): "
                                               "перехват функций (hook) — так руткиты прячут процессы, файлы и "
                                               "автозапуск, а шпионские программы читают вводимые данные",
                                               f"system library code is changed in the process memory ({len(bad)} "
                                               "place(s)): function hooks. Rootkits use them to hide processes, files "
                                               "and autoruns, and spyware to read what you type"))], outs))
        for addr, path, note in r["unlinked"]:
            unlinked_total += 1
            findings.append(_finding(
                scanner, tr(f"Скрытая DLL в процессе {name} (PID {pid})", f"Hidden DLL in process {name} (PID {pid})"),
                path or f"{name}: 0x{addr:x}", path,
                [tr(f"Образ по адресу 0x{addr:x}: {path or 'файл неизвестен'}",
                    f"Image at address 0x{addr:x}: {path or 'file unknown'}") + (f"; {note}" if note else "")],
                [(60, tr("образ исполняется в памяти процесса, но его нет в списке модулей загрузчика — DLL спрятана "
                         "(удалена из списков PEB) или загружена в обход загрузчика. Ни диспетчер задач, ни Process "
                         "Explorer её не покажут",
                         "the image runs in the process memory but is not in the loader's module list: the DLL is "
                         "hidden (removed from the PEB lists) or loaded bypassing the loader. Neither Task Manager nor "
                         "Process Explorer will show it"))], outs))
    if reasons["ppl"]:
        skipped.append(Skipped(tr(f"защищённые процессы (PPL): {reasons['ppl']}",
                                  f"protected processes (PPL): {reasons['ppl']}"),
                               tr("память защищённых процессов не читается из пользовательского режима — перехваты в них "
                                  "не проверены",
                                  "the memory of protected processes cannot be read from user mode, so hooks in them "
                                  "were not checked")))
    if reasons["denied"]:
        skipped.append(Skipped(tr(f"процессы без доступа: {reasons['denied']}",
                                  f"processes without access: {reasons['denied']}"),
                               tr("нет доступа к памяти процесса", "no access to the process memory") +
                               ("" if admin else tr(" (нужны права администратора)", " (administrator rights needed)")) +
                               tr(" — перехваты не проверены", ", hooks not checked")))
    if reasons["error"]:
        skipped.append(Skipped(tr(f"процессы с ошибкой проверки: {reasons['error']}",
                                  f"processes with a scan error: {reasons['error']}"),
                               tr("внутренняя ошибка (см. журнал)", "internal error (see the log)")))
    checked = sum(1 for r, why in results.values() if not why)
    rows = [_row(tr("Перехваты функций", "Function hooks"),
                 tr("код ntdll, kernelbase, kernel32, sechost, advapi32, amsi в памяти ↔ файлы на диске",
                    "ntdll, kernelbase, kernel32, sechost, advapi32, amsi code in memory ↔ files on disk"),
                 tr(f"процессов проверено {checked} из {len(targets)}", f"processes checked {checked} of {len(targets)}"),
                 hooked),
            _row(tr("Скрытые DLL", "Hidden DLLs"),
                 tr("образы в памяти процесса ↔ список модулей загрузчика", "images in process memory ↔ loader module list"),
                 tr(f"процессов проверено {checked}", f"processes checked {checked}"), unlinked_total)]
    legit = VERDICT.pairs()["legit"]
    hooks = sorted(inventory.values(), key=lambda i: (i["verdict"] in legit, i["process"].lower(), i["function"]))
    return findings, rows, skipped, hooks


# ============================== службы ==============================

def compare_services(registry: dict[str, int], scm: dict[str, bool], open_error, admin: bool):
    """registry — {служба: Type} из реестра, scm — {служба: работает} из диспетчера служб,
    open_error(имя) → None (открылась) или код ошибки OpenService. → ([(служба, баллы, почему)], [не проверить])."""
    out, unknown = [], []
    scm_low = {k.lower() for k in scm}
    reg_low = {k.lower() for k in registry}
    for name, typ in registry.items():
        if name.lower() in scm_low or typ == 8:      # 8 — распознаватель ФС: SCM их не перечисляет
            continue
        err = open_error(name)
        if err is None:
            out.append((name, 70, tr("служба открывается по имени, но диспетчер служб не показывает её в списке — её "
                                     "прячет перехват перечисления служб",
                                     "the service opens by name, but the Service Control Manager does not show it in "
                                     "the list: it is hidden by a hook on service enumeration")))
        elif err == 5 and admin:
            out.append((name, 70, tr("права службы запрещают даже администраторам узнать её состояние, поэтому sc query, "
                                     "services.msc и диспетчер задач её не показывают — так прячут службы (запрет "
                                     "SERVICE_QUERY_STATUS в дескрипторе безопасности службы)",
                                     "the service permissions forbid even administrators to query its state, so sc "
                                     "query, services.msc and Task Manager do not show it. This is a way to hide "
                                     "services (SERVICE_QUERY_STATUS denied in the service security descriptor)")))
        elif err == 5:
            unknown.append(name)
        elif err == 1060:
            out.append((name, 40, tr("раздел службы есть в реестре, а диспетчер служб о ней не знает — раздел создан "
                                     "в обход диспетчера (не через sc create): служба появится после перезагрузки",
                                     "the service key is in the registry, but the Service Control Manager does not know "
                                     "the service: the key was created bypassing it (not with sc create). The service "
                                     "will appear after a restart")))
    for name, running in scm.items():
        if name.lower() not in reg_low:
            out.append((name, 30 if running else 20,
                        tr("диспетчер служб знает службу, а раздела в реестре нет: раздел удалили в обход диспетчера или "
                           "его прячут от чтения реестра. Так бывает после разовых утилит (антивирусный сканер KVRT "
                           "удаляет свои разделы сам) — после перезагрузки запись исчезнет",
                           "the Service Control Manager knows the service, but there is no registry key: the key was "
                           "deleted bypassing it or is hidden from registry reads. This happens after one-off tools "
                           "(the KVRT antivirus scanner deletes its own keys), and the entry will disappear after a "
                           "restart") +
                        (tr("; служба сейчас работает", "; the service is running now") if running else "")))
    return out, unknown


def check_services(scanner, reg, admin: bool, outs: list):
    import pywintypes
    import win32service
    registry, images = {}, {}
    for svc in reg.subkeys(drivers.SERVICES):
        typ = reg.value(f"{drivers.SERVICES}\\{svc}", "Type")
        if isinstance(typ, int):
            registry[svc] = typ
            images[svc.lower()] = reg.value(f"{drivers.SERVICES}\\{svc}", "ImagePath") or ""
    scm = win32service.OpenSCManager(None, None, win32service.SC_MANAGER_ENUMERATE_SERVICE)
    try:
        listed = {e["ServiceName"]: e["CurrentState"] != win32service.SERVICE_STOPPED
                  for e in win32service.EnumServicesStatusEx(scm, SVC_TYPES, win32service.SERVICE_STATE_ALL)}

        def open_error(name, access=win32service.SERVICE_QUERY_STATUS):
            try:
                win32service.CloseServiceHandle(win32service.OpenService(scm, name, access))
                return None
            except pywintypes.error as e:
                return e.winerror

        def binary(name):
            try:
                h = win32service.OpenService(scm, name, win32service.SERVICE_QUERY_CONFIG)
                try:
                    return win32service.QueryServiceConfig(h)[3] or ""
                finally:
                    win32service.CloseServiceHandle(h)
            except pywintypes.error:
                return ""

        diffs, unknown = compare_services(registry, listed, open_error, admin)
        findings = []
        for name, pts, why in diffs:
            in_registry = name.lower() in images
            image = images.get(name.lower()) or binary(name)
            typ = registry.get(name)
            file = ""
            if isinstance(image, str) and image.strip():
                cmd = cmdline.expand(image.strip())
                file = drivers.win32_path(cmd) if isinstance(typ, int) and typ < 0x10 else cmdline.parse(cmd).target
            f = _finding(scanner, tr(f"Скрытая служба {name}", f"Hidden service {name}") if in_registry
                         else tr(f"Служба {name} без раздела реестра", f"Service {name} without a registry key"),
                         f"{drivers.SERVICES}\\{name}", file,
                         [tr(f"Служба: {name}, команда: {image or '?'}", f"Service: {name}, command: {image or '?'}")],
                         [(pts, why)], outs)
            if f:
                findings.append(f)
    finally:
        win32service.CloseServiceHandle(scm)
    skipped = [Skipped(tr(f"службы: {', '.join(unknown)}", f"services: {', '.join(unknown)}"),
                       tr("права службы не дают узнать её состояние без прав администратора — скрыта ли она, не проверить",
                          "the service permissions do not allow querying its state without administrator rights, so "
                          "whether it is hidden cannot be checked"))] if unknown else []
    row = _row(tr("Службы", "Services"), tr("разделы реестра ↔ диспетчер служб (SCM)",
                                            "registry keys ↔ Service Control Manager (SCM)"),
               tr(f"в реестре {len(registry)}, в диспетчере {len(listed)}",
                  f"in the registry {len(registry)}, in the SCM {len(listed)}"), len(findings))
    return findings, [row], skipped


# ============================== задачи ==============================

def tree_tasks(reg, key: str = TREE, path: str = "") -> dict[str, tuple[bool, str]]:
    """Задачи из реестра планировщика (TaskCache\\Tree): {путь: (есть дескриптор SD, Id)}.
    Записи без раздела TaskCache\\Tasks\\{Id} пропускаются: это остатки удалённых задач (обновления Windows
    оставляют их десятками), выполнять планировщику нечего. У скрытой задачи (в т.ч. Tarrask) раздел с действиями есть."""
    out = {}
    for sub in reg.subkeys(key):
        k, p = f"{key}\\{sub}", f"{path}\\{sub}"
        vals = {n.lower(): v for n, v in reg.values(k)}
        if "id" in vals and reg.exists(f"{TASKS}\\{vals['id']}"):
            out[p] = ("sd" in vals, str(vals["id"]))
        out.update(tree_tasks(reg, k, p))
    return out


def com_tasks() -> tuple[set[str], list[str]]:
    """Задачи, которые показывает сам планировщик (COM, вместе со скрытыми): (пути в нижнем регистре,
    папки, которые не удалось прочитать)."""
    import pythoncom
    import pywintypes
    import win32com.client
    pythoncom.CoInitialize()
    svc = win32com.client.Dispatch("Schedule.Service")
    svc.Connect()
    seen, denied, stack = set(), [], [svc.GetFolder("\\")]
    while stack:
        folder = stack.pop()
        try:
            stack += list(folder.GetFolders(0))
            seen |= {t.Path.lower() for t in folder.GetTasks(1)}
        except pywintypes.com_error:
            denied.append(folder.Path.lower().rstrip("\\") + "\\")
    return seen, denied


def compare_tasks(tree: dict[str, tuple[bool, str]], com: set[str], denied: list[str], has_file) -> dict[str, list]:
    """→ {путь задачи: [(баллы, почему)]}."""
    out = {}
    for path, (sd, _) in tree.items():
        low, signs = path.lower(), []
        if not sd:
            signs.append((80, tr("у задачи удалён дескриптор безопасности (параметр SD в TaskCache\\Tree) — задача "
                                 "выполняется, но ни schtasks, ни Планировщик заданий её не показывают (техника Tarrask)",
                                 "the task's security descriptor has been removed (the SD value in TaskCache\\Tree): "
                                 "the task runs, but neither schtasks nor Task Scheduler shows it (the Tarrask "
                                 "technique)")))
        elif low not in com and not any(low.startswith(d) for d in denied):
            signs.append((60, tr("задача есть в реестре планировщика, но сам планировщик её не показывает — её прячут "
                                 "правами или перехватом",
                                 "the task is in the Task Scheduler registry, but Task Scheduler itself does not show "
                                 "it: it is hidden by permissions or a hook")))
        if not has_file(path):
            signs.append((30, tr("нет XML-файла задачи в System32\\Tasks: задача выполняется из реестра, а файл удалён, "
                                 "чтобы её не нашли по файлам",
                                 "no task XML file in System32\\Tasks: the task runs from the registry, and the file "
                                 "was deleted so that it cannot be found by its files")))
        if signs:
            out[path] = signs
    return out


def _tasks_how() -> str:
    return tr("реестр планировщика ↔ Планировщик (COM) ↔ файлы задач",
              "Task Scheduler registry ↔ Task Scheduler (COM) ↔ task files")


def check_tasks(reg, admin: bool, outs: list, scanner):
    if not admin:
        return [], [_row(tr("Задачи планировщика", "Scheduled tasks"), _tasks_how(), "—", 0, TEXT["NEED_ADMIN"])], [
            Skipped(tr("задачи планировщика (cross-view)", "scheduled tasks (cross-view)"),
                    tr("реестр планировщика (TaskCache) читается только администратором",
                       "only an administrator can read the Task Scheduler registry (TaskCache)"))]
    tree = tree_tasks(reg)
    com, denied = com_tasks()
    tasks_dir = os.path.join(cmdline.SYSTEM32, "Tasks")
    diffs = compare_tasks(tree, com, denied, lambda p: os.path.isfile(files.to_long(tasks_dir + p)))
    findings = []
    for path, signs in diffs.items():
        tid = tree[path][1]
        actions = rf"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tasks\{tid}"
        f = _finding(scanner, tr(f"Скрытая задача планировщика {path}", f"Hidden scheduled task {path}"),
                     tr(f"Планировщик: {path}", f"Task Scheduler: {path}"), "",
                     [tr(f"Задача {path}, Id {tid} — действия в реестре: {actions}",
                         f"Task {path}, Id {tid}, actions in the registry: {actions}")],
                     signs, outs)
        if f:
            findings.append(f)
    skipped = [Skipped(tr(f"Планировщик: {d}", f"Task Scheduler: {d}"),
                       tr("папка задач не прочитана через COM — её задачи не сравнивались",
                          "the task folder could not be read through COM, so its tasks were not compared"))
               for d in denied]
    row = _row(tr("Задачи планировщика", "Scheduled tasks"), _tasks_how(),
               tr(f"в реестре {len(tree)}, в планировщике {len(com)}",
                  f"in the registry {len(tree)}, in Task Scheduler {len(com)}"), len(findings))
    return findings, [row], skipped


# ============================== файлы ==============================

def file_targets(reg) -> list[tuple[str, int]]:
    """Папки, где прячут файлы, с глубиной просмотра вложенных папок."""
    sysdrive = os.environ.get("SystemDrive", "C:") + "\\"
    win, s32 = cmdline.WINDIR, cmdline.SYSTEM32
    pdata = os.environ.get("ProgramData", sysdrive + "ProgramData")
    out = [(sysdrive, 0), (win, 0), (s32, 0), (os.path.join(s32, "drivers"), 1), (os.path.join(win, "SysWOW64"), 0),
           (os.path.join(s32, "Tasks"), 3), (os.path.join(win, "Temp"), 1), (pdata, 1),
           (os.path.join(pdata, r"Microsoft\Windows\Start Menu\Programs\StartUp"), 0)]
    out += [(os.environ[v], 0) for v in ("ProgramFiles", "ProgramFiles(x86)") if v in os.environ]
    for _, prof in reg.profiles():
        if prof:
            out += [(prof, 0), (prof + r"\AppData\Roaming", 1), (prof + r"\AppData\Local", 0),
                    (prof + r"\AppData\Local\Temp", 1), (prof + r"\AppData\LocalLow", 0),
                    (prof + r"\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup", 0)]
    return [t for t in dict.fromkeys(out) if os.path.isdir(t[0])]


def raw_only(raw: dict[str, tuple], api: set[str], volume_root: bool) -> dict[str, tuple]:
    """Имена из MFT, которых не показал просмотр папки (служебные файлы NTFS в корне тома скрыты всегда)."""
    low = {n.lower() for n in api}
    return {n: ref for n, ref in raw.items()
            if n.lower() not in low and not (volume_root and n.lower() in NTFS_META)}


def _listing(d: str) -> tuple[set[str], list[str]]:
    names, dirs = set(), []
    with os.scandir(d) as it:
        for e in it:
            names.add(e.name)
            if e.is_dir(follow_symlinks=False) and not e.is_junction() and not e.is_symlink():
                dirs.append(e.path)
    return names, dirs


def compare_dirs(raw: rawdisk.RawReader, targets, skipped: list) -> tuple[dict[str, dict], int]:
    """→ ({папка: {имя: ссылка MFT}} — есть на диске, но не видны, сколько папок сравнено)."""
    found, count, seen = {}, 0, set()
    stack = list(targets)
    while stack:
        d, depth = stack.pop()
        if os.path.normcase(d) in seen:
            continue
        seen.add(os.path.normcase(d))
        try:
            names, dirs = _listing(d)
        except OSError as e:
            skipped.append(Skipped(d, tr("папка не прочитана через Windows: ", "folder could not be read through Windows: ")
                                   + files.skip_reason(e)))
            continue
        try:
            rn = raw.listdir(d)
        except rawdisk.RawError as e:
            skipped.append(Skipped(d, tr(f"папка не прочитана из MFT: {e}", f"folder could not be read from the MFT: {e}")))
            continue
        count += 1
        extra = raw_only(rn, names, len(d.rstrip("\\")) == 2)
        if extra:
            found[d] = extra
        if depth:
            stack += [(x, depth - 1) for x in dirs]
    return found, count


def check_files(reg, admin: bool, outs: list, scanner):
    how = tr("индекс папок в MFT (чтение диска напрямую) ↔ просмотр папок через Windows",
             "folder index in the MFT (raw disk read) ↔ folder listing through Windows")
    if not admin:
        return [], [_row(tr("Файлы", "Files"), how, "—", 0, TEXT["NEED_ADMIN"])], [
            Skipped(tr("файлы (cross-view)", "files (cross-view)"),
                    tr("чтение диска напрямую (MFT) доступно только администратору",
                       "only an administrator can read the disk directly (MFT)"))]
    skipped = []
    targets = file_targets(reg)
    raw = rawdisk.RawReader()
    try:
        found, count = compare_dirs(raw, targets, skipped)
    finally:
        raw.close()
    if found:        # индекс на диске отстаёт от кэша: только что удалённое ещё может быть в нём
        time.sleep(RECHECK_FILES)
        raw, again = rawdisk.RawReader(), {}
        try:
            for d, names in found.items():
                try:
                    now = raw_only(raw.listdir(d), _listing(d)[0], len(d.rstrip("\\")) == 2)
                except (OSError, rawdisk.RawError):
                    continue
                live = {n: ref for n, ref in now.items() if n in names and raw.alive(os.path.join(d, n), ref)}
                if live:
                    again[d] = live
        finally:
            raw.close()
        found = again
    findings = []
    for d, names in found.items():
        for name in names:
            path = os.path.join(d, name)
            opens = os.path.lexists(files.to_long(path))
            pts, why = (80, tr("файл есть на диске (в MFT) и открывается по имени, но при просмотре папки Windows его "
                               "не показывает — его прячет руткит (перехват NtQueryDirectoryFile или драйвер-фильтр)",
                               "the file is on disk (in the MFT) and opens by name, but Windows does not show it in the "
                               "folder listing: it is hidden by a rootkit (a hook on NtQueryDirectoryFile or a filter "
                               "driver)")) \
                if opens else \
                (60, tr("файл есть на диске (в MFT), но Windows его не показывает и не открывает — его прячет драйвер-"
                        "фильтр руткита (или файл удалён в последние секунды)",
                        "the file is on disk (in the MFT), but Windows neither shows nor opens it: it is hidden by a "
                        "rootkit filter driver (or the file was deleted in the last few seconds)"))
            f = _finding(scanner, tr(f"Скрытый файл {name}", f"Hidden file {name}"), path, path if opens else "",
                         [tr(f"Папка: {d}", f"Folder: {d}"),
                          tr("Открывается по имени: ", "Opens by name: ") + (tr("да", "yes") if opens else tr("нет", "no"))],
                         [(pts, why)], outs)
            if f:
                findings.append(f)
    return findings, [_row(tr("Файлы", "Files"), how, tr(f"папок сравнено {count}", f"folders compared {count}"),
                           len(findings))], skipped


# ============================== реестр ==============================

def load_hive(raw: rawdisk.RawReader, path: str) -> tuple[hive.Hive, int]:
    """Куст с диска (через MFT) с применёнными журналами. → (куст, применено записей журнала)."""
    folder, name = os.path.split(path)
    names = {n.lower(): n for n in raw.listdir(folder)}
    if name.lower() not in names:
        raise rawdisk.RawError(tr(f"в MFT нет файла {path}", f"no file {path} in the MFT"))
    data = raw.read(os.path.join(folder, names[name.lower()]), HIVE_MAX)
    logs = [raw.read(os.path.join(folder, names[n]), HIVE_MAX) for n in (f"{name.lower()}.log1", f"{name.lower()}.log2")
            if n in names]
    data, applied = hive.replay(data, logs)
    return hive.Hive(data), applied


def _summary(h: hive.Hive, path: str) -> str:
    vals = h.values(path) or {}
    default = tr("(по умолчанию)", "(default)")
    text = ", ".join(f"{n or default}={v}" if v is not None else (n or default) for n, v in vals.items())
    subs = h.subkeys(path) or []
    return ((tr(f"параметры: {text[:400]}", f"values: {text[:400]}") if text else tr("параметров нет", "no values")) +
            (tr(f"; подразделов: {len(subs)}", f"; subkeys: {len(subs)}") if subs else ""))


def diff_hive(h: hive.Hive, api, root: str, targets) -> list[tuple[str, str | None, str, str]]:
    """Разделы и параметры, которые есть в кусте на диске, но не видны через API.
    api — LiveRegistry (или такой же интерфейс), root — путь куста в нём ('HKLM\\SOFTWARE').
    → [(раздел, имя параметра или None для раздела, что внутри, команда: данные параметра / ImagePath раздела)]."""
    out = []

    def hidden_key(key, path):
        cmd = next((v for n, v in (h.values(path) or {}).items() if n.lower() == "imagepath" and v), "")
        out.append((key, None, _summary(h, path), cmd))

    for sub, depth in targets:
        stack = [(sub, depth)]
        while stack:
            path, d = stack.pop()
            raw_keys = h.subkeys(path)
            if raw_keys is None:
                continue
            key = f"{root}\\{path}"
            if not api.exists(key):
                if key not in getattr(api, "denied", ()):
                    hidden_key(key, path)
                continue
            api_keys = {k.lower() for k in api.subkeys(key)}
            for k in raw_keys:
                if k.lower() not in api_keys:
                    hidden_key(f"{key}\\{k}", f"{path}\\{k}")
                elif d:
                    stack.append((f"{path}\\{k}", d - 1))
            api_vals = {n.lower() for n, _ in api.values(key)}
            out += [(key, n, v or "", v or "") for n, v in (h.values(path) or {}).items() if n.lower() not in api_vals]
    return out


def hive_sources(reg) -> list[tuple[str, str, list]]:
    """[(файл куста, путь куста в API, разделы с глубиной)]."""
    current = reg.value(r"HKLM\SYSTEM\Select", "Current")
    cs = f"ControlSet{current:03d}" if isinstance(current, int) else "ControlSet001"
    config = os.path.join(cmdline.SYSTEM32, "config")
    out = [(os.path.join(config, "SYSTEM"), r"HKLM\SYSTEM", [(rf"{cs}\Services", 2)]),
           (os.path.join(config, "SOFTWARE"), r"HKLM\SOFTWARE", SOFTWARE_KEYS)]
    out += [(os.path.join(prof, "NTUSER.DAT"), f"HKU\\{sid}", USER_KEYS) for sid, _, prof in reg.users() if prof]
    return out


def check_registry(reg, admin: bool, outs: list, scanner):
    how = tr("файлы кустов с диска (MFT + журналы) ↔ API реестра", "hive files from disk (MFT + logs) ↔ registry API")
    if not admin:
        return [], [_row(tr("Реестр", "Registry"), how, "—", 0, TEXT["NEED_ADMIN"])], [
            Skipped(tr("реестр (cross-view)", "registry (cross-view)"),
                    tr("файлы кустов читаются с диска напрямую — только администратором",
                       "hive files are read directly from disk, by an administrator only"))]

    def diff(path, root, keys):
        raw = rawdisk.RawReader()
        try:
            h, applied = load_hive(raw, path)
        finally:
            raw.close()
        return diff_hive(h, reg, root, keys), applied

    findings, skipped, keys_checked, notes = [], [], 0, []
    for path, root, keys in hive_sources(reg):
        try:
            found, applied = diff(path, root, keys)
            if found:
                time.sleep(RECHECK_REGISTRY)
                again, applied = diff(path, root, keys)
                found = [x for x in found if x in again]
        except (rawdisk.RawError, hive.HiveError, OSError, struct.error) as e:
            skipped.append(Skipped(path, tr(f"куст не прочитан с диска: {e}", f"hive could not be read from disk: {e}")))
            continue
        keys_checked += 1
        notes.append(tr(f"{os.path.basename(path)}: записей журнала применено {applied}",
                        f"{os.path.basename(path)}: log records applied {applied}"))
        if len(found) > HIDDEN_MAX:
            skipped.append(Skipped(path, tr(f"расхождений слишком много ({len(found)}) — вероятнее, журнал куста применён "
                                            "не полностью, чем столько спрятанных разделов; результат не учитывается",
                                            f"too many mismatches ({len(found)}): more likely the hive log was not fully "
                                            "applied than so many hidden keys; the result is ignored")))
            continue
        default = tr("(по умолчанию)", "(default)")
        for key, value, inside, command in found:
            shown = key if value is None else f"{key}\\{value or default}"
            nul = "\0" in shown
            target = cmdline.parse(cmdline.expand(command)).target if command else ""
            f = _finding(scanner, tr(f"Скрытый {'раздел' if value is None else 'параметр'} реестра",
                                     f"Hidden registry {'key' if value is None else 'value'}"), shown.replace("\0", "\\0"),
                         target if target and os.path.isfile(target) else "",
                         [tr(f"Раздел: {key}", f"Key: {key}") +
                          (tr(f", параметр: {value or default} = {inside[:300]}", f", value: {value or default} = {inside[:300]}")
                           if value is not None else f" — {inside}")],
                         [(80, (tr("имя содержит нулевой символ — обычные программы (regedit, reg.exe) не могут показать "
                                   "такой раздел, это известный приём скрытия; ",
                                   "the name contains a null character: ordinary programs (regedit, reg.exe) cannot show "
                                   "such a key, a known hiding trick; ") if nul else "") +
                           tr("есть в файле куста на диске, но не виден через API реестра — так руткиты прячут автозапуск "
                              "(перехват NtEnumerateKey/NtEnumerateValueKey или фильтр реестра в ядре)",
                              "it is in the hive file on disk but not visible through the registry API: this is how "
                              "rootkits hide autoruns (a hook on NtEnumerateKey/NtEnumerateValueKey or a registry filter "
                              "in the kernel)"))], outs)
            if f:
                findings.append(f)
    row = _row(tr("Реестр", "Registry"), how,
               tr(f"кустов сравнено {keys_checked}", f"hives compared {keys_checked}") +
               (f" ({'; '.join(notes)})" if notes else ""), len(findings))
    return findings, [row], skipped


# ============================== всё вместе ==============================

# ============================== ядро (свой драйвер, этап 15) ==============================

def _signature_cache():
    """signature(путь) → trust.verify или None, с кэшем. Без лимита размера сканера: Electron-программы весят
    сотни МБ."""
    cache = {}

    def signature(path: str):
        key = os.path.normcase(path)
        if key not in cache:
            try:
                with winapi.open_shared(files.to_long(path)) as f:
                    cache[key] = trust.verify(path, msvcrt.get_osfhandle(f.fileno()))
            except OSError:
                cache[key] = None
        return cache[key]
    return signature


def check_kernel(scanner, reg, outs: list):
    """Сверка с данными своего драйвера ядра. Нет драйвера (обычный случай: он только для ВМ) — строка
    «не проверено» без находок и без пропусков."""
    try:
        handle = kernel.open_device()
    except PermissionError:
        return [], [_row(TEXT["KERNEL_ROW"], "", "—", 0, TEXT["NEED_ADMIN"])], []
    if handle is None:
        return [], [_row(TEXT["KERNEL_ROW"], tr("объекты драйверов, IRP, callbacks, процессы — данными из ядра",
                                                "driver objects, IRP, callbacks, processes, from kernel data"), "—", 0,
                         tr("не проверено: драйвер этапа 15 не загружен (необязательный, только для ВМ)",
                            "not checked: the stage 15 driver is not loaded (optional, VM only)"))], []
    try:
        mods, objs = kernel.modules(handle), kernel.driver_objects(handle)
        cbs, found = kernel.callbacks(handle)
        kprocs = kernel.processes(handle)

        def again():
            return kernel.processes(handle), set(memory.system_processes())
        hidden = kernel.hidden_processes(kprocs, set(memory.system_processes()), again)
    finally:
        handle.Close()
    mm = kernel.ModuleMap(mods)
    signature = _signature_cache()
    path = lambda module_path: drivers.win32_path(module_path) if module_path else ""

    def legit(foreign: str, own: str) -> bool:
        t = signature(path(foreign))
        if not t or t["status"] != "valid":
            return False
        mine = signature(path(own)) if own else None
        return t["ms"] or bool(mine and mine["status"] == "valid" and mine["signer"] == t["signer"])

    services = {svc.lower(): p for svc, _start, p in drivers.driver_services(reg).values()}
    findings, skipped = [], []
    issues = kernel.driver_issues(objs, mm, legit)
    for i in issues:
        d = i["driver"]
        forced, head = [], [tr(f"Объект драйвера {d.name}: образ 0x{d.start:x}, {d.size} байт",
                               f"Driver object {d.name}: image 0x{d.start:x}, {d.size} bytes")]
        if i["hidden"]:
            forced.append((80, tr("образа этого драйвера нет в списке модулей ядра — драйвер убрал себя из списка "
                                  "(DKOM) или загружен в обход загрузчика Windows: так прячутся руткиты ядра",
                                  "this driver's image is not in the kernel module list: the driver removed itself from "
                                  "the list (DKOM) or was loaded bypassing the Windows loader. Kernel rootkits hide this "
                                  "way")))
        if i["outside"]:
            irp = ", ".join("IRP_MJ_" + m for m in i["outside"])
            forced.append((80, tr(f"обработчики {irp} ведут в память вне "
                                  f"любого модуля ядра — перехват IRP кодом без файла (загруженным вручную)",
                                  f"handlers {irp} lead to memory outside any kernel module: an IRP hook by code with "
                                  f"no file (loaded manually)")))
        for module, majors in i["foreign"].items():
            irp = ", ".join("IRP_MJ_" + m for m in majors)
            forced.append((40, tr(f"обработчики {irp} ведут в чужой модуль "
                                  f"{path(module)} без подписи Microsoft и не того же издателя — так перехватывают IRP "
                                  f"(бывает и у программ одного производителя с общей библиотекой)",
                                  f"handlers {irp} lead to another module {path(module)} that is not signed by Microsoft "
                                  f"or by the same publisher: this is how IRPs are hooked (it also happens with programs "
                                  f"of one vendor sharing a library)")))
        name = d.name.rsplit("\\", 1)[-1]
        file = (services.get(name.lower(), "") if i["hidden"] else
                path(next(iter(i["foreign"]))) if i["foreign"] and not i["outside"] else "")
        title = (tr("Скрытый драйвер ", "Hidden driver ") if i["hidden"] else
                 tr("Перехват IRP драйвера ", "IRP hook in driver ")) + name
        findings.append(_finding(scanner, title, d.name, file, head, forced, outs))
    outside, unread = kernel.callback_issues(cbs, mm)
    for c in outside:
        kind = kernel.CB_NAME[c.kind].split(" (")[0]
        findings.append(_finding(
            scanner, tr(f"Callback ядра вне модулей (уведомление о {kind})",
                        f"Kernel callback outside modules (notification of {kind})"),
            f"callback 0x{c.function:x}", "", [tr(f"Запись {c.index} в массиве ядра, код по адресу 0x{c.function:x}",
                                                  f"Entry {c.index} in the kernel array, code at address 0x{c.function:x}")],
            [(80, tr(f"ядро вызывает этот код при {kernel.CB_NAME[c.kind]}, но он не принадлежит ни одному модулю ядра — "
                     f"так подписываются на события драйверы, загруженные вручную (kdmapper) или скрывшие себя",
                     f"the kernel calls this code on {kernel.CB_NAME[c.kind]}, but it does not belong to any kernel "
                     f"module: this is how drivers that were loaded manually (kdmapper) or hid themselves subscribe to "
                     f"events"))], outs))
    if unread:
        skipped.append(Skipped(tr(f"callbacks ядра: {unread}", f"kernel callbacks: {unread}"),
                               tr("блок не прочитан (страница выгружена из памяти или callback только что снят) — "
                                  "не проверено",
                                  "block not read (the page is paged out of memory or the callback was just removed), "
                                  "not checked")))
    missing = [kernel.CB_NAME[k].split(" (")[0] for k in kernel.CB_NAME if k not in found]
    if missing:
        skipped.append(Skipped(tr("callbacks ядра: ", "kernel callbacks: ") + ", ".join(missing),
                               tr("массив не найден на этой сборке Windows (структура ядра не документирована) — "
                                  "не проверено",
                                  "array not found on this Windows build (the kernel structure is undocumented), "
                                  "not checked")))
    for p in hidden:
        exe = drivers.win32_path(p.image) if p.image else ""
        findings.append(_finding(
            scanner, tr(f"Скрытый процесс {os.path.basename(exe) or '?'} (PID {p.pid}) — виден только ядру",
                        f"Hidden process {os.path.basename(exe) or '?'} (PID {p.pid}), visible only to the kernel"),
            exe or f"PID {p.pid}", exe, [tr(f"PID {p.pid}: находится в ядре перебором PID, а в списке процессов его нет",
                                            f"PID {p.pid}: found in the kernel by trying PIDs, but not in the process "
                                            f"list")],
            [(80, tr("процесс работает, но его нет в списке процессов Windows — его прячет руткит (перехват "
                     "NtQuerySystemInformation или отцепление от списка ядра)",
                     "the process is running but is not in the Windows process list: it is hidden by a rootkit (a hook "
                     "on NtQuerySystemInformation or unlinking from the kernel list)"))], outs))
    per_kind = {k: sum(1 for c in cbs if c.kind == k) for k in kernel.CB_NAME}
    n_hidden, n_irp = sum(i["hidden"] for i in issues), sum(bool(i["outside"] or i["foreign"]) for i in issues)
    rows = [_row(tr("Ядро: объекты драйверов", "Kernel: driver objects"),
                 tr("\\Driver и \\FileSystem ↔ модули ядра; обработчики IRP ↔ образы",
                    "\\Driver and \\FileSystem ↔ kernel modules; IRP handlers ↔ images"),
                 tr(f"драйверов {len(objs)}, модулей {len(mods)}", f"drivers {len(objs)}, modules {len(mods)}"),
                 len(issues),
                 tr(f"скрытых {n_hidden}, с перехватом IRP {n_irp}", f"hidden {n_hidden}, with IRP hooks {n_irp}")
                 if issues else ""),
            _row(tr("Ядро: callbacks", "Kernel: callbacks"),
                 tr("массивы уведомлений ядра ↔ модули ядра", "kernel notification arrays ↔ kernel modules"),
                 tr(f"процессы {per_kind[1]}, потоки {per_kind[2]}, образы {per_kind[3]}",
                    f"processes {per_kind[1]}, threads {per_kind[2]}, images {per_kind[3]}"), len(outside),
                 tr(f"вне модулей: {len(outside)}", f"outside modules: {len(outside)}") if outside else
                 (tr("массив не найден: ", "array not found: ") + ", ".join(missing)) if missing else ""),
            _row(tr("Ядро: процессы", "Kernel: processes"),
                 tr("перебор PID в ядре ↔ список процессов", "trying PIDs in the kernel ↔ process list"),
                 tr(f"процессов {sum(not p.exited for p in kprocs)}", f"processes {sum(not p.exited for p in kprocs)}"),
                 len(hidden))]
    return [f for f in findings if f], rows, skipped


def scan(db, yara_engine, *, max_size: int, workers: int, use_cache: bool = True, reg=None) -> ScanResult:
    result = ScanResult(profile="rootkit", started=datetime.now())
    admin = winapi.is_admin()
    if admin:
        winapi.enable_privilege("SeDebugPrivilege")
        winapi.enable_privilege("SeBackupPrivilege")
    reg = reg or LiveRegistry()
    scanner = files.FileScanner(db, yara_engine, quick_filter=False, max_size=max_size, use_cache=use_cache,
                                dedup_links=False)
    outs, rows, hooks = [], [], []
    parts = [(tr("Процессы", "Processes"), lambda: check_processes(scanner, admin, outs)),
             (tr("Перехваты функций", "Function hooks"), lambda: check_memory(scanner, workers, admin, outs)),
             (tr("Службы", "Services"), lambda: check_services(scanner, reg, admin, outs)),
             (tr("Задачи планировщика", "Scheduled tasks"), lambda: check_tasks(reg, admin, outs, scanner)),
             (tr("Файлы", "Files"), lambda: check_files(reg, admin, outs, scanner)),
             (tr("Реестр", "Registry"), lambda: check_registry(reg, admin, outs, scanner)),
             (tr("Ядро (драйвер)", "Kernel (driver)"), lambda: check_kernel(scanner, reg, outs))]
    for name, part in parts:
        t0 = time.monotonic()
        try:
            got = part()
        except Exception as e:
            log.exception("Cross-view: ошибка в части «%s»", name)
            rows.append(_row(name, "", "—", 0, tr(f"ошибка: {type(e).__name__}: {e}", f"error: {type(e).__name__}: {e}")))
            result.skipped.append(Skipped(f"cross-view: {name}", tr(f"проверка прервалась с ошибкой: {e} (см. журнал)",
                                                                    f"the scan stopped with an error: {e} (see the log)")))
            continue
        findings, part_rows, skipped = got[:3]
        if len(got) > 3:
            hooks = got[3]
        result.findings += [f for f in findings if f]
        result.skipped += skipped
        rows += part_rows
        log.info("Cross-view «%s»: %.1f с, находок %d", name, time.monotonic() - t0, len(findings))
    for out in outs:
        if out.skipped:
            result.skipped.append(out.skipped)
    db.cache_put_many([out.cache for out in outs if out.cache])
    result.skipped += [Skipped(p, tr("раздел реестра не прочитан (нет доступа)", "registry key could not be read (no access)"))
                       for p in dict.fromkeys(reg.denied)]
    result.inventory["crossview"] = rows
    result.inventory["hooks"] = hooks
    result.finished = datetime.now()
    result.stats = {"crossview_hidden": sum(r["hidden"] for r in rows),
                    "hooks_legit": sum(1 for h in hooks if h["verdict"] in VERDICT.pairs()["legit"]),
                    "findings": len(result.findings), "skipped": len(result.skipped)}
    return result
