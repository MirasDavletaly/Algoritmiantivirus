"""Процессы и память (этап 5): что запущено, из каких файлов, с какой командой, и нет ли в памяти чужого кода.

Для каждого процесса:
  * файл образа и скрипт/DLL из командной строки — тем же движком, что и сканер файлов (хеши, YARA, подпись, PE);
  * командная строка — признаки из cmdline (-EncodedCommand, загрузка из сети, LOLBin);
  * родитель — системные процессы запускаются строго определёнными родителями, Office не запускает оболочки;
  * память — исполняемые регионы без файла на диске (приватные RX/RWX), PE-заголовки и начало шелл-кода в них,
    YARA по ним, потоки, стартовавшие в такой памяти;
  * подмена образа (process hollowing) — что лежит по адресу образа из PEB и совпадает ли код с файлом на диске;
  * модули — неподписанные DLL в системных процессах, DLL с системными именами не из папки Windows, DLL без файла.
Все признаки памяти и настройки — forced (см. verdict): они не снижаются подписью процесса — внедрённый код
в подписанном Microsoft svchost.exe от этого не становится безопасным. Модуль только читает память и файлы.
"""
import logging
import os
import struct
import time
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime

import pefile
import psutil

from . import cmdline, files, memory, trust, winapi
from .i18n import Texts, tr
from .models import SEVERITY_NAME, ScanResult, Skipped
from .signatures import is_generic

log = logging.getLogger(__name__)

WINDIR, USERS_DIR, PROGRAM_DIRS = cmdline.WINDIR, cmdline.USERS_DIR, cmdline.PROGRAM_DIRS
PSEUDO = frozenset({"system idle process", "system", "registry", "memory compression", "secure system"})
CRITICAL = frozenset({"lsass.exe", "winlogon.exe", "services.exe", "wininit.exe", "csrss.exe", "smss.exe"})
EXPECTED_PARENT = {"svchost.exe": ("services.exe",), "services.exe": ("wininit.exe",),
                   "lsass.exe": ("wininit.exe",), "lsaiso.exe": ("wininit.exe",)}
OFFICE = frozenset({"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "msaccess.exe", "mspub.exe",
                    "onenote.exe", "visio.exe"})
SHELLS = frozenset({"cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe",
                    "rundll32.exe", "regsvr32.exe", "certutil.exe", "bitsadmin.exe"})
# Командная строка оценивается только у интерпретаторов и системных посредников: у них она и есть код.
# Аргументы обычных программ (адреса в браузерах, отчётах о сбоях, обновлениях) ничего не говорят.
INTERPRETERS = SHELLS | cmdline.LOLBINS_NET | {"conhost.exe"}
# Не дают доверия запущенной команде: через них стартуют ярлыки и двойной щелчок (Проводник), автозапуск (службы,
# задачи, WMI) и документы (Office, браузеры) — именно так запускается ВПО.
UNTRUSTED_LAUNCHERS = OFFICE | {"explorer.exe", "svchost.exe", "services.exe", "wmiprvse.exe", "taskhostw.exe",
                                "taskeng.exe", "winlogon.exe", "userinit.exe", "wininit.exe", "runonce.exe", "mmc.exe",
                                "chrome.exe", "msedge.exe", "firefox.exe", "iexplore.exe", "opera.exe", "browser.exe"}
# Неподписанная DLL подозрительна в службах и процессах входа; универсальные хосты (powershell, rundll32,
# dllhost, backgroundTaskHost) по назначению загружают чужой код — их полезная нагрузка видна в командной строке.
SERVICE_HOSTS = frozenset({"svchost.exe", "spoolsv.exe", "taskhostw.exe", "sihost.exe", "dwm.exe", "fontdrvhost.exe",
                           "ctfmon.exe", "searchindexer.exe", "wmiprvse.exe", "dashost.exe", "audiodg.exe",
                           "lsaiso.exe", "smartscreen.exe", "explorer.exe"})
# Образы NGen (.ni.dll) .NET создаёт на этом компьютере сам — они не подписаны по устройству
NGEN_DIRS = tuple(os.path.normcase(os.path.join(WINDIR, d)) for d in (r"assembly\NativeImages_",
                                                                       r"Microsoft.NET\assembly\NativeImages_"))
# Процессы с JIT (браузеры, .NET, Java, JS) законно создают исполняемую память без файла — там такие регионы
# нормальны, и учитываются только сильные признаки: PE-заголовок, шелл-код, конкретные правила YARA, потоки.
JIT_MODULES = frozenset({"clr.dll", "coreclr.dll", "clrjit.dll", "mscorwks.dll", "jvm.dll", "libcef.dll", "chrome.dll",
                         "msedge.dll", "libegl.dll", "xul.dll", "jscript9.dll", "jscript9legacy.dll", "chakra.dll",
                         "edgehtml.dll", "v8.dll", "node.dll", "luajit.dll", "lua51.dll", "flutter_windows.dll",
                         "qt5webenginecore.dll", "qt6webenginecore.dll"})
JIT_PROCS = frozenset({"node.exe", "deno.exe", "bun.exe", "java.exe", "javaw.exe"})
# {начало региона: что это}; начала с MZ — рефлективные DLL (их PE-заголовок отдельно не называется)
SHELLCODE = Texts({
    b"\xfc\x48\x83\xe4\xf0": ("начало x64-загрузчика Metasploit/Cobalt Strike (cld; and rsp,-16)",
                              "start of a Metasploit/Cobalt Strike x64 loader (cld; and rsp,-16)"),
    b"\xfc\xe8\x82\x00\x00\x00": ("начало x86-загрузчика Metasploit (cld; call)", "start of a Metasploit x86 loader (cld; call)"),
    b"\xfc\xe8\x89\x00\x00\x00": ("начало x86-загрузчика Cobalt Strike (cld; call)",
                                  "start of a Cobalt Strike x86 loader (cld; call)"),
    b"MZARUH": ("заголовок рефлективной DLL Cobalt Strike x64 (MZ + push r10)",
                "header of a Cobalt Strike x64 reflective DLL (MZ + push r10)"),
    b"MZ\xe8\x00\x00\x00\x00\x5b": ("заголовок рефлективной DLL x86 (MZ + call $+5; pop ebx)",
                                    "header of an x86 reflective DLL (MZ + call $+5; pop ebx)"),
})
EICAR = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$" + b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
REGION_YARA_MAX = 8 * 2**20       # из одного региона в YARA — не больше
PROCESS_YARA_MAX = 32 * 2**20     # исполняемой памяти без файла на процесс
DEEP_YARA_MAX = 64 * 2**20        # --deep: приватной памяти для записи на процесс
IMAGE_COMPARE_MAX = 16 * 2**20    # кода главного модуля сравнивается с файлом не больше
SCN_EXECUTE, SCN_WRITE = 0x20000000, 0x80000000
# Секции, которые Windows сама меняет при загрузке: fothk — переходники Function Override (Windows 11),
# retplne — retpoline. Их отличие от файла — норма.
LOADER_PATCHED = frozenset({b"fothk", b"retplne"})


@dataclass
class Proc:
    pid: int
    ppid: int
    name: str
    exe: str
    command: str
    user: str
    created: int        # FILETIME: сравнивается только «раньше/позже»


def snapshot() -> tuple[dict[int, Proc], dict[int, list[int]]]:
    """(процессы, {pid: [TID]}). Родитель, время и потоки — одним запросом к ядру (psutil на Windows
    запрашивает их заново для каждого процесса — на 400 процессах это десятки секунд); путь и пользователь — psutil."""
    more = {p.pid: p.info for p in psutil.process_iter(["exe", "username"], ad_value=None)}
    procs, threads = {}, {}
    for pid, (ppid, created, name, tids) in memory.system_processes().items():
        i = more.get(pid) or {}
        procs[pid] = Proc(pid, ppid, name or ("System Idle Process" if pid == 0 else ""),
                          cmdline.normalize(i.get("exe") or ""), (memory.command_line(pid) if pid > 4 else "") or "",
                          i.get("username") or "", created)
        threads[pid] = tids
    return procs, threads


def parent_rules(procs: dict[int, Proc]) -> dict[int, list[tuple[int, str]]]:
    """Признаки по родителю. Родитель учитывается, только если он запущен раньше ребёнка (иначе PID уже чужой)."""
    out: dict[int, list] = {}
    for p in procs.values():
        par = procs.get(p.ppid)
        if not par or par.pid == p.pid or par.created > p.created:
            continue
        name, pname = p.name.lower(), par.name.lower()
        want = EXPECTED_PARENT.get(name)
        if want and pname not in want:
            out.setdefault(p.pid, []).append((50 if name in CRITICAL else 40, tr(
                f"{p.name} запущен процессом {par.name} (PID {par.pid}), а Windows запускает его только из "
                f"{', '.join(want)} — это самозванец под системным именем или копия, созданная для кражи данных",
                f"{p.name} was started by {par.name} (PID {par.pid}), but Windows starts it only from "
                f"{', '.join(want)}: an impostor with a system name, or a copy made to steal data")))
        if pname in OFFICE and name in SHELLS:
            out.setdefault(p.pid, []).append((40, tr(f"{par.name} запустил {p.name} — так работают вредоносные макросы "
                                                     "и эксплойты документов",
                                                     f"{par.name} started {p.name}, as malicious macros and document "
                                                     "exploits do")))
    return out


def is_pe_header(b: bytes) -> bool:
    if b[:2] != b"MZ" or len(b) < 0x40:
        return False
    off = int.from_bytes(b[0x3C:0x40], "little")
    return off + 4 <= len(b) and b[off:off + 4] == b"PE\0\0"


def pe_header_sign() -> str:
    """Признак региона «просто PE-заголовок» (без известного шелл-кода) — на текущем языке."""
    return tr("PE-заголовок (MZ…PE) — в памяти лежит загруженная вручную программа или DLL",
              "PE header (MZ…PE): a program or DLL loaded manually into memory")


def region_signs(head: bytes) -> list[str]:
    """Что видно в начале исполняемого региона без файла: PE-заголовок, известное начало шелл-кода."""
    found = [sig for sig in SHELLCODE if head.startswith(sig)]
    signs = [SHELLCODE[sig] for sig in found]
    if is_pe_header(head) and not any(sig.startswith(b"MZ") for sig in found):
        signs.append(pe_header_sign())
    return signs


def jit_process(name: str, modules: list[str]) -> bool:
    if name.lower() in JIT_PROCS:
        return True
    for m in modules:
        base = os.path.basename(m).lower()
        if base in JIT_MODULES or base.startswith("mono"):
            return True
    return False


def relocations(f, pe: pefile.PE, lo: int = 0, hi: int = 1 << 32) -> Iterator[tuple[int, int]]:
    """Поправки адресов (base relocations) из файла с RVA в [lo, hi): (RVA, тип), только HIGHLOW (3) и DIR64 (10),
    в порядке файла. Таблица читается сразу, разбираются только блоки страниц из диапазона: у больших EXE поправок
    миллионы, а сравнивается не больше IMAGE_COMPARE_MAX кода."""
    d = pe.OPTIONAL_HEADER.DATA_DIRECTORY[5]
    raw = b""
    if d.VirtualAddress and d.Size:
        f.seek(pe.get_offset_from_rva(d.VirtualAddress))
        raw = f.read(d.Size)
    return _relocations(raw, lo, hi)


def _relocations(raw: bytes, lo: int, hi: int) -> Iterator[tuple[int, int]]:
    off = 0
    while off + 8 <= len(raw):
        page, size = struct.unpack_from("<II", raw, off)
        if size < 8 or off + size > len(raw):
            break
        if lo < page + 0x1000 and page < hi:
            for e in struct.unpack_from(f"<{(size - 8) // 2}H", raw, off + 8):
                if e >> 12 in (3, 10) and lo <= page + (e & 0xFFF) < hi:
                    yield page + (e & 0xFFF), e >> 12
        off += size


def image_diff(read, base: int, f, window: tuple[int, int] | None = None) -> tuple[int, int, int]:
    """Сравнить исполняемые неизменяемые секции образа в памяти с файлом f (открыт на чтение).
    read(адрес, размер) → bytes. window — только этот диапазон RVA [от, до). → (отличающихся байт, сравнено байт,
    мест с отличиями). Поправки адресов применяются к байтам файла так же, как их применяет загрузчик; таблица
    импорта (IAT) не сравнивается. Сравнивается не больше IMAGE_COMPARE_MAX байт кода."""
    f.seek(0)
    pe = pefile.PE(data=f.read(0x10000), fast_load=True)     # заголовки и таблица секций
    delta = base - pe.OPTIONAL_HEADER.ImageBase
    iat = pe.OPTIONAL_HEADER.DATA_DIRECTORY[12]
    changed = compared = places = 0
    for s in pe.sections:
        if not s.Characteristics & SCN_EXECUTE or s.Characteristics & SCN_WRITE \
                or s.Name.rstrip(b"\0") in LOADER_PATCHED:
            continue      # секции с правом записи распаковщики законно переписывают
        size = min(s.Misc_VirtualSize or s.SizeOfRawData, s.SizeOfRawData, IMAGE_COMPARE_MAX - compared)
        lo, hi = s.VirtualAddress, s.VirtualAddress + size
        if window:
            lo, hi = max(lo, window[0]), min(hi, window[1])
        if hi <= lo:
            continue
        f.seek(s.PointerToRawData + lo - s.VirtualAddress)
        want = f.read(hi - lo)
        got = read(base + lo, len(want)) if want else b""
        if not want or len(got) != len(want):
            continue
        compared += len(want)
        if got == want:
            continue
        hi = lo + len(want)
        exp = bytearray(want)
        if delta:
            for rva, kind in relocations(f, pe, lo, hi):
                fmt = "<Q" if kind == 10 else "<I"
                if rva + struct.calcsize(fmt) <= hi:      # поправка на границе сравниваемого — не применяется
                    v = struct.unpack_from(fmt, exp, rva - lo)[0] + delta
                    struct.pack_into(fmt, exp, rva - lo, v & (0xFFFFFFFFFFFFFFFF if kind == 10 else 0xFFFFFFFF))
        a, b = max(iat.VirtualAddress, lo) - lo, min(iat.VirtualAddress + iat.Size, hi) - lo
        if iat.Size and a < b:
            exp[a:b] = got[a:b]
        prev = -100
        for off in range(0, len(want), 4096):
            if got[off:off + 4096] != exp[off:off + 4096]:
                for i in range(off, min(off + 4096, len(want))):
                    if got[i] != exp[i]:
                        changed += 1
                        places += i - prev > 16
                        prev = i
    return changed, compared, places


def _pe_identity(header: bytes) -> tuple:
    """Что у копии образа должно совпасть с файлом: метка времени, размер образа, точка входа, контрольная сумма,
    секции. ImageBase не сравнивается — загрузчик пишет в заголовок в памяти фактический адрес."""
    pe = pefile.PE(data=header, fast_load=True)
    o = pe.OPTIONAL_HEADER
    return (pe.FILE_HEADER.TimeDateStamp, o.SizeOfImage, o.AddressOfEntryPoint, o.CheckSum,
            tuple((s.Name, s.VirtualAddress, s.Misc_VirtualSize) for s in pe.sections))


def self_remap(p: memory.Process, regions: list[memory.Region], exe: str) -> tuple[int, int] | None:
    """Процесс переотобразил собственный образ (так делают защиты от читов и взлома — Roblox Hyperion): по адресу
    из PEB отображённая память без файла с тем же PE-заголовком, что у файла процесса. → (начало, конец) копии
    или None. Ограничение: подмену, сохранившую исходный заголовок, это не отличит — код сравнить нельзя, такие
    защиты шифруют страницы кода."""
    base = p.image_base() if exe else 0
    r = memory.find_region(regions, base) if base else None
    if r is None or r.type != memory.MEM_MAPPED:
        return None
    try:
        with winapi.open_shared(files.to_long(exe)) as f:
            disk = f.read(4096)
        mine = p.read(base, 4096)
        if not mine or _pe_identity(mine) != _pe_identity(disk):
            return None
    except (OSError, pefile.PEFormatError, struct.error, AttributeError):
        return None
    return base, base + _pe_identity(mine)[1]


def module_copies(p: memory.Process, regions: list[memory.Region], mods: list[tuple[int, int, str]]) -> set[int]:
    """Исполняемая память без файла внутри диапазона загруженного модуля, код которой совпадает с файлом модуля, —
    его копия: защиты от читов и перехвата переотображают код системных DLL (Roblox Hyperion — ntdll, kernel32…).
    → базы таких регионов. Допускаются только отличия размером с перехват: не больше 16 байт на место; хвосты
    секций после данных файла до границы страницы должны быть нулями (там прячут код — «code cave»).
    ponytail: внедрение кусками по 16 байт между нетронутыми байтами и код в секциях, которые правит загрузчик
    (fothk), так не отличить — нужен разбор кода."""
    by_mod = {}
    for r in regions:
        m = next((m for m in mods if m[0] <= r.base and r.base + r.size <= m[0] + m[1]), None)
        if m:
            by_mod.setdefault(m, []).append(r)
    out = set()
    for (base, _, path), rs in by_mod.items():
        try:
            with winapi.open_shared(files.to_long(path)) as f:
                pe = pefile.PE(data=f.read(0x10000), fast_load=True)
                for r in rs:
                    lo, hi = r.base - base, r.base - base + r.size
                    changed, compared, places = image_diff(p.read, base, f, (lo, hi))
                    if compared and changed <= 16 * places and _tails_clean(p, base, pe, lo, hi):
                        out.add(r.base)
        except (OSError, pefile.PEFormatError, struct.error):
            continue
    return out


def _tails_clean(p: memory.Process, base: int, pe: pefile.PE, lo: int, hi: int) -> bool:
    """В образе после сравниваемых данных секции (image_diff) до конца её страниц — нули (выравнивание);
    проверяется пересечение с [lo, hi)."""
    for s in pe.sections:
        a = max(lo, s.VirtualAddress + min(s.Misc_VirtualSize or s.SizeOfRawData, s.SizeOfRawData))
        b = min(hi, (s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData) + 0xFFF) & ~0xFFF)
        if a < b and p.read(base + a, b - a).strip(b"\0"):
            return False
    return True


def hollowing(p: memory.Process, regions: list[memory.Region], exe: str) -> list[tuple[int, str]]:
    base = p.image_base()
    if not base or not exe:
        return []
    r = memory.find_region(regions, base)
    if r is None or r.type != memory.MEM_IMAGE:
        none = tr("не выделена", "not allocated")
        kind = memory.MEM_TYPE.get(r.type, none) if r else none
        return [(80, tr(f"по адресу главного модуля из PEB (0x{base:x}) память {kind}, а не образ файла — "
                        "образ процесса подменён (process hollowing)",
                        f"at the main module address from the PEB (0x{base:x}) the memory is {kind}, not a file "
                        "image: the process image was replaced (process hollowing)"))]
    mapped = p.mapped_file(base)
    if mapped and os.path.normcase(mapped) != os.path.normcase(exe):
        try:
            same = os.path.samefile(mapped, exe)
        except OSError:
            same = False
        if not same:
            return [(60, tr(f"по адресу главного модуля отображён другой файл: {mapped}, а процесс запущен из {exe} — "
                            "подмена образа",
                            f"a different file is mapped at the main module address: {mapped}, but the process was "
                            f"started from {exe}: the image was replaced"))]
    try:
        with winapi.open_shared(files.to_long(exe)) as f:
            changed, compared, places = image_diff(p.read, base, f)
    except (OSError, pefile.PEFormatError, struct.error):
        return []
    if not changed:
        return []
    if changed > 4096 and changed > compared // 4:
        return [(80, tr(f"код главного модуля в памяти не совпадает с файлом на диске ({changed} из {compared} байт) — "
                        "образ процесса подменён (process hollowing / herpaderping)",
                        f"the main module code in memory does not match the file on disk ({changed} of {compared} "
                        "bytes): the process image was replaced (process hollowing / herpaderping)"))]
    return [(40, tr(f"код главного модуля изменён в памяти: {changed} байт (мест: {places}) — перехват функций (hook), "
                    "заплатка защиты от копирования/античита или внедрение",
                    f"the main module code was changed in memory: {changed} bytes ({places} places): a function hook, "
                    "a copy-protection/anti-cheat patch, or injection"))]


def _yara_hits(engine, data: bytes, specific_only: bool) -> list[dict]:
    try:
        hits = engine.match(data)
    except Exception as e:      # таймаут/ошибка YARA на одном регионе не должны прерывать проверку процесса
        log.warning("YARA по памяти: %s", e)
        return []
    return [h for h in hits if not (specific_only and is_generic(h))]


def inspect(pid: int, name: str, exe: str, tids: list[int], engine, deep: bool = False,
            created: int | None = None) -> dict:
    """Память одного процесса. → {"reasons": [(баллы, текст)], "modules": [пути], "jit", "summary", "partial"}.
    Бросает OSError, если процесс не открыть."""
    with memory.Process(pid, created) as p:
        regions = p.regions()
        mods = p.modules()
        modules = [cmdline.normalize(m[2]) for m in mods]
        jit = jit_process(name, modules)
        remap = self_remap(p, regions, exe)         # своя копия образа — как образ, а не «память без файла»
        unbacked = [r for r in regions if r.exec and not (remap and remap[0] <= r.base < remap[1]) and
                    (r.type == memory.MEM_PRIVATE or (r.type == memory.MEM_MAPPED and not p.mapped_file(r.base)))]
        copies = module_copies(p, unbacked, mods)
        unbacked = [r for r in unbacked if r.base not in copies]
        reasons, partial = [], ""

        marked = []
        for r in unbacked:
            signs = region_signs(p.read(r.base, min(r.size, 4096)))
            if signs:
                marked.append((r, signs))
        if marked:
            pe = pe_header_sign()
            pe_only = all(all(s == pe for s in signs) for _, signs in marked)
            listing = "; ".join(f"{r.describe()}: {', '.join(signs)}" for r, signs in marked[:5])
            reasons.append((30 if pe_only and jit else 60,
                            tr(f"в исполняемой памяти без файла на диске: {listing}",
                               f"in executable memory with no file on disk: {listing}")))
        rwx = [r for r in unbacked if r.write]
        if rwx and not jit:
            reasons.append((15, tr(f"память без файла доступна одновременно на запись и выполнение (RWX): {len(rwx)} "
                                   f"регион(ов), например {rwx[0].describe()} — так готовят место для внедрённого кода",
                                   f"memory with no file is both writable and executable (RWX): {len(rwx)} "
                                   f"region(s), for example {rwx[0].describe()}, a way to make room for injected code")))

        specific, generic, eicar, scanned, total = {}, {}, [], 0, sum(r.size for r in unbacked)
        for r in unbacked:
            if scanned >= PROCESS_YARA_MAX:
                partial = tr(f"исполняемая память без файла проверена YARA частично: {scanned // 2**20} из "
                             f"{total // 2**20} МБ (лимит на процесс)",
                             f"executable memory with no file was only partly scanned by YARA: {scanned // 2**20} of "
                             f"{total // 2**20} MB (per-process limit)")
                break
            data = p.read(r.base, min(r.size, REGION_YARA_MAX, PROCESS_YARA_MAX - scanned))
            scanned += len(data)
            if EICAR in data:
                eicar.append(r)
            for h in _yara_hits(engine, data, specific_only=jit):
                (generic if is_generic(h) else specific).setdefault(f"{h['ns']}:{h['rule']}", r)
        if eicar:
            reasons.append((80, tr(f"в исполняемой памяти без файла — тестовая строка EICAR ({eicar[0].describe()}): "
                                   "проверка обнаружения внедрённого кода",
                                   f"EICAR test string in executable memory with no file ({eicar[0].describe()}): "
                                   "a test of injected code detection")))
        if specific:
            reasons.append((80, tr("YARA по исполняемой памяти без файла: ", "YARA on executable memory with no file: ") +
                            "; ".join(f"{k} ({r.describe()})" for k, r in list(specific.items())[:5])))
        if generic:
            reasons.append((20, tr("общие YARA-правила по исполняемой памяти без файла (возможны ложные срабатывания): ",
                                   "generic YARA rules on executable memory with no file (false positives possible): ") +
                            ", ".join(list(generic)[:5])))

        if deep:
            rw = [r for r in regions if r.type == memory.MEM_PRIVATE and not r.exec and r.readable and r.write]
            found, budget = {}, DEEP_YARA_MAX
            for r in rw:
                if budget <= 0:
                    break
                data = p.read(r.base, min(r.size, REGION_YARA_MAX, budget))
                budget -= len(data)
                scanned += len(data)
                for h in _yara_hits(engine, data, specific_only=True):
                    found.setdefault(f"{h['ns']}:{h['rule']}", r)
            if found:
                reasons.append((60, tr("YARA по данным процесса (--deep, конкретные правила): ",
                                       "YARA on process data (--deep, specific rules): ") +
                                "; ".join(f"{k} ({r.describe()})" for k, r in list(found.items())[:5])))

        if unbacked and tids:
            bases = {r.base for r in unbacked}
            started = [(tid, a) for tid in tids if (a := memory.thread_start(tid))
                       and (r := memory.find_region(regions, a)) is not None and r.base in bases]
            if started:
                reasons.append((50, tr("поток(и) начали работу в исполняемой памяти без файла: ",
                                       "thread(s) started in executable memory with no file: ") +
                                ", ".join(tr(f"TID {t} с адреса 0x{a:x}", f"TID {t} at address 0x{a:x}")
                                          for t, a in started[:5]) +
                                tr(" — так запускается внедрённый код (CreateRemoteThread, APC)",
                                   ", the way injected code is started (CreateRemoteThread, APC)")))

        reasons += [] if remap else hollowing(p, regions, exe)
        summary = tr(f"без файла: {len(unbacked)} исп. регион(ов), {total // 1024} КБ",
                     f"without a file: {len(unbacked)} exec. region(s), {total // 1024} KB") + (" (JIT)" if jit else "") \
            if unbacked else tr("исполняемой памяти без файла нет", "no executable memory without a file")
        return {"reasons": reasons, "modules": modules, "jit": jit, "summary": summary, "partial": partial,
                "scanned": scanned}


def _system_proc(p: Proc, trusts: dict) -> bool:
    """Процесс Windows: образ подписан Microsoft и лежит в папке Windows."""
    t = trusts.get(os.path.normcase(p.exe))
    return bool(p.exe and os.path.normcase(p.exe).startswith(os.path.normcase(WINDIR + "\\"))
                and t and t["status"] == "valid" and t.get("ms"))


def _module_signs(path: str, t: dict | None, hosts: list[Proc]) -> list[tuple[int, str]]:
    """Признаки DLL по месту загрузки (extra: снижаются подписью, не учитываются для кода Microsoft)."""
    extra = []
    hosts = [h for h in hosts if h.name.lower() in CRITICAL | SERVICE_HOSTS]
    names = ", ".join(sorted({h.name for h in hosts}))
    low = os.path.normcase(path)
    if hosts and t and t["status"] not in ("valid", "unchecked") and not low.startswith(NGEN_DIRS):
        crit = any(h.name.lower() in CRITICAL for h in hosts)
        shell_only = all(h.name.lower() == "explorer.exe" for h in hosts)
        extra.append((60 if crit else 15 if shell_only else 35,
                      tr(f"DLL без действительной подписи загружена в системный процесс ({names})",
                         f"a DLL without a valid signature is loaded into a system process ({names})") +
                      (tr(" — в процессы входа и паролей сторонний неподписанный код не загружается",
                          ": unsigned third-party code is never loaded into sign-in and password processes") if crit else
                       tr(" — Проводник загружает расширения сторонних программ, поэтому признак слабый",
                          ": File Explorer loads extensions of other programs, so this indicator is weak") if shell_only
                       else "")))
    if hosts and (low.startswith(os.path.normcase(USERS_DIR + "\\")) or "\\temp\\" in low):
        extra.append((20, tr(f"DLL из папки пользователя или Temp загружена в системный процесс ({names})",
                             f"a DLL from a user folder or Temp is loaded into a system process ({names})")))
    if cmdline.system_twin(path):
        extra.append((30, tr(f"DLL названа как системная библиотека «{os.path.basename(path)}», но загружена не из папки "
                             "Windows — подмена DLL (DLL hijacking / sideloading)",
                             f'the DLL is named like the system library "{os.path.basename(path)}" but is not loaded '
                             "from the Windows folder: DLL hijacking / sideloading")))
    return extra


def ancestors(p: Proc, get) -> list[Proc]:
    """Родители p, ближайший первым (не больше 4). get(pid) → Proc | None."""
    out, child = [], p
    while len(out) < 4 and child.ppid not in (0, 4) and (par := get(child.ppid)) and par not in out:
        out.append(par)
        child = par
    return out


def trusted_launcher(p: Proc, chain: list[Proc], look) -> str:
    """Подписанная программа, которая запустила команду p (через cmd/powershell — тот, кто запустил их), или ''.
    Родитель, запущенный позже ребёнка, — чужой процесс с занятым PID: доверия нет."""
    child = p
    for par in chain:
        if par.created > child.created:
            return ""
        name = par.name.lower()
        if name not in INTERPRETERS:
            if name in UNTRUSTED_LAUNCHERS or not par.exe:
                return ""
            t = look(par.exe)[1]
            return par.name if t and t["status"] == "valid" else ""
        child = par
    return ""


def judge(p: Proc, par: Proc | None, scanner: files.FileScanner, look, parsed=None, forced=(), chain=None):
    """Вердикт процесса по файлу, команде и родителю (без памяти: её признаки приходят в forced).
    look(путь) → (Outcome или None, подпись или None) — проверка файла (scan берёт готовую, монитор проверяет сразу).
    parsed — разбор команды (cmdline.parse) или None — разобрать здесь; chain — родители, ближайший первым
    (по умолчанию только par). → (находка, разрешён, подпись образа, Microsoft)."""
    if parsed is None and p.command and p.name.lower() in INTERPRETERS:
        parsed = cmdline.parse(p.command)
    target = parsed.target if parsed and os.path.isfile(parsed.target) else ""
    img_out, img_trust = look(p.exe) if p.exe and os.path.isabs(p.exe) else (None, None)
    img_ms = bool(img_trust and img_trust["status"] == "valid" and img_trust.get("ms"))
    subject = p.exe
    if img_ms and target and os.path.normcase(target) != os.path.normcase(p.exe) and look(target)[0]:
        subject = target                     # интерпретатор Microsoft: оценивается скрипт или DLL из команды
    out = (look(subject)[0] if subject != p.exe else img_out) if subject else None
    rules = list(parsed.rules) if parsed else []
    chain = chain if chain is not None else [par] if par else []
    if rules and all(t in cmdline.WEAK for _, t in rules) and trusted_launcher(p, chain, look):
        rules = []                      # только слабые признаки в команде подписанной программы
    forced = rules + list(forced)
    if p.exe and not img_ms and cmdline.system_twin(p.exe):
        forced.append((35, tr(f"имя системного файла Windows «{os.path.basename(p.exe)}», а запущен не из папки Windows "
                              "— маскировка под системный процесс",
                              f'Windows system file name "{os.path.basename(p.exe)}", but not started from the Windows '
                              "folder: disguised as a system process")))
    exe_missing = bool(p.exe) and os.path.isabs(p.exe) and files.missing(p.exe)
    if exe_missing:
        forced.append((40, tr("файла процесса нет на диске — удалён после запуска (так ВПО заметает следы; "
                              "бывает и у программ, обновившихся на ходу)",
                              "the process file is not on disk: deleted after start (malware covers its tracks this "
                              "way; it also happens with programs that updated themselves while running)")))
    finding, allowed = files.context_verdict(scanner, subject or p.name, out, [], forced)
    if finding:
        finding.module = "processes"
        finding.title = tr(f"Процесс {p.name} (PID {p.pid})", f"Process {p.name} (PID {p.pid})")
        finding.path = subject or p.exe or p.name
        head = [tr(f"Файл: {p.exe or 'неизвестен'}", f"File: {p.exe or 'unknown'}")
                + (tr(" (не найден на диске)", " (not found on disk)") if exe_missing else ""),
                tr(f"Командная строка: {p.command or '—'}", f"Command line: {p.command or '—'}"),
                tr(f"Родитель: {par.name} (PID {par.pid})", f"Parent: {par.name} (PID {par.pid})") if par
                else tr(f"Родитель: PID {p.ppid} (уже завершён)", f"Parent: PID {p.ppid} (already ended)"),
                tr(f"Пользователь: {p.user or '?'}", f"User: {p.user or '?'}")]
        head += [tr(f"Проверяемый файл — аргумент команды: {subject}",
                    f"Scanned file (a command argument): {subject}")] if subject != p.exe else []
        head += [tr(f"Раскодированная команда PowerShell: {parsed.decoded[:300]}",
                    f"Decoded PowerShell command: {parsed.decoded[:300]}")] if parsed and parsed.decoded else []
        finding.reasons[:0] = head
        finding.evidence.update(pid=p.pid, command=p.command)
    return finding, allowed, img_trust, img_ms


def scan(db, yara_engine, *, max_size: int, workers: int, use_cache: bool = True, deep: bool = False,
         pids: list[int] | None = None) -> ScanResult:
    result = ScanResult(profile="memory", started=datetime.now())
    admin = winapi.is_admin()
    if admin and not winapi.enable_privilege("SeDebugPrivilege"):
        result.skipped.append(Skipped("SeDebugPrivilege", tr("привилегия отладки не включена — процессы служб и "
                                                             "других пользователей могут быть недоступны",
                                                             "debug privilege not enabled: processes of services and "
                                                             "other users may be out of reach")))
    procs, threads = snapshot()
    parents = parent_rules(procs)
    me = os.getpid()
    targets = [p for p in procs.values() if not pids or p.pid in pids]
    if pids:
        result.skipped += [Skipped(f"PID {x}", tr("процесса с таким PID нет", "no process with this PID"))
                           for x in pids if x not in procs]

    def work(p: Proc):
        if p.pid in (0, 4, me) or p.name.lower() in PSEUDO:
            return None, ("" if p.pid == me else tr("минимальный процесс ядра: пользовательской памяти нет "
                                                    "(ядро и драйверы — этапы 6–7)",
                                                    "minimal kernel process: no user memory (the kernel and drivers "
                                                    "are checked separately)"))
        if memory.protection(p.pid):
            return None, tr("защищённый процесс (PPL): память недоступна из пользовательского режима — "
                            "проверены файл, командная строка и родитель",
                            "protected process (PPL): its memory cannot be read from user mode; the file, command "
                            "line and parent were checked")
        try:
            return inspect(p.pid, p.name, p.exe, threads.get(p.pid, []), yara_engine, deep, p.created), ""
        except OSError as e:
            if e.winerror == 5:
                return None, tr("нет доступа к памяти процесса", "no access to process memory") + \
                    ("" if admin else tr(" (нужны права администратора)", " (administrator rights required)"))
            if e.winerror == 87:
                return None, tr("процесс завершился во время проверки", "the process ended during the scan")
            return None, tr(f"память не прочитана: {e.strerror or e}", f"memory could not be read: {e.strerror or e}")
        except Exception:
            log.exception("Внутренняя ошибка при проверке памяти PID %d", p.pid)
            return None, tr("внутренняя ошибка при проверке памяти (см. журнал)",
                            "internal error while scanning memory (see the log)")

    t0 = time.monotonic()
    with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="memory") as pool:
        mem = dict(zip([p.pid for p in targets], pool.map(work, targets)))
    t_mem = time.monotonic() - t0

    scanner = files.FileScanner(db, yara_engine, quick_filter=False, max_size=max_size, use_cache=use_cache,
                                dedup_links=False)
    inspected: dict[str, tuple] = {}

    def check(paths):
        uniq = {os.path.normcase(x): x for x in paths if x and os.path.isabs(x)}
        uniq = {k: v for k, v in uniq.items() if k not in inspected}
        with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="procfiles") as pool:
            inspected.update(zip(uniq, pool.map(lambda x: files.inspect_file(scanner, x), uniq.values())))

    parsed = {p.pid: cmdline.parse(p.command) for p in targets if p.command and p.name.lower() in INTERPRETERS}
    chains = {pid: ancestors(procs[pid], procs.get) for pid in parsed}
    check([p.exe for p in targets] + [x.target for x in parsed.values() if os.path.isfile(x.target)]
          + [a.exe for c in chains.values() for a in c])

    def trust_of(path):
        out, script_trust = inspected.get(os.path.normcase(path), (None, None))
        return ((out.analysis or {}).get("pe") or {}).get("trust") if out and out.analysis else script_trust

    trusts = {k: trust_of(k) for k in inspected}
    system = {p.pid for p in targets if _system_proc(p, trusts)}

    def look(path):
        key = os.path.normcase(path)
        return (inspected[key][0], trusts.get(key)) if key in inspected else (None, None)

    hosts: dict[str, list[Proc]] = {}
    module_path = {}
    for p in targets:
        m, _ = mem.get(p.pid, (None, ""))
        for path in (m or {}).get("modules", []):
            key = os.path.normcase(path)
            if key != os.path.normcase(p.exe):          # сам образ процесса проверяется отдельно
                hosts.setdefault(key, []).append(p)
                module_path.setdefault(key, path)
    in_windows_or_pf = (os.path.normcase(WINDIR + "\\"),) + PROGRAM_DIRS
    wanted = [module_path[k] for k, hs in hosts.items()
              if any(h.pid in system for h in hs) or not k.startswith(in_windows_or_pf)]
    check(wanted)
    t_files = time.monotonic() - t0 - t_mem

    findings, inventory = [], []
    for p in targets:
        m, why = mem.get(p.pid, (None, ""))
        if why:
            result.skipped.append(Skipped(f"{p.name} (PID {p.pid})", why))
        if p.pid == me:
            continue
        if m and m["partial"]:
            result.skipped.append(Skipped(f"{p.name} (PID {p.pid})", m["partial"]))
        par = procs.get(p.ppid)
        finding, allowed, img_trust, img_ms = judge(p, par, scanner, look, parsed.get(p.pid),
                                                    parents.get(p.pid, []) + (m or {}).get("reasons", []),
                                                    chains.get(p.pid))
        if finding:
            findings.append(finding)
        inventory.append({
            "pid": p.pid, "ppid": p.ppid, "parent": par.name if par else "", "name": p.name, "exe": p.exe,
            "user": p.user, "command": p.command, "signature": trust.signature_text(img_trust),
            "ms": img_ms and not finding, "memory": m["summary"] if m else why,
            "verdict": SEVERITY_NAME[finding.severity] if finding else (tr("разрешён", "allowed") if allowed else ""),
        })

    module_findings = 0
    for key, hs in hosts.items():
        path = module_path[key]
        exists = not files.missing(path)
        if exists and key not in inspected:
            continue                       # модуль программы из Program Files в обычном процессе — не проверялся
        out = inspected.get(key, (None, None))[0]
        t = trust_of(key)
        sys_hosts = [h for h in hs if h.pid in system]
        extra = _module_signs(path, t, sys_hosts) if exists else []
        forced = [] if exists else [(30, tr("DLL загружена из файла, которого уже нет на диске — так прячут внедрённые "
                                            "библиотеки (бывает и у программ, обновившихся на ходу)",
                                            "the DLL was loaded from a file that is no longer on disk, a way to hide "
                                            "injected libraries (it also happens with programs that updated "
                                            "themselves while running)"))]
        finding, _ = files.context_verdict(scanner, path, out, extra, forced)
        if finding:
            module_findings += 1
            finding.module = "processes"
            finding.title = tr(f"Модуль {os.path.basename(path)}", f"Module {os.path.basename(path)}")
            finding.path = path
            listing = ", ".join(f"{h.name} (PID {h.pid})" for h in hs[:10]) + \
                (tr(f" и ещё {len(hs) - 10}", f" and {len(hs) - 10} more") if len(hs) > 10 else "")
            finding.reasons.insert(0, tr(f"Загружен в процессы: {listing}", f"Loaded into processes: {listing}"))
            findings.append(finding)

    for k, (out, _) in inspected.items():
        if out and out.skipped:
            result.skipped.append(out.skipped)
    db.cache_put_many([out.cache for out, _ in inspected.values() if out and out.cache])
    result.findings = findings
    result.inventory["processes"] = inventory
    result.finished = datetime.now()
    result.stats = {"processes": len(targets), "processes_memory": sum(1 for m, _ in mem.values() if m),
                    "modules": len(hosts), "modules_files": sum(1 for k in hosts if k in inspected),
                    "memory_bytes": sum(m["scanned"] for m, _ in mem.values() if m),
                    "findings": len(findings), "skipped": len(result.skipped)}
    log.info("Процессы: %d, память прочитана у %d (%.1f с), модулей %d, файлов %d (%.1f с), находок %d "
             "(из них модулей %d)", len(targets), result.stats["processes_memory"], t_mem, len(hosts),
             len(inspected), t_files, len(findings), module_findings)
    return result
