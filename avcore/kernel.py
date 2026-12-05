"""Собственный драйвер ядра avkm.sys (этап 15, необязательный, только виртуальная машина).

Драйвер (driver/avkm.c) только читает и отдаёт то, чего не видно из пользовательского режима: объекты драйверов
с обработчиками IRP, callbacks уведомлений о процессах, потоках и загрузке образов, список модулей ядра и
процессы перебором PID в ядре. Здесь — протокол (driver/avkm.h), разбор ответов, сверка (что из этого находка)
и загрузка/выгрузка драйвера. Сверку для отчёта собирает crossview.check_kernel.

Загрузка — только от администратора, только в виртуальной машине и только в тестовом режиме подписи: драйвер
подписан самодельным сертификатом, а ошибка в коде ядра — это BSOD. Файл копируется в System32\\drivers (туда
пишут только администраторы — иначе пользователь подменил бы код, который грузится в ядро).
"""
import bisect
import os
import shutil
import struct
import winreg
from dataclasses import dataclass
from pathlib import Path

import pefile
import pywintypes
import win32con
import win32file
import win32service

from . import drivers, winapi

DEVICE = r"\\.\AvKm"
SERVICE = "avkm"
VERSION = 1
HEADER = struct.Struct("<4I")                 # AVKM_HEADER: Version, Count, Total, Flags
MODULE = struct.Struct("<QIHH256s")           # AVKM_MODULE
DRIVER = struct.Struct("<192s4Q2I28Q")        # AVKM_DRIVER
CALLBACK = struct.Struct("<IIQ")              # AVKM_CALLBACK
PROCESS = struct.Struct("<IIq520s")           # AVKM_PROCESS
CB_PROCESS, CB_THREAD, CB_IMAGE = 1, 2, 3
CB_RU = {CB_PROCESS: "запуске и завершении процессов", CB_THREAD: "создании потоков",
         CB_IMAGE: "загрузке образов (EXE, DLL, драйверов)"}
PROC_EXITED = 1
MAJORS = ("CREATE", "CREATE_NAMED_PIPE", "CLOSE", "READ", "WRITE", "QUERY_INFORMATION", "SET_INFORMATION",
          "QUERY_EA", "SET_EA", "FLUSH_BUFFERS", "QUERY_VOLUME_INFORMATION", "SET_VOLUME_INFORMATION",
          "DIRECTORY_CONTROL", "FILE_SYSTEM_CONTROL", "DEVICE_CONTROL", "INTERNAL_DEVICE_CONTROL", "SHUTDOWN",
          "LOCK_CONTROL", "CLEANUP", "CREATE_MAILSLOT", "QUERY_SECURITY", "SET_SECURITY", "POWER", "SYSTEM_CONTROL",
          "DEVICE_CHANGE", "QUERY_QUOTA", "SET_QUOTA", "PNP")
VM_MARKERS = ("virtual machine", "vmware", "virtualbox", "innotek", "qemu", "kvm", "xen", "parallels", "bochs", "bhyve")
START_ERRORS = {
    577: "Windows не принял подпись драйвера (ERROR_INVALID_IMAGE_HASH). Проверьте: тестовый режим включён "
         "(bcdedit /set testsigning on) и ВМ перезагружена, Secure Boot в настройках ВМ выключен. Если всё так — "
         "импортируйте avkm-test.cer (лежит рядом с avkm.sys) в «Доверенные корневые центры» и «Доверенные "
         "издатели» локального компьютера ВМ",
    1275: "драйвер заблокирован политикой Windows (список блокировки драйверов, WDAC или «Целостность памяти»)",
}


def ioctl(n: int) -> int:
    """CTL_CODE(FILE_DEVICE_UNKNOWN, 0x800 + n, METHOD_BUFFERED, FILE_READ_ACCESS)."""
    return 0x22 << 16 | 1 << 14 | (0x800 + n) << 2


IOCTL_MODULES, IOCTL_DRIVERS, IOCTL_CALLBACKS, IOCTL_PROCESSES = (ioctl(n) for n in (1, 2, 3, 4))


@dataclass(frozen=True)
class Module:
    base: int
    size: int
    path: str                  # как у загрузчика: \SystemRoot\system32\ntoskrnl.exe


@dataclass(frozen=True)
class DriverObject:
    name: str                  # \Driver\Disk
    start: int
    size: int
    init: int
    unload: int
    fastio: int
    majors: tuple[int, ...]


@dataclass(frozen=True)
class Callback:
    kind: int
    index: int
    function: int              # 0 — блок не прочитан


@dataclass(frozen=True)
class KProcess:
    pid: int
    exited: bool
    created: int               # FILETIME
    image: str                 # \Device\HarddiskVolume3\…


# ============================== ответы драйвера ==============================

def _text(raw: bytes, wide: bool) -> str:
    return raw.decode("utf-16-le", "replace").split("\0")[0] if wide else raw.split(b"\0")[0].decode("mbcs", "replace")


def parse(raw: bytes, rec: struct.Struct) -> tuple[list[tuple], int, int]:
    """Ответ IOCTL → (записи, всего у драйвера, флаги)."""
    version, count, total, flags = HEADER.unpack_from(raw)
    if version != VERSION:
        raise RuntimeError(f"драйвер отвечает по протоколу {version}, а программа ждёт {VERSION} — "
                           f"пересоберите драйвер (driver\\build.ps1) из этой же версии программы")
    count = min(count, (len(raw) - HEADER.size) // rec.size)
    return [rec.unpack_from(raw, HEADER.size + i * rec.size) for i in range(count)], total, flags


def to_modules(recs) -> list[Module]:
    return [Module(base, size, _text(path, False)) for base, size, _off, _r, path in recs]


def to_drivers(recs) -> list[DriverObject]:
    return [DriverObject(_text(r[0], True), r[1], r[5], r[2], r[3], r[4], tuple(r[7:])) for r in recs]


def to_callbacks(recs) -> list[Callback]:
    return [Callback(*r) for r in recs]


def to_processes(recs) -> list[KProcess]:
    return [KProcess(pid, bool(flags & PROC_EXITED), created, _text(image, True)) for pid, flags, created, image in recs]


def open_device():
    """Дескриптор устройства драйвера или None — драйвер не загружен. Без прав — PermissionError."""
    try:
        return win32file.CreateFile(DEVICE, win32con.GENERIC_READ, 0, None, win32con.OPEN_EXISTING, 0, None)
    except pywintypes.error as e:
        if e.winerror in (2, 3):
            return None
        if e.winerror == 5:
            raise PermissionError("устройство драйвера открывают только администраторы") from None
        raise OSError(f"драйвер не открылся: {e.strerror} (код {e.winerror})") from None


def query(handle, code: int, rec: struct.Struct) -> tuple[list[tuple], int]:
    """Записи одного вида и флаги; буфер растёт, пока не поместятся все."""
    size = 1 << 20
    for _ in range(4):
        recs, total, flags = parse(bytes(win32file.DeviceIoControl(handle, code, None, size)), rec)
        if len(recs) >= total:
            break
        size = HEADER.size + total * rec.size * 2
    return recs, flags


def modules(handle) -> list[Module]:
    return to_modules(query(handle, IOCTL_MODULES, MODULE)[0])


def driver_objects(handle) -> list[DriverObject]:
    return to_drivers(query(handle, IOCTL_DRIVERS, DRIVER)[0])


def callbacks(handle) -> tuple[list[Callback], set[int]]:
    """(callbacks, виды, массивы которых драйвер нашёл)."""
    recs, flags = query(handle, IOCTL_CALLBACKS, CALLBACK)
    return to_callbacks(recs), {k for k in CB_RU if flags & (1 << k)}


def processes(handle) -> list[KProcess]:
    return to_processes(query(handle, IOCTL_PROCESSES, PROCESS)[0])


# ============================== сверка ==============================

class ModuleMap:
    """Чей это адрес: модуль ядра по списку загрузчика. Первый модуль в порядке загрузки — само ядро."""

    def __init__(self, mods: list[Module]):
        self.kernel = mods[0] if mods else None
        self.mods = sorted(mods, key=lambda m: m.base)
        self.bases = [m.base for m in self.mods]

    def owner(self, addr: int) -> Module | None:
        i = bisect.bisect_right(self.bases, addr) - 1
        return self.mods[i] if i >= 0 and addr < self.mods[i].base + self.mods[i].size else None


def driver_issues(objs: list[DriverObject], mm: ModuleMap, legit) -> list[dict]:
    """Объекты драйверов → [{driver, hidden, outside: [IRP_MJ_*], foreign: {путь модуля: [IRP_MJ_*]}}] по тем,
    где что-то не так. legit(путь чужого модуля, путь модуля драйвера) → True, если обработчик в чужом модуле —
    норма (подпись Microsoft: Wdf01000, ndis, storport, ks… — или тот же подписант)."""
    out = []
    for d in objs:
        own = mm.owner(d.start) if d.start else None
        hidden = bool(d.start) and own is None
        outside, foreign = [], {}
        for i, fn in enumerate(d.majors):
            if not fn or (d.start <= fn < d.start + d.size):
                continue
            o = mm.owner(fn)
            if o is None:
                outside.append(MAJORS[i])
            elif o is not mm.kernel and o is not own and not legit(o.path, own.path if own else ""):
                foreign.setdefault(o.path, []).append(MAJORS[i])
        if hidden or outside or foreign:
            out.append({"driver": d, "hidden": hidden, "outside": outside, "foreign": foreign})
    return out


def callback_issues(cbs: list[Callback], mm: ModuleMap) -> tuple[list[Callback], int]:
    """→ (callbacks, код которых вне всех модулей ядра; сколько не прочитано)."""
    return [c for c in cbs if c.function and mm.owner(c.function) is None], sum(1 for c in cbs if not c.function)


def hidden_processes(kprocs: list[KProcess], user: set[int], again) -> list[KProcess]:
    """Работающие процессы, которые ядро находит по PID, а списка процессов (NtQuerySystemInformation) в них нет.
    again() → (процессы ядра, PID из списка) заново: запущенные или завершившиеся между снимками отсеиваются."""
    first = {p.pid for p in kprocs if not p.exited and p.pid not in user}
    if not first:
        return []
    kprocs, user = again()
    return [p for p in kprocs if p.pid in first and not p.exited and p.pid not in user]


# ============================== загрузка и выгрузка ==============================

def machine() -> tuple[str, str]:
    """(производитель, модель) из BIOS — по ним видно, виртуальная ли это машина."""
    out = []
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"HARDWARE\DESCRIPTION\System\BIOS") as k:
        for name in ("SystemManufacturer", "SystemProductName"):
            try:
                out.append(str(winreg.QueryValueEx(k, name)[0]).strip())
            except OSError:
                out.append("")
    return out[0], out[1]


def in_vm() -> bool:
    return any(m in " ".join(machine()).lower() for m in VM_MARKERS)


def installed_path() -> Path:
    return Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "drivers" / "avkm.sys"


def _scm():
    return win32service.OpenSCManager(None, None, win32service.SC_MANAGER_ALL_ACCESS)


def service_state() -> int | None:
    """SERVICE_RUNNING / SERVICE_STOPPED / … или None — службы драйвера нет."""
    scm = win32service.OpenSCManager(None, None, win32service.SC_MANAGER_CONNECT)
    try:
        h = win32service.OpenService(scm, SERVICE, win32service.SERVICE_QUERY_STATUS)
    except pywintypes.error as e:
        if e.winerror == 1060:
            return None
        raise
    finally:
        win32service.CloseServiceHandle(scm)
    try:
        return win32service.QueryServiceStatus(h)[1]
    finally:
        win32service.CloseServiceHandle(h)


def _delete_service() -> bool:
    scm = _scm()
    try:
        try:
            h = win32service.OpenService(scm, SERVICE, win32service.SERVICE_ALL_ACCESS)
        except pywintypes.error as e:
            if e.winerror == 1060:
                return False
            raise
        try:
            try:
                win32service.ControlService(h, win32service.SERVICE_CONTROL_STOP)
            except pywintypes.error as e:
                if e.winerror != 1062:                  # не был запущен
                    raise
            win32service.DeleteService(h)
            return True
        finally:
            win32service.CloseServiceHandle(h)
    finally:
        win32service.CloseServiceHandle(scm)


def load(path: str) -> list[str]:
    """Загрузить драйвер. Отказ (PermissionError/RuntimeError/FileNotFoundError) — до любых изменений в системе."""
    if not winapi.is_admin():
        raise PermissionError("загрузка драйвера — только от имени администратора")
    if not in_vm():
        maker, model = machine()
        raise RuntimeError(f"драйвер загружается только в виртуальной машине, а это «{maker} {model}». "
                           f"Код ядра без подписи Microsoft и с ошибкой — это синий экран; проверяйте в ВМ")
    ci = drivers.code_integrity()
    if ci is not None and not ci & drivers.CI_TESTSIGN:
        raise RuntimeError("не включён тестовый режим подписи: в ВМ выключите Secure Boot (настройки ВМ → "
                           "Безопасность), выполните bcdedit /set testsigning on от администратора и перезагрузите ВМ")
    src = Path(path)
    if not src.is_file():
        raise FileNotFoundError(f"нет файла {src}")
    try:
        native = pefile.PE(str(src), fast_load=True).OPTIONAL_HEADER.Subsystem == 1
    except pefile.PEFormatError:
        native = False
    if not native:
        raise RuntimeError(f"{src} — не драйвер ядра (у PE-файла не подсистема native)")
    if service_state() == win32service.SERVICE_RUNNING:
        raise RuntimeError("драйвер уже загружен — сначала avscan driver unload")
    dst = installed_path()
    shutil.copyfile(src, dst)
    lines = [f"Файл скопирован в {dst}"]
    scm = _scm()
    try:
        try:
            h = win32service.OpenService(scm, SERVICE, win32service.SERVICE_ALL_ACCESS)
        except pywintypes.error as e:
            if e.winerror != 1060:
                raise
            h = win32service.CreateService(scm, SERVICE, "Antivirus kernel inspector (avkm)",
                                           win32service.SERVICE_ALL_ACCESS, win32service.SERVICE_KERNEL_DRIVER,
                                           win32service.SERVICE_DEMAND_START, win32service.SERVICE_ERROR_NORMAL,
                                           r"System32\drivers\avkm.sys", None, 0, None, None, None)
            lines.append(f"Создана служба драйвера «{SERVICE}» (запуск вручную — после перезагрузки не загрузится)")
        try:
            win32service.StartService(h, None)
        except pywintypes.error as e:
            why = START_ERRORS.get(e.winerror, f"Windows не загрузил драйвер: {e.strerror} (код {e.winerror})")
            win32service.CloseServiceHandle(h)
            h = None
            _delete_service()
            dst.unlink(missing_ok=True)
            raise RuntimeError(why + ". Служба и файл драйвера убраны") from None
        finally:
            if h is not None:
                win32service.CloseServiceHandle(h)
    finally:
        win32service.CloseServiceHandle(scm)
    handle = open_device()
    if handle is None:
        raise RuntimeError("драйвер запущен, но его устройство \\\\.\\AvKm не открывается")
    try:
        lines.append(f"Драйвер загружен: модулей ядра {len(modules(handle))}, объектов драйверов "
                     f"{len(driver_objects(handle))} — теперь avscan rootkit сверит и данные ядра")
    finally:
        handle.Close()
    return lines


def unload() -> list[str]:
    if not winapi.is_admin():
        raise PermissionError("выгрузка драйвера — только от имени администратора")
    lines = ["Драйвер выгружен, служба «avkm» удалена" if _delete_service() else "Службы драйвера не было"]
    try:
        installed_path().unlink()
        lines.append(f"Файл {installed_path()} удалён")
    except FileNotFoundError:
        pass
    except OSError as e:
        lines.append(f"Файл {installed_path()} не удалён ({e.strerror}) — удалится после перезагрузки вручную")
    return lines


def status() -> list[str]:
    maker, model = machine()
    ci = drivers.code_integrity()
    state = service_state()
    lines = [f"Компьютер: {maker} {model} — {'виртуальная машина' if in_vm() else 'не виртуальная машина: драйвер здесь не загружается'}",
             "Тестовый режим подписи: " + ("не узнать" if ci is None else "включён" if ci & drivers.CI_TESTSIGN else "выключен"),
             "Служба драйвера: " + {None: "нет", win32service.SERVICE_RUNNING: "работает",
                                    win32service.SERVICE_STOPPED: "остановлена"}.get(state, f"состояние {state}")]
    try:
        handle = open_device()
    except (PermissionError, OSError) as e:
        return lines + [f"Устройство драйвера: {e}"]
    if handle is None:
        return lines + ["Устройство драйвера: нет (драйвер не загружен)"]
    try:
        cbs, found = callbacks(handle)
        lines.append(f"Устройство драйвера: отвечает (протокол {VERSION}); модулей ядра {len(modules(handle))}, "
                     f"callbacks {len(cbs)}, найдены массивы: "
                     + (", ".join(CB_RU[k].split(" (")[0] for k in sorted(found)) or "ни одного"))
    finally:
        handle.Close()
    return lines
