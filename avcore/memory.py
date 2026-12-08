"""Чтение памяти процессов через Win32 API (ctypes). Только чтение: ничего не пишет, не останавливает, не внедряет.

Process(pid) открывает процесс на чтение. От администратора с SeDebugPrivilege открываются процессы всех
пользователей и служб, без прав — только свои процессы того же уровня целостности. Защищённые процессы
(PPL: антивирусы, csrss, lsass с RunAsPPL) из пользовательского режима не читаются никем — это ограничение Windows.
"""
import bisect
import ctypes
import string
import struct
from ctypes import wintypes
from dataclasses import dataclass
from functools import lru_cache

from .i18n import Texts, tr

kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
ntdll = ctypes.WinDLL("ntdll")
psapi = ctypes.WinDLL("psapi", use_last_error=True)

PROCESS_VM_READ = 0x0010
PROCESS_QUERY_INFORMATION = 0x0400
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
THREAD_QUERY_INFORMATION = 0x0040
LIST_MODULES_ALL = 3
MEM_COMMIT, MEM_IMAGE, MEM_MAPPED, MEM_PRIVATE = 0x1000, 0x1000000, 0x40000, 0x20000
PAGE_NOACCESS, PAGE_GUARD = 0x01, 0x100
PROTECT = {0x01: "NA", 0x02: "R", 0x04: "RW", 0x08: "WC", 0x10: "X", 0x20: "RX", 0x40: "RWX", 0x80: "WCX"}
EXECUTABLE = frozenset({0x10, 0x20, 0x40, 0x80})
WRITABLE = frozenset({0x04, 0x08, 0x40, 0x80})
MEM_TYPE = Texts({MEM_IMAGE: ("образ файла", "file image"), MEM_MAPPED: ("отображённая", "mapped"),
                  MEM_PRIVATE: ("приватная", "private")})
ProcessBasicInformation, ProcessWow64Information, ProcessCommandLineInformation = 0, 26, 60
ProcessProtectionInformation = 61
ThreadQuerySetWin32StartAddress = 9
SystemProcessInformation = 5
STATUS_INFO_LENGTH_MISMATCH = -0x3FFFFFFC   # 0xC0000004


class MEMORY_BASIC_INFORMATION(ctypes.Structure):
    _fields_ = [("BaseAddress", ctypes.c_void_p), ("AllocationBase", ctypes.c_void_p),
                ("AllocationProtect", wintypes.DWORD), ("PartitionId", wintypes.WORD),
                ("RegionSize", ctypes.c_size_t), ("State", wintypes.DWORD), ("Protect", wintypes.DWORD),
                ("Type", wintypes.DWORD)]


class PROCESS_BASIC_INFORMATION(ctypes.Structure):
    _fields_ = [("ExitStatus", ctypes.c_long), ("PebBaseAddress", ctypes.c_void_p),
                ("AffinityMask", ctypes.c_size_t), ("BasePriority", ctypes.c_long),
                ("UniqueProcessId", ctypes.c_size_t), ("InheritedFromUniqueProcessId", ctypes.c_size_t)]


class MODULEINFO(ctypes.Structure):
    _fields_ = [("lpBaseOfDll", ctypes.c_void_p), ("SizeOfImage", wintypes.DWORD), ("EntryPoint", ctypes.c_void_p)]


H, PV, DW = wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD
kernel32.OpenProcess.argtypes = [DW, wintypes.BOOL, DW]
kernel32.OpenProcess.restype = H
kernel32.OpenThread.argtypes = [DW, wintypes.BOOL, DW]
kernel32.OpenThread.restype = H
kernel32.CloseHandle.argtypes = [H]
kernel32.GetProcessTimes.argtypes = [H] + [ctypes.POINTER(ctypes.c_ulonglong)] * 4
kernel32.VirtualQueryEx.argtypes = [H, PV, ctypes.POINTER(MEMORY_BASIC_INFORMATION), ctypes.c_size_t]
kernel32.VirtualQueryEx.restype = ctypes.c_size_t
kernel32.ReadProcessMemory.argtypes = [H, PV, PV, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
kernel32.QueryDosDeviceW.argtypes = [wintypes.LPCWSTR, wintypes.LPWSTR, DW]
psapi.GetMappedFileNameW.argtypes = [H, PV, wintypes.LPWSTR, DW]
psapi.EnumProcessModulesEx.argtypes = [H, ctypes.POINTER(PV), DW, ctypes.POINTER(DW), DW]
psapi.GetModuleFileNameExW.argtypes = [H, PV, wintypes.LPWSTR, DW]
psapi.GetModuleInformation.argtypes = [H, PV, ctypes.POINTER(MODULEINFO), DW]
ntdll.NtQueryInformationProcess.argtypes = [H, wintypes.ULONG, PV, wintypes.ULONG, ctypes.POINTER(wintypes.ULONG)]
ntdll.NtQueryInformationProcess.restype = ctypes.c_long
ntdll.NtQueryInformationThread.argtypes = [H, wintypes.ULONG, PV, wintypes.ULONG, ctypes.POINTER(wintypes.ULONG)]
ntdll.NtQueryInformationThread.restype = ctypes.c_long
ntdll.NtQuerySystemInformation.argtypes = [wintypes.ULONG, PV, wintypes.ULONG, ctypes.POINTER(wintypes.ULONG)]
ntdll.NtQuerySystemInformation.restype = ctypes.c_long


@dataclass(frozen=True)
class Region:
    base: int
    size: int
    protect: int
    type: int
    alloc: int = 0      # AllocationBase: начало выделения (у образа — адрес его заголовка)

    @property
    def exec(self) -> bool:
        return (self.protect & 0xFF) in EXECUTABLE and not self.protect & PAGE_GUARD

    @property
    def write(self) -> bool:
        return (self.protect & 0xFF) in WRITABLE

    @property
    def readable(self) -> bool:
        return not (self.protect & PAGE_GUARD or self.protect & 0xFF == PAGE_NOACCESS)

    def describe(self) -> str:
        size = (tr(f"{self.size // 1024} КБ", f"{self.size // 1024} KB") if self.size < 2**20
                else tr(f"{self.size / 2**20:.1f} МБ", f"{self.size / 2**20:.1f} MB"))
        return f"0x{self.base:x}, {size}, {PROTECT.get(self.protect & 0xFF, hex(self.protect))}, " \
               f"{MEM_TYPE.get(self.type, hex(self.type))}"


def find_region(regions: list[Region], addr: int) -> Region | None:
    """Регион, содержащий адрес (regions отсортированы по base)."""
    i = bisect.bisect_right([r.base for r in regions], addr) - 1
    return regions[i] if i >= 0 and addr < regions[i].base + regions[i].size else None


@lru_cache(maxsize=1)
def _devices() -> tuple:
    out = []
    for letter in string.ascii_uppercase:
        buf = ctypes.create_unicode_buffer(1024)
        if kernel32.QueryDosDeviceW(f"{letter}:", buf, 1024):
            out.append((buf.value.lower() + "\\", f"{letter}:\\"))
    return tuple(out)


def dos_path(device_path: str) -> str:
    r"""\Device\HarddiskVolume3\Windows\x.dll → C:\Windows\x.dll."""
    low = device_path.lower()
    for dev, drive in _devices():
        if low.startswith(dev):
            return drive + device_path[len(dev):]
    if low.startswith("\\device\\mup\\"):
        return "\\\\" + device_path[12:]
    return device_path


def protection(pid: int) -> int | None:
    """Уровень защиты процесса: 0 — обычный, >0 — защищённый (PP/PPL), None — не узнать."""
    h = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not h:
        return None
    try:
        v = ctypes.c_ubyte()
        st = ntdll.NtQueryInformationProcess(h, ProcessProtectionInformation, ctypes.byref(v), 1, None)
        return v.value if st >= 0 else None
    finally:
        kernel32.CloseHandle(h)


class UNICODE_STRING(ctypes.Structure):
    _fields_ = [("Length", wintypes.USHORT), ("MaximumLength", wintypes.USHORT), ("Buffer", ctypes.c_void_p)]


def command_line(pid: int) -> str | None:
    """Командная строка процесса как есть (без разбора на аргументы и обратной склейки); None — не узнать."""
    h = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not h:
        return None
    try:
        buf = ctypes.create_string_buffer(65536 + ctypes.sizeof(UNICODE_STRING))   # максимум 32767 символов
        if ntdll.NtQueryInformationProcess(h, ProcessCommandLineInformation, buf, len(buf), None) < 0:
            return None
        us = UNICODE_STRING.from_buffer(buf)            # Buffer указывает внутрь нашего buf
        return ctypes.wstring_at(us.Buffer, us.Length // 2) if us.Buffer else ""
    finally:
        kernel32.CloseHandle(h)


def system_info(cls: int, size: int = 1 << 16):
    """NtQuerySystemInformation(cls) с подбором размера буфера → ctypes-буфер (строки внутри ссылаются на него)."""
    while True:
        buf = ctypes.create_string_buffer(size)
        need = wintypes.ULONG()
        st = ntdll.NtQuerySystemInformation(cls, buf, size, ctypes.byref(need))
        if st != STATUS_INFO_LENGTH_MISMATCH:
            break
        size = max(size * 2, need.value + 65536)
    if st < 0:
        raise OSError(f"NtQuerySystemInformation({cls}): 0x{st & 0xFFFFFFFF:08X}")
    return buf


def system_processes() -> dict[int, tuple[int, int, str, list[int]]]:
    """Все процессы одним запросом к ядру: {pid: (pid родителя, время создания FILETIME, имя образа, [TID])}.
    Работает и без прав (имена и потоки чужих процессов тоже видны). Раскладка структур — x64."""
    buf = system_info(SystemProcessInformation, 1 << 20)
    raw, out = buf.raw, {}
    for off in _entries(raw):
        nthreads = struct.unpack_from("<I", raw, off + 4)[0]                 # SYSTEM_PROCESS_INFORMATION
        created = struct.unpack_from("<q", raw, off + 0x20)[0]
        name_len, name_ptr = struct.unpack_from("<H6xQ", raw, off + 0x38)          # UNICODE_STRING ImageName
        pid, ppid = struct.unpack_from("<QQ", raw, off + 0x50)
        name = ctypes.wstring_at(name_ptr, name_len // 2) if name_ptr else ""   # указатель внутрь buf
        tids = [struct.unpack_from("<Q", raw, off + 0x100 + 0x50 * i + 0x30)[0]   # SYSTEM_THREAD_INFORMATION.ClientId
                for i in range(nthreads)]
        out[pid] = (ppid, created, name, tids)
    return out


def _entries(raw: bytes):
    """Смещения записей SYSTEM_PROCESS_INFORMATION в буфере."""
    off = 0
    while True:
        yield off
        nxt = struct.unpack_from("<I", raw, off)[0]
        if not nxt:
            return
        off += nxt


def write_counters() -> dict[int, tuple[int, int]]:
    """{pid: (операций записи, байт записано)} у всех процессов — тем же запросом к ядру и без прав (psutil тратит на
    это секунды: открывает каждый процесс). Считаются вызовы записи (WriteFile и т.п.), не запись через отображение
    файла в память."""
    raw = system_info(SystemProcessInformation, 1 << 20).raw
    return {struct.unpack_from("<Q", raw, off + 0x50)[0]:
            (struct.unpack_from("<q", raw, off + 0xD8)[0], struct.unpack_from("<q", raw, off + 0xF0)[0])
            for off in _entries(raw)}


def thread_start(tid: int) -> int:
    """Адрес, с которого поток начал работу (Win32StartAddress); 0 — не удалось узнать."""
    h = kernel32.OpenThread(THREAD_QUERY_INFORMATION, False, tid)
    if not h:
        return 0
    try:
        addr = ctypes.c_void_p()
        st = ntdll.NtQueryInformationThread(h, ThreadQuerySetWin32StartAddress, ctypes.byref(addr),
                                            ctypes.sizeof(addr), None)
        return (addr.value or 0) if st >= 0 else 0
    finally:
        kernel32.CloseHandle(h)


class Process:
    """Открытый на чтение процесс. Бросает OSError (winerror 5 — нет доступа), если открыть нельзя."""

    def __init__(self, pid: int, created: int | None = None):
        """created — время создания из снимка system_processes(): если процесс с этим PID уже другой
        (прежний завершился, PID достался новому), бросается OSError с winerror 87, как для завершившегося."""
        self.pid = pid
        self.h = kernel32.OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, False, pid)
        if not self.h:
            raise ctypes.WinError(ctypes.get_last_error())
        if created is not None:
            t = [ctypes.c_ulonglong() for _ in range(4)]
            if kernel32.GetProcessTimes(self.h, *map(ctypes.byref, t)) and t[0].value != created:
                self.close()
                raise ctypes.WinError(87, tr("PID занят другим процессом", "the PID belongs to another process"))

    def close(self) -> None:
        if self.h:
            kernel32.CloseHandle(self.h)
            self.h = None

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def regions(self) -> list[Region]:
        """Выделенные (committed) регионы адресного пространства по возрастанию адреса."""
        out, addr, mbi = [], 0, MEMORY_BASIC_INFORMATION()
        while kernel32.VirtualQueryEx(self.h, addr, ctypes.byref(mbi), ctypes.sizeof(mbi)):
            base = mbi.BaseAddress or 0
            if mbi.State == MEM_COMMIT:
                out.append(Region(base, mbi.RegionSize, mbi.Protect, mbi.Type, mbi.AllocationBase or 0))
            nxt = base + mbi.RegionSize
            if nxt <= addr or nxt >= 2**47:
                break
            addr = nxt
        return out

    def read(self, addr: int, size: int) -> bytes:
        """Содержимое памяти; b"" — если хотя бы часть диапазона недоступна."""
        buf = ctypes.create_string_buffer(size)
        n = ctypes.c_size_t()
        ok = kernel32.ReadProcessMemory(self.h, addr, buf, size, ctypes.byref(n))
        return buf.raw[:n.value] if ok else b""

    def mapped_file(self, addr: int) -> str:
        buf = ctypes.create_unicode_buffer(1024)
        return dos_path(buf.value) if psapi.GetMappedFileNameW(self.h, addr, buf, 1024) else ""

    def wow64(self) -> int:
        """Адрес 32-битного PEB для процесса WoW64, иначе 0."""
        peb32 = ctypes.c_void_p()
        st = ntdll.NtQueryInformationProcess(self.h, ProcessWow64Information, ctypes.byref(peb32),
                                             ctypes.sizeof(peb32), None)
        return (peb32.value or 0) if st >= 0 else 0

    def image_base(self) -> int:
        """Адрес главного образа из PEB (ImageBaseAddress) — его меняет подмена образа (hollowing)."""
        peb32 = self.wow64()
        if peb32:
            return int.from_bytes(self.read(peb32 + 0x8, 4) or b"\0" * 4, "little")
        pbi = PROCESS_BASIC_INFORMATION()
        st = ntdll.NtQueryInformationProcess(self.h, ProcessBasicInformation, ctypes.byref(pbi),
                                             ctypes.sizeof(pbi), None)
        if st < 0 or not pbi.PebBaseAddress:
            return 0
        return int.from_bytes(self.read(pbi.PebBaseAddress + 0x10, 8) or b"\0" * 8, "little")

    def modules(self) -> list[tuple[int, int, str]]:
        """Загруженные модули по списку загрузчика: [(база, размер, путь)]. Путь — файла, отображённого по базе:
        загрузчик 32-битного процесса записывает system32 для DLL, загруженной по этому пути из SysWOW64."""
        arr = (ctypes.c_void_p * 4096)()
        needed = wintypes.DWORD()
        if not psapi.EnumProcessModulesEx(self.h, arr, ctypes.sizeof(arr), ctypes.byref(needed), LIST_MODULES_ALL):
            return []
        out = []
        buf = ctypes.create_unicode_buffer(1024)
        mi = MODULEINFO()
        for base in arr[:min(needed.value // ctypes.sizeof(ctypes.c_void_p), 4096)]:
            if base and psapi.GetModuleFileNameExW(self.h, base, buf, 1024):
                size = mi.SizeOfImage if psapi.GetModuleInformation(self.h, base, ctypes.byref(mi),
                                                                     ctypes.sizeof(mi)) else 0
                out.append((base, size, self.mapped_file(base) or buf.value))
        return out
