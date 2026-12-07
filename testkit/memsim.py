"""Безвредный имитатор внедрённого кода — для проверки «avscan memory» (этап 5).

Всё происходит ТОЛЬКО в памяти этого процесса — в чужие процессы ничего не пишется, на диск ничего не создаётся:
  pe     — исполняемая память без файла (RWX) с копией PE-заголовка kernel32.dll (как у DLL, загруженной вручную);
  thread — поток, стартующий в приватной исполняемой памяти; его код только вызывает Sleep(INFINITE);
  eicar  — тестовая строка EICAR в приватной исполняемой памяти (не исполняется);
  patch  — 1 байт выравнивания между функциями (int3, никогда не исполняется) в коде самого python.exe
           заменяется на nop — так выглядит перехват кода (hook) в памяти;
  remap  — как защита от читов (Roblox Hyperion): копия своего образа python.exe в отображённой памяти (RWX),
           адрес образа в своём PEB указывает на неё, и в ней стартует поток со Sleep(INFINITE). Не подмена;
  hollow — то же, но в копии заголовок kernel32.dll — так выглядит подмена образа (process hollowing);
  dllcopy  — как Hyperion с кодом ntdll: загруженная для этого msimg32.dll (python её не использует)
             переотображается в память без файла по тому же адресу точной копией; на её точке входа создаётся
             приостановленный поток — он никогда не исполняется, у него только адрес старта;
  dllpatch — то же, но 64 байта в копии по адресу старта потока заменены на int3 (внедрённый код).
             С dllcopy/dllpatch процесс завершается без уведомления DLL (копия не должна исполняться).
Запуск: python testkit/memsim.py [pe] [thread] [eicar] [patch] [dllcopy | dllpatch] [remap | hollow]
(без аргументов — pe, thread, eicar, patch; remap и hollow меняют адрес образа в PEB — только по одному и последними)
Печатает «PID <номер> ready …» и ждёт Enter (или закрытия stdin). После выхода память освобождает Windows.
"""
import ctypes
import os
import sys
from ctypes import wintypes

k32 = ctypes.WinDLL("kernel32", use_last_error=True)
k32.VirtualAlloc.restype = ctypes.c_void_p
k32.VirtualAlloc.argtypes = [ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, wintypes.DWORD]
k32.VirtualProtect.argtypes = [ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
k32.CreateThread.restype = wintypes.HANDLE
k32.CreateThread.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD,
                             ctypes.POINTER(wintypes.DWORD)]
k32.GetModuleHandleW.restype = ctypes.c_void_p
k32.GetModuleHandleW.argtypes = [wintypes.LPCWSTR]
k32.GetProcAddress.restype = ctypes.c_void_p
k32.GetProcAddress.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
k32.CreateFileMappingW.restype = wintypes.HANDLE
k32.CreateFileMappingW.argtypes = [wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, wintypes.DWORD,
                                   wintypes.LPCWSTR]
k32.MapViewOfFile.restype = ctypes.c_void_p
k32.MapViewOfFile.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.DWORD, wintypes.DWORD, ctypes.c_size_t]
k32.MapViewOfFileEx.restype = ctypes.c_void_p
k32.MapViewOfFileEx.argtypes = k32.MapViewOfFile.argtypes + [ctypes.c_void_p]
k32.UnmapViewOfFile.argtypes = [ctypes.c_void_p]
k32.LoadLibraryW.restype = ctypes.c_void_p
k32.LoadLibraryW.argtypes = [wintypes.LPCWSTR]
MEM_COMMIT_RESERVE, PAGE_R, PAGE_RW, PAGE_RX, PAGE_RWX = 0x3000, 0x02, 0x04, 0x20, 0x40
FILE_MAP_ALL_ACCESS, FILE_MAP_EXECUTE, CREATE_SUSPENDED = 0xF001F, 0x20, 0x4


def protect(addr: int, size: int, prot: int) -> int:
    old = wintypes.DWORD()
    if not k32.VirtualProtect(addr, size, prot, ctypes.byref(old)):
        raise ctypes.WinError(ctypes.get_last_error())
    return old.value


def alloc(data: bytes, prot: int) -> int:
    addr = k32.VirtualAlloc(None, 0x10000, MEM_COMMIT_RESERVE, PAGE_RW)
    if not addr:
        raise ctypes.WinError(ctypes.get_last_error())
    ctypes.memmove(addr, data, len(data))
    protect(addr, 0x10000, prot)
    return addr


def pe() -> int:
    with open(os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "kernel32.dll"), "rb") as f:
        return alloc(f.read(4096), PAGE_RWX)


def sleep_code() -> bytes:
    if ctypes.sizeof(ctypes.c_void_p) != 8:
        raise SystemExit("режимы thread, remap и hollow — только для 64-битного Python")
    sleep = k32.GetProcAddress(k32.GetModuleHandleW("kernel32.dll"), b"Sleep")
    return (b"\x48\x83\xec\x28"                                  # sub rsp, 28h
            b"\xb9\xff\xff\xff\xff"                              # mov ecx, INFINITE
            b"\x48\xb8" + sleep.to_bytes(8, "little") +          # mov rax, kernel32!Sleep
            b"\xff\xd0"                                          # call rax
            b"\x48\x83\xc4\x28\xc3")                             # add rsp, 28h; ret


def start_thread(addr: int, flags: int = 0) -> None:
    if not k32.CreateThread(None, 0, addr, None, flags, None):
        raise ctypes.WinError(ctypes.get_last_error())


def thread() -> int:
    addr = alloc(sleep_code(), PAGE_RX)
    start_thread(addr)
    return addr


def _remap(header_from: str | None) -> int:
    """Копия своего образа в отображённой памяти без файла; PEB.ImageBaseAddress → копия; поток в копии.
    header_from — подставить заголовок другого файла (подмена) или None (своя копия, как у Hyperion)."""
    code = sleep_code()
    base = k32.GetModuleHandleW(None)
    hdr = ctypes.string_at(base, 4096)
    nt = int.from_bytes(hdr[0x3C:0x40], "little")
    size = int.from_bytes(hdr[nt + 0x50:nt + 0x54], "little")                 # OptionalHeader.SizeOfImage
    section = k32.CreateFileMappingW(wintypes.HANDLE(-1), None, PAGE_RWX, 0, size, None)
    view = section and k32.MapViewOfFile(section, FILE_MAP_ALL_ACCESS | FILE_MAP_EXECUTE, 0, 0, size)
    if not view:
        raise ctypes.WinError(ctypes.get_last_error())
    ctypes.memmove(view, base, 4096)
    if header_from:
        with open(header_from, "rb") as f:
            ctypes.memmove(view, f.read(1024), 1024)
    ctypes.memmove(view + 0xF00, code, len(code))                           # в хвосте страницы заголовка
    pbi = (ctypes.c_void_p * 6)()
    ntdll = ctypes.WinDLL("ntdll")
    if ntdll.NtQueryInformationProcess(wintypes.HANDLE(-1), 0, pbi, ctypes.sizeof(pbi), None) != 0:
        raise OSError("NtQueryInformationProcess")
    ctypes.c_void_p.from_address(pbi[1] + 0x10).value = view               # PEB.ImageBaseAddress (x64)
    start_thread(view + 0xF00)
    return view


def remap() -> int:
    return _remap(None)


def hollow() -> int:
    return _remap(os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "kernel32.dll"))


def _dllcopy(inject: bool) -> int:
    if k32.GetModuleHandleW("msimg32.dll"):
        raise SystemExit("msimg32.dll уже загружена этим процессом — переотображать её небезопасно")
    base = k32.LoadLibraryW("msimg32.dll")
    if not base:
        raise ctypes.WinError(ctypes.get_last_error())
    hdr = ctypes.string_at(base, 4096)
    nt = int.from_bytes(hdr[0x3C:0x40], "little")
    size = int.from_bytes(hdr[nt + 0x50:nt + 0x54], "little")
    start = base + int.from_bytes(hdr[nt + 0x28:nt + 0x2C], "little")       # AddressOfEntryPoint
    image = ctypes.string_at(base, size)
    section = k32.CreateFileMappingW(wintypes.HANDLE(-1), None, PAGE_RWX, 0, size, None)
    if not section or not k32.UnmapViewOfFile(base):
        raise ctypes.WinError(ctypes.get_last_error())
    if k32.MapViewOfFileEx(section, FILE_MAP_ALL_ACCESS | FILE_MAP_EXECUTE, 0, 0, size, base) != base:
        raise ctypes.WinError(ctypes.get_last_error())
    ctypes.memmove(base, image, size)
    if inject:
        ctypes.memset(start, 0xCC, 64)
    protect(base, size, PAGE_R)                       # права как у образа: код RX, данные RW, остальное R
    count = int.from_bytes(hdr[nt + 6:nt + 8], "little")
    table = nt + 24 + int.from_bytes(hdr[nt + 20:nt + 22], "little")
    for i in range(count):
        s = hdr[table + 40 * i:table + 40 * i + 40]
        vsize, rva = (int.from_bytes(s[o:o + 4], "little") for o in (8, 12))
        flags = int.from_bytes(s[36:40], "little")
        if flags & 0xA0000000:
            protect(base + rva, vsize, PAGE_RX if flags & 0x20000000 else PAGE_RW)
    start_thread(start, CREATE_SUSPENDED)
    return base


def dllcopy() -> int:
    return _dllcopy(False)


def dllpatch() -> int:
    return _dllcopy(True)


def eicar() -> int:
    return alloc(b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$" + b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*", PAGE_RX)


def patch() -> int:
    base = k32.GetModuleHandleW(None)
    hdr = ctypes.string_at(base, 4096)
    nt = int.from_bytes(hdr[0x3C:0x40], "little")
    count = int.from_bytes(hdr[nt + 6:nt + 8], "little")
    table = nt + 24 + int.from_bytes(hdr[nt + 20:nt + 22], "little")
    for i in range(count):
        s = hdr[table + 40 * i:table + 40 * i + 40]
        vsize, rva, raw = (int.from_bytes(s[o:o + 4], "little") for o in (8, 12, 16))
        flags = int.from_bytes(s[36:40], "little")
        if flags & 0x20000000 and not flags & 0x80000000:          # код, без права записи
            pos = ctypes.string_at(base + rva, min(vsize, raw)).find(b"\xcc" * 8)
            if pos >= 0:
                addr = base + rva + pos + 4                         # середина выравнивания int3 — не исполняется
                old = protect(addr, 1, PAGE_RWX)
                ctypes.memset(addr, 0x90, 1)
                protect(addr, 1, old)
                return addr
    raise SystemExit("в коде python.exe не нашлось выравнивания int3")


MODES = {"pe": pe, "thread": thread, "eicar": eicar, "patch": patch, "dllcopy": dllcopy, "dllpatch": dllpatch,
         "remap": remap, "hollow": hollow}

if __name__ == "__main__":
    wanted = sys.argv[1:] or ["pe", "thread", "eicar", "patch"]
    unknown = [m for m in wanted if m not in MODES]
    if unknown:
        raise SystemExit(f"неизвестный режим: {', '.join(unknown)}; доступны: {', '.join(MODES)}")
    remaps = [m for m in wanted if m in ("remap", "hollow")]
    if len(remaps) > 1 or remaps and wanted[-1] != remaps[0]:
        raise SystemExit("remap и hollow — только один из них и последним (меняют адрес образа в PEB)")
    if "dllcopy" in wanted and "dllpatch" in wanted:
        raise SystemExit("dllcopy и dllpatch — только один из них (оба переотображают msimg32.dll)")
    done = {m: MODES[m]() for m in wanted}
    print(f"PID {os.getpid()} ready " + " ".join(f"{m}=0x{a:x}" for m, a in done.items()), flush=True)
    try:
        sys.stdin.readline()
    except (OSError, ValueError):
        pass
    if "dllcopy" in done or "dllpatch" in done:
        k32.TerminateProcess(wintypes.HANDLE(-1), 0)     # без DLL_PROCESS_DETACH: точку входа копии не вызывать
