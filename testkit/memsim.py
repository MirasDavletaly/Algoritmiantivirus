"""Безвредный имитатор внедрённого кода — для проверки «avscan memory» (этап 5).

Всё происходит ТОЛЬКО в памяти этого процесса — в чужие процессы ничего не пишется, на диск ничего не создаётся:
  pe     — исполняемая память без файла (RWX) с копией PE-заголовка kernel32.dll (как у DLL, загруженной вручную);
  thread — поток, стартующий в приватной исполняемой памяти; его код только вызывает Sleep(INFINITE);
  eicar  — тестовая строка EICAR в приватной исполняемой памяти (не исполняется);
  patch  — 1 байт выравнивания между функциями (int3, никогда не исполняется) в коде самого python.exe
           заменяется на nop — так выглядит перехват кода (hook) в памяти.
Запуск: python testkit/memsim.py [pe] [thread] [eicar] [patch]     (без аргументов — всё сразу)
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
MEM_COMMIT_RESERVE, PAGE_RW, PAGE_RX, PAGE_RWX = 0x3000, 0x04, 0x20, 0x40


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


def thread() -> int:
    if ctypes.sizeof(ctypes.c_void_p) != 8:
        raise SystemExit("режим thread — только для 64-битного Python")
    sleep = k32.GetProcAddress(k32.GetModuleHandleW("kernel32.dll"), b"Sleep")
    code = (b"\x48\x83\xec\x28"                                  # sub rsp, 28h
            b"\xb9\xff\xff\xff\xff"                              # mov ecx, INFINITE
            b"\x48\xb8" + sleep.to_bytes(8, "little") +          # mov rax, kernel32!Sleep
            b"\xff\xd0"                                          # call rax
            b"\x48\x83\xc4\x28\xc3")                             # add rsp, 28h; ret
    addr = alloc(code, PAGE_RX)
    if not k32.CreateThread(None, 0, addr, None, 0, None):
        raise ctypes.WinError(ctypes.get_last_error())
    return addr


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


MODES = {"pe": pe, "thread": thread, "eicar": eicar, "patch": patch}

if __name__ == "__main__":
    wanted = sys.argv[1:] or list(MODES)
    unknown = [m for m in wanted if m not in MODES]
    if unknown:
        raise SystemExit(f"неизвестный режим: {', '.join(unknown)}; доступны: {', '.join(MODES)}")
    done = {m: MODES[m]() for m in wanted}
    print(f"PID {os.getpid()} ready " + " ".join(f"{m}=0x{a:x}" for m, a in done.items()), flush=True)
    try:
        sys.stdin.readline()
    except (OSError, ValueError):
        pass
