"""Безвредный имитатор приёмов руткитов — для проверки «avscan rootkit» (этап 7).

Режимы hook/etw/unlink меняют ТОЛЬКО память этого процесса (в чужие процессы ничего не пишется, на диск ничего
не создаётся; после выхода всё исчезает):
  hook    — первые байты ntdll!NtQueryDirectoryFileEx заменяются переходом (mov rax, адрес; jmp rax) на заглушку
            в выделенной памяти без файла, которая отвечает «ошибка». Так руткиты уровня пользователя (r77 и др.)
            прячут файлы: в этом процессе перестаёт работать просмотр папок — и только;
  etw     — ntdll!EtwEventWrite заменяется на «return 0» (xor eax, eax; ret): так ВПО глушит журнал событий ETW;
  unlink  — загружается dbghelp.dll (из System32, подписана Microsoft) и вычёркивается из трёх списков модулей
            загрузчика в PEB: диспетчер задач и Process Explorer её больше не видят, а в памяти она остаётся.
Режим service (только от администратора) создаёт службу AvTestHiddenSvc (запуск вручную, команда «cmd /c exit»,
никогда не запускается) с правами, которые запрещают всем, включая администраторов, видеть её в списке служб,
— так прячут службы. Удаление: python testkit/rootsim.py service-remove (или sc delete AvTestHiddenSvc).

Запуск: python testkit/rootsim.py [hook] [etw] [unlink]     (без аргументов — все три)
Печатает «PID <номер> ready …» и ждёт Enter (или закрытия stdin).
"""
import ctypes
import os
import subprocess
import sys
from ctypes import wintypes

k32 = ctypes.WinDLL("kernel32", use_last_error=True)
ntdll = ctypes.WinDLL("ntdll")
k32.VirtualAlloc.restype = ctypes.c_void_p
k32.VirtualAlloc.argtypes = [ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, wintypes.DWORD]
k32.VirtualProtect.argtypes = [ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
k32.GetModuleHandleW.restype = ctypes.c_void_p
k32.GetModuleHandleW.argtypes = [wintypes.LPCWSTR]
k32.GetProcAddress.restype = ctypes.c_void_p
k32.GetProcAddress.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
k32.LoadLibraryW.restype = ctypes.c_void_p
k32.LoadLibraryW.argtypes = [wintypes.LPCWSTR]
k32.GetCurrentProcess.restype = wintypes.HANDLE
k32.FlushInstructionCache.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t]
ntdll.NtQueryInformationProcess.argtypes = [wintypes.HANDLE, wintypes.ULONG, ctypes.c_void_p, wintypes.ULONG,
                                            ctypes.POINTER(wintypes.ULONG)]
PAGE_RWX = 0x40
SERVICE = "AvTestHiddenSvc"
# Запрет LC (узнать состояние) для интерактивных, служебных пользователей и администраторов; системе — разрешено всё
HIDING_SDDL = "D:(D;;LC;;;IU)(D;;LC;;;SU)(D;;LC;;;BA)(A;;CCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWRPWPDTLOCRSDRCWDWO;;;SY)"


def patch(addr: int, data: bytes) -> None:
    old = wintypes.DWORD()
    if not k32.VirtualProtect(addr, len(data), PAGE_RWX, ctypes.byref(old)):
        raise ctypes.WinError(ctypes.get_last_error())
    ctypes.memmove(addr, data, len(data))
    k32.VirtualProtect(addr, len(data), old.value, ctypes.byref(old))
    k32.FlushInstructionCache(k32.GetCurrentProcess(), addr, len(data))


def export(name: bytes) -> int:
    addr = k32.GetProcAddress(k32.GetModuleHandleW("ntdll.dll"), name)
    if not addr:
        raise SystemExit(f"в ntdll нет {name.decode()}")
    return addr


def hook() -> int:
    if ctypes.sizeof(ctypes.c_void_p) != 8:
        raise SystemExit("режим hook — только для 64-битного Python")
    stub = k32.VirtualAlloc(None, 4096, 0x3000, PAGE_RWX)
    ctypes.memmove(stub, b"\xb8\x01\x00\x00\xc0\xc3", 6)          # mov eax, STATUS_UNSUCCESSFUL; ret
    fn = export(b"NtQueryDirectoryFileEx")
    patch(fn, b"\x48\xb8" + stub.to_bytes(8, "little") + b"\xff\xe0")   # mov rax, stub; jmp rax
    return fn


def etw() -> int:
    fn = export(b"EtwEventWrite")
    patch(fn, b"\x33\xc0\xc3")                                     # xor eax, eax; ret
    return fn


def unlink() -> int:
    if ctypes.sizeof(ctypes.c_void_p) != 8:
        raise SystemExit("режим unlink — только для 64-битного Python (смещения PEB x64)")
    base = k32.LoadLibraryW(os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "dbghelp.dll"))
    if not base:
        raise ctypes.WinError(ctypes.get_last_error())
    pbi = (ctypes.c_void_p * 6)()                                  # PROCESS_BASIC_INFORMATION
    if ntdll.NtQueryInformationProcess(k32.GetCurrentProcess(), 0, pbi, ctypes.sizeof(pbi), None) < 0:
        raise SystemExit("PEB не получен")
    ptr = lambda a: ctypes.c_void_p.from_address(a).value or 0
    ldr = ptr(pbi[1] + 0x18)                                       # PEB.Ldr
    head = ldr + 0x10                                              # InLoadOrderModuleList
    entry = ptr(head)
    while entry and entry != head:
        if ptr(entry + 0x30) == base:                              # LDR_DATA_TABLE_ENTRY.DllBase
            for links in (entry, entry + 0x10, entry + 0x20):      # три списка: загрузки, памяти, инициализации
                flink, blink = ptr(links), ptr(links + 8)
                ctypes.c_void_p.from_address(blink).value = flink
                ctypes.c_void_p.from_address(flink + 8).value = blink
            return base
        entry = ptr(entry)
    raise SystemExit("dbghelp.dll не найдена в списке загрузчика")


def service(remove: bool = False) -> int:
    sc = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "sc.exe")
    run = lambda *a: subprocess.run([sc, *a], capture_output=True, text=True, errors="replace")
    if remove:
        r = run("delete", SERVICE)
        print(r.stdout.strip() or r.stderr.strip())
        return r.returncode
    r = run("create", SERVICE, "binPath=", r"C:\Windows\System32\cmd.exe /c exit", "start=", "demand",
            "DisplayName=", "Antivirus stage 7 test (hidden service)")
    if r.returncode:
        raise SystemExit(f"служба не создана (нужны права администратора?): {r.stdout.strip()}")
    r = run("sdset", SERVICE, HIDING_SDDL)
    if r.returncode:
        run("delete", SERVICE)
        raise SystemExit(f"права службы не изменены: {r.stdout.strip()}")
    print(f"Служба {SERVICE} создана и скрыта. Удаление: python testkit/rootsim.py service-remove")
    return 0


MODES = {"hook": hook, "etw": etw, "unlink": unlink}

if __name__ == "__main__":
    args = sys.argv[1:]
    if args in (["service"], ["service-remove"]):
        sys.exit(service(remove=args == ["service-remove"]))
    wanted = args or list(MODES)
    unknown = [m for m in wanted if m not in MODES]
    if unknown:
        raise SystemExit(f"неизвестный режим: {', '.join(unknown)}; доступны: {', '.join(MODES)}, service, "
                         "service-remove")
    done = {m: MODES[m]() for m in wanted}
    print(f"PID {os.getpid()} ready " + " ".join(f"{m}=0x{a:x}" for m, a in done.items()), flush=True)
    try:
        sys.stdin.readline()
    except (OSError, ValueError):
        pass
