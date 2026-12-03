"""Объявления WinAPI через ctypes. Без pywin32, чтобы ядро работало и в WinPE."""
import ctypes
import msvcrt
import os
from ctypes import wintypes

kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
shell32 = ctypes.WinDLL("shell32", use_last_error=True)

GENERIC_READ = 0x80000000
FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_SHARE_DELETE = 0x1, 0x2, 0x4
OPEN_EXISTING = 3
FILE_FLAG_SEQUENTIAL_SCAN = 0x08000000
INVALID_HANDLE_VALUE = wintypes.HANDLE(-1).value
DRIVE_FIXED = 3

kernel32.CreateFileW.restype = wintypes.HANDLE
kernel32.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID,
                                 wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
kernel32.GetDriveTypeW.argtypes = [wintypes.LPCWSTR]
kernel32.GetDriveTypeW.restype = wintypes.UINT


def win_error(code: int, path: str | None = None) -> OSError:
    # Конструктор OSError сам подбирает подкласс (PermissionError и т.п.) по winerror.
    return OSError(None, ctypes.FormatError(code).strip(), path, code)


def open_shared(path: str, flags: int = FILE_FLAG_SEQUENTIAL_SCAN):
    """Открыть файл только на чтение, разрешив другим процессам писать, переименовывать и удалять его.

    Встроенный open() не даёт FILE_SHARE_DELETE — сканер мешал бы установщикам и обновлениям.
    """
    share = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE
    handle = kernel32.CreateFileW(path, GENERIC_READ, share, None, OPEN_EXISTING, flags, None)
    if handle == INVALID_HANDLE_VALUE:
        raise win_error(ctypes.get_last_error(), path)
    try:
        fd = msvcrt.open_osfhandle(handle, os.O_RDONLY | os.O_BINARY)
    except OSError:
        kernel32.CloseHandle(handle)
        raise
    return open(fd, "rb", buffering=0)


def fixed_drives() -> list[str]:
    return [d for d in os.listdrives() if kernel32.GetDriveTypeW(d) == DRIVE_FIXED]


def is_admin() -> bool:
    return bool(shell32.IsUserAnAdmin())
