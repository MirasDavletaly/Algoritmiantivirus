"""Объявления WinAPI через ctypes. Без pywin32, чтобы ядро работало и в WinPE."""
import ctypes
import msvcrt
import os
import struct
from ctypes import wintypes

kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
shell32 = ctypes.WinDLL("shell32", use_last_error=True)

GENERIC_READ = 0x80000000
FILE_READ_ATTRIBUTES = 0x80
FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_SHARE_DELETE = 0x1, 0x2, 0x4
SHARE_ALL = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE
OPEN_EXISTING = 3
FILE_FLAG_BACKUP_SEMANTICS = 0x02000000
FILE_FLAG_SEQUENTIAL_SCAN = 0x08000000
INVALID_HANDLE_VALUE = wintypes.HANDLE(-1).value
DRIVE_FIXED = 3

ERROR_HANDLE_EOF = 38
ERROR_INSUFFICIENT_BUFFER = 122
ERROR_MORE_DATA = 234
ERROR_NOT_ALL_ASSIGNED = 1300

FileStreamInfo = 7   # FILE_INFO_BY_HANDLE_CLASS

kernel32.CreateFileW.restype = wintypes.HANDLE
kernel32.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID,
                                 wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
kernel32.GetDriveTypeW.argtypes = [wintypes.LPCWSTR]
kernel32.GetDriveTypeW.restype = wintypes.UINT
kernel32.GetFileInformationByHandleEx.argtypes = [wintypes.HANDLE, ctypes.c_int, wintypes.LPVOID, wintypes.DWORD]
kernel32.GetVolumePathNameW.argtypes = [wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.DWORD]
kernel32.GetVolumeNameForVolumeMountPointW.argtypes = [wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.DWORD]
kernel32.GetCurrentProcess.restype = wintypes.HANDLE
kernel32.DeviceIoControl.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.LPVOID, wintypes.DWORD,
                                     wintypes.LPVOID, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), wintypes.LPVOID]
advapi32.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
advapi32.LookupPrivilegeValueW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR, ctypes.c_void_p]
advapi32.AdjustTokenPrivileges.argtypes = [wintypes.HANDLE, wintypes.BOOL, ctypes.c_void_p, wintypes.DWORD,
                                           ctypes.c_void_p, ctypes.c_void_p]


def win_error(code: int, path: str | None = None) -> OSError:
    # Конструктор OSError сам подбирает подкласс (PermissionError и т.п.) по winerror.
    return OSError(None, ctypes.FormatError(code).strip(), path, code)


def open_handle(path: str, access: int, flags: int = 0) -> int:
    handle = kernel32.CreateFileW(path, access, SHARE_ALL, None, OPEN_EXISTING, flags, None)
    if handle == INVALID_HANDLE_VALUE:
        raise win_error(ctypes.get_last_error(), path)
    return handle


def flush_volume(path: str) -> bool:
    """Сбросить кэш тома на диск (от администратора): сырое чтение MFT видит диск, а не кэш, — без этого недавно
    записанный файл может ещё не попасть на диск. Данные не меняются, только дописываются."""
    try:
        h = open_handle("\\\\.\\" + volume_root(path).rstrip("\\"), GENERIC_READ | 0x40000000)
    except OSError:
        return False
    try:
        return bool(kernel32.FlushFileBuffers(wintypes.HANDLE(h)))
    finally:
        kernel32.CloseHandle(h)


def open_shared(path: str, flags: int = FILE_FLAG_SEQUENTIAL_SCAN):
    """Открыть файл только на чтение, разрешив другим процессам писать, переименовывать и удалять его.

    Встроенный open() не даёт FILE_SHARE_DELETE — сканер мешал бы установщикам и обновлениям.
    FILE_FLAG_BACKUP_SEMANTICS: при включённой SeBackupPrivilege (процесс от администратора) читаются
    и файлы, которые права NTFS запрещают открывать, и файлы, которые другой процесс держит открытыми
    только на чтение без общего доступа. Без привилегии флаг ни на что не влияет.
    """
    handle = open_handle(path, GENERIC_READ, flags | FILE_FLAG_BACKUP_SEMANTICS)
    try:
        fd = msvcrt.open_osfhandle(handle, os.O_RDONLY | os.O_BINARY)
    except OSError:
        kernel32.CloseHandle(handle)
        raise
    return open(fd, "rb", buffering=0)


class _LUID(ctypes.Structure):          # два DWORD, выравнивание 4 (не c_int64!)
    _fields_ = [("LowPart", wintypes.DWORD), ("HighPart", wintypes.LONG)]


class _LUID_AND_ATTRIBUTES(ctypes.Structure):
    _fields_ = [("Luid", _LUID), ("Attributes", wintypes.DWORD)]


class _TOKEN_PRIVILEGES(ctypes.Structure):
    _fields_ = [("PrivilegeCount", wintypes.DWORD), ("Privileges", _LUID_AND_ATTRIBUTES * 1)]


def enable_privilege(name: str) -> bool:
    """Включить привилегию в токене процесса (SeBackupPrivilege и т.п.).

    Привилегия есть в токене только у процесса, запущенного от администратора; по умолчанию она выключена.
    True — включена; False — её нет в токене (без прав администратора).
    """
    TOKEN_ADJUST_PRIVILEGES, TOKEN_QUERY, SE_PRIVILEGE_ENABLED = 0x20, 0x8, 0x2
    token = wintypes.HANDLE()
    if not advapi32.OpenProcessToken(kernel32.GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
                                     ctypes.byref(token)):
        return False
    try:
        tp = _TOKEN_PRIVILEGES(1)
        if not advapi32.LookupPrivilegeValueW(None, name, ctypes.byref(tp.Privileges[0].Luid)):
            return False
        tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED
        ok = advapi32.AdjustTokenPrivileges(token, False, ctypes.byref(tp), 0, None, None)
        # Успех вызова не значит, что привилегия включена: её отсутствие — ERROR_NOT_ALL_ASSIGNED.
        return bool(ok) and ctypes.get_last_error() != ERROR_NOT_ALL_ASSIGNED
    finally:
        kernel32.CloseHandle(token)


def handle_streams(handle: int) -> list[tuple[str, int]]:
    """Альтернативные потоки данных (ADS) открытого файла или папки: [(имя, размер)], без основного потока."""
    size = 8 * 1024
    while True:
        buf = ctypes.create_string_buffer(size)
        if kernel32.GetFileInformationByHandleEx(handle, FileStreamInfo, buf, size):
            buf = buf.raw
            break
        err = ctypes.get_last_error()
        if err == ERROR_HANDLE_EOF:          # у папки нет ни одного потока данных
            return []
        if err not in (ERROR_MORE_DATA, ERROR_INSUFFICIENT_BUFFER) or size >= 16 * 2**20:
            raise win_error(err)
        size *= 4
    out, off = [], 0
    while True:
        nxt, name_len, size = struct.unpack_from("<IIq", buf, off)   # FILE_STREAM_INFO
        name = buf[off + 24: off + 24 + name_len].decode("utf-16-le")   # ":имя:$DATA"
        if name != "::$DATA" and name.endswith(":$DATA"):
            out.append((name[1:-6], size))
        if not nxt:
            break
        off += nxt
    return out


def path_streams(path: str) -> list[tuple[str, int]]:
    """ADS файла или папки по пути. Открывает только атрибуты — работает и для занятых файлов."""
    h = open_handle(path, FILE_READ_ATTRIBUTES, FILE_FLAG_BACKUP_SEMANTICS)
    try:
        return handle_streams(h)
    finally:
        kernel32.CloseHandle(h)


def split_stream(path: str) -> tuple[str, str]:
    """'C:\\d\\f.txt:ads' → ('C:\\d\\f.txt', 'ads'); без потока → (path, ''). Двоеточие в имени NTFS запрещено,
    поэтому двоеточие в последнем компоненте пути — всегда разделитель потока."""
    head, sep, name = path.rpartition("\\")
    base, _, stream = name.partition(":")
    return head + sep + base, stream


def volume_root(path: str) -> str:
    """Корень тома, на котором лежит путь: 'C:\\' (или папка подключения тома)."""
    buf = ctypes.create_unicode_buffer(1024)
    if not kernel32.GetVolumePathNameW(path, buf, len(buf)):
        raise win_error(ctypes.get_last_error(), path)
    return buf.value


def volume_guid(root: str) -> str:
    """'\\\\?\\Volume{GUID}\\' для корня тома — одно имя для буквы диска и папки подключения."""
    buf = ctypes.create_unicode_buffer(64)
    if not kernel32.GetVolumeNameForVolumeMountPointW(root, buf, len(buf)):
        raise win_error(ctypes.get_last_error(), root)
    return buf.value


def device_size(handle: int) -> int:
    """Размер тома/диска в байтах (IOCTL_DISK_GET_LENGTH_INFO)."""
    size, got = ctypes.c_int64(), wintypes.DWORD()
    if not kernel32.DeviceIoControl(handle, 0x7405C, None, 0, ctypes.byref(size), 8, ctypes.byref(got), None):
        raise win_error(ctypes.get_last_error())
    return size.value


def fixed_drives() -> list[str]:
    return [d for d in os.listdrives() if kernel32.GetDriveTypeW(d) == DRIVE_FIXED]


def is_admin() -> bool:
    return bool(shell32.IsUserAnAdmin())
