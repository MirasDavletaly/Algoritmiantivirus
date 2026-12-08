"""Объявления WinAPI через ctypes. Без pywin32, чтобы ядро работало и в WinPE."""
import ctypes
import msvcrt
import os
import struct
from ctypes import wintypes

from .i18n import tr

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


def open_handle(path: str, access: int, flags: int = 0, share: int = SHARE_ALL) -> int:
    handle = kernel32.CreateFileW(path, access, share, None, OPEN_EXISTING, flags, None)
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


def open_shared(path: str, flags: int = FILE_FLAG_SEQUENTIAL_SCAN, access: int = GENERIC_READ):
    """Открыть файл только на чтение, разрешив другим процессам писать, переименовывать и удалять его.

    Встроенный open() не даёт FILE_SHARE_DELETE — сканер мешал бы установщикам и обновлениям.
    FILE_FLAG_BACKUP_SEMANTICS: при включённой SeBackupPrivilege (процесс от администратора) читаются
    и файлы, которые права NTFS запрещают открывать, и файлы, которые другой процесс держит открытыми
    только на чтение без общего доступа. Без привилегии флаг ни на что не влияет.
    """
    handle = open_handle(path, access, flags | FILE_FLAG_BACKUP_SEMANTICS)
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


# --- действия над файлом по дескриптору, а не по пути. Между проверкой и действием путь могут подменить ссылкой
# (junction, symlink), и удаление или запись от администратора уйдёт на чужой файл. Поэтому: открыть, проверить
# у дескриптора настоящий путь (final_path), дальше всё через дескриптор; создавать — внутри открытой папки (open_at).
DELETE, SYNCHRONIZE, GENERIC_WRITE, FILE_WRITE_ATTRIBUTES = 0x10000, 0x100000, 0x40000000, 0x100
FILE_ATTRIBUTE_READONLY, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL = 0x1, 0x10, 0x80
FileBasicInfo, FileDispositionInfo, FileIdInfo, FileDispositionInfoEx = 0, 4, 18, 21
FILE_OPEN, FILE_CREATE = 1, 2                                        # CreateDisposition для NtCreateFile
FILE_DIRECTORY_FILE, FILE_NON_DIRECTORY_FILE = 0x1, 0x40
ERROR_SHARING_VIOLATION, ERROR_LOCK_VIOLATION = 32, 33
EPOCH_AS_FILETIME = 116444736000000000                               # 1970-01-01 в сотнях нс от 1601-01-01

ntdll = ctypes.WinDLL("ntdll")


class FILE_BASIC_INFO(ctypes.Structure):
    _fields_ = [("CreationTime", ctypes.c_int64), ("LastAccessTime", ctypes.c_int64),
                ("LastWriteTime", ctypes.c_int64), ("ChangeTime", ctypes.c_int64), ("FileAttributes", wintypes.DWORD)]


class _FILE_ID_INFO(ctypes.Structure):
    _fields_ = [("VolumeSerialNumber", ctypes.c_uint64), ("FileId", ctypes.c_ubyte * 16)]


class _FILE_ID_DESCRIPTOR(ctypes.Structure):
    _fields_ = [("dwSize", wintypes.DWORD), ("Type", ctypes.c_int), ("ExtendedFileId", ctypes.c_ubyte * 16)]


class _UNICODE_STRING(ctypes.Structure):
    _fields_ = [("Length", wintypes.USHORT), ("MaximumLength", wintypes.USHORT), ("Buffer", ctypes.c_void_p)]


class _OBJECT_ATTRIBUTES(ctypes.Structure):
    _fields_ = [("Length", wintypes.ULONG), ("RootDirectory", wintypes.HANDLE),
                ("ObjectName", ctypes.POINTER(_UNICODE_STRING)), ("Attributes", wintypes.ULONG),
                ("SecurityDescriptor", ctypes.c_void_p), ("SecurityQualityOfService", ctypes.c_void_p)]


class _IO_STATUS_BLOCK(ctypes.Structure):
    _fields_ = [("Status", ctypes.c_void_p), ("Information", ctypes.c_size_t)]


kernel32.GetFinalPathNameByHandleW.argtypes = [wintypes.HANDLE, wintypes.LPWSTR, wintypes.DWORD, wintypes.DWORD]
kernel32.GetLongPathNameW.argtypes = [wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.DWORD]
kernel32.SetFileInformationByHandle.argtypes = [wintypes.HANDLE, ctypes.c_int, wintypes.LPVOID, wintypes.DWORD]
kernel32.OpenFileById.restype = wintypes.HANDLE
kernel32.OpenFileById.argtypes = [wintypes.HANDLE, ctypes.POINTER(_FILE_ID_DESCRIPTOR), wintypes.DWORD,
                                  wintypes.DWORD, wintypes.LPVOID, wintypes.DWORD]
ntdll.NtCreateFile.restype = ctypes.c_long
ntdll.NtCreateFile.argtypes = [ctypes.POINTER(wintypes.HANDLE), wintypes.DWORD, ctypes.POINTER(_OBJECT_ATTRIBUTES),
                               ctypes.POINTER(_IO_STATUS_BLOCK), ctypes.c_void_p, wintypes.ULONG, wintypes.ULONG,
                               wintypes.ULONG, wintypes.ULONG, ctypes.c_void_p, wintypes.ULONG]
ntdll.RtlNtStatusToDosError.argtypes = [ctypes.c_long]
ntdll.RtlNtStatusToDosError.restype = wintypes.ULONG


def final_path(handle: int) -> str:
    """Настоящий путь открытого файла ('\\\\?\\C:\\...'): ссылки в пути раскрыты, имена 8.3 — длинные."""
    size = 1024
    while True:
        buf = ctypes.create_unicode_buffer(size)
        n = kernel32.GetFinalPathNameByHandleW(handle, buf, size, 0)    # FILE_NAME_NORMALIZED | VOLUME_NAME_DOS
        if not n:
            raise win_error(ctypes.get_last_error())
        if n < size:
            return buf.value
        size = n + 1


def long_name(path: str) -> str:
    """Имена 8.3 → длинные; ссылки, в отличие от final_path, не раскрываются. Пути нет → как есть."""
    buf = ctypes.create_unicode_buffer(32768)
    return buf.value if kernel32.GetLongPathNameW(path, buf, len(buf)) else path


def opened_elsewhere(handle: int, long_path: str) -> str:
    """'' — дескриптор открыт ровно по long_path ('\\\\?\\...'); иначе настоящий путь: путь шёл через ссылку."""
    real = final_path(handle)
    return "" if os.path.normcase(real) == os.path.normcase(long_name(long_path)) else real


def basic_info(handle: int) -> FILE_BASIC_INFO:
    info = FILE_BASIC_INFO()
    if not kernel32.GetFileInformationByHandleEx(handle, FileBasicInfo, ctypes.byref(info), ctypes.sizeof(info)):
        raise win_error(ctypes.get_last_error())
    return info


def set_basic(handle: int, atime_ns: int = 0, mtime_ns: int = 0, attrs: int = 0) -> None:
    """Время доступа и изменения (нс от 1970) и атрибуты по дескриптору; 0 — не менять."""
    ft = lambda ns: ns // 100 + EPOCH_AS_FILETIME if ns else 0
    info = FILE_BASIC_INFO(0, ft(atime_ns), ft(mtime_ns), 0, attrs)
    if not kernel32.SetFileInformationByHandle(handle, FileBasicInfo, ctypes.byref(info), ctypes.sizeof(info)):
        raise win_error(ctypes.get_last_error())


def filetime_ns(ft: int) -> int:
    return (ft - EPOCH_AS_FILETIME) * 100


def wrap(h: int, mode: str = "rb"):
    """Дескриптор → файловый объект (дескриптор закроется вместе с ним)."""
    try:
        fd = msvcrt.open_osfhandle(h, (os.O_RDONLY if mode == "rb" else os.O_WRONLY) | os.O_BINARY)
    except OSError:
        kernel32.CloseHandle(h)
        raise
    return open(fd, mode, buffering=0)


def delete_by_handle(handle: int) -> None:
    """Удалить файл, открытый с правом DELETE: имя исчезает, когда дескриптор закрыт, даже если файл держат другие
    (POSIX-семантика). Атрибут «только чтение» не мешает. Запущенный образ так не удалить — OSError."""
    ex = wintypes.DWORD(0x1 | 0x2 | 0x10)       # DELETE | POSIX_SEMANTICS | IGNORE_READONLY_ATTRIBUTE
    if kernel32.SetFileInformationByHandle(handle, FileDispositionInfoEx, ctypes.byref(ex), 4):
        return
    err = ctypes.get_last_error()
    if err not in (1, 50, 87):                  # FAT, exFAT, сетевые диски: только старая форма — без «только чтение»
        raise win_error(err)
    attrs = basic_info(handle).FileAttributes
    if attrs & FILE_ATTRIBUTE_READONLY:
        set_basic(handle, attrs=(attrs & ~FILE_ATTRIBUTE_READONLY) or FILE_ATTRIBUTE_NORMAL)
    if kernel32.SetFileInformationByHandle(handle, FileDispositionInfo, ctypes.byref(ctypes.c_ubyte(1)), 1):
        return
    err = ctypes.get_last_error()
    if attrs & FILE_ATTRIBUTE_READONLY:
        set_basic(handle, attrs=attrs)
    raise win_error(err)


def file_key(handle: int) -> bytes:
    """Серийный номер тома (8 байт) + 128-битный ID файла (FileIdInfo): ID с номером последовательности, после
    удаления файла не повторяется. Одинаковый ключ у двух дескрипторов — это один и тот же файл."""
    info = _FILE_ID_INFO()
    if not kernel32.GetFileInformationByHandleEx(handle, FileIdInfo, ctypes.byref(info), ctypes.sizeof(info)):
        raise win_error(ctypes.get_last_error())
    return bytes(info)


def file_id(handle: int) -> bytes:
    return file_key(handle)[8:]


def open_by_id(volume_handle: int, fid: bytes, access: int) -> int:
    """Открыть файл по ID (file_id) на томе, где открыт volume_handle: пути нет — подменять нечего. Удалить или
    переименовать файл, открытый по ID, NTFS не даёт (87) — для этого он открывается заново по final_path."""
    desc = _FILE_ID_DESCRIPTOR(ctypes.sizeof(_FILE_ID_DESCRIPTOR), 2, (ctypes.c_ubyte * 16)(*fid))  # ExtendedFileIdType
    h = kernel32.OpenFileById(volume_handle, ctypes.byref(desc), access, SHARE_ALL, None, FILE_FLAG_BACKUP_SEMANTICS)
    if h in (None, INVALID_HANDLE_VALUE):
        raise win_error(ctypes.get_last_error())
    return h


def open_at(directory: int, name: str, access: int, disposition: int, options: int) -> int:
    """Открыть или создать name — один компонент пути — внутри открытой папки directory. По ссылкам не идёт:
    FILE_OPEN_REPARSE_POINT открывает саму ссылку, FILE_CREATE не перезаписывает ничего, что уже есть."""
    if not name or "\\" in name or "/" in name or name in (".", ".."):
        raise ValueError(tr(f"не имя файла: {name!r}", f"not a file name: {name!r}"))
    buf = ctypes.create_unicode_buffer(name)
    n = len(name.encode("utf-16-le"))
    us = _UNICODE_STRING(n, n, ctypes.addressof(buf))
    oa = _OBJECT_ATTRIBUTES(ctypes.sizeof(_OBJECT_ATTRIBUTES), directory, ctypes.pointer(us), 0x40, None, None)
    h, iosb = wintypes.HANDLE(), _IO_STATUS_BLOCK()                  # 0x40 — OBJ_CASE_INSENSITIVE
    status = ntdll.NtCreateFile(ctypes.byref(h), access | SYNCHRONIZE, ctypes.byref(oa), ctypes.byref(iosb), None,
                                FILE_ATTRIBUTE_NORMAL, SHARE_ALL, disposition,
                                options | 0x20 | 0x200000, None, 0)  # SYNCHRONOUS_IO_NONALERT | OPEN_REPARSE_POINT
    if status < 0:
        raise win_error(ntdll.RtlNtStatusToDosError(status), name)
    return h.value


# --- кто может менять файл или папку. Процесс администратора доверяет только тому, что не мог записать никто,
# кроме SYSTEM, администраторов и TrustedInstaller: иначе ВПО с правами пользователя подложит, например,
# скомпилированные правила YARA (yara.load разбирает их без проверок) и выполнит свой код с правами администратора.
READ_CONTROL, WRITE_DAC, WRITE_OWNER, GENERIC_ALL = 0x20000, 0x40000, 0x80000, 0x10000000
FILE_FLAG_OPEN_REPARSE_POINT, FILE_ATTRIBUTE_REPARSE_POINT = 0x00200000, 0x400
FILE_DELETE_CHILD = 0x40
# изменить содержимое (у папки — добавить файл или папку), удалить, сменить права или владельца
WRITE_MASK = 0x2 | 0x4 | FILE_DELETE_CHILD | DELETE | WRITE_DAC | WRITE_OWNER | GENERIC_WRITE | GENERIC_ALL
# у папок на пути к папке программы: удалить или переименовать её саму или вложенное, сменить права
REPLACE_MASK = FILE_DELETE_CHILD | DELETE | WRITE_DAC | WRITE_OWNER | GENERIC_ALL
TRUSTED_SIDS = {"S-1-5-18", "S-1-5-32-544", "S-1-3-0",     # SYSTEM, Администраторы, CREATOR OWNER (права создателя)
                "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"}   # TrustedInstaller

advapi32.GetSecurityInfo.argtypes = [wintypes.HANDLE, ctypes.c_int, wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p),
                                     ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(ctypes.c_void_p),
                                     ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(ctypes.c_void_p)]
advapi32.GetSecurityInfo.restype = wintypes.DWORD
advapi32.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.LPWSTR)]
advapi32.GetAce.argtypes = [ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p)]
kernel32.LocalFree.argtypes = [ctypes.c_void_p]


def _sid_text(psid) -> str:
    out = wintypes.LPWSTR()
    if not advapi32.ConvertSidToStringSidW(psid, ctypes.byref(out)):
        raise win_error(ctypes.get_last_error())
    try:
        return out.value
    finally:
        kernel32.LocalFree(out)


def _who(sid: str) -> str:
    """«ДОМЕН\\имя (SID)» — для сообщений; без имени — один SID."""
    import pywintypes
    import win32security
    try:
        name, domain, _ = win32security.LookupAccountSid(None, win32security.ConvertStringSidToSid(sid))
        return f"{domain}\\{name} ({sid})" if domain else f"{name} ({sid})"
    except pywintypes.error:
        return sid


def write_problem(handle: int, mask: int = WRITE_MASK) -> str:
    """Кто ещё, кроме SYSTEM, администраторов и TrustedInstaller, может менять объект ("" — никто): чужой владелец,
    нет DACL (доступ всем), чужая разрешающая запись с правами из mask или запись незнакомого вида."""
    owner, dacl, sd = ctypes.c_void_p(), ctypes.c_void_p(), ctypes.c_void_p()
    err = advapi32.GetSecurityInfo(handle, 1, 0x1 | 0x4, ctypes.byref(owner), None, ctypes.byref(dacl), None,
                                   ctypes.byref(sd))           # SE_FILE_OBJECT; OWNER | DACL
    if err:
        raise win_error(err)
    try:
        if (sid := _sid_text(owner)) not in TRUSTED_SIDS:
            return tr(f"владелец {_who(sid)}", f"owner {_who(sid)}")
        if not dacl.value:
            return tr("нет списка доступа — доступ всем", "no access list — everyone has access")
        for i in range(ctypes.cast(dacl, ctypes.POINTER(ctypes.c_ushort))[2]):    # ACL.AceCount
            ace = ctypes.c_void_p()
            if not advapi32.GetAce(dacl, i, ctypes.byref(ace)):
                raise win_error(ctypes.get_last_error())
            kind = ctypes.cast(ace, ctypes.POINTER(ctypes.c_ubyte))[0]
            if kind in (1, 6, 10, 12):                         # запрещающие — прав не дают
                continue
            if kind not in (0, 9):                             # ACCESS_ALLOWED(_CALLBACK): заголовок, маска, SID
                return tr(f"запись доступа незнакомого вида {kind}", f"access entry of unknown type {kind}")
            rights = ctypes.c_uint32.from_address(ace.value + 4).value
            if rights & mask and (sid := _sid_text(ace.value + 8)) not in TRUSTED_SIDS:
                return tr(f"права 0x{rights:x} у {_who(sid)}", f"rights 0x{rights:x} for {_who(sid)}")
        return ""
    finally:
        kernel32.LocalFree(sd)


def only_admins_write(handle: int, mask: int = WRITE_MASK) -> bool:
    return not write_problem(handle, mask)


def path_write_problem(path: str, mask: int = WRITE_MASK) -> str:
    """write_problem для пути; ссылка (junction, symlink) — тоже проблема: подменить можно её саму."""
    h = open_handle(path, READ_CONTROL | FILE_READ_ATTRIBUTES, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
    try:
        if basic_info(h).FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT:
            return tr("это ссылка (junction или symlink)", "it is a link (junction or symlink)")
        return write_problem(h, mask)
    finally:
        kernel32.CloseHandle(h)


def path_only_admins_write(path: str, mask: int = WRITE_MASK) -> bool:
    return not path_write_problem(path, mask)


FILE_ADD_FILE = 0x2


class _GENERIC_MAPPING(ctypes.Structure):
    _fields_ = [("GenericRead", wintypes.DWORD), ("GenericWrite", wintypes.DWORD),
                ("GenericExecute", wintypes.DWORD), ("GenericAll", wintypes.DWORD)]


advapi32.AccessCheck.argtypes = [ctypes.c_void_p, wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(_GENERIC_MAPPING),
                                 ctypes.c_void_p, ctypes.POINTER(wintypes.DWORD), ctypes.POINTER(wintypes.DWORD),
                                 ctypes.POINTER(wintypes.BOOL)]


def _limited_token():
    """Ограниченный токен UAC этого процесса (уровень «идентификация» — годится для AccessCheck) или None: процесс
    не повышен или ограниченной половины нет (UAC выключен, встроенный Администратор)."""
    import win32api
    import win32security
    tok = win32security.OpenProcessToken(win32api.GetCurrentProcess(), 0x8)          # TOKEN_QUERY
    if win32security.GetTokenInformation(tok, win32security.TokenElevationType) != 2:  # TokenElevationTypeFull
        return None
    return win32security.GetTokenInformation(tok, win32security.TokenLinkedToken)


def user_could(handle: int, access: int, token=None) -> bool:
    """Получил бы access к открытому файлу или папке сам пользователь, без повышения прав: AccessCheck по
    ограниченному токену UAC, с владельцем, DACL и меткой целостности. Монитор работает с наивысшими правами, а
    папки документов (и пути к ним — в HKCU) меняет пользователь: создавать там что-то можно, только если
    пользователь мог создать это и сам, — иначе ВПО его руками положит файл в системную папку. Процесс не повышен
    или ограниченного токена нет — True: «сам пользователь» и есть этот процесс. token — для тестов."""
    token = token if token is not None else _limited_token()
    if token is None:
        return True
    sd = ctypes.c_void_p()
    err = advapi32.GetSecurityInfo(handle, 1, 0x1 | 0x2 | 0x4 | 0x10, None, None, None, None, ctypes.byref(sd))
    if err:                                                     # OWNER | GROUP | DACL | LABEL — AccessCheck нужны все
        raise win_error(err)
    try:
        privs, size = (ctypes.c_byte * 1024)(), wintypes.DWORD(1024)
        granted, ok = wintypes.DWORD(), wintypes.BOOL()
        mapping = _GENERIC_MAPPING(0x120089, 0x120116, 0x1200A0, 0x1F01FF)   # FILE_GENERIC_*, FILE_ALL_ACCESS
        if not advapi32.AccessCheck(sd, int(token), access, ctypes.byref(mapping), privs, ctypes.byref(size),
                                    ctypes.byref(granted), ctypes.byref(ok)):
            raise win_error(ctypes.get_last_error())
        return bool(ok.value)
    finally:
        kernel32.LocalFree(sd)


def system_dir(windows: bool = False) -> str:
    """Настоящие System32 или папка Windows (GetSystemDirectoryW/GetWindowsDirectoryW), не из переменных окружения.
    Программы запускаются по полному пути: голое имя ищется и в папке программы, и в текущей папке."""
    buf = ctypes.create_unicode_buffer(260)
    n = (kernel32.GetWindowsDirectoryW if windows else kernel32.GetSystemDirectoryW)(buf, len(buf))
    if not n:
        raise win_error(ctypes.get_last_error())
    return buf.value


def system_exe(name: str) -> str:
    return os.path.join(system_dir(), name)
