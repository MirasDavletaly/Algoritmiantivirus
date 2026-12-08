"""События ETW (Event Tracing for Windows) в реальном времени — через ctypes, без сторонних библиотек.

Своя сессия трассировки, в неё включаются провайдеры по GUID и ключевым словам; поля каждого типа события
разбираются по его схеме из TDH (запрос один раз на тип, дальше — struct). Нужны права администратора (или группа
«Пользователи журналов производительности»). Если обработчик не успевает, Windows теряет события — их число
видно в lost(). Администратор может остановить любую сессию ETW, в том числе эту: монитор это заметит (stopped).
"""
import ctypes
import logging
import struct
import threading
import uuid
from collections.abc import Callable
from ctypes import wintypes
from dataclasses import dataclass

from .i18n import tr

log = logging.getLogger(__name__)
advapi32 = ctypes.WinDLL("advapi32")
tdh = ctypes.WinDLL("tdh")

KERNEL_PROCESS = "22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716"     # Microsoft-Windows-Kernel-Process
KERNEL_FILE = "edd08927-9cc4-4e65-b970-c2560fb5c289"        # Microsoft-Windows-Kernel-File
PROCESS_KEYWORD = 0x10                                      # WINEVENT_KEYWORD_PROCESS: запуск и завершение
FILE_DELETE_PATH, FILE_RENAME_PATH, FILE_CREATE_NEW = 0x400, 0x800, 0x1000
PROCESS_START, PROCESS_STOP = 1, 2
FILE_DELETE, FILE_RENAME, FILE_NEW = 26, 27, 30             # DeletePath, RenamePath, CreateNewFile

WNODE_FLAG_TRACED_GUID = 0x00020000
EVENT_TRACE_REAL_TIME_MODE = 0x100
EVENT_TRACE_CONTROL_QUERY, EVENT_TRACE_CONTROL_STOP = 0, 1
EVENT_CONTROL_CODE_ENABLE_PROVIDER = 1
PROCESS_TRACE_MODE_REAL_TIME, PROCESS_TRACE_MODE_EVENT_RECORD = 0x100, 0x10000000
INVALID_TRACE = 0xFFFFFFFFFFFFFFFF
EVENT_HEADER_FLAG_32_BIT_HEADER = 0x20
TRACE_LEVEL_VERBOSE = 5
ERROR_INSUFFICIENT_BUFFER, ERROR_ALREADY_EXISTS, ERROR_WMI_INSTANCE_NOT_FOUND = 122, 183, 4201


class GUID(ctypes.Structure):
    _fields_ = [("Data1", wintypes.DWORD), ("Data2", wintypes.WORD), ("Data3", wintypes.WORD),
                ("Data4", ctypes.c_ubyte * 8)]

    @classmethod
    def of(cls, text: str) -> "GUID":
        return cls.from_buffer_copy(uuid.UUID(text).bytes_le)


class WNODE_HEADER(ctypes.Structure):
    _fields_ = [("BufferSize", wintypes.ULONG), ("ProviderId", wintypes.ULONG), ("HistoricalContext", ctypes.c_uint64),
                ("TimeStamp", ctypes.c_int64), ("Guid", GUID), ("ClientContext", wintypes.ULONG),
                ("Flags", wintypes.ULONG)]


class EVENT_TRACE_PROPERTIES(ctypes.Structure):
    _fields_ = [("Wnode", WNODE_HEADER), ("BufferSize", wintypes.ULONG), ("MinimumBuffers", wintypes.ULONG),
                ("MaximumBuffers", wintypes.ULONG), ("MaximumFileSize", wintypes.ULONG),
                ("LogFileMode", wintypes.ULONG), ("FlushTimer", wintypes.ULONG), ("EnableFlags", wintypes.ULONG),
                ("AgeLimit", ctypes.c_long), ("NumberOfBuffers", wintypes.ULONG), ("FreeBuffers", wintypes.ULONG),
                ("EventsLost", wintypes.ULONG), ("BuffersWritten", wintypes.ULONG),
                ("LogBuffersLost", wintypes.ULONG), ("RealTimeBuffersLost", wintypes.ULONG),
                ("LoggerThreadId", wintypes.HANDLE), ("LogFileNameOffset", wintypes.ULONG),
                ("LoggerNameOffset", wintypes.ULONG)]


class EVENT_DESCRIPTOR(ctypes.Structure):
    _fields_ = [("Id", ctypes.c_ushort), ("Version", ctypes.c_ubyte), ("Channel", ctypes.c_ubyte),
                ("Level", ctypes.c_ubyte), ("Opcode", ctypes.c_ubyte), ("Task", ctypes.c_ushort),
                ("Keyword", ctypes.c_uint64)]


class EVENT_HEADER(ctypes.Structure):
    _fields_ = [("Size", ctypes.c_ushort), ("HeaderType", ctypes.c_ushort), ("Flags", ctypes.c_ushort),
                ("EventProperty", ctypes.c_ushort), ("ThreadId", wintypes.ULONG), ("ProcessId", wintypes.ULONG),
                ("TimeStamp", ctypes.c_int64), ("ProviderId", GUID), ("EventDescriptor", EVENT_DESCRIPTOR),
                ("ProcessorTime", ctypes.c_uint64), ("ActivityId", GUID)]


class EVENT_RECORD(ctypes.Structure):
    _fields_ = [("EventHeader", EVENT_HEADER), ("BufferContext", wintypes.ULONG),
                ("ExtendedDataCount", ctypes.c_ushort), ("UserDataLength", ctypes.c_ushort),
                ("ExtendedData", ctypes.c_void_p), ("UserData", ctypes.c_void_p), ("UserContext", ctypes.c_void_p)]


RECORD_CALLBACK = ctypes.WINFUNCTYPE(None, ctypes.POINTER(EVENT_RECORD))


class EVENT_TRACE_LOGFILEW(ctypes.Structure):
    # CurrentEvent (EVENT_TRACE, 88 байт) и LogfileHeader (TRACE_LOGFILE_HEADER, 280 байт) в реальном времени не нужны
    _fields_ = [("LogFileName", wintypes.LPWSTR), ("LoggerName", wintypes.LPWSTR), ("CurrentTime", ctypes.c_int64),
                ("BuffersRead", wintypes.ULONG), ("ProcessTraceMode", wintypes.ULONG),
                ("CurrentEvent", ctypes.c_byte * 88), ("LogfileHeader", ctypes.c_byte * 280),
                ("BufferCallback", ctypes.c_void_p), ("BufferSize", wintypes.ULONG), ("Filled", wintypes.ULONG),
                ("EventsLost", wintypes.ULONG), ("EventRecordCallback", RECORD_CALLBACK),
                ("IsKernelTrace", wintypes.ULONG), ("Context", ctypes.c_void_p)]


assert ctypes.sizeof(EVENT_TRACE_PROPERTIES) == 120 and ctypes.sizeof(EVENT_RECORD) == 112
assert ctypes.sizeof(EVENT_TRACE_LOGFILEW) == 448

advapi32.StartTraceW.argtypes = [ctypes.POINTER(ctypes.c_uint64), wintypes.LPCWSTR, ctypes.c_void_p]
advapi32.ControlTraceW.argtypes = [ctypes.c_uint64, wintypes.LPCWSTR, ctypes.c_void_p, wintypes.ULONG]
advapi32.EnableTraceEx2.argtypes = [ctypes.c_uint64, ctypes.POINTER(GUID), wintypes.ULONG, ctypes.c_ubyte,
                                    ctypes.c_uint64, ctypes.c_uint64, wintypes.ULONG, ctypes.c_void_p]
advapi32.OpenTraceW.argtypes = [ctypes.POINTER(EVENT_TRACE_LOGFILEW)]
advapi32.OpenTraceW.restype = ctypes.c_uint64
advapi32.ProcessTrace.argtypes = [ctypes.POINTER(ctypes.c_uint64), wintypes.ULONG, ctypes.c_void_p, ctypes.c_void_p]
advapi32.CloseTrace.argtypes = [ctypes.c_uint64]
tdh.TdhGetEventInformation.argtypes = [ctypes.POINTER(EVENT_RECORD), wintypes.ULONG, ctypes.c_void_p,
                                       ctypes.c_void_p, ctypes.POINTER(wintypes.ULONG)]

# Типы полей TDH (TDH_INTYPE_*), которые разбираются; на остальных разбор события останавливается
IN_UNICODE, IN_ANSI, IN_BINARY, IN_GUID, IN_POINTER, IN_SID = 1, 2, 14, 15, 16, 19
FIXED = {3: "b", 4: "B", 5: "h", 6: "H", 7: "i", 8: "I", 9: "q", 10: "Q", 11: "f", 12: "d", 13: "i", 17: "q",
         20: "I", 21: "Q"}
P_STRUCT, P_PARAM_LENGTH, P_PARAM_COUNT, P_FIXED_LENGTH = 0x1, 0x2, 0x4, 0x10
UNPARSED = -1


@dataclass
class Event:
    provider: str          # имя провайдера из Session(providers=…)
    id: int
    pid: int               # процесс, в котором произошло событие (для файловых — тот, кто выполнил операцию)
    tid: int
    props: dict


def _wstr(raw: bytes, off: int) -> tuple[str, int]:
    """Строка UTF-16 до нулевого символа → (строка, смещение за ней)."""
    end = off
    while end + 1 < len(raw) and raw[end:end + 2] != b"\0\0":
        end += 2
    return raw[off:end].decode("utf-16-le", "replace"), end + 2


def parse_layout(info: bytes) -> list[tuple[str, int, int]]:
    """TRACE_EVENT_INFO → [(имя поля, тип, фиксированная длина или 0)]. Поле, которое не разобрать (структура,
    массив, длина из другого поля), — тип UNPARSED: на нём разбор события останавливается."""
    count = struct.unpack_from("<I", info, 104)[0]                    # TopLevelPropertyCount
    out = []
    for i in range(count):                                            # EVENT_PROPERTY_INFO — 24 байта с 112
        flags, name_off, intype, _out, _map, cnt, length = struct.unpack_from("<IIHHIHH", info, 112 + 24 * i)
        name = _wstr(info, name_off)[0]
        if flags & (P_STRUCT | P_PARAM_LENGTH | P_PARAM_COUNT) or cnt > 1:
            out.append((name, UNPARSED, 0))
            break
        fixed = length if (flags & P_FIXED_LENGTH or intype in (IN_UNICODE, IN_ANSI, IN_BINARY)) else 0
        out.append((name, intype, fixed))
    return out


def decode(layout: list[tuple[str, int, int]], data: bytes, ptr_size: int = 8) -> dict:
    """Поля события по схеме parse_layout. Обрезанные данные и неизвестные типы — разбор до них."""
    out, off = {}, 0
    try:
        for name, intype, length in layout:
            if intype == IN_UNICODE:
                if length:
                    v, off = data[off:off + 2 * length].decode("utf-16-le", "replace").rstrip("\0"), off + 2 * length
                else:
                    v, off = _wstr(data, off)
            elif intype == IN_ANSI:
                end = off + length if length else (data.find(b"\0", off) if data.find(b"\0", off) >= 0 else len(data))
                v, off = data[off:end].decode("mbcs", "replace").rstrip("\0"), end + (0 if length else 1)
            elif intype == IN_POINTER:
                v, off = struct.unpack_from("<Q" if ptr_size == 8 else "<I", data, off)[0], off + ptr_size
            elif intype == IN_GUID:
                v, off = str(uuid.UUID(bytes_le=data[off:off + 16])), off + 16
            elif intype == IN_SID:              # переменной длины: 8 байт + 4 на каждую подчинённую часть
                n = data[off + 1]
                auth = int.from_bytes(data[off + 2:off + 8], "big")
                subs = struct.unpack_from(f"<{n}I", data, off + 8)
                v, off = "-".join(["S", str(data[off]), str(auth), *map(str, subs)]), off + 8 + 4 * n
            elif intype in FIXED:
                fmt = "<" + FIXED[intype]
                v, off = struct.unpack_from(fmt, data, off)[0], off + struct.calcsize(fmt)
            elif intype == IN_BINARY and length:
                v, off = data[off:off + length], off + length
            else:
                break
            if off > len(data):
                break
            out[name] = v
    except (struct.error, ValueError, IndexError):
        pass
    return out


def _error(code: int, what: str) -> OSError:
    if code == 5:
        return PermissionError(5, tr(f"{what}: нет прав — события ETW принимает только администратор",
                                     f"{what}: access denied, only an administrator can receive ETW events"))
    return OSError(code, tr(f"{what}: {ctypes.FormatError(code).strip()} (код {code})",
                            f"{what}: {ctypes.FormatError(code).strip()} (code {code})"))


def _properties(name: str):
    size = ctypes.sizeof(EVENT_TRACE_PROPERTIES) + 2 * (len(name) + 1)
    buf = ctypes.create_string_buffer(size)
    p = EVENT_TRACE_PROPERTIES.from_buffer(buf)
    p.Wnode.BufferSize = size
    p.Wnode.Flags = WNODE_FLAG_TRACED_GUID
    p.Wnode.ClientContext = 1                       # отметки времени — QueryPerformanceCounter
    p.Wnode.Guid = GUID.of(str(uuid.uuid4()))
    p.LogFileMode = EVENT_TRACE_REAL_TIME_MODE
    p.BufferSize, p.MinimumBuffers, p.MaximumBuffers, p.FlushTimer = 64, 16, 128, 1   # КБ, буферов, секунд
    p.LoggerNameOffset = ctypes.sizeof(EVENT_TRACE_PROPERTIES)
    return buf


def control(name: str, code: int) -> tuple[int, EVENT_TRACE_PROPERTIES | None]:
    """ControlTrace по имени сессии → (код ошибки, свойства сессии)."""
    buf = _properties(name)
    err = advapi32.ControlTraceW(0, name, buf, code)
    return err, (EVENT_TRACE_PROPERTIES.from_buffer(buf) if not err else None)


class Session:
    """Сессия ETW реального времени. providers: {имя: (GUID, ключевые слова, {нужные номера событий})};
    callback(Event) вызывается в потоке приёма — он должен быть быстрым (иначе события теряются)."""

    def __init__(self, name: str, providers: dict[str, tuple[str, int, set[int]]], callback: Callable[[Event], None]):
        self.name, self.providers, self.callback = name, providers, callback
        self._by_guid = {uuid.UUID(g).bytes_le: (pname, ids) for pname, (g, _, ids) in providers.items()}
        self._layouts: dict[tuple, list] = {}
        self._cb = RECORD_CALLBACK(self._on_record)       # ссылка держится, пока жива сессия
        self._trace = None
        self._thread: threading.Thread | None = None
        self._stopping = False
        self.errors = 0

    def start(self) -> None:
        """Бросает PermissionError без прав администратора и OSError при других отказах Windows."""
        control(self.name, EVENT_TRACE_CONTROL_STOP)     # сессия с тем же именем могла остаться после сбоя
        buf, handle = _properties(self.name), ctypes.c_uint64()
        err = advapi32.StartTraceW(ctypes.byref(handle), self.name, buf)
        if err:
            raise _error(err, "StartTrace")
        try:
            for pname, (g, keywords, _) in self.providers.items():
                err = advapi32.EnableTraceEx2(handle.value, ctypes.byref(GUID.of(g)), EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                                              TRACE_LEVEL_VERBOSE, keywords, 0, 0, None)
                if err:
                    raise _error(err, f"EnableTraceEx2 ({pname})")
            lf = EVENT_TRACE_LOGFILEW()
            lf.LoggerName = self.name
            lf.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD
            lf.EventRecordCallback = self._cb
            trace = advapi32.OpenTraceW(ctypes.byref(lf))
            if trace == INVALID_TRACE:
                raise _error(ctypes.GetLastError() or 5, "OpenTrace")
        except OSError:
            control(self.name, EVENT_TRACE_CONTROL_STOP)
            raise
        self._trace, self._stopping = trace, False
        self._thread = threading.Thread(target=self._pump, name="etw", daemon=True)
        self._thread.start()

    def _pump(self) -> None:
        h = ctypes.c_uint64(self._trace)
        err = advapi32.ProcessTrace(ctypes.byref(h), 1, None, None)
        if err and not self._stopping:
            log.warning("Приём событий ETW остановлен: %s", _error(err, "ProcessTrace"))

    def alive(self) -> bool:
        return bool(self._thread and self._thread.is_alive())

    def lost(self) -> int:
        """Сколько событий потеряно (обработчик не успевал или буферы переполнились)."""
        err, p = control(self.name, EVENT_TRACE_CONTROL_QUERY)
        return (p.EventsLost + p.RealTimeBuffersLost) if p else 0

    def stop(self) -> None:
        self._stopping = True
        control(self.name, EVENT_TRACE_CONTROL_STOP)     # ProcessTrace дочитает буферы и вернётся
        if self._trace is not None:
            advapi32.CloseTrace(self._trace)
            self._trace = None
        if self._thread:
            self._thread.join(5)

    def _on_record(self, rec) -> None:
        try:
            r = rec.contents
            h = r.EventHeader
            known = self._by_guid.get(bytes(h.ProviderId))
            d = h.EventDescriptor
            if not known or (known[1] and d.Id not in known[1]):
                return
            key = (bytes(h.ProviderId), d.Id, d.Version)
            layout = self._layouts.get(key)
            if layout is None:
                layout = self._layouts[key] = self._layout(rec)
            data = ctypes.string_at(r.UserData, r.UserDataLength) if r.UserDataLength else b""
            props = decode(layout, data, 4 if h.Flags & EVENT_HEADER_FLAG_32_BIT_HEADER else 8)
            self.callback(Event(known[0], d.Id, h.ProcessId, h.ThreadId, props))
        except Exception:                                 # исключение из обратного вызова ctypes только печатается
            self.errors += 1
            if self.errors <= 5:
                log.exception("Ошибка разбора события ETW")

    @staticmethod
    def _layout(rec) -> list:
        size = wintypes.ULONG(0)
        if tdh.TdhGetEventInformation(rec, 0, None, None, ctypes.byref(size)) != ERROR_INSUFFICIENT_BUFFER:
            return []
        buf = ctypes.create_string_buffer(size.value)
        if tdh.TdhGetEventInformation(rec, 0, None, buf, ctypes.byref(size)):
            return []
        return parse_layout(buf.raw)
