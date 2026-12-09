"""Монитор в реальном времени: новые файлы, шифровальщики, запуск процессов, новые записи автозапуска.

Источники:
- папки — ReadDirectoryChangesW (работает без прав; по потоку на папку): «Документы», Рабочий стол, Загрузки,
  Изображения, Видео, Музыка, свои папки из настроек — новые файлы и шифрование; Temp, AppData\\Roaming,
  ProgramData, «Общие», папки автозагрузки — только новые исполняемые файлы;
- кто изменил файлы и какие процессы запускаются — ETW от администратора (Kernel-File: переименование, удаление,
  новый файл с номером процесса; Kernel-Process: запуск). Без прав — опрос списка процессов раз в секунду и
  счётчики записи процессов (кто записал примерно столько, сколько испорчено, — см. Monitor.culprit);
- автозапуск — уведомления реестра (RegNotifyChangeKeyValue) по ключам Run, Winlogon, IFEO, служб, задач, папки
  автозагрузки и задач планировщика; плюс полная сверка раз в 10 минут (WMI, BITS, COM и прочее без уведомлений).

Монитор обнаруживает и сообщает. Сам он только приостанавливает процесс (обратимо) — похожий на шифровальщика или
известное ВПО; завершить, поместить в карантин или возобновить решает пользователь.
"""
import ctypes
import json
import logging
import math
import msvcrt
import os
import queue
import sqlite3
import stat
import sys
import threading
import time
import winreg
from collections import Counter, deque
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta
from pathlib import Path

import psutil
import pywintypes
import win32api
import win32con
import win32event
import win32file

from . import APP_NAME, cmdline, config, etw, files, jobs, memory, persistence, processes, quarantine
from .db import Database
from .i18n import Texts, tr
from .models import Finding, Severity
from .signatures import YaraEngine
from .winapi import (DELETE, FILE_ADD_FILE, FILE_CREATE, FILE_FLAG_BACKUP_SEMANTICS, FILE_NON_DIRECTORY_FILE, FILE_OPEN,
                     FILE_WRITE_ATTRIBUTES, GENERIC_READ, GENERIC_WRITE, delete_by_handle, is_admin, open_at, open_handle,
                     open_shared, set_basic, user_could, wrap)

log = logging.getLogger(__name__)
kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
ntdll = ctypes.WinDLL("ntdll")
PROCESS_TERMINATE, PROCESS_SUSPEND_RESUME = 0x0001, 0x0800
kernel32.OpenProcess.restype = ctypes.c_void_p
kernel32.OpenProcess.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
kernel32.TerminateProcess.argtypes = [ctypes.c_void_p, ctypes.c_uint]
kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
ntdll.NtSuspendProcess.argtypes = ntdll.NtResumeProcess.argtypes = [ctypes.c_void_p]

SESSION = "AntivirusMonitor"
TASK_NAME = "Antivirus Monitor"
HEARTBEAT = 15.0                  # с: отметка «монитор жив» в базе (окно показывает состояние по ней)
RESTART_DELAY = 5.0               # с: поток монитора упал — запуск снова через 5 с, потом реже (до 5 мин)
EXEC_QUIET = 2.0                  # исполняемый файл проверяется, когда в него 2 с не пишут (скачивание, распаковка)
CONTENT_QUIET = 0.7               # содержимое документа — через 0,7 с после последней записи
# ponytail: пороги шифровальщика подобраны по имитатору testkit/ransomsim.py — калибровка здесь
RANSOM_WINDOW = 30.0              # с: окно, в котором считаются испорченные файлы
RANSOM_SCORE = 10.0               # столько «весов» в окне — атака
DECOY_WEIGHT = 5.0                # тронута приманка
WEAK_WEIGHT = 0.25                # новый файл неизвестного типа со случайным содержимым (кэши программ так выглядят)
SAMPLE_EVERY = 2.0                # с: снимок счётчиков записи процессов
COUNTER_MIN = 64 * 1024           # испорчено меньше — виновника по счётчикам записи не ищем (слишком мало данных)
PENDING_MAX = 5000                # ожидающих проверки файлов; больше — пропуск с подсчётом (нагрузка)
AUTORUN_DEBOUNCE, AUTORUN_MIN_GAP, AUTORUN_FULL = 3.0, 15.0, 600.0
ADDED, REMOVED, MODIFIED, RENAMED_OLD, RENAMED_NEW = 1, 2, 3, 4, 5
NOTIFY = win32con.FILE_NOTIFY_CHANGE_FILE_NAME | win32con.FILE_NOTIFY_CHANGE_LAST_WRITE
REG_FILTER = 0x1 | 0x4                       # REG_NOTIFY_CHANGE_NAME | REG_NOTIFY_CHANGE_LAST_SET

DECOY_NAME = "!avdecoy-do-not-touch.docx"     # «!» — в начале списка файлов папки, шифровальщик дойдёт до неё первой
DECOY_DATA = b"PK\x03\x04\x14\x00\x00\x00\x08\x00" + (
    "Файл-приманка антивируса. Не изменяйте его: если его зашифруют, монитор поймёт, что работает шифровальщик.\n"  # i18n: keep — содержимое на диске, по нему узнаётся приманка
    .encode("utf-8")) * 30

NEVER_SUSPEND = processes.CRITICAL | processes.PSEUDO | frozenset({
    "svchost.exe", "explorer.exe", "dwm.exe", "sihost.exe", "ctfmon.exe", "fontdrvhost.exe", "msmpeng.exe",
    "searchhost.exe", "startmenuexperiencehost.exe", "taskhostw.exe", "audiodg.exe", "system"})

ZIP, OLE = (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"), (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1",)
MAGIC = {
    **dict.fromkeys(".docx .xlsx .pptx .docm .xlsm .pptm .odt .ods .odp .zip .jar .epub .vsdx".split(), ZIP),
    **dict.fromkeys(".doc .xls .ppt .msg .vsd .pub".split(), OLE),
    ".pdf": (b"%PDF",), ".rtf": (b"{\\rtf",), ".jpg": (b"\xff\xd8\xff",), ".jpeg": (b"\xff\xd8\xff",),
    ".png": (b"\x89PNG",), ".gif": (b"GIF8",), ".bmp": (b"BM",), ".psd": (b"8BPS",),
    ".tif": (b"II*\x00", b"MM\x00*"), ".tiff": (b"II*\x00", b"MM\x00*"),
    ".7z": (b"7z\xbc\xaf\x27\x1c",), ".rar": (b"Rar!",), ".gz": (b"\x1f\x8b",), ".bz2": (b"BZh",), ".xz": (b"\xfd7zXZ",),
    ".mp3": (b"ID3", b"\xff\xfb", b"\xff\xf3", b"\xff\xf2"), ".flac": (b"fLaC",), ".ogg": (b"OggS",),
    ".wav": (b"RIFF",), ".avi": (b"RIFF",), ".webp": (b"RIFF",), ".mkv": (b"\x1a\x45\xdf\xa3",),
    ".webm": (b"\x1a\x45\xdf\xa3",), ".exe": (b"MZ",), ".dll": (b"MZ",),
}
FTYP = frozenset(".mp4 .mov .m4a .m4v .heic .3gp".split())          # «ftyp» с 4-го байта
TEXT = frozenset(".txt .csv .md .xml .json .html .htm .ini .log .cfg .yaml .yml .sql .py .js .ts .ps1 .bat .cmd .c "
                 ".cpp .h .cs .java .php .css .svg .srt .tex .eml".split())
RANDOM_OK = frozenset(".crdownload .part .partial .tmp .download .opdownload .iso .img .vhd .vhdx .cab .msi .zst .lz4 "
                      ".dat .bin .db .sqlite .ldb .pak .gpg .pgp .asc .kdbx .p12 .pfx .tib .vmdk .ost .pst .wim .esd "
                      ".apk .appx .msix .nupkg .whl .mui".split())
KNOWN = frozenset(MAGIC) | FTYP | TEXT

AUTORUN_KEYS = [   # (куст, ключ, с подразделами)
    (win32con.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run", False),
    (win32con.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\RunOnce", False),
    (win32con.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer", True),
    (win32con.HKEY_CURRENT_USER, r"Software\Microsoft\Windows NT\CurrentVersion\Windows", False),
    (win32con.HKEY_CURRENT_USER, r"Software\Microsoft\Windows NT\CurrentVersion\Winlogon", False),
    (win32con.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", False),
    (win32con.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce", False),
    (win32con.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run", False),
    (win32con.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce", False),
    (win32con.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer", True),
    (win32con.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon", False),
    (win32con.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options", True),
    (win32con.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree", True),
    (win32con.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Services", False),     # новые службы
    (win32con.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Control\Session Manager", False),   # BootExecute
]


@dataclass
class Alert:
    """Событие монитора. finding — как находка в JSON-отчёте: по ней работает лечение (quarantine.cure_plan)."""
    kind: str                    # file | ransomware | process | autorun | status
    severity: int
    title: str
    path: str = ""
    reasons: list = field(default_factory=list)
    pid: int = 0
    actions: list = field(default_factory=list)     # quarantine | disable | kill | resume | suspend | allow
    finding: dict | None = None
    notify: bool = True          # всплывающее уведомление (иначе — только в списке событий)
    id: int = 0
    at: str = ""
    state: str = "новое"         # i18n: keep — состояние в базе (данные); подпись — STATE_NAME
    created: float = 0.0         # время запуска процесса pid: PID могут выдать другому процессу, его не трогаем

    @classmethod
    def from_row(cls, r: dict) -> "Alert":
        d = json.loads(r["detail"])
        return cls(r["kind"], r["severity"], r["title"], r["path"], d.get("reasons", []), r["pid"],
                   d.get("actions", []), d.get("finding"), d.get("notify", True), r["id"], r["at"], r["state"],
                   d.get("created", 0.0))


ACTED = {"kill": "процесс завершён", "resume": "возобновлён — это вы", "suspend": "приостановлен вами"}  # i18n: keep — в базе
# Состояния события в базе — всегда по-русски (данные в базах пользователей, их сверяют окно и тесты) → подпись
STATE_NAME = Texts({ru: (ru, en) for ru, en in (
    ("новое", "new"), ("просмотрено", "reviewed"), ("обезврежено", "neutralized"), ("разрешён", "allowed"),
    ("процесс завершён", "process ended"), ("возобновлён — это вы", "resumed — it was you"),
    ("приостановлен вами", "suspended by you"))})


def created(pid: int) -> float:
    try:
        return psutil.Process(pid).create_time()
    except psutil.Error:
        return 0.0


def act(db: Database, a: Alert, action: str) -> str:
    """Решение пользователя по процессу события: kill | resume | suspend → что сделано. Процесса уже нет или PID
    теперь у другого процесса → ProcessLookupError; нет прав → PermissionError."""
    if not a.pid or not a.created:
        raise ProcessLookupError(_gone(a.pid))
    try:
        if action == "kill":
            kill(a.pid, a.created)
        elif action == "resume":
            resume(a.pid, a.created)
            trust_pid(db, a.pid)
        elif action == "suspend":
            suspend(a.pid, a.created)
        else:
            raise ValueError(action)
    except PermissionError:
        raise PermissionError(5, tr("нет прав — процесс запущен от администратора или системы",
                                    "access denied — the process runs as administrator or system")) from None
    a.state = ACTED[action]
    db.ev_update(a.id, a.state)
    return f"PID {a.pid}: {STATE_NAME[a.state]}"


def _gone(pid: int) -> str:
    return tr(f"процесса PID {pid} из этого события уже нет", f"the process PID {pid} from this event no longer exists")


def finding_dict(f: Finding) -> dict:
    d = asdict(f)
    d["severity"] = Severity(f.severity).name
    return d


# ---------- признаки шифрования

def entropy(data: bytes) -> float:
    """Энтропия Шеннона, бит на байт: текст 4–5, сжатое и зашифрованное — почти 8."""
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in Counter(data).values()) if n else 0.0


def looks_encrypted(path: str, old_path: str = "", data: bytes | None = None) -> tuple[str, float] | None:
    """Файл стал похож на зашифрованный → (почему, вес) или None. Тип определяется по расширению и сверяется с
    заголовком: архив, фото или видео со своим заголовком — норма, хотя энтропия у них тоже высокая."""
    if data is None:
        try:
            long = files.to_long(path)
            if os.stat(long).st_file_attributes & files.CLOUD_ATTRS:
                return None                          # облачный файл: чтение скачало бы его
            with open_shared(long) as f:
                data = f.read(64 * 1024)
        except OSError:
            return None
    n = len(data)
    if n < 256:
        return None                                 # по нескольким байтам случайность не определить
    h = entropy(data)
    if h < (7.5 if n >= 4096 else 7.0 if n >= 1024 else 6.5):
        return None
    ext, old_ext = os.path.splitext(path)[1].lower(), os.path.splitext(old_path)[1].lower()
    name = os.path.basename(path)
    if ext in MAGIC:
        if data.startswith(MAGIC[ext]):
            return None
        return tr(f"{name}: содержимое не похоже на {ext} (нет заголовка этого формата), энтропия {h:.2f} бит/байт",
                  f"{name}: the content does not look like {ext} (no header of this format), entropy {h:.2f} bits/byte"), 1.0
    if ext in FTYP:
        return None if data[4:8] == b"ftyp" else (tr(f"{name}: содержимое не похоже на {ext}, энтропия {h:.2f}",
                                                     f"{name}: the content does not look like {ext}, entropy {h:.2f}"), 1.0)
    if old_ext in KNOWN and ext != old_ext:
        old = os.path.basename(old_path)
        return tr(f"{old} переименован в {name}, а содержимое — случайные данные (энтропия "
                  f"{h:.2f}) — так шифровальщики помечают зашифрованные файлы",
                  f"{old} was renamed to {name}, and the content is random data (entropy "
                  f"{h:.2f}) — this is how ransomware marks encrypted files"), 1.0
    if ext in TEXT:
        return tr(f"{name}: текстовый файл, а содержимое — случайные данные (энтропия {h:.2f})",
                  f"{name}: a text file, but the content is random data (entropy {h:.2f})"), 1.0
    if ext in RANDOM_OK:
        return None
    return tr(f"{name}: новый файл с неизвестным расширением «{ext or 'без расширения'}» и случайным содержимым",
              f"{name}: a new file with an unknown extension \"{ext or 'no extension'}\" and random content"), WEAK_WEIGHT


# ---------- процессы. Действие — через дескриптор, открытый ДО сверки времени запуска: пока он открыт, PID не
# достанется другому процессу, и действие уйдёт тому, кого проверили (действие по PID после проверки — уже нет).

def _with_process(pid: int, access: int, started: float | None, fn) -> None:
    h = kernel32.OpenProcess(access, False, pid)
    if not h:
        err = ctypes.get_last_error()
        if err == 87:                                    # ERROR_INVALID_PARAMETER — такого PID нет
            raise ProcessLookupError(_gone(pid))
        raise ctypes.WinError(err)
    try:
        if started is not None and created(pid) != started:
            raise ProcessLookupError(_gone(pid))
        fn(h)
    finally:
        kernel32.CloseHandle(h)


def _nt(fn):
    def call(h) -> None:
        st = fn(h)
        if st < 0:
            raise OSError(f"NTSTATUS 0x{st & 0xFFFFFFFF:08X}")
    return call


def _terminate(h) -> None:
    if not kernel32.TerminateProcess(h, 1):
        raise ctypes.WinError(ctypes.get_last_error())


def suspend(pid: int, started: float | None = None) -> None:
    """Приостановить все потоки процесса (обратимо: resume). started — время запуска из события: у другого
    процесса с тем же PID оно другое — ProcessLookupError, процесс не тронут."""
    _with_process(pid, PROCESS_SUSPEND_RESUME, started, _nt(ntdll.NtSuspendProcess))


def resume(pid: int, started: float | None = None) -> None:
    _with_process(pid, PROCESS_SUSPEND_RESUME, started, _nt(ntdll.NtResumeProcess))


def kill(pid: int, started: float | None = None) -> None:
    _with_process(pid, PROCESS_TERMINATE, started, _terminate)


def trust_pid(db: Database, pid: int) -> None:
    """Пользователь возобновил процесс («это я») — монитор больше его не приостанавливает, пока он жив."""
    try:
        created = psutil.Process(pid).create_time()
    except psutil.Error:
        return
    trusted = [t for t in json.loads(db.get_meta("monitor_trusted") or "[]") if psutil.pid_exists(t[0])]
    db.set_meta("monitor_trusted", json.dumps(trusted + [[pid, created]]))


def _trusted(db: Database, pid: int) -> bool:
    try:
        created = psutil.Process(pid).create_time()
    except psutil.Error:
        return False
    return any(t == [pid, created] for t in json.loads(db.get_meta("monitor_trusted") or "[]"))


def proc_info(pid: int) -> tuple[str, str]:
    try:
        p = psutil.Process(pid)
        name = p.name()
        try:
            return name, p.exe()
        except psutil.Error:
            return name, ""
    except psutil.Error:
        return f"PID {pid}", ""


# ---------- папки

def _known(fid) -> str:
    from win32com.shell import shell
    try:
        return shell.SHGetKnownFolderPath(fid, 0, None)
    except pywintypes.com_error:
        return ""


def watch_roots(settings: config.Settings) -> tuple[list[str], list[str]]:
    """(папки документов — шифрование и новые файлы; папки, куда падает ВПО, — только новые исполняемые файлы)."""
    from win32com.shell import shellcon
    docs = [_known(getattr(shellcon, f"FOLDERID_{n}")) for n in ("Desktop", "Documents", "Downloads", "Pictures",
                                                                 "Videos", "Music")] + list(settings.monitor_folders)
    drops = [os.environ.get("TEMP", ""), os.environ.get("APPDATA", ""), _known(shellcon.FOLDERID_Startup),
             _known(shellcon.FOLDERID_CommonStartup), _known(shellcon.FOLDERID_Public),
             os.environ.get("ProgramData", "")]

    def tidy(paths, inside=()):
        out = []
        for p in sorted({os.path.normpath(p) for p in paths if p and os.path.isdir(p)}, key=len):
            low = os.path.normcase(p) + "\\"
            if not any(low.startswith(os.path.normcase(o) + "\\") for o in out + list(inside)):
                out.append(p)
        return out

    docs = tidy(docs)
    return docs, tidy(drops, docs)


def _open_dir(root: str) -> int:
    return open_handle(files.to_long(root), GENERIC_READ, FILE_FLAG_BACKUP_SEMANTICS)


def plant_decoys(roots: list[str]) -> set[str]:
    """Скрытые файлы-приманки в папках документов (повторный вызов досоздаёт пропавшие) → их пути (normcase).
    Монитор работает с наивысшими правами, а папки документов (и пути к ним в HKCU) меняет пользователь: приманка
    создаётся внутри открытой папки без перехода по ссылкам (open_at, FILE_CREATE — ничего не перезаписывает) и
    только там, где пользователь мог создать её и сам (user_could), — иначе ВПО подставило бы ссылку или путь в
    реестре, и монитор положил бы файл в системную папку."""
    out = set()
    for root in roots:
        try:
            d = _open_dir(root)
            try:
                if not user_could(d, FILE_ADD_FILE):
                    raise PermissionError(5, tr("пользователь без прав администратора сам не может создавать в ней файлы",
                                                "a user without administrator rights cannot create files in it"))
                try:
                    h = open_at(d, DECOY_NAME, GENERIC_WRITE | FILE_WRITE_ATTRIBUTES, FILE_CREATE, FILE_NON_DIRECTORY_FILE)
                except FileExistsError:
                    pass
                else:
                    with wrap(h, "wb") as f:
                        f.write(DECOY_DATA)
                        set_basic(h, attrs=win32con.FILE_ATTRIBUTE_HIDDEN)
            finally:
                kernel32.CloseHandle(d)
            out.add(os.path.normcase(os.path.join(root, DECOY_NAME)))
        except OSError as e:
            log.warning("Приманка в %s не создана: %s", root, e)
    return out


def remove_decoys(roots: list[str]) -> int:
    """Убрать приманки → сколько удалено. Только нетронутые: обычный файл с нашим содержимым (ссылка на месте
    приманки открывается сама — open_at по ссылкам не идёт — и не совпадает). Удаление — через тот же дескриптор."""
    n = 0
    for root in roots:
        try:
            d = _open_dir(root)
            try:
                f = wrap(open_at(d, DECOY_NAME, GENERIC_READ | DELETE, FILE_OPEN, FILE_NON_DIRECTORY_FILE))
            finally:
                kernel32.CloseHandle(d)
            with f:
                if f.read(len(DECOY_DATA) + 1) == DECOY_DATA:
                    delete_by_handle(msvcrt.get_osfhandle(f.fileno()))
                    n += 1
        except OSError:
            continue
    return n


def _device(path: str) -> str:
    r"""C:\Users\… → \device\harddiskvolume3\users\… (в таком виде пути приходят в событиях ETW)."""
    low = path.lower()
    for dev, drive in memory._devices():
        if low.startswith(drive.lower()):
            return dev + low[len(drive):]
    return low


def entry_key(e: persistence.Entry) -> tuple:
    return e.category, e.location.lower(), (e.name or "").lower(), e.command


# ---------- монитор

class Monitor:
    def __init__(self, data: Path, settings: config.Settings, db: Database, on_alert=lambda alert: None,
                 roots: tuple[list[str], list[str]] | None = None):
        """roots — (папки документов, папки новых файлов) вместо папок пользователя (для проверок)."""
        self.data, self.settings, self.db, self.on_alert, self.roots = data, settings, db, on_alert, roots
        self.admin = is_admin()
        self.stop_event = threading.Event()
        self._stop_handle = None
        self.threads: list[threading.Thread] = []
        self.etw: etw.Session | None = None
        self.mode = ""
        self.problems: list[str] = []
        self.suspended: set[int] = set()
        self.stats = Counter()
        self.fs_queue: queue.Queue = queue.Queue(maxsize=200_000)
        self.scan_queue: queue.Queue = queue.Queue()
        self.proc_queue: queue.Queue = queue.Queue(maxsize=20_000)
        self.hits: dict[str, tuple[float, str, str, float]] = {}     # путь → (время, путь, почему, вес)
        self.deletions: deque = deque()                              # (время, папка) удалённых документов
        self.file_ops: deque = deque(maxlen=50_000)                  # (время, pid, событие, путь) из ETW
        self.samples: deque = deque()                                # (время, счётчики записи)
        self.incident_until = 0.0
        self._autorun_dirty = 0.0
        self.docs: list[str] = []
        self.drops: list[str] = []
        self.decoys: set[str] = set()
        self._yara_at = ""

    # --- запуск и остановка
    def start(self) -> str:
        """Запустить потоки → описание режима работы."""
        self._yara_at = self.db.get_meta("yara_at")
        self.engine, warnings, _ = jobs.prepare(self.data, self.db)
        max_size = self.settings.max_file_size_mb * 2**20
        self.scanner = files.FileScanner(self.db, self.engine, quick_filter=True, max_size=max_size, use_cache=True)
        self.proc_scanner = files.FileScanner(self.db, self.engine, quick_filter=False, max_size=max_size,
                                              use_cache=True, dedup_links=False)
        self.docs, self.drops = self.roots or watch_roots(self.settings)
        self._docs_low = tuple(os.path.normcase(d) + "\\" for d in self.docs)
        self._dev_docs = tuple(_device(d) + "\\" for d in self.docs)
        self._data_low = os.path.normcase(str(self.data)) + "\\"
        from win32com.shell import shellcon
        tasks_dir = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "Tasks")
        self._autorun_dirs = tuple(os.path.normcase(p) + "\\" for p in (
            _known(shellcon.FOLDERID_Startup), _known(shellcon.FOLDERID_CommonStartup), tasks_dir) if p)
        if self.settings.monitor_decoys:
            self.decoys = plant_decoys(self.docs)
        self._stop_handle = win32event.CreateEvent(None, True, False, None)
        for root in self.docs + self.drops + ([tasks_dir] if self.admin else []):
            self._thread(tr(f"папка {root}", f"folder {root}"), self._watch, root)
        if self.admin:
            try:
                self.etw = etw.Session(SESSION, {
                    "file": (etw.KERNEL_FILE, etw.FILE_DELETE_PATH | etw.FILE_RENAME_PATH | etw.FILE_CREATE_NEW,
                             {etw.FILE_DELETE, etw.FILE_RENAME, etw.FILE_NEW}),
                    "process": (etw.KERNEL_PROCESS, etw.PROCESS_KEYWORD, {etw.PROCESS_START})}, self._on_etw)
                self.etw.start()
            except OSError as e:
                self.etw = None
                why = e.strerror or e
                self.problems.append(tr(f"события ETW недоступны ({why}) — процессы опрашиваются раз в "
                                        f"секунду, виновник шифрования — по счётчикам записи",
                                        f"ETW events are not available ({why}) — processes are polled once a "
                                        f"second, the encryption culprit is found by write counters"))
        if not self.etw:
            self._thread(tr("опрос процессов", "process polling"), self._poll_processes)
        self._thread(tr("анализ файлов", "file analysis"), self._analyze)
        self._thread(tr("проверка файлов", "file scan"), self._scan_worker)
        self._thread(tr("проверка процессов", "process scan"), self._proc_worker)
        self._thread(tr("автозапуск", "autorun"), self._autoruns)
        self.mode = (tr("полный: администратор, события ETW", "full: administrator, ETW events") if self.etw else
                     tr("ограниченный: без прав администратора", "limited: no administrator rights") if not self.admin
                     else tr("администратор, без событий ETW", "administrator, no ETW events"))
        self._heartbeat()
        none = tr("нет", "none")
        self._emit(Alert("status", Severity.INFO, tr(f"Монитор запущен ({self.mode})", f"Monitor started ({self.mode})"),
                         "", [tr(f"Папки документов: {', '.join(self.docs) or none}",
                                 f"Document folders: {', '.join(self.docs) or none}"),
                              tr(f"Папки новых файлов: {', '.join(self.drops) or none}",
                                 f"New-file folders: {', '.join(self.drops) or none}"),
                              tr(f"Приманок: {len(self.decoys)}", f"Decoys: {len(self.decoys)}"),
                              *self.problems, *warnings], notify=False))
        return self.mode

    def stop(self) -> None:
        self.stop_event.set()
        if self._stop_handle:
            win32event.SetEvent(self._stop_handle)
        if self.etw:
            self.etw.stop()
        for t in self.threads:
            t.join(5)
        self.db.set_meta("monitor", "")
        self._emit(Alert("status", Severity.INFO, tr("Монитор остановлен", "Monitor stopped"), notify=False))

    def _thread(self, name: str, fn, *args) -> None:
        def run():
            # Ошибка не выключает поток до перезапуска программы: полная проверка, сбрасывая журнал базы, держала её
            # дольше TIMEOUT — «database is locked» останавливал анализ файлов (и защиту от шифровальщиков) насовсем
            delay = RESTART_DELAY
            while True:
                try:
                    fn(*args)
                    return
                except Exception:
                    log.exception("Поток монитора «%s» остановлен ошибкой, запуск снова через %.0f с", name, delay)
                    problem = tr(f"поток «{name}» перезапущен после ошибки (см. журнал)",
                                 f"thread \"{name}\" restarted after an error (see the log)")
                    if problem not in self.problems:
                        self.problems.append(problem)
                finally:
                    self.db.close()             # соединение этого потока
                if self.stop_event.wait(delay):
                    return
                delay = min(delay * 2, 300)
        t = threading.Thread(target=run, name=f"monitor: {name}", daemon=True)
        t.start()
        self.threads.append(t)

    def _emit(self, a: Alert) -> bool:
        """Записать и показать событие → показано ли оно (слабые признаки — только в журнал, как jobs.hide_weak)."""
        if a.kind != "status" and a.severity < Severity.MEDIUM and not self.settings.show_weak:
            log.info("Монитор, слабый признак не показан: %s — %s", a.title, a.path)
            return False
        a.at = datetime.now().isoformat(timespec="seconds")
        if a.pid and not a.created:
            a.created = created(a.pid)
        a.id = self.db.ev_add(a.kind, int(a.severity), a.title, a.path, a.pid,
                              json.dumps({"reasons": a.reasons, "actions": a.actions, "finding": a.finding,
                                          "notify": a.notify, "created": a.created}, ensure_ascii=False,
                                         default=str), a.state)
        log.info("Монитор: %s — %s", a.title, a.path)
        try:
            self.on_alert(a)
        except Exception:
            log.exception("Ошибка обработчика события монитора")
        return True

    def _heartbeat(self) -> None:
        if self.etw and not self.etw.alive() and not self.stop_event.is_set():
            self.etw = None
            self.problems.append(tr("приём событий ETW остановлен (сессию остановили) — процессы опрашиваются раз в секунду",
                                    "receiving ETW events stopped (the session was stopped) — processes are polled once "
                                    "a second"))
            self.mode = tr("администратор, без событий ETW", "administrator, no ETW events")
            self._thread(tr("опрос процессов", "process polling"), self._poll_processes)
            self._emit(Alert("status", Severity.MEDIUM, tr("Монитор: приём событий ETW остановлен",
                                                           "Monitor: receiving ETW events stopped"), "",
                             [tr("Сессию трассировки остановил администратор или Windows. Монитор продолжает работать: "
                                 "процессы опрашиваются раз в секунду, виновник шифрования — по счётчикам записи.",
                                 "The trace session was stopped by an administrator or Windows. The monitor keeps "
                                 "working: processes are polled once a second, the encryption culprit is found by write "
                                 "counters.")]))
        self._check_rules()
        try:
            self._beat()
        except sqlite3.OperationalError as e:      # база занята — отметка в следующий раз, монитор работает дальше
            log.warning("Монитор: отметка в базе не записана: %s", e)

    def _beat(self) -> None:
        self.db.set_meta("monitor", json.dumps({
            "pid": os.getpid(), "at": datetime.now().isoformat(timespec="seconds"), "mode": self.mode,
            "etw": bool(self.etw), "lost": self.etw.lost() if self.etw else 0, "dropped": self.stats["dropped"],
            "overflow": self.stats["overflow"], "docs": self.docs, "drops": self.drops, "decoys": len(self.decoys),
            "problems": self.problems[-5:]}, ensure_ascii=False))

    def _check_rules(self) -> threading.Thread | None:
        """Обновление баз сменило правила YARA (meta yara_at) — собрать новый движок в отдельном потоке: компиляция
        большого пакета — десятки секунд, разбор событий не ждёт. → поток сборки или None."""
        at = self.db.get_meta("yara_at")
        if at == self._yara_at:
            return None
        self._yara_at = at
        t = threading.Thread(target=self._reload_rules, name="rules", daemon=True)
        t.start()
        return t

    def _reload_rules(self) -> None:
        try:
            engine = YaraEngine([config.BUNDLED_RULES, self.data / "rules"], self.data / "rules.compiled")
        except Exception:
            log.exception("Монитор: правила YARA не перезагружены")
            return
        self.engine = self.scanner.yara = self.proc_scanner.yara = engine     # движок подменяется целиком
        log.info("Монитор: правила YARA перезагружены (%s)", engine.version)

    # --- источники
    def _watch(self, root: str) -> None:
        try:
            h = win32file.CreateFile(root, 0x0001, win32con.FILE_SHARE_READ | win32con.FILE_SHARE_WRITE |
                                     win32con.FILE_SHARE_DELETE, None, win32con.OPEN_EXISTING,
                                     win32con.FILE_FLAG_BACKUP_SEMANTICS | win32con.FILE_FLAG_OVERLAPPED, None)
        except pywintypes.error as e:
            self.problems.append(tr(f"папка {root} не отслеживается: {e.strerror}",
                                    f"folder {root} is not watched: {e.strerror}"))
            return
        ov = pywintypes.OVERLAPPED()
        ov.hEvent = win32event.CreateEvent(None, True, False, None)
        buf = win32file.AllocateReadBuffer(64 * 1024)
        try:
            while not self.stop_event.is_set():
                win32file.ReadDirectoryChangesW(h, buf, True, NOTIFY, ov)
                if win32event.WaitForMultipleObjects([ov.hEvent, self._stop_handle], False,
                                                     win32event.INFINITE) != win32event.WAIT_OBJECT_0:
                    win32file.CancelIo(h)
                    try:
                        win32file.GetOverlappedResult(h, ov, True)
                    except pywintypes.error:
                        pass
                    return
                n = win32file.GetOverlappedResult(h, ov, True)
                if not n:                            # буфер переполнился: часть событий этой папки потеряна
                    self.stats["overflow"] += 1
                    continue
                now = time.monotonic()
                for action, name in win32file.FILE_NOTIFY_INFORMATION(buf, n):
                    try:
                        self.fs_queue.put_nowait((now, root, action, os.path.join(root, name)))
                    except queue.Full:
                        self.stats["dropped"] += 1
        except pywintypes.error as e:
            if not self.stop_event.is_set():
                self.problems.append(tr(f"слежение за {root} прервано: {e.strerror}",
                                        f"watching {root} was interrupted: {e.strerror}"))
        finally:
            h.Close()

    def _on_etw(self, ev: etw.Event) -> None:
        """Поток приёма ETW — только разложить по очередям, ничего долгого."""
        if ev.provider == "file":
            path = (ev.props.get("FilePath") or ev.props.get("FileName") or "").lower()
            if path.startswith(self._dev_docs):
                self.file_ops.append((time.monotonic(), ev.pid, ev.id, path))
        else:
            try:
                self.proc_queue.put_nowait((ev.props.get("ProcessID", 0), ev.props.get("ParentProcessID", 0),
                                            memory.dos_path(ev.props.get("ImageName", ""))))
            except queue.Full:
                self.stats["dropped"] += 1

    def _poll_processes(self) -> None:
        known = set(memory.system_processes())
        while not self.stop_event.wait(1.0):
            if self.etw:
                return
            snap = memory.system_processes()
            for pid in snap.keys() - known:
                try:
                    self.proc_queue.put_nowait((pid, snap[pid][0], ""))
                except queue.Full:
                    self.stats["dropped"] += 1
            known = set(snap)

    # --- файлы и шифрование
    def _analyze(self) -> None:
        pending_exec: dict[str, float] = {}
        pending_content: dict[str, tuple[float, str]] = {}
        last_old: dict[str, str] = {}
        next_sample = next_beat = 0.0
        next_decoys = time.monotonic() + 300
        while not self.stop_event.is_set():
            try:
                item = self.fs_queue.get(timeout=0.2)
            except queue.Empty:
                item = None
            while item:
                self._fs_event(item, pending_exec, pending_content, last_old)
                try:
                    item = self.fs_queue.get_nowait()
                except queue.Empty:
                    item = None
            now = time.monotonic()
            for path in [p for p, (due, _) in pending_content.items() if due <= now]:
                self._content_check(path, pending_content.pop(path)[1], now)
            for path in [p for p, due in pending_exec.items() if due <= now]:
                del pending_exec[path]
                self.scan_queue.put(path)
            if now >= next_sample:
                self.samples.append((now, memory.write_counters()))
                while self.samples and self.samples[0][0] < now - RANSOM_WINDOW - 30:
                    self.samples.popleft()
                next_sample = now + SAMPLE_EVERY
            if now >= next_beat:
                self._heartbeat()
                next_beat = now + HEARTBEAT
            if now >= next_decoys:
                self.decoys = plant_decoys(self.docs) if self._decoys_wanted() else set()
                next_decoys = now + 300

    def _decoys_wanted(self) -> bool:
        """Приманки включены — по настройкам на диске, а не по тем, с которыми монитор запущен: их выключают в окне,
        и окно само убирает приманки, пока монитор работает в другом процессе (в трее). Такое удаление — не атака.
        settings.json в установленной программе меняют только администраторы."""
        try:
            if (self.data / "settings.json").is_file():
                return config.load_settings(self.data).monitor_decoys
        except (OSError, ValueError, TypeError):
            pass
        return self.settings.monitor_decoys

    def _fs_event(self, item, pending_exec, pending_content, last_old) -> None:
        t, root, action, path = item
        low = os.path.normcase(path)
        if low.startswith(self._data_low):
            return
        if low.startswith(self._autorun_dirs):
            self._autorun_dirty = t
        old = ""
        if action == RENAMED_OLD:
            last_old[root] = path
        elif action == RENAMED_NEW:
            old = last_old.pop(root, "")
        if low in self.decoys or (old and os.path.normcase(old) in self.decoys):
            if action in (REMOVED, RENAMED_NEW, MODIFIED) and not self._decoys_wanted():
                self.decoys = set()             # выключены в окне — оно их и убрало
                return
            if action == RENAMED_NEW:
                new = os.path.basename(path)
                self._hit(path, tr(f"файл-приманка {DECOY_NAME} переименован в {new}",
                                   f"decoy file {DECOY_NAME} was renamed to {new}"), DECOY_WEIGHT, t)
            elif action == REMOVED:
                self._hit(path, tr(f"файл-приманка {DECOY_NAME} удалён", f"decoy file {DECOY_NAME} was deleted"), 2.0, t)
            elif action == MODIFIED:
                pending_content[path] = (t + CONTENT_QUIET, "")
            return
        ext = os.path.splitext(low)[1]
        if action in (ADDED, MODIFIED, RENAMED_NEW) and ext in files.QUICK_EXT:
            if len(pending_exec) < PENDING_MAX:
                pending_exec[path] = t + EXEC_QUIET
            else:
                self.stats["dropped"] += 1
        if low.startswith(self._docs_low):
            if action == REMOVED and ext in KNOWN:
                self.deletions.append((t, os.path.dirname(low)))
            elif action in (ADDED, MODIFIED, RENAMED_NEW) and len(pending_content) < PENDING_MAX:
                pending_content[path] = (t + CONTENT_QUIET, old or pending_content.get(path, (0.0, ""))[1])

    def _content_check(self, path: str, old: str, now: float) -> None:
        if os.path.normcase(path) in self.decoys:
            try:
                with open_shared(path) as f:
                    data = f.read(len(DECOY_DATA) + 1)
            except OSError:
                return
            if data != DECOY_DATA:
                self._hit(path, tr(f"файл-приманка {DECOY_NAME} переписан — его содержимое изменено",
                                   f"decoy file {DECOY_NAME} was overwritten — its content changed"), DECOY_WEIGHT, now)
            return
        r = looks_encrypted(path, old)
        if not r:
            return
        reason, weight = r
        folder = os.path.dirname(os.path.normcase(path))
        if weight < 1 and any(t >= now - RANSOM_WINDOW and d == folder for t, d in self.deletions):
            weight, reason = 1.0, reason + tr("; рядом только что удалён документ (зашифрованная копия вместо оригинала)",
                                              "; a document next to it was just deleted (an encrypted copy in place of "
                                              "the original)")
        self._hit(path, reason, weight, now)

    def _hit(self, path: str, reason: str, weight: float, now: float) -> None:
        self.hits[os.path.normcase(path)] = (now, path, reason, weight)
        for k in [k for k, v in self.hits.items() if v[0] < now - RANSOM_WINDOW]:
            del self.hits[k]
        while self.deletions and self.deletions[0][0] < now - RANSOM_WINDOW:
            self.deletions.popleft()
        if sum(v[3] for v in self.hits.values()) >= RANSOM_SCORE and now >= self.incident_until:
            self._incident(now)

    def culprit(self, paths: list[str], since: float) -> tuple[int | None, str, bool]:
        """Кто испортил файлы → (PID или None, как определён, можно ли приостановить без вопроса).

        ETW называет процесс точно. Без ETW остаются счётчики записи всех процессов: подходит тот, кто записал не
        меньше, чем весят испорченные файлы, и не в разы больше; единственный такой — виновник. Счётчики не видят,
        какие именно файлы писал процесс, поэтому без вопроса не приостанавливается процесс, подписанный Microsoft
        (редактор, OneDrive, система), и процесс, который и до атаки писал на диск так же (кэш браузера,
        синхронизация); при нескольких подходящих не приостанавливается никто."""
        me = os.getpid()
        ops = Counter(pid for t, pid, _, _ in list(self.file_ops) if t >= since - 5 and pid not in (0, 4, me))
        if ops:
            pid, n = ops.most_common(1)[0]
            if n >= 3:
                return pid, tr(f"Виновник — по событиям ETW: этот процесс переименовал, удалил или создал {n} файлов в "
                               f"папках документов за время атаки",
                               f"Culprit found by ETW events: this process renamed, deleted or created {n} files in "
                               f"document folders during the attack"), True
        hint = "" if self.admin else tr("; точно виновника показывают события ETW — запустите монитор от администратора",
                                        "; ETW events show the culprit exactly — run the monitor as administrator")
        cur, now = memory.write_counters(), time.monotonic()
        older = [ts for ts in self.samples if ts[0] <= since - SAMPLE_EVERY]
        t0, base = older[-1] if older else (self.samples[0] if self.samples else (now, {}))
        prior = [ts for ts in self.samples if ts[0] <= t0 - 20]
        size = 0
        for p in paths:
            try:
                size += os.path.getsize(files.to_long(p))
            except OSError:
                pass
        if size < COUNTER_MIN:
            return None, tr(f"Процесс не определён: испорчено мало данных ({size // 1024} КБ) — по счётчикам записи "
                            f"виновника не отличить от других программ",
                            f"Process not identified: too little data was damaged ({size // 1024} KB) — write counters "
                            f"cannot tell the culprit from other programs") + hint, False
        lo, hi = size * 0.9, size * 4 + 4 * 2**20
        cands = [(b, o, pid) for pid, (o, b) in ((pid, (o - base.get(pid, (0, 0))[0], b - base.get(pid, (0, 0))[1]))
                                                  for pid, (o, b) in cur.items() if pid not in (0, 4, me))
                 if b >= lo and o >= len(paths)]
        fit = [c for c in cands if c[0] <= hi]
        if len(fit) == 1:
            b, o, pid = fit[0]
            how = tr(f"Виновник — по счётчикам записи: процесс записал {b / 2**20:.1f} МБ ({o} операций записи) за время "
                     f"атаки; испорченные файлы весят {size / 2**20:.1f} МБ, и из всех процессов только он записал от "
                     f"{lo / 2**20:.1f} до {hi / 2**20:.1f} МБ",
                     f"Culprit found by write counters: the process wrote {b / 2**20:.1f} MB ({o} write operations) "
                     f"during the attack; the damaged files take {size / 2**20:.1f} MB, and of all processes only it "
                     f"wrote from {lo / 2**20:.1f} to {hi / 2**20:.1f} MB")
            exe = proc_info(pid)[1]
            if exe and (self._look(exe)[1] or {}).get("ms"):
                return pid, how + tr("; но файл подписан Microsoft, а счётчики не показывают, какие файлы он писал, — "
                                     "без вашего решения не приостановлен",
                                     "; but the file is signed by Microsoft, and the counters do not show which files "
                                     "it wrote — not suspended without your decision") + hint, False
            if prior:
                tp, ps = prior[-1]
                rate_before = (base.get(pid, (0, 0))[1] - ps.get(pid, (0, 0))[1]) / max(t0 - tp, 1.0)
                if rate_before * 4 > b / max(now - t0, 1.0):
                    return pid, how + tr(f"; но он и до атаки писал на диск почти так же ({rate_before / 1024:.0f} КБ/с) "
                                         f"— без вашего решения не приостановлен",
                                         f"; but it was writing to disk almost as much before the attack "
                                         f"({rate_before / 1024:.0f} KB/s) — not suspended without your decision") + hint, \
                        False
            return pid, how + hint, True
        if not cands:
            return None, tr("Процесс не определён: ни один процесс не записал столько данных (запись через отображение "
                            "файла в память счётчики не видят)",
                            "Process not identified: no process wrote that much data (the counters do not see writes "
                            "through a file mapped into memory)") + hint, False
        near = sorted(cands, key=lambda c: abs(math.log(c[0] / max(size, 1))))[:3]
        names = ", ".join(f"{proc_info(p)[0]} (PID {p}, {b / 2**20:.1f} {tr('МБ', 'MB')})" for b, _, p in near)
        return None, tr(f"Процесс не определён однозначно: испорчено {size / 2**20:.1f} МБ, а много записывали {names} — "
                        f"никто не приостановлен",
                        f"Process not clearly identified: {size / 2**20:.1f} MB damaged, and several processes wrote a "
                        f"lot: {names} — none was suspended") + hint, False

    def try_suspend(self, pid: int, name: str) -> tuple[bool, str]:
        if pid == os.getpid() or name.lower() in NEVER_SUSPEND:
            return False, tr(f"Процесс {name} (PID {pid}) — часть Windows: не приостановлен, чтобы не нарушить работу "
                             "системы. Если это не вы — перезагрузите компьютер и запустите офлайн-проверку.",
                             f"Process {name} (PID {pid}) is part of Windows: not suspended so as not to disrupt the "
                             "system. If this was not you, restart the computer and run an offline scan.")
        if _trusted(self.db, pid):
            return False, tr(f"Процесс {name} (PID {pid}) вы уже возобновили («это я») — не приостановлен.",
                             f"You already resumed process {name} (PID {pid}) (\"it was me\") — not suspended.")
        try:
            suspend(pid)
        except OSError as e:
            return False, tr(f"Процесс {name} (PID {pid}) приостановить не удалось: {e}",
                             f"Process {name} (PID {pid}) could not be suspended: {e}")
        self.suspended.add(pid)
        return True, tr(f"Процесс {name} (PID {pid}) приостановлен — он ничего не делает, но не завершён. Решите: "
                        f"завершить (и поместить файл в карантин) или возобновить, если это вы.",
                        f"Process {name} (PID {pid}) is suspended — it does nothing, but it is not ended. Decide: "
                        f"end it (and quarantine the file) or resume it if it was you.")

    def _incident(self, now: float) -> None:
        hits = sorted(self.hits.values())
        self.hits.clear()
        self.incident_until = now + 60
        pid, how, auto = self.culprit([h[1] for h in hits], hits[0][0])
        name, exe = proc_info(pid) if pid else ("", "")
        suspended, note = self.try_suspend(pid, name) if pid and auto else (False, "")
        secs = max(1.0, hits[-1][0] - hits[0][0])
        reasons = [tr(f"За {secs:.0f} с {len(hits)} файлов в папках документов изменены "
                      f"так, как это делают шифровальщики:",
                      f"In {secs:.0f} s, {len(hits)} files in document folders were changed "
                      f"the way ransomware does it:")] + [h[2] for h in hits[:12]]
        reasons += [tr(f"… и ещё {len(hits) - 12}", f"… and {len(hits) - 12} more")] if len(hits) > 12 else []
        reasons += [how] + ([tr(f"Файл процесса: {exe}", f"Process file: {exe}")] if exe else []) + ([note] if note else [])
        finding = {"module": "realtime", "title": tr(f"Шифровальщик (поведение): {name}", f"Ransomware (behavior): {name}"),
                   "path": exe, "severity": "HIGH", "confidence": 80, "reasons": reasons, "evidence": {"pid": pid},
                   "action": "quarantine"} if exe else None
        actions = ((["kill"] if pid else []) + (["resume"] if suspended else ["suspend"] if pid and not auto else [])
                   + (["quarantine"] if exe else []))
        self._emit(Alert("ransomware", Severity.HIGH, tr("Похоже на шифровальщик", "Looks like ransomware")
                         + (f": {name} (PID {pid})" if pid else ""), exe or hits[0][1], reasons, pid or 0, actions, finding))

    def _scan_worker(self) -> None:
        while not self.stop_event.is_set():
            try:
                path = self.scan_queue.get(timeout=0.5)
            except queue.Empty:
                continue
            long = files.to_long(path)
            try:
                st = os.stat(long)
            except OSError:
                continue
            if not stat.S_ISREG(st.st_mode):
                continue
            outs = self.scanner(long, st)
            self.db.cache_put_many([o.cache for o in outs if o.cache])
            for o in outs:
                f = o.finding
                if f:
                    base = os.path.basename(f.path)
                    self._emit(Alert("file", f.severity, tr(f"Угроза в новом файле: {base}", f"Threat in a new file: {base}"),
                                     f.path, f.reasons, 0, ["quarantine", "allow"], finding_dict(f),
                                     notify=f.severity >= Severity.MEDIUM))

    # --- процессы
    def _look(self, path: str):
        out, script_trust = files.inspect_file(self.proc_scanner, path)
        if out and out.cache:
            self.db.cache_put_many([out.cache])
        return out, (((out.analysis or {}).get("pe") or {}).get("trust") if out and out.analysis else script_trust)

    def _proc_worker(self) -> None:
        while not self.stop_event.is_set():
            try:
                batch = [self.proc_queue.get(timeout=0.5)]
            except queue.Empty:
                continue
            while len(batch) < 100:
                try:
                    batch.append(self.proc_queue.get_nowait())
                except queue.Empty:
                    break
            snap = memory.system_processes()
            for item in batch:
                try:
                    self.check_process(*item, snap)
                except Exception:
                    log.exception("Ошибка проверки процесса %s", item)

    def check_process(self, pid: int, ppid: int, exe: str, snap: dict) -> Alert | None:
        if pid == os.getpid():
            return None
        info = snap.get(pid)
        if not exe:
            exe = proc_info(pid)[1]
        exe = cmdline.normalize(exe) if exe else ""
        name = info[2] if info else os.path.basename(exe)
        p = processes.Proc(pid, ppid, name, exe, memory.command_line(pid) or "", "", info[1] if info else 0)
        def get(q):
            i = snap.get(q)
            return processes.Proc(q, i[0], i[2], cmdline.normalize(proc_info(q)[1]), "", "", i[1]) if i else None
        chain = processes.ancestors(p, get)
        par = chain[0] if chain else None
        forced = processes.parent_rules({pid: p, **({ppid: par} if par else {})}).get(pid, [])
        finding, _, _, _ = processes.judge(p, par, self.proc_scanner, self._look, None, forced, chain)
        if not finding:
            return None
        actions = ["kill"] + (["quarantine"] if finding.action == "quarantine" else [])
        reasons = list(finding.reasons)
        if finding.severity >= Severity.CRITICAL:          # известное ВПО — приостановить сразу, решит пользователь
            ok, note = self.try_suspend(pid, name)
            reasons.append(note)
            actions += ["resume"] if ok else []
        a = Alert("process", finding.severity, tr(f"Запущен подозрительный процесс: {name} (PID {pid})",
                                                  f"Suspicious process started: {name} (PID {pid})"), finding.path,
                  reasons, pid, actions, finding_dict(finding))
        self._emit(a)
        return a

    # --- автозапуск
    def _autoruns(self) -> None:
        self.autorun_base = {entry_key(e) for e in persistence.collect()[0]}
        watched = []
        for hive, sub, subtree in AUTORUN_KEYS:
            try:
                k = win32api.RegOpenKeyEx(hive, sub, 0, win32con.KEY_NOTIFY | winreg.KEY_WOW64_64KEY)
                ev = win32event.CreateEvent(None, False, False, None)
                win32api.RegNotifyChangeKeyValue(k, subtree, REG_FILTER, ev, True)
                watched.append((k, ev, subtree))
            except pywintypes.error:
                continue                                     # ключа нет или нет прав — его покажет полная сверка
        last = time.monotonic()
        while not self.stop_event.is_set():
            rc = win32event.WaitForMultipleObjects([ev for _, ev, _ in watched] + [self._stop_handle], False, 1000)
            now = time.monotonic()
            if rc == win32event.WAIT_OBJECT_0 + len(watched):
                break
            if win32event.WAIT_OBJECT_0 <= rc < win32event.WAIT_OBJECT_0 + len(watched):
                k, ev, subtree = watched[rc - win32event.WAIT_OBJECT_0]
                win32api.RegNotifyChangeKeyValue(k, subtree, REG_FILTER, ev, True)
                self._autorun_dirty = now
            dirty = self._autorun_dirty
            if (dirty and now - dirty >= AUTORUN_DEBOUNCE and now - last >= AUTORUN_MIN_GAP) or now - last >= AUTORUN_FULL:
                self._autorun_dirty, last = 0.0, now
                self.autorun_diff()
        for k, _, _ in watched:
            k.Close()

    def autorun_diff(self) -> list[Alert]:
        """Сверить автозапуск с прошлым состоянием → события о новых (и изменённых) записях."""
        entries = {entry_key(e): e for e in persistence.collect()[0]}
        new = [e for k, e in entries.items() if k not in self.autorun_base]
        self.autorun_base = set(entries)
        if not new:
            return []
        findings, _, inventory, cache = persistence.evaluate(new, self.proc_scanner, 4)
        self.db.cache_put_many(cache)
        found = {(f.evidence.get("category"), f.evidence.get("location"), f.evidence.get("name")): f for f in findings}
        out = []
        for e, row in zip(new, inventory):
            f = found.get((e.category, e.location, e.name))
            ev = {"category": e.category, "location": e.location, "name": e.name, "command": e.command}
            plan = quarantine.entry_plan(ev)
            sig = row['signature'] or tr("нет", "none")
            reasons = list(f.reasons) if f else [
                tr(f"Где: {e.location}", f"Where: {e.location}") + (
                    tr(f" (пользователь {e.user})", f" (user {e.user})") if e.user else ""),
                tr(f"Что запускается: {e.command}", f"What runs: {e.command}"),
                tr(f"Подпись файла: {sig}", f"File signature: {sig}")]
            if not isinstance(plan, tuple):
                reasons.append(tr(f"Отключить автоматически нельзя: {plan}", f"Cannot be disabled automatically: {plan}"))
            shown = e.name or tr("(по умолчанию)", "(default)")
            cat = persistence.CATEGORY_NAME.get(e.category, e.category)
            finding = finding_dict(f) if f else {
                "module": "autoruns", "title": tr(f"Автозапуск — {e.category}: {shown}", f"Autorun — {cat}: {shown}"),
                "path": e.target or e.location, "severity": "INFO", "confidence": 0, "reasons": reasons,
                "evidence": ev, "action": "review"}
            actions = (["disable"] if isinstance(plan, tuple) else []) + \
                      (["quarantine"] if f and f.action == "quarantine" else [])
            a = Alert("autorun", f.severity if f else Severity.INFO,
                      tr(f"Новая запись автозапуска: {e.category} — {shown}", f"New autorun entry: {cat} — {shown}"),
                      e.target or e.location, reasons, 0, actions, finding, notify=bool(f) or not row["ms"])
            if self._emit(a):
                out.append(a)
        return out


def state(db: Database) -> dict | None:
    """Работает ли монитор (в любом процессе) → его отметка «жив» или None."""
    raw = db.get_meta("monitor")
    if not raw:
        return None
    d = json.loads(raw)
    fresh = datetime.now() - datetime.fromisoformat(d["at"]) < timedelta(seconds=HEARTBEAT * 4)
    return d if fresh and psutil.pid_exists(d["pid"]) else None


# ---------- автозапуск монитора: задача планировщика «при входе, наивысшие права»

def _scheduler():
    import pythoncom
    import win32com.client
    pythoncom.CoInitialize()
    svc = win32com.client.Dispatch("Schedule.Service")
    svc.Connect()
    return svc


def _scode(e: pywintypes.com_error) -> int:
    """Настоящий код ошибки: у DISP_E_EXCEPTION он в excepinfo."""
    return e.excepinfo[5] if e.excepinfo and e.excepinfo[5] else e.hresult


def _com_error(e: pywintypes.com_error) -> OSError:
    code = _scode(e)
    if code == -2147024891:                                    # E_ACCESSDENIED
        return PermissionError(5, tr("нужны права администратора", "administrator rights are required"))
    return OSError(e.excepinfo[2] if e.excepinfo and e.excepinfo[2] else
                   f"{win32api.FormatMessage(code & 0xFFFFFFFF).strip()} (0x{code & 0xFFFFFFFF:08X})")


def autostart_info() -> dict | None:
    """Задача автозапуска монитора → {команда, включена, последний запуск} или None."""
    try:
        t = _scheduler().GetFolder("\\").GetTask(TASK_NAME)
    except pywintypes.com_error:
        return None
    action = t.Definition.Actions.Item(1)
    return {"command": f'"{action.Path}" {action.Arguments}', "enabled": bool(t.Enabled),
            "last_run": str(t.LastRunTime), "highest": t.Definition.Principal.RunLevel == 1}


def install_autostart(exe: str, args: list[str]) -> None:
    """Запуск монитора при входе текущего пользователя, с наивысшими правами (без окна UAC). Создать задачу с
    наивысшими правами может только администратор — иначе PermissionError. Собранная программа — только из папки
    установки (avscan install закрывает её на запись): из папки, куда пишет пользователь, задача запускала бы с
    наивысшими правами то, что любое ВПО с правами пользователя может подменить."""
    import subprocess
    if getattr(sys, "frozen", False):
        from . import install                       # не на уровне модуля: install сам импортирует realtime
        if not install.is_installed(Path(exe).parent):
            raise PermissionError(tr("монитор с наивысшими правами запускается только из установленной программы — "
                                     "сначала установите её (avscan install)",
                                     "the monitor with the highest rights runs only from the installed program — "
                                     "install it first (avscan install)"))
    svc = _scheduler()
    user = win32api.GetUserNameEx(win32con.NameSamCompatible)
    td = svc.NewTask(0)
    td.RegistrationInfo.Description = APP_NAME + tr(": монитор в реальном времени (значок в трее)",
                                                    ": real-time monitor (icon in the tray)")
    td.Principal.UserId, td.Principal.LogonType, td.Principal.RunLevel = user, 3, 1   # интерактивный вход, наивысшие
    s = td.Settings
    s.DisallowStartIfOnBatteries = s.StopIfGoingOnBatteries = False
    s.ExecutionTimeLimit, s.MultipleInstances = "PT0S", 2                            # без ограничения, второй — нет
    trigger = td.Triggers.Create(9)                                                   # при входе
    trigger.UserId = user
    action = td.Actions.Create(0)
    action.Path, action.Arguments = exe, subprocess.list2cmdline(args)
    action.WorkingDirectory = os.path.dirname(exe)
    try:
        svc.GetFolder("\\").RegisterTaskDefinition(TASK_NAME, td, 6, None, None, 3)
    except pywintypes.com_error as e:
        raise _com_error(e) from None


def remove_autostart() -> bool:
    try:
        _scheduler().GetFolder("\\").DeleteTask(TASK_NAME, 0)
        return True
    except pywintypes.com_error as e:
        if _scode(e) == -2147024894:                           # задачи нет
            return False
        raise _com_error(e) from None


def run_autostart() -> None:
    """Запустить задачу сейчас: монитор стартует с её правами (от обычного пользователя — без окна UAC)."""
    try:
        _scheduler().GetFolder("\\").GetTask(TASK_NAME).Run(None)
    except pywintypes.com_error as e:
        raise _com_error(e) from None
