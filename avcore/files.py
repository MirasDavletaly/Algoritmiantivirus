"""Обход дисков и многопоточное сканирование файлов (хеши + YARA + кэш).

Защищённые объекты (этап 3): папки и файлы с запрещающими правами — через SeBackupPrivilege, занятые файлы —
через теневую копию или MFT (LockedReader), альтернативные потоки NTFS (ADS) — у каждого открытого файла и папки.
"""
import hashlib
import json
import logging
import mmap
import msvcrt
import os
import stat
import threading
import time
from collections import Counter
from collections.abc import Callable, Iterator
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

import yara

from . import cmdline, pe_heuristics, pepool, trust, vss, winapi
from .db import CacheEntry, Database
from .i18n import lang, tr
from .models import Finding, ScanResult, Severity, Skipped
from .signatures import YaraEngine
from .verdict import file_verdict
from .winapi import fixed_drives, open_shared

log = logging.getLogger(__name__)

# Меняется при изменении PE-анализа/проверки подписи — старые записи кэша тогда пересчитываются.
ANALYZER_VERSION = "2"

# Быстрая проверка смотрит только на исполняемое/скрипты/контейнеры (+ любой файл с заголовком MZ).
QUICK_EXT = frozenset("""
.exe .dll .sys .scr .com .pif .cpl .ocx .drv .efi .msi .msp .msix .appx .lnk .url
.ps1 .psm1 .psd1 .vbs .vbe .js .jse .wsf .wsh .hta .bat .cmd .jar .py .pyw
.docm .dotm .xlsm .xltm .xlam .pptm .ppam .one .chm .iso .img .vhd .vhdx .zip .rar .7z .cab
""".split())
# Расширения, под которыми часто прячут исполняемые файлы: у них быстрая проверка читает заголовок MZ.
# Остальные файлы быстрая проверка даже не открывает (каждое открытие ещё и проверяет Defender).
SNIFF_EXT = frozenset({"", ".tmp", ".dat", ".bin", ".log", ".txt", ".jpg", ".png", ".pdf"})

SYSTEM_FILES = frozenset({"pagefile.sys", "hiberfil.sys", "swapfile.sys", "dumpstack.log.tmp"})

FILE_ATTRIBUTE_REPARSE_POINT = 0x400
FILE_ATTRIBUTE_OFFLINE = 0x1000
FILE_ATTRIBUTE_RECALL_ON_OPEN = 0x40000
FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS = 0x400000
CLOUD_ATTRS = FILE_ATTRIBUTE_OFFLINE | FILE_ATTRIBUTE_RECALL_ON_OPEN | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS
LINK_TAGS = frozenset({0xA000000C, 0x8000001B})   # SYMLINK, APPEXECLINK (псевдонимы WindowsApps)

ERROR_ACCESS_DENIED = 5
ERROR_SHARING_VIOLATION = 32
ERROR_LOCK_VIOLATION = 33
ERROR_VIRUS_INFECTED = 225
ERROR_VIRUS_DELETED = 226
ERROR_CANT_ACCESS_FILE = 1920

CACHE_FLUSH = 1000


@dataclass(frozen=True)
class Target:
    path: str
    max_depth: int | None = None   # None — без ограничений; 0 — только файлы в самой папке


def to_long(path: str) -> str:
    """Префикс \\\\?\\ снимает лимит 260 символов и даёт открыть имена вроде 'file.' и 'file '."""
    p = path if path.startswith("\\\\?\\") else os.path.abspath(path)
    if p.startswith("\\\\?\\"):
        return p
    if p.startswith("\\\\"):
        return "\\\\?\\UNC\\" + p[2:]
    return "\\\\?\\" + p


def to_display(path: str) -> str:
    if path.startswith("\\\\?\\UNC\\"):
        return "\\\\" + path[8:]
    if path.startswith("\\\\?\\"):
        return path[4:]
    return path


def full_targets() -> list[Target]:
    return [Target(d) for d in fixed_drives()]


def quick_targets() -> list[Target]:
    """Места, где ВПО появляется чаще всего. Глубина ограничена там, где папки огромные."""
    # пути проверяемой системы: работающей или, в офлайн-режиме, целевой (cmdline.use_target)
    sysdrive, windir, users = cmdline.ROOT, cmdline.WINDIR, Path(cmdline.USERS_DIR)
    progdata = cmdline.expand("%ProgramData%")
    targets = [
        Target(sysdrive, 0),                       # файлы в корне диска
        Target(windir + r"\Temp"),
        # ponytail: глубина 2 в ProgramData/AppData — типичные места дропперов; полный скан покрывает остальное
        Target(progdata, 2),
        Target(progdata + r"\Microsoft\Windows\Start Menu\Programs\StartUp"),
        Target(sysdrive + "$Recycle.Bin", 2),
        Target(str(users / "Public"), 2),
    ]
    try:
        profiles = [e for e in os.scandir(users) if e.is_dir() and not e.is_junction() and not e.is_symlink()
                    and e.name.lower() not in ("public", "default", "default user", "all users")]
    except OSError:
        profiles = []
    for prof in profiles:
        p = Path(prof.path)
        # Рабочий стол и Загрузки — с ограниченной глубиной: там часто лежат большие проекты и архивы.
        targets += [
            Target(str(p / r"AppData\Local\Temp")),
            Target(str(p / "Downloads"), 2),
            Target(str(p / "Desktop"), 1),
            Target(str(p / r"AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup")),
            Target(str(p / r"AppData\Roaming"), 2),
            Target(str(p / r"AppData\Local"), 2),
        ]
        targets += [Target(str(d), 1) for d in p.glob("OneDrive*/Desktop")]   # перенаправленный рабочий стол
    return list(dict.fromkeys(targets))


def skip_reason(e: OSError) -> str:
    w = getattr(e, "winerror", None)
    if w == ERROR_ACCESS_DENIED:
        return tr("нет доступа: запуск без прав администратора (тогда не работает SeBackupPrivilege) "
                  "или объект защищён иначе — шифрование EFS, самозащита антивируса",
                  "access denied: running without administrator rights (SeBackupPrivilege does not work then) "
                  "or the object is protected another way: EFS encryption, antivirus self-protection")
    if w in (ERROR_SHARING_VIOLATION, ERROR_LOCK_VIOLATION):
        return tr("файл занят другим процессом", "file is in use by another process")
    if w == ERROR_CANT_ACCESS_FILE:
        return tr("файл недоступен системе (особая точка повторной обработки)",
                  "file is not accessible to the system (special reparse point)")
    return tr(f"ошибка чтения: {e.strerror or e} (код {w})", f"read error: {e.strerror or e} (code {w})")


def _read_dir(d: str) -> list[tuple[str, bool, os.stat_result | None]]:
    """[(путь, это_папка, stat)]; папки-ссылки (junction/symlink) не возвращаются. Бросает OSError.

    Папки с запрещающими правами (System Volume Information, чужие профили) читаются, когда у процесса
    включена SeBackupPrivilege: FindFirstFile (под os.scandir) открывает папку с намерением резервного копирования.
    """
    out = []
    with os.scandir(d) as it:
        for e in it:
            if e.is_dir(follow_symlinks=False):
                if not (e.is_junction() or e.is_symlink()):
                    out.append((e.path, True, None))
            else:   # stat из записи каталога, без системного вызова
                out.append((e.path, False, e.stat(follow_symlinks=False)))
    return out


def walk(targets: list[Target], exclude: list[str] = ()) -> Iterator[tuple[str, os.stat_result | None] | Skipped]:
    """Отдаёт (путь, stat) для файлов, (путь, None) для папок (у них проверяются потоки ADS)
    и Skipped для недоступных папок.

    Не идёт по junction/symlink (петли вида 'Application Data'). Папку, которая сама является целью
    без ограничения глубины, пропускает при обходе других целей — чтобы не сканировать дважды.
    """
    norm = lambda p: os.path.normcase(to_long(p))
    covered = {norm(t.path) for t in targets if t.max_depth is None}
    excluded = {norm(p) for p in exclude}
    for t in targets:
        root = to_long(t.path)
        if norm(root) in excluded:
            continue
        if not os.path.isdir(root):
            if os.path.isfile(root):                # цель — один файл (avscan scan ФАЙЛ, выбор файлов в окне)
                try:
                    yield root, os.stat(root, follow_symlinks=False)
                except FileNotFoundError:
                    pass
            continue
        stack = [(root, 0)]
        while stack:
            d, depth = stack.pop()
            try:
                entries = _read_dir(d)
            except FileNotFoundError:
                continue
            except OSError as e:
                yield Skipped(to_display(d), skip_reason(e))
                continue
            yield d, None
            for path, is_dir, st in entries:
                if is_dir:
                    key = os.path.normcase(path)
                    if key in excluded or key in covered:
                        continue
                    if t.max_depth is None or depth < t.max_depth:
                        stack.append((path, depth + 1))
                else:
                    yield path, st


@dataclass
class Outcome:
    kind: str = "scanned"     # scanned | cached | locked | filtered | duplicate | cloud | link | gone | skipped | allowed
    finding: Finding | None = None
    skipped: Skipped | None = None
    cache: CacheEntry | None = None
    size: int = 0
    stream: bool = False                                  # результат по потоку ADS, а не по файлу
    streams: list = field(default_factory=list)           # ADS, найденные у открытого файла
    sha256: bytes = b""                                   # заполнены, если файл прочитан (для автозапуска и отчёта)
    md5: bytes = b""
    analysis: dict | None = None


def file_key(st: os.stat_result) -> bytes | None:
    if not st.st_ino:
        return None
    return st.st_dev.to_bytes(8, "little") + st.st_ino.to_bytes(16, "little")


class LockedReader:
    """Чтение занятых файлов (только от администратора): теневая копия тома, а если VSS недоступна —
    сырое чтение NTFS. snapshots — vss.Snapshots, raw — rawdisk.RawReader (любой из них может быть None)."""

    def __init__(self, snapshots=None, raw=None):
        self.snapshots, self.raw = snapshots, raw

    def open(self, path: str, limit: int) -> tuple[str, object, str]:
        """('vss', открытый файл, путь в копии) или ('mft', bytes, path). Бросает OSError с причинами отказа."""
        errors = []
        if self.snapshots:
            try:
                snap = self.snapshots.translate(path)
                return "vss", open_shared(snap), snap
            except (vss.VssError, OSError) as e:
                errors.append(tr(f"теневая копия: {e}", f"shadow copy: {e}"))
        if self.raw:
            try:
                return "mft", self.raw.read(path, limit), path
            except OSError as e:
                errors.append(tr(f"чтение через MFT: {e}", f"reading via MFT: {e}"))
        raise OSError("; ".join(errors) or tr("способ чтения занятых файлов не задан",
                                              "no way to read files in use is set"))


class FileScanner:
    """Проверка одного файла или папки. Потокобезопасна; никогда не бросает исключений наружу."""

    def __init__(self, db: Database, yara_engine: YaraEngine, *, quick_filter: bool,
                 max_size: int, use_cache: bool, locked: LockedReader | None = None, dedup_links: bool = True,
                 pe_pool: pepool.Pool | None = None):
        self.db, self.yara = db, yara_engine
        self.pe_pool = pe_pool           # разбор PE в процессах-разборщиках (files.scan); None — в этом процессе
        self.dedup_links = dedup_links   # False — жёсткие ссылки не пропускаются (автозапуск проверяет файлы поштучно)
        self.quick_filter, self.max_size, self.use_cache = quick_filter, max_size, use_cache
        self.locked = locked
        # язык — в версии кэша: в анализе (pe.rules) лежат тексты признаков, после смены языка файл анализируется заново
        self.ver = f"{yara_engine.version}-{ANALYZER_VERSION}-{lang()}"
        self.allowed = {row[0] for row in db.allow_list()}
        self._links_seen: set[bytes] = set()
        self._lock = threading.Lock()

    def __call__(self, path: str, st) -> list[Outcome]:
        """st = None — папка: проверяются только её потоки ADS."""
        if st is None:
            try:
                streams = winapi.path_streams(path)
            except OSError as e:
                return [Outcome("skipped", skipped=Skipped(to_display(path), tr("потоки ADS папки не прочитаны: ",
                                                                                "folder ADS streams not read: ")
                                                           + skip_reason(e)))]
            return [self._guard(f"{path}:{n}", self._scan_stream, path, n, s) for n, s in streams]
        out = self._guard(path, self._scan, path, st)
        return [out] + [self._guard(f"{path}:{n}", self._scan_stream, path, n, s) for n, s in out.streams]

    def _guard(self, path: str, fn, *args) -> Outcome:
        try:
            return fn(*args)
        except Exception as e:  # ошибка в одном файле не должна ронять весь скан
            log.exception("Внутренняя ошибка при проверке %s", path)
            return Outcome("skipped", skipped=Skipped(to_display(path), tr(f"внутренняя ошибка сканера: {e!r}",
                                                                           f"internal scanner error: {e!r}")))

    def _scan(self, path: str, st) -> Outcome:
        shown = to_display(path)
        if st.st_file_attributes & CLOUD_ATTRS:
            return Outcome("cloud")          # открытие скачало бы файл из облака
        if st.st_file_attributes & FILE_ATTRIBUTE_REPARSE_POINT and st.st_reparse_tag in LINK_TAGS:
            return Outcome("link")
        name = os.path.basename(path).lower()
        if name in SYSTEM_FILES and os.path.dirname(shown).rstrip("\\").endswith(":"):
            return Outcome("skipped", skipped=Skipped(shown, tr(
                "файл подкачки/гибернации: содержимое — память, не сканируется",
                "page/hibernation file: its contents are memory, not scanned")))
        sniff = False
        if self.quick_filter:
            ext = os.path.splitext(name)[1]
            if ext not in QUICK_EXT:
                if ext not in SNIFF_EXT:
                    return Outcome("filtered")
                sniff = True
        if st.st_size > self.max_size:
            return self._too_big(shown, st.st_size)
        if self.use_cache and not sniff:
            cached = self._cached_by_attributes(path, shown)
            if cached:
                return cached

        try:
            with open_shared(path) as f:
                fst = os.fstat(f.fileno())
                fkey = file_key(fst)
                if self._duplicate(fst, fkey):
                    return Outcome("duplicate")
                streams = self._streams(f, shown)
                out = self._content(f, path, shown, fst.st_size, fst.st_mtime_ns, fkey, sniff)
                out.streams = streams
                return out
        except FileNotFoundError:
            return Outcome("gone")
        except OSError as e:
            return self._open_failed(e, path, shown, sniff)
        except ValueError:   # файл обнулили между fstat и mmap
            return Outcome("skipped", skipped=Skipped(shown, tr("файл изменился во время проверки",
                                                                "file changed during the scan")))

    def _scan_stream(self, host: str, name: str, size: int) -> Outcome:
        """Поток ADS проверяется как отдельный файл: хеши, YARA, PE (если внутри исполняемый код)."""
        path = f"{host}:{name}"
        shown = to_display(path)
        suffix = b":" + name.encode("utf-16-le")         # ключ кэша: тот же FileID, что у файла, + имя потока
        if size > self.max_size:
            out = self._too_big(shown, size)
        else:
            try:
                with open_shared(path) as f:
                    fst = os.fstat(f.fileno())
                    fkey = file_key(fst)
                    out = self._content(f, path, shown, fst.st_size, fst.st_mtime_ns, fkey and fkey + suffix, False)
            except FileNotFoundError:
                out = Outcome("gone")
            except OSError as e:
                out = self._open_failed(e, path, shown, False, suffix)
            except ValueError:
                out = Outcome("skipped", skipped=Skipped(shown, tr("поток изменился во время проверки",
                                                                   "stream changed during the scan")))
        out.stream = True
        return out

    def _too_big(self, shown: str, size: int) -> Outcome:
        return Outcome("skipped", skipped=Skipped(
            shown, tr(f"размер {size // 2**20} МБ больше лимита {self.max_size // 2**20} МБ",
                      f"size {size // 2**20} MB is over the {self.max_size // 2**20} MB limit")))

    def _open_failed(self, e: OSError, path: str, shown: str, sniff: bool, suffix: bytes = b"") -> Outcome:
        w = getattr(e, "winerror", None)
        if w in (ERROR_VIRUS_INFECTED, ERROR_VIRUS_DELETED):
            return Outcome("skipped", finding=Finding(
                module="files", title=tr("Файл заблокирован другим антивирусом",
                                         "File blocked by another antivirus"), path=shown,
                severity=Severity.MEDIUM, confidence=80,
                reasons=[tr("Windows отказала в открытии с кодом ERROR_VIRUS_INFECTED: "
                            "установленный антивирус (обычно Defender) считает файл заражённым",
                            "Windows refused to open it with code ERROR_VIRUS_INFECTED: "
                            "the installed antivirus (usually Defender) considers the file infected")],
                evidence={"winerror": w}))
        if w in (ERROR_SHARING_VIOLATION, ERROR_LOCK_VIOLATION):
            if self.locked:
                return self._scan_locked(path, shown, sniff, suffix)
            return Outcome("skipped", skipped=Skipped(shown, skip_reason(e) + tr(
                " (теневая копия создаётся при полной проверке и проверке папки от администратора)",
                " (a shadow copy is made in a full scan and a folder scan run as administrator)")))
        return Outcome("skipped", skipped=Skipped(shown, skip_reason(e)))

    def _scan_locked(self, path: str, shown: str, sniff: bool, suffix: bytes) -> Outcome:
        """Занятый файл: ключ кэша и размер — с живого тома (атрибуты читаются и у занятого файла),
        содержимое — из теневой копии или напрямую из MFT."""
        try:
            st = os.stat(path)
        except OSError as e:
            return Outcome("skipped", skipped=Skipped(shown, skip_reason(e)))
        fkey = file_key(st)
        fkey = fkey and fkey + suffix
        if st.st_size > self.max_size:
            return self._too_big(shown, st.st_size)
        cached = self._cached(fkey, st.st_size, st.st_mtime_ns, shown)
        if cached:
            return cached
        try:
            via, src, where = self.locked.open(path, self.max_size)
        except OSError as e:
            return Outcome("skipped", skipped=Skipped(shown, tr(f"файл занят другим процессом; {e}",
                                                                f"file is in use by another process; {e}")))
        if via == "vss":
            with src as f:
                out = self._content(f, where, shown, st.st_size, st.st_mtime_ns, fkey, sniff)
        else:
            if sniff and src[:2] != b"MZ":
                return Outcome("filtered")
            # без кэша: подпись не проверялась, при следующем скане файл может быть уже свободен
            out = self._finish(shown, self._analyze(src, path, None), None, len(src), 0)
        if out.kind == "scanned":
            out.kind = "locked"
        if out.finding:
            out.finding.evidence["read_via"] = (tr("теневая копия (VSS)", "shadow copy (VSS)") if via == "vss" else
                                                tr("MFT (сырое чтение тома)", "MFT (raw volume read)"))
        return out

    def _duplicate(self, fst, fkey: bytes | None) -> bool:
        """Жёсткие ссылки (WinSxS ↔ System32) проверяются один раз."""
        if not (fkey and fst.st_nlink > 1 and self.dedup_links):
            return False
        with self._lock:
            if fkey in self._links_seen:
                return True
            self._links_seen.add(fkey)
            return False

    def _streams(self, f, shown: str) -> list:
        try:   # потоки ADS по уже открытому дескриптору — без лишнего открытия файла
            return winapi.handle_streams(msvcrt.get_osfhandle(f.fileno()))
        except OSError as e:
            log.debug("Потоки %s не прочитаны: %s", shown, e)
            return []

    def _cached_by_attributes(self, path: str, shown: str) -> Outcome | None:
        """Файл из кэша — по дескриптору «только атрибуты». Открытие на чтение будит сканер другого антивируса
        (Defender: ≈10 мс на файл, и на полном скане его кэш вердиктов вытесняется), а содержимое тут не нужно:
        ключ, размер, время и потоки ADS читаются и так. Промах кэша — обычный путь с чтением."""
        try:
            f = open_shared(path, 0, winapi.FILE_READ_ATTRIBUTES)
        except OSError:
            return None
        with f:
            fst = os.fstat(f.fileno())
            fkey = file_key(fst)
            out = self._cached(fkey, fst.st_size, fst.st_mtime_ns, shown)
            if out is None:
                return None
            if self._duplicate(fst, fkey):
                return Outcome("duplicate")
            out.streams = self._streams(f, shown)
            return out

    def _cached(self, fkey: bytes | None, size: int, mtime: int, shown: str) -> Outcome | None:
        if not (self.use_cache and fkey):
            return None
        c = self.db.cache_get(fkey)
        if not (c and c.size == size and c.mtime == mtime and c.ver == self.ver):
            return None
        out = self.verdict(shown, c.sha256, c.md5, json.loads(c.analysis))
        if out.kind == "scanned":
            out.kind = "cached"
        return out

    def _content(self, f, path: str, shown: str, size: int, mtime: int, fkey: bytes | None, sniff: bool) -> Outcome:
        """Открытый файл → (MZ-фильтр) → кэш → анализ → вердикт. path — откуда читаем (для проверки подписи)."""
        if sniff and f.read(2) != b"MZ":
            return Outcome("filtered")
        cached = self._cached(fkey, size, mtime, shown)
        if cached:
            return cached
        if os.fstat(f.fileno()).st_size == 0:
            res = self._analyze(b"", path, None)
        else:
            with mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as mm:
                res = self._analyze(mm, path, msvcrt.get_osfhandle(f.fileno()))
        return self._finish(shown, res, fkey, size, mtime)

    def _finish(self, shown: str, res: tuple, fkey: bytes | None, size: int, mtime: int) -> Outcome:
        sha256, md5, analysis, partial = res
        out = self.verdict(shown, sha256, md5, analysis)
        out.size = size
        if partial:
            out.skipped = Skipped(shown, partial)
        elif fkey:   # частичный результат в кэш не кладём
            out.cache = CacheEntry(fkey, size, mtime, sha256, md5, self.ver, json.dumps(analysis))
        return out

    def _analyze(self, buf, path: str, handle: int | None) -> tuple[bytes, bytes, dict, str]:
        """Хеши + YARA; для PE ещё подпись и эвристика. buf — mmap или bytes.

        Возвращает (sha256, md5, analysis, причина_неполноты). handle=None — подпись не проверить (чтение из MFT).
        """
        if not len(buf):
            return hashlib.sha256().digest(), hashlib.md5(usedforsecurity=False).digest(), {"yara": [], "pe": None}, ""
        partial = ""
        sha256 = hashlib.sha256(buf).digest()
        md5 = hashlib.md5(buf, usedforsecurity=False).digest()
        try:
            hits = self.yara.match(buf)
        except yara.TimeoutError:
            hits, partial = [], tr("YARA не уложилась в таймаут — проверены хеш, подпись и эвристика",
                                   "YARA timed out: hash, signature and heuristics were checked")
        except yara.Error as e:
            hits, partial = [], tr(f"ошибка YARA: {e} — проверены хеш, подпись и эвристика",
                                   f"YARA error: {e}; hash, signature and heuristics were checked")
        pe = None
        if buf[:2] == b"MZ":
            # разборщику — дескриптор того же файла (у данных из MFT его нет — тогда здесь)
            if self.pe_pool and handle is not None:
                pe = self.pe_pool.analyze(handle, len(buf))
            if pe is None:
                pe = pe_heuristics.analyze(buf, len(buf))
            pe["trust"] = trust.verify(path, handle) if handle is not None else dict(trust.UNCHECKED)
        return sha256, md5, {"yara": hits, "pe": pe}, partial

    def verdict(self, shown: str, sha256: bytes, md5: bytes, analysis: dict, extra=(), forced=(),
                driver_hit: dict | None = None) -> Outcome:
        """Вердикт по уже посчитанному анализу (extra/forced/driver_hit — см. verdict.file_verdict).
        driver_hit не передан — ищется в LOLDrivers по хешу файла (Authentihash считает только модуль драйверов)."""
        if sha256 in self.allowed:
            return Outcome("allowed", sha256=sha256, md5=md5, analysis=analysis)
        t = (analysis.get("pe") or {}).get("trust")
        cert = self.db.lookup_cert(t["leaf_sha1"], t["leaf_sha256"]) if t and t["leaf_sha1"] else None
        finding = file_verdict(shown, sha256, md5, self.db.lookup_hash(sha256, md5), analysis, cert, extra, forced,
                               driver_hit or self.db.lookup_driver(sha256, md5))
        return Outcome(finding=finding, sha256=sha256, md5=md5, analysis=analysis)


def missing(path: str) -> bool:
    """Файла точно нет (нет доступа к папке — не «нет файла»)."""
    try:
        os.stat(to_long(path))
        return False
    except (FileNotFoundError, NotADirectoryError):
        return True
    except OSError:
        return False


def context_verdict(scanner: FileScanner, subject: str, out: Outcome | None, extra, forced, driver_hit=None):
    """Находка по файлу с признаками контекста (автозапуск, процесс, драйвер) → (находка | None, разрешён ли).
    Карантин предлагается, только если опасен сам файл — без признаков контекста."""
    if out is not None and out.analysis is not None:
        v = scanner.verdict(subject, out.sha256, out.md5, out.analysis, extra, forced, driver_hit)
        finding, allowed = v.finding, v.kind == "allowed"
        if finding and finding.action == "quarantine":
            alone = scanner.verdict(subject, out.sha256, out.md5, out.analysis, driver_hit=driver_hit).finding
            if not (alone and alone.severity >= Severity.HIGH):
                finding.action = "review"
        return finding, allowed
    if forced:
        finding = file_verdict(subject, b"", b"", None, {"yara": [], "pe": None}, forced=forced)
        if finding:
            finding.action = "review"
        return finding, False
    return None, False


def inspect_file(scanner: FileScanner, path: str) -> tuple[Outcome | None, dict | None]:
    """Проверка одного файла по пути (автозапуск, процессы): (Outcome, подпись | None) — подпись скрипта или
    файла, который не сканировался (больше лимита и т. п.): по ней доверие процессу; (None, None) — нет файла."""
    long = to_long(path)
    try:
        st = os.lstat(long)
    except FileNotFoundError:
        return None, None
    except OSError as e:
        return Outcome("skipped", skipped=Skipped(path, skip_reason(e))), None
    if stat.S_ISDIR(st.st_mode):
        return None, None
    out = scanner(long, st)[0]          # потоки ADS здесь не нужны — их проверяет сканер файлов
    script_trust = None
    if out.analysis is None or not out.analysis.get("pe") and os.path.splitext(path)[1].lower() in cmdline.SCRIPT_EXT:
        try:   # скрипты тоже подписывают (и Microsoft — каталогами): нужно, чтобы не помечать системные
            with open_shared(long) as f:
                script_trust = trust.verify(long, msvcrt.get_osfhandle(f.fileno()))
        except OSError:
            pass
    return out, script_trust


def hash_file(path: str) -> tuple[bytes, bytes]:
    """(sha256, md5) файла — для списка разрешённых и других модулей."""
    with open_shared(to_long(path)) as f:
        if os.fstat(f.fileno()).st_size == 0:
            return hashlib.sha256().digest(), hashlib.md5(usedforsecurity=False).digest()
        with mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as mm:
            return hashlib.sha256(mm).digest(), hashlib.md5(mm, usedforsecurity=False).digest()


ProgressFn = Callable[[Counter, str], None]


def scan(targets: list[Target], *, db: Database, yara_engine: YaraEngine, profile: str,
         quick_filter: bool, max_size: int, workers: int, use_cache: bool = True,
         exclude: list[str] = (), progress: ProgressFn | None = None,
         locked: LockedReader | None = None, pe_workers: int | None = None) -> ScanResult:
    """Сканирует цели пулом потоков. Ctrl+C — корректная остановка с частичным результатом.

    Потоки реально работают параллельно: чтение файла, hashlib и YARA отпускают GIL; разбор PE (держит GIL) —
    в процессах-разборщиках (pepool), их pe_workers (None — по числу потоков, 0 — разбор в этом процессе).
    """
    result = ScanResult(profile=profile, started=datetime.now())
    stats: Counter = Counter()
    n_pe = pepool.workers_for(workers) if pe_workers is None else pe_workers
    pe_pool = pepool.Pool(n_pe) if n_pe else None
    scanner = FileScanner(db, yara_engine, quick_filter=quick_filter, max_size=max_size,
                          use_cache=use_cache, locked=locked, pe_pool=pe_pool)
    cache_batch: list[CacheEntry] = []
    pending: set = set()
    last_tick = 0.0
    current = ""

    def collect(done):
        for fut in done:
            for out in fut.result():
                stats["streams" if out.stream else out.kind] += 1
                stats["bytes"] += out.size
                if out.finding:
                    result.findings.append(out.finding)
                    stats["weak"] += out.finding.severity < Severity.MEDIUM   # см. jobs.shown_progress
                if out.skipped:
                    result.skipped.append(out.skipped)
                if out.cache:
                    cache_batch.append(out.cache)
        if len(cache_batch) >= CACHE_FLUSH:
            db.cache_put_many(cache_batch)
            cache_batch.clear()

    def tick(force=False):
        nonlocal last_tick
        now = time.monotonic()
        if progress and (force or now - last_tick > 0.25):
            last_tick = now
            stats["findings"] = len(result.findings)
            progress(stats, current)

    limit = workers * 4
    pool = ThreadPoolExecutor(max_workers=workers, thread_name_prefix="scan")
    try:
        for item in walk(targets, exclude):
            if isinstance(item, Skipped):
                result.skipped.append(item)
                continue
            path, st = item
            current = to_display(path)
            stats["dirs" if st is None else "files"] += 1
            pending.add(pool.submit(scanner, path, st))
            # wait с таймаутом: бесконечное ожидание в Windows не прерывается Ctrl+C
            while len(pending) >= limit:
                done, pending = wait(pending, timeout=0.5, return_when=FIRST_COMPLETED)
                collect(done)
            tick()
        while pending:
            done, pending = wait(pending, timeout=0.5)
            collect(done)
            tick()
    except KeyboardInterrupt:
        result.interrupted = True
        pool.shutdown(wait=True, cancel_futures=True)
        collect([f for f in pending if f.done() and not f.cancelled()])
    finally:
        pool.shutdown(wait=True)
        if pe_pool:
            pe_pool.close()
        db.cache_put_many(cache_batch)

    result.finished = datetime.now()
    stats["findings"] = len(result.findings)
    stats["skipped"] = len(result.skipped)
    result.stats = dict(stats)
    tick(force=True)
    return result
