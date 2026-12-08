"""SQLite: база вредоносных хешей, список уязвимых драйверов, кэш проверенных файлов, служебные метки."""
import logging
import os
import sqlite3
import threading
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

log = logging.getLogger(__name__)

# EICAR — стандартный безвредный тестовый файл (68 байт без перевода строки).
EICAR_SHA256 = bytes.fromhex("275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f")
EICAR_MD5 = bytes.fromhex("44d88612fea8a8f36de82e1278abb02f")
EICAR_NAME = "EICAR-Test-File (тестовый, не вредоносный)"   # i18n: keep — имя в таблице badhash (данные)

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS badhash(
    hash BLOB PRIMARY KEY,            -- sha256 (32 байта) или md5 (16 байт)
    name TEXT NOT NULL DEFAULT '',
    source TEXT NOT NULL
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS cache(
    fkey BLOB PRIMARY KEY,            -- серийник тома (8) + FileID (16)
    size INTEGER NOT NULL,
    mtime INTEGER NOT NULL,           -- LastWriteTime, нс
    sha256 BLOB NOT NULL,
    md5 BLOB NOT NULL,
    ver TEXT NOT NULL,                -- версия правил YARA + версия анализатора
    analysis TEXT NOT NULL            -- JSON: {"yara": [...], "pe": {...} | null}
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS badcert(  -- abuse.ch Code Signing Certificate Blocklist
    thumb BLOB PRIMARY KEY,           -- SHA-1 или SHA-256 отпечаток сертификата подписанта
    name TEXT NOT NULL,
    reason TEXT NOT NULL
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS baddriver(  -- LOLDrivers: уязвимые и вредоносные драйверы (атаки BYOVD)
    hash BLOB PRIMARY KEY,            -- SHA-256 или MD5 файла, SHA-256 Authentihash (хеш кода без подписи)
    name TEXT NOT NULL,
    category TEXT NOT NULL,           -- malicious | vulnerable
    ref TEXT NOT NULL,                -- Id записи LOLDrivers
    verified INTEGER NOT NULL         -- запись подтверждена мейнтейнерами
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS badnet(  -- сетевые IOC: ThreatFox (abuse.ch), Spamhaus DROP
    value TEXT PRIMARY KEY,           -- «1.2.3.4:443» | «1.2.3.4» | «evil.example» | «1.2.3.0/24»
    kind TEXT NOT NULL,               -- ipport | ip | domain | net
    threat TEXT NOT NULL,             -- семейство ВПО и тип угрозы / номер записи SBL
    source TEXT NOT NULL              -- threatfox | spamhaus-drop
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS quarantine(  -- карантин: файлы (зашифрованная копия) и отключённые записи автозапуска
    id INTEGER PRIMARY KEY,
    kind TEXT NOT NULL,               -- file | regvalue | service | task
    original TEXT NOT NULL,           -- путь файла | ключ реестра | имя службы | путь задачи
    name TEXT NOT NULL,               -- имя значения реестра ('' для остальных)
    sha256 BLOB,
    size INTEGER,
    detail TEXT NOT NULL,             -- JSON: атрибуты и время файла | тип и данные значения | прежний запуск службы
    reason TEXT NOT NULL,             -- почему: заголовок находки и причины
    added TEXT NOT NULL,
    state TEXT NOT NULL               -- copying | quarantined | pending_delete | pending_reboot (до 2026-12) | copied | restored | deleted
);
CREATE TABLE IF NOT EXISTS allowhash(  -- разрешённые пользователем файлы (ложные срабатывания)
    sha256 BLOB PRIMARY KEY,
    note TEXT NOT NULL,
    added TEXT NOT NULL
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS events(  -- события монитора реального времени
    id INTEGER PRIMARY KEY,
    at TEXT NOT NULL,
    kind TEXT NOT NULL,               -- file | ransomware | process | autorun | status
    severity INTEGER NOT NULL,
    title TEXT NOT NULL,
    path TEXT NOT NULL,
    pid INTEGER NOT NULL,
    detail TEXT NOT NULL,             -- JSON: причины, возможные действия, находка (для карантина)
    state TEXT NOT NULL               -- что с ним сделано
);
"""  # i18n: keep — SQL-схема (комментарии в ней — для разработчика)


SCHEMA_VERSION = 2   # при изменении таблицы cache она пересоздаётся (это только кэш)
INT64 = range(-2**63, 2**63)   # что SQLite хранит как INTEGER
WAL_LIMIT = 64 << 20


@dataclass
class CacheEntry:
    fkey: bytes
    size: int
    mtime: int
    sha256: bytes
    md5: bytes
    ver: str
    analysis: str


class Database:
    """Одно соединение на поток: воркеры только читают, пишет основной поток пачками."""
    TIMEOUT = 30

    def __init__(self, path: Path):
        self.path = str(path)
        self._local = threading.local()
        c = self._conn()
        c.execute("PRAGMA journal_mode=WAL")
        with c:
            if c.execute("PRAGMA user_version").fetchone()[0] < SCHEMA_VERSION:
                c.execute("DROP TABLE IF EXISTS cache")
            c.executescript(SCHEMA)
            c.execute(f"PRAGMA user_version={SCHEMA_VERSION}")
            c.executemany("INSERT OR IGNORE INTO badhash(hash, name, source) VALUES(?, ?, 'builtin')",
                          [(EICAR_SHA256, EICAR_NAME), (EICAR_MD5, EICAR_NAME)])

    def _conn(self) -> sqlite3.Connection:
        c = getattr(self._local, "conn", None)
        if c is None:
            c = sqlite3.connect(self.path, timeout=self.TIMEOUT)
            c.execute("PRAGMA synchronous=NORMAL")
            self._local.conn = c
        return c

    def close(self) -> None:
        c = getattr(self._local, "conn", None)
        if c is not None:
            c.close()
            self._local.conn = None

    # --- служебное
    def get_meta(self, key: str, default: str = "") -> str:
        row = self._conn().execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
        return row[0] if row else default

    def set_meta(self, key: str, value: str) -> None:
        with self._conn() as c:
            c.execute("INSERT OR REPLACE INTO meta(key, value) VALUES(?, ?)", (key, value))

    # --- база хешей
    def lookup_hash(self, sha256: bytes, md5: bytes) -> tuple[str, str] | None:
        """(name, source) или None. Совпадение по SHA-256 приоритетнее MD5."""
        rows = self._conn().execute(
            "SELECT hash, name, source FROM badhash WHERE hash IN (?, ?)", (sha256, md5)).fetchall()
        rows.sort(key=lambda r: len(r[0]), reverse=True)
        return (rows[0][1], rows[0][2]) if rows else None

    def add_hashes(self, rows: Iterable[tuple[bytes, str, str]], batch: int = 50_000) -> int:
        """Добавить (hash, name, source). Пустое имя дополняется, если позже пришло непустое. Возвращает число новых."""
        c = self._conn()
        before = self.hash_count()
        sql = ("INSERT INTO badhash(hash, name, source) VALUES(?, ?, ?) "
               "ON CONFLICT(hash) DO UPDATE SET name=excluded.name "
               "WHERE badhash.name='' AND excluded.name<>''")
        chunk = []
        for row in rows:
            chunk.append(row)
            if len(chunk) >= batch:
                with c:
                    c.executemany(sql, chunk)
                chunk.clear()
        if chunk:
            with c:
                c.executemany(sql, chunk)
        return self.hash_count() - before

    def replace_hashes(self, source: str, rows: Iterable[tuple[bytes, str, str]]) -> int:
        """Заменить все хеши источника одной транзакцией: база не бывает пустой на время загрузки, другие источники
        (встроенный EICAR, свои) не трогаются. → строк источника."""
        sql = ("INSERT INTO badhash(hash, name, source) VALUES(?, ?, ?) "
               "ON CONFLICT(hash) DO UPDATE SET name=excluded.name "
               "WHERE badhash.name='' AND excluded.name<>''")
        with self._conn() as c:
            c.execute("DELETE FROM badhash WHERE source = ?", (source,))
            c.executemany(sql, rows)
            return c.execute("SELECT COUNT(*) FROM badhash WHERE source = ?", (source,)).fetchone()[0]

    def hash_count(self) -> int:
        return self._conn().execute("SELECT COUNT(*) FROM badhash").fetchone()[0]

    # --- блок-лист сертификатов
    def replace_certs(self, rows: list[tuple[bytes, str, str]]) -> int:
        with self._conn() as c:
            c.execute("DELETE FROM badcert")
            c.executemany("INSERT OR REPLACE INTO badcert VALUES(?, ?, ?)", rows)
        return len(rows)

    def lookup_cert(self, *thumbs: str) -> str | None:
        """Отпечатки в hex. Возвращает «имя — причина» или None."""
        keys = [bytes.fromhex(t) for t in thumbs if t]
        if not keys:
            return None
        row = self._conn().execute(
            f"SELECT name, reason FROM badcert WHERE thumb IN ({','.join('?' * len(keys))})", keys).fetchone()
        return f"{row[0]} — {row[1]}" if row else None

    def cert_count(self) -> int:
        return self._conn().execute("SELECT COUNT(*) FROM badcert").fetchone()[0]

    # --- LOLDrivers
    def replace_drivers(self, rows: list[tuple[bytes, str, str, str, int]]) -> int:
        """(hash, name, category, ref, verified); при повторе хеша остаётся первая строка — вредоносные идут первыми."""
        with self._conn() as c:
            c.execute("DELETE FROM baddriver")
            c.executemany("INSERT OR IGNORE INTO baddriver VALUES(?, ?, ?, ?, ?)", rows)
        return self.driver_count()

    def lookup_driver(self, sha256: bytes, md5: bytes, auth: bytes = b"") -> dict | None:
        """Совпадение с LOLDrivers по хешу файла или Authentihash → {name, category, ref, verified, auth}."""
        keys = [k for k in (sha256, md5, auth) if k]
        if not keys:
            return None
        rows = self._conn().execute(
            f"SELECT hash, name, category, ref, verified FROM baddriver WHERE hash IN ({','.join('?' * len(keys))})",
            keys).fetchall()
        if not rows:
            return None
        h, name, category, ref, verified = min(rows, key=lambda r: (r[2] != "malicious", r[0] not in (sha256, md5)))
        return {"name": name, "category": category, "ref": ref, "verified": bool(verified),
                "auth": h not in (sha256, md5)}

    def driver_count(self) -> int:
        return self._conn().execute("SELECT COUNT(*) FROM baddriver").fetchone()[0]

    # --- сетевые блок-листы
    def replace_net(self, source: str, rows: Iterable[tuple[str, str, str]]) -> int:
        """(value, kind, threat) одного источника; при повторе значения остаётся первая строка."""
        with self._conn() as c:
            c.execute("DELETE FROM badnet WHERE source = ?", (source,))
            c.executemany("INSERT OR IGNORE INTO badnet VALUES(?, ?, ?, ?)", ((v, k, t, source) for v, k, t in rows))
            return c.execute("SELECT COUNT(*) FROM badnet WHERE source = ?", (source,)).fetchone()[0]

    def lookup_net(self, values: list[str]) -> dict[str, tuple[str, str, str]]:
        """{значение: (kind, threat, source)} для найденных в блок-листах."""
        if not values:
            return {}
        rows = self._conn().execute(f"SELECT value, kind, threat, source FROM badnet WHERE value IN "
                                    f"({','.join('?' * len(values))})", values).fetchall()
        return {v: (k, t, s) for v, k, t, s in rows}

    def net_blocks(self) -> list[tuple[str, str, str]]:
        """Сети CIDR: [(сеть, threat, source)]."""
        return self._conn().execute("SELECT value, threat, source FROM badnet WHERE kind = 'net'").fetchall()

    def net_count(self) -> int:
        return self._conn().execute("SELECT COUNT(*) FROM badnet").fetchone()[0]

    # --- карантин
    Q_COLS = ("id", "kind", "original", "name", "sha256", "size", "detail", "reason", "added", "state")

    def q_add(self, kind: str, original: str, name: str, detail: str, reason: str, state: str,
              sha256: bytes | None = None, size: int | None = None) -> int:
        with self._conn() as c:
            return c.execute("INSERT INTO quarantine(kind, original, name, sha256, size, detail, reason, added, state) "
                             "VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)",
                             (kind, original, name, sha256, size, detail, reason,
                              datetime.now().isoformat(timespec="seconds"), state)).lastrowid

    def q_update(self, qid: int, **fields) -> None:
        with self._conn() as c:
            c.execute(f"UPDATE quarantine SET {', '.join(f'{k}=?' for k in fields)} WHERE id=?", (*fields.values(), qid))

    def q_get(self, qid: int) -> dict | None:
        row = self._conn().execute(f"SELECT {', '.join(self.Q_COLS)} FROM quarantine WHERE id=?", (qid,)).fetchone()
        return dict(zip(self.Q_COLS, row)) if row else None

    def q_list(self) -> list[dict]:
        return [dict(zip(self.Q_COLS, r)) for r in
                self._conn().execute(f"SELECT {', '.join(self.Q_COLS)} FROM quarantine ORDER BY id").fetchall()]

    def q_delete(self, qid: int) -> None:
        with self._conn() as c:
            c.execute("DELETE FROM quarantine WHERE id=?", (qid,))

    # --- события монитора
    E_COLS = ("id", "at", "kind", "severity", "title", "path", "pid", "detail", "state")
    EVENTS_KEEP = 5000

    def ev_add(self, kind: str, severity: int, title: str, path: str, pid: int, detail: str, state: str) -> int:
        with self._conn() as c:
            eid = c.execute("INSERT INTO events(at, kind, severity, title, path, pid, detail, state) "
                            "VALUES(?, ?, ?, ?, ?, ?, ?, ?)",
                            (datetime.now().isoformat(timespec="seconds"), kind, severity, title, path, pid, detail,
                             state)).lastrowid
            c.execute("DELETE FROM events WHERE id <= ?", (eid - self.EVENTS_KEEP,))
            return eid

    def ev_update(self, eid: int, state: str) -> None:
        with self._conn() as c:
            c.execute("UPDATE events SET state=? WHERE id=?", (state, eid))

    def ev_list(self, limit: int = 500) -> list[dict]:
        rows = self._conn().execute(f"SELECT {', '.join(self.E_COLS)} FROM events ORDER BY id DESC LIMIT ?",
                                    (limit,)).fetchall()
        return [dict(zip(self.E_COLS, r)) for r in rows]

    # --- разрешённые файлы: по точному содержимому, изменённый файл проверяется заново
    def allow_add(self, sha256: bytes, note: str) -> None:
        with self._conn() as c:
            c.execute("INSERT OR REPLACE INTO allowhash VALUES(?, ?, ?)",
                      (sha256, note, datetime.now().isoformat(timespec="seconds")))

    def allow_remove(self, sha256: bytes) -> bool:
        with self._conn() as c:
            return c.execute("DELETE FROM allowhash WHERE sha256=?", (sha256,)).rowcount > 0

    def allow_list(self) -> list[tuple[bytes, str, str]]:
        return self._conn().execute("SELECT sha256, note, added FROM allowhash ORDER BY added").fetchall()

    # --- кэш файлов
    def cache_get(self, fkey: bytes) -> CacheEntry | None:
        row = self._conn().execute(
            "SELECT fkey, size, mtime, sha256, md5, ver, analysis FROM cache WHERE fkey=?", (fkey,)).fetchone()
        return CacheEntry(*row) if row else None

    def cache_put_many(self, entries: list[CacheEntry]) -> None:
        """INTEGER в SQLite — 64 бита со знаком: время изменения в наносекундах помещается только для 1678–2262 годов.
        Файл с датой вне их (нулевая дата Windows — 1601 год, испорченная или подделанная ВПО дата) не кэшируется —
        проверяется каждый раз — и не роняет всю проверку. Округлять время нельзя: разные даты совпали бы, и
        изменённый файл взялся бы из кэша.
        Кэш — только ускорение: если запись не удалась (база занята дольше TIMEOUT), пачка не кэшируется — эти файлы
        проверятся заново в следующий раз, а проверка и монитор работают дальше."""
        rows = [(e.fkey, e.size, e.mtime, e.sha256, e.md5, e.ver, e.analysis) for e in entries
                if e.size in INT64 and e.mtime in INT64]
        if not rows:
            return
        c = self._conn()
        try:
            with c:
                c.executemany("INSERT OR REPLACE INTO cache VALUES(?, ?, ?, ?, ?, ?, ?)", rows)
            self._trim_wal(c)
        except sqlite3.OperationalError as e:
            log.warning("Кэш не записан (%d файлов): %s", len(rows), e)

    def _trim_wal(self, c: sqlite3.Connection) -> None:
        """Воркеры проверки читают кэш без перерыва, и SQLite сам не начинает журнал WAL заново: он рос до гигабайт,
        каждая запись замедлялась, и за час полной проверки ожидание превысило TIMEOUT — «database is locked».
        TRUNCATE дожидается, пока читатели перейдут на свежий снимок (новых читателей не держит), и обнуляет журнал.
        Пока ждёт, другие записи стоят — поэтому ждёт недолго; не дождался — попробует при следующей записи."""
        try:
            if os.path.getsize(self.path + "-wal") < WAL_LIMIT:
                return
        except OSError:
            return
        c.execute("PRAGMA busy_timeout=2000")
        try:
            c.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchall()
        finally:
            c.execute(f"PRAGMA busy_timeout={int(self.TIMEOUT * 1000)}")
