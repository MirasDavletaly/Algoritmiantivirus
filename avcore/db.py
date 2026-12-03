"""SQLite: база вредоносных хешей, кэш проверенных файлов, служебные метки."""
import sqlite3
import threading
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

# EICAR — стандартный безвредный тестовый файл (68 байт без перевода строки).
EICAR_SHA256 = bytes.fromhex("275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f")
EICAR_MD5 = bytes.fromhex("44d88612fea8a8f36de82e1278abb02f")
EICAR_NAME = "EICAR-Test-File (тестовый, не вредоносный)"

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
    yara_ver TEXT NOT NULL,
    yara_hits TEXT NOT NULL           -- JSON
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS allowhash(  -- разрешённые пользователем файлы (ложные срабатывания)
    sha256 BLOB PRIMARY KEY,
    note TEXT NOT NULL,
    added TEXT NOT NULL
) WITHOUT ROWID;
"""


@dataclass
class CacheEntry:
    fkey: bytes
    size: int
    mtime: int
    sha256: bytes
    md5: bytes
    yara_ver: str
    yara_hits: str


class Database:
    """Одно соединение на поток: воркеры только читают, пишет основной поток пачками."""

    def __init__(self, path: Path):
        self.path = str(path)
        self._local = threading.local()
        c = self._conn()
        c.execute("PRAGMA journal_mode=WAL")
        with c:
            c.executescript(SCHEMA)
            c.executemany("INSERT OR IGNORE INTO badhash(hash, name, source) VALUES(?, ?, 'builtin')",
                          [(EICAR_SHA256, EICAR_NAME), (EICAR_MD5, EICAR_NAME)])

    def _conn(self) -> sqlite3.Connection:
        c = getattr(self._local, "conn", None)
        if c is None:
            c = sqlite3.connect(self.path, timeout=30)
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

    def hash_count(self) -> int:
        return self._conn().execute("SELECT COUNT(*) FROM badhash").fetchone()[0]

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
            "SELECT fkey, size, mtime, sha256, md5, yara_ver, yara_hits FROM cache WHERE fkey=?", (fkey,)).fetchone()
        return CacheEntry(*row) if row else None

    def cache_put_many(self, entries: list[CacheEntry]) -> None:
        if not entries:
            return
        with self._conn() as c:
            c.executemany("INSERT OR REPLACE INTO cache VALUES(?, ?, ?, ?, ?, ?, ?)",
                          [(e.fkey, e.size, e.mtime, e.sha256, e.md5, e.yara_ver, e.yara_hits) for e in entries])
