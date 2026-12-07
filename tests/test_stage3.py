"""Тесты этапа 3: ADS, необычные имена, занятые файлы, привилегии, VSS и сырое чтение NTFS.

Тесты с пометкой admin запускаются только от администратора (иначе пропускаются):
VSS, чтение тома через MFT и обход запрещающих прав требуют SeBackupPrivilege/доступа к тому.
"""
import os
import sqlite3
import subprocess
import sys
import threading
from pathlib import Path

import pytest

from avcore import db as db_module, files, pe_heuristics as peh, winapi
from avcore.config import BUNDLED_RULES
from avcore.db import INT64, CacheEntry, Database
from avcore.signatures import YaraEngine
from avcore.winapi import GENERIC_READ, INVALID_HANDLE_VALUE, OPEN_EXISTING, is_admin, kernel32

UNSIGNED = Path(sys.executable).parent / "pytest.exe"   # безвредный неподписанный PE (лаунчер pip)
admin = pytest.mark.skipif(not is_admin(), reason="нужны права администратора")


@pytest.fixture
def env(tmp_path):
    db = Database(tmp_path / "av.db")
    engine = YaraEngine([BUNDLED_RULES], tmp_path / "rules.compiled")
    target = tmp_path / "target"
    target.mkdir()
    yield db, engine, target
    db.close()


def run(db, engine, target, quick=False, locked=None):
    return files.scan([files.Target(str(target))], db=db, yara_engine=engine, profile="test",
                      quick_filter=quick, max_size=50 * 2**20, workers=2, locked=locked)


def by_name(r):
    return {os.path.basename(f.path): f for f in r.findings}


def lock_exclusive(path):
    """Держать файл открытым на чтение и запись без общего доступа — как система держит кусты реестра.
    (Блокировку только на чтение SeBackupPrivilege обходит, поэтому для теста она не годится.)"""
    h = kernel32.CreateFileW(str(path), GENERIC_READ | 0x40000000, 0, None, OPEN_EXISTING, 0, None)
    assert h != INVALID_HANDLE_VALUE
    return h


def flush_volume(path):
    assert winapi.flush_volume(str(path))


def test_split_stream():
    assert winapi.split_stream(r"C:\d\f.txt:ads") == (r"C:\d\f.txt", "ads")
    assert winapi.split_stream(r"C:\d\f.txt") == (r"C:\d\f.txt", "")
    assert winapi.split_stream("\\\\?\\C:\\:root") == ("\\\\?\\C:\\", "root")
    assert winapi.split_stream("dir\\sub") == ("dir\\sub", "")


def test_stream_helpers(tmp_path):
    f = tmp_path / "a.txt"
    f.write_text("main")
    Path(f"{f}:hidden.exe").write_bytes(b"MZ" + b"\0" * 98)
    Path(f"{tmp_path}:dirstream").write_bytes(b"x" * 7)
    assert winapi.path_streams(str(f)) == [("hidden.exe", 100)]
    assert winapi.path_streams(str(tmp_path)) == [("dirstream", 7)]
    assert winapi.path_streams(os.environ["SystemRoot"]) == []            # у папки нет ни одного потока
    with winapi.open_shared(str(f)) as fh:
        import msvcrt
        assert winapi.handle_streams(msvcrt.get_osfhandle(fh.fileno())) == [("hidden.exe", 100)]


def test_enable_privilege():
    assert winapi.enable_privilege("SeChangeNotifyPrivilege") is True     # есть у любого пользователя
    assert winapi.enable_privilege("SeBackupPrivilege") is is_admin()


def test_executable_hidden_in_ads_is_found(env):
    db, engine, target = env
    host = target / "notes.txt"
    host.write_text("обычный текст")
    pe = UNSIGNED.read_bytes()
    Path(f"{host}:payload.exe").write_bytes(pe)
    Path(f"{host}:Zone.Identifier").write_text("[ZoneTransfer]\nZoneId=3\n")   # метка «скачано из интернета»
    Path(f"{target}:dirpayload").write_bytes(pe)                              # поток у папки

    for quick in (False, True):    # .txt в быстрой проверке открывается (MZ-проверка) — потоки видны и там
        r = run(db, engine, target, quick=quick)
        found = by_name(r)
        assert set(found) == {"notes.txt:payload.exe", "target:dirpayload"}, quick
        reasons = found["notes.txt:payload.exe"].reasons
        assert any("альтернативном потоке NTFS «payload.exe»" in x for x in reasons)
        assert not any(".txt" in x for x in reasons)          # имя носителя не превращается в «маскировку»
        assert found["target:dirpayload"].title.startswith("Подозрительный поток ADS")
        assert r.stats["streams"] == 3

    Path(f"{host}:payload.exe").write_text("теперь безвредно")    # поток изменился — кэш его не прячет
    assert set(by_name(run(db, engine, target))) == {"target:dirpayload"}


def test_unusual_names(env):
    db, engine, target = env
    odd = files.to_long(str(target)) + "\\update.exe."
    with open(odd, "wb") as f:                              # точка в конце — Проводник не откроет
        f.write(UNSIGNED.read_bytes())
    try:
        r = run(db, engine, target)
    finally:
        os.remove(odd)                  # pytest такое имя не удалит — приманка осталась бы во временной папке
    [f] = r.findings
    assert f.path.endswith("update.exe.") and any("заканчивается точкой" in x for x in f.reasons)
    assert [p for p, _ in peh.path_rules(r"C:\x\nul.txt", False)] == [20]
    assert [p for p, _ in peh.path_rules("C:\\x\\a\x01b.dat", False)] == [25]
    assert peh.path_rules(r"C:\x\console.txt", False) == []


def test_file_dated_outside_int64_ns_does_not_break_scan(env):
    """Дата вне 1678–2262 годов (нулевая дата Windows — 1601, испорченная, подделанная) в наносекундах не помещается в
    INTEGER SQLite: запись кэша роняла всю проверку («Python int too large to convert to SQLite INTEGER»). Теперь такой
    файл проверяется, но не кэшируется."""
    db, engine, target = env
    for name, secs in (("future.txt", 10413792000), ("ancient.txt", -11644473600 + 86400)):   # 2300 год, 2 янв. 1601
        p = target / name
        p.write_text("x")
        os.utime(p, (secs, secs))
        assert os.stat(p).st_mtime_ns not in INT64
    assert run(db, engine, target).stats["files"] == 2
    assert run(db, engine, target).stats.get("cached", 0) == 0


def cache_rows(n):
    return [CacheEntry(os.urandom(16), 1, 1, os.urandom(32), os.urandom(16), "v", "{}") for _ in range(n)]


def test_wal_stays_small_while_scan_reads(tmp_path, monkeypatch):
    """Воркеры проверки читают кэш без перерыва — SQLite сам не сбрасывает журнал WAL, он рос до гигабайт, запись
    замедлялась, и за час полной проверки ожидание превысило 30 с: «database is locked». Запись кэша сбрасывает WAL."""
    monkeypatch.setattr(db_module, "WAL_LIMIT", 1 << 20)
    db = Database(tmp_path / "av.db")
    seed = cache_rows(50_000)
    db.cache_put_many(seed)
    stop = threading.Event()

    def reader():
        i = 0
        while not stop.is_set():
            db.cache_get(seed[i % len(seed)].fkey)
            i += 7919

    readers = [threading.Thread(target=reader) for _ in range(8)]
    for t in readers:
        t.start()
    try:
        for _ in range(25):                     # без сброса WAL — ~3 МБ на пачку, к концу 60–80 МБ
            db.cache_put_many(cache_rows(1000))
    finally:
        stop.set()
        for t in readers:
            t.join()
    assert (tmp_path / "av.db-wal").stat().st_size < 16 << 20


def test_cache_write_on_locked_db_does_not_break_scan(tmp_path, monkeypatch):
    """Кэш — только ускорение: если база занята дольше ожидания, пачка не кэшируется, проверка идёт дальше."""
    monkeypatch.setattr(Database, "TIMEOUT", 0.2)
    db = Database(tmp_path / "av.db")
    other = sqlite3.connect(tmp_path / "av.db")
    other.execute("BEGIN IMMEDIATE")
    rows = cache_rows(3)
    db.cache_put_many(rows)
    other.rollback()
    other.close()
    assert db.cache_get(rows[0].fkey) is None
    db.cache_put_many(rows)
    assert db.cache_get(rows[0].fkey) == rows[0]


class FakeRaw:
    """Подставное «сырое чтение»: отдаёт байты, как будто прочитаны из MFT."""
    def __init__(self, data):
        self.data, self.calls = data, []

    def read(self, path, limit):
        self.calls.append(path)
        return self.data


class FakeSnapshots:
    """Подставная теневая копия: «путь в копии» — незанятая копия файла."""
    def __init__(self, copy):
        self.copy = copy

    def translate(self, path):
        return files.to_long(str(self.copy))


def test_locked_file_is_read_via_snapshot_or_mft(env, tmp_path):
    db, engine, target = env
    pe = UNSIGNED.read_bytes()
    p = target / "photo.jpg"          # исполняемый под видом картинки: находка и без проверки подписи
    p.write_bytes(pe)
    copy = tmp_path / "snapshot-copy.dat"
    copy.write_bytes(pe)
    h = lock_exclusive(p)
    try:
        raw = FakeRaw(pe)
        r = run(db, engine, target, locked=files.LockedReader(None, raw))
        [f] = r.findings
        assert r.stats["locked"] == 1 and raw.calls and f.evidence["read_via"].startswith("MFT")
        assert any("прочитан с диска напрямую" in x for x in f.reasons)     # подпись не проверялась — сказано

        r = run(db, engine, target, locked=files.LockedReader(FakeSnapshots(copy), FakeRaw(b"")))
        [f] = r.findings
        assert f.evidence["read_via"].startswith("теневая копия") and r.stats["locked"] == 1
        assert any("Цифровой подписи нет" in x for x in f.reasons)          # из копии подпись проверяется
        # занятый, но не менялся — результат из кэша, теневая копия даже не запрашивается
        r = run(db, engine, target, locked=files.LockedReader(None, None))
        assert r.stats.get("cached") == 1 and len(r.findings) == 1
    finally:
        kernel32.CloseHandle(h)


def test_locked_file_reasons_when_all_methods_fail(env):
    db, engine, target = env
    p = target / "locked.bin"
    p.write_bytes(b"data")

    class Broken:
        def translate(self, path):
            from avcore.vss import VssError
            raise VssError("служба отключена")

    class BrokenRaw:
        def read(self, path, limit):
            raise OSError("том не открыт")

    h = lock_exclusive(p)
    try:
        r = run(db, engine, target, locked=files.LockedReader(Broken(), BrokenRaw()))
    finally:
        kernel32.CloseHandle(h)
    [s] = r.skipped
    assert "теневая копия: служба отключена" in s.reason and "чтение через MFT: том не открыт" in s.reason


# ---------- от администратора ----------

@admin
def test_raw_ntfs_read_matches_api():
    from avcore.rawdisk import RawReader
    raw = RawReader()
    try:
        for p in (Path(os.environ["SystemRoot"]) / "System32" / "notepad.exe",       # нерезидентные данные
                  Path(os.environ["SystemRoot"]) / "System32" / "drivers" / "etc" / "hosts"):   # маленький файл
            assert raw.read(files.to_long(str(p)), 2**30) == p.read_bytes(), p
        hive = Path(os.environ["SystemRoot"]) / "System32" / "config" / "SYSTEM"     # занят системой
        assert raw.read(files.to_long(str(hive)), 2**30)[:4] == b"regf"
    finally:
        raw.close()


def vss_works() -> bool:
    from avcore import vss
    return vss._provider_installed()


@admin
@pytest.mark.skipif(not vss_works(), reason="служба swprv (поставщик теневого копирования) удалена из системы")
def test_vss_snapshot_reads_locked_hive_and_is_deleted():
    from avcore import vss
    snaps = vss.Snapshots()
    hive = files.to_long(os.path.join(os.environ["SystemRoot"], "System32", "config", "SYSTEM"))
    try:
        with pytest.raises(PermissionError):
            open(hive, "rb")                                                        # занят системой
        path = snaps.translate(hive)
        assert "HarddiskVolumeShadowCopy" in path
        with winapi.open_shared(path) as f:
            assert f.read(4) == b"regf"
        [sid] = [s[0] for s in snaps._vols.values()]
    finally:
        snaps.close()
    ids = [sc.ID for sc in vss._wmi().ExecQuery("SELECT ID FROM Win32_ShadowCopy")]
    assert sid not in ids                                                           # за собой убрали


@admin
def test_real_locked_reader_end_to_end(env):
    from avcore import vss
    from avcore.rawdisk import RawReader
    db, engine, target = env
    p = target / "photo.jpg"
    with open(p, "wb") as f:
        f.write(UNSIGNED.read_bytes())
        f.flush()
        os.fsync(f.fileno())
    flush_volume(p)     # ожидание в 6 с иногда не хватало — тест падал на прогоне от администратора 4.12.2026
    h = lock_exclusive(p)
    snaps, raw = vss.Snapshots(), RawReader()
    try:
        r = files.scan([files.Target(str(target))], db=db, yara_engine=engine, profile="t", quick_filter=False,
                       max_size=50 * 2**20, workers=2, use_cache=False, locked=files.LockedReader(snaps, raw))
        [f] = r.findings
        # без службы VSS — честный откат на MFT (так и проверяется запасной путь на «испорченной» системе)
        assert f.evidence["read_via"].startswith("теневая копия" if vss_works() else "MFT")
        r = files.scan([files.Target(str(target))], db=db, yara_engine=engine, profile="t", quick_filter=False,
                       max_size=50 * 2**20, workers=2, use_cache=False, locked=files.LockedReader(None, raw))
        [f] = r.findings
        assert f.evidence["read_via"].startswith("MFT")
    finally:
        kernel32.CloseHandle(h)
        snaps.close()
        raw.close()


@admin
def test_backup_privilege_opens_denied_folder(env):
    db, engine, target = env
    assert winapi.enable_privilege("SeBackupPrivilege")
    secret = target / "secret"
    secret.mkdir()
    (secret / "photo.jpg").write_bytes(UNSIGNED.read_bytes())
    # запрет чтения (RD), а не (F): иначе права не сможет вернуть и администратор (в папках pytest есть OWNER RIGHTS)
    subprocess.run(["icacls", str(secret), "/deny", "*S-1-1-0:(OI)(CI)(RD)"], check=True, capture_output=True)
    try:
        with pytest.raises(PermissionError):                                        # права запрещают всем…
            winapi.kernel32.CloseHandle(winapi.open_handle(str(secret / "photo.jpg"), GENERIC_READ))
        r = run(db, engine, target)
        assert [os.path.basename(f.path) for f in r.findings] == ["photo.jpg"]      # …а SeBackupPrivilege читает
        assert not r.skipped
        assert os.listdir(r"C:\System Volume Information")                          # закрыта даже от админов
    finally:
        subprocess.run(["icacls", str(secret), "/remove:d", "*S-1-1-0", "/T"], capture_output=True)
