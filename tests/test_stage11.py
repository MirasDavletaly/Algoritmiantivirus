"""Тесты этапа 11: карантин (шифрование, проверка копии, удаление оригинала, занятые файлы, потоки ADS, записи
автозапуска), восстановление, точка восстановления Windows, CLI.

Ничего опасного: «вредоносные» файлы — случайные байты и копии безвредного лаунчера pytest.exe во временной папке
(«известным ВПО» файл становится только во временной базе); записи автозапуска — своё значение в HKCU\\...\\Run и
своя задача планировщика, удаляются в конце; служба — только от администратора, своя и тоже удаляется.
"""
import ctypes
import hashlib
import json
import os
import shutil
import subprocess
import sys
import winreg
from datetime import datetime, timedelta, timezone

import psutil
import pytest

import cli
from avcore import cmdline, files, persistence as P, quarantine as Q, restorepoint as RP
from avcore.config import BUNDLED_RULES
from avcore.db import Database
from avcore.signatures import YaraEngine
from avcore.winapi import is_admin, path_streams
from test_stage4 import UNSIGNED

RUN = r"Software\Microsoft\Windows\CurrentVersion\Run"
RO_HIDDEN = 0x1 | 0x2


def current_sid() -> str:
    import win32api
    import win32security
    tok = win32security.OpenProcessToken(win32api.GetCurrentProcess(), win32security.TOKEN_QUERY)
    return win32security.ConvertSidToStringSid(win32security.GetTokenInformation(tok, win32security.TokenUser)[0])


@pytest.fixture
def qenv(tmp_path):
    db = Database(tmp_path / "av.db")
    yield Q.Quarantine(tmp_path / "data", db), db, tmp_path
    db.close()


def test_encrypt_roundtrip_tamper_truncate(qenv):
    q, _, tmp = qenv
    for chunks in ([], [b"abc"], [os.urandom(1000), os.urandom(1000), b"tail"]):
        dst = tmp / f"c{len(chunks)}.bin"
        sha, size = q._encrypt(chunks, dst)
        assert b"".join(q._decrypt(dst)) == b"".join(chunks) and size == sum(map(len, chunks))
        assert sha == hashlib.sha256(b"".join(chunks)).digest()
    raw = bytearray((tmp / "c3.bin").read_bytes())
    raw[40] ^= 1
    (tmp / "bad.bin").write_bytes(raw)
    with pytest.raises(Q.QuarantineError, match="повреждена"):
        b"".join(q._decrypt(tmp / "bad.bin"))
    first = 12 + 4 + 1000 + 16                       # заголовок + первый кусок: обрезка по границе куска
    (tmp / "cut.bin").write_bytes((tmp / "c3.bin").read_bytes()[:first])
    with pytest.raises(Q.QuarantineError):
        b"".join(q._decrypt(tmp / "cut.bin"))
    assert Q.Quarantine(tmp / "data", qenv[1]).key == q.key           # ключ создаётся один раз
    (tmp / "data" / "quarantine" / "quarantine.key").write_bytes(b"short")
    with pytest.raises(Q.QuarantineError, match="ключ"):
        Q.Quarantine(tmp / "data", qenv[1])


def test_add_and_restore_file(qenv):
    q, db, tmp = qenv
    path = tmp / "dropper.exe"
    content = os.urandom(3 * 2**20 + 123)                # больше одного куска шифрования
    path.write_bytes(content)
    os.utime(path, ns=(1_700_000_000 * 10**9, 1_700_000_100 * 10**9))
    ctypes.windll.kernel32.SetFileAttributesW(str(path), RO_HIDDEN)
    r = q.add_file(str(path), "тест\nпричина")
    assert r.state == "quarantined" and not path.exists()
    row = db.q_get(r.id)
    assert row["sha256"] == hashlib.sha256(content).digest() and row["size"] == len(content)
    assert content[1000:1100] not in q.blob(r.id).read_bytes()         # копию не запустить и не узнать
    assert [i["id"] for i in q.items()] == [r.id]
    msg = q.restore(r.id)
    assert path.read_bytes() == content and "восстановлен" in msg and not q.blob(r.id).exists()
    st = os.stat(path)
    assert st.st_mtime_ns == 1_700_000_100 * 10**9 and st.st_file_attributes & RO_HIDDEN == RO_HIDDEN
    with pytest.raises(Q.QuarantineError, match="уже восстановлен"):
        q.restore(r.id)
    os.chmod(path, 0o666)


def test_restore_conflicts_to_and_overwrite(qenv):
    q, db, tmp = qenv
    path = tmp / "a.dll"
    path.write_bytes(b"one")
    r = q.add_file(str(path), "тест")
    path.write_bytes(b"new file at the same place")
    with pytest.raises(Q.QuarantineError, match="--overwrite"):
        q.restore(r.id)
    (tmp / "out").mkdir()
    assert "out" in q.restore(r.id, to=str(tmp / "out")) and (tmp / "out" / "a.dll").read_bytes() == b"one"
    r2 = q.add_file(str(tmp / "out" / "a.dll"), "тест")
    path.write_bytes(b"x")
    db.q_update(r2.id, original=str(path))
    q.restore(r2.id, overwrite=True)
    assert path.read_bytes() == b"one"
    assert "навсегда" in q.forget(r.id) and db.q_get(r.id)["state"] == "deleted"


def test_refuses_microsoft_dirs_missing(qenv):
    q, db, tmp = qenv
    ms = tmp / "cmd_copy.exe"
    shutil.copy(os.path.join(cmdline.SYSTEM32, "cmd.exe"), ms)        # каталожная подпись Microsoft совпадает
    with pytest.raises(Q.QuarantineError, match="Microsoft"):
        q.add_file(str(ms), "тест")
    with pytest.raises(Q.QuarantineError, match="папка"):
        q.add_file(str(tmp), "тест")
    with pytest.raises(Q.QuarantineError, match="нет"):
        q.add_file(str(tmp / "nope.exe"), "тест")
    assert ms.exists() and q.items() == [] and not list((tmp / "data" / "quarantine").glob("*.bin"))


def test_alternate_data_stream(qenv):
    q, _, tmp = qenv
    host = tmp / "readme.txt"
    host.write_text("обычный текст", encoding="utf-8")
    with open(str(host) + ":payload", "wb") as f:
        f.write(b"MZ hidden payload")
    r = q.add_file(str(host) + ":payload", "тест")
    assert r.state == "quarantined" and host.read_text(encoding="utf-8") == "обычный текст"
    assert "payload" not in [n for n, _ in path_streams(str(host))]
    q.restore(r.id)
    with open(str(host) + ":payload", "rb") as f:
        assert f.read() == b"MZ hidden payload"


def test_locked_file_is_copied_not_lost(qenv):
    q, _, tmp = qenv
    path = tmp / "busy.bin"
    path.write_bytes(b"busy")
    with open(path, "rb"):                                  # открыт без FILE_SHARE_DELETE — удалить нельзя
        r = q.add_file(str(path), "тест", kill=lambda procs: pytest.fail("здесь нет процесса с этим образом"))
    assert path.exists()
    if is_admin():
        assert r.state == "pending_reboot" and "перезагрузке" in r.message
    else:
        assert r.state == "copied" and "администратора" in r.message
        assert "не удалялся" in q.restore(r.id)


@pytest.mark.skipif(not is_admin(), reason="чтение занятого файла через MFT и удаление при перезагрузке — администратор")
def test_exclusively_locked_file_via_mft(qenv, monkeypatch):
    """С SeBackupPrivilege занятый без общего доступа файл открывается и так; путь через MFT — для того, что не
    открывается никак (кусты реестра, файлы, запертые драйвером), поэтому обычное открытие здесь «отказывает»."""
    from avcore.winapi import GENERIC_READ, INVALID_HANDLE_VALUE, OPEN_EXISTING, kernel32

    def busy(path):
        raise OSError(13, "файл занят", path, 32)
    monkeypatch.setattr(Q, "open_shared", busy)
    q, db, tmp = qenv
    path = tmp / "locked.bin"
    content = os.urandom(70_000)
    path.write_bytes(content)
    h = kernel32.CreateFileW(str(path), GENERIC_READ, 0, None, OPEN_EXISTING, 0, None)   # без общего доступа
    assert h != INVALID_HANDLE_VALUE
    try:
        r = q.add_file(str(path), "тест")
    finally:
        kernel32.CloseHandle(h)
    assert r.state == "pending_reboot" and json.loads(db.q_get(r.id)["detail"])["read_via"] == "mft"
    (tmp / "out").mkdir()
    q.restore(r.id, to=str(tmp / "out"))
    assert (tmp / "out" / "locked.bin").read_bytes() == content


def test_kill_process_holding_file(qenv, monkeypatch):
    q, _, tmp = qenv
    path = tmp / "agent.exe"
    path.write_bytes(os.urandom(5000))
    code = "import os, sys, time; f = open(sys.argv[1], 'rb'); print(os.getpid(), flush=True); time.sleep(60)"
    child = subprocess.Popen([sys.executable, "-c", code, str(path)], stdout=subprocess.PIPE, text=True)
    try:
        pid = int(child.stdout.readline())                  # venv python — лаунчер: PID печатает сам процесс
        monkeypatch.setattr(Q, "processes_with_image", lambda p: [(pid, "agent.exe")])
        asked = []
        r = q.add_file(str(path), "тест", kill=lambda procs: asked.append(procs) or False)
        assert r.state in ("copied", "pending_reboot") and asked == [[(pid, "agent.exe")]] and psutil.pid_exists(pid)
        r = q.add_file(str(path), "тест", kill=lambda procs: True)
        assert r.state == "quarantined" and "agent.exe" in r.message and not path.exists()
    finally:
        child.kill()
        if psutil.pid_exists(pid):
            psutil.Process(pid).kill()


def test_processes_with_image_finds_self():
    assert os.getpid() in [pid for pid, _ in Q.processes_with_image(psutil.Process().exe())]


def test_entry_plan():
    hku = rf"HKU\S-1-5-21-1\{RUN}"
    assert Q.entry_plan({"category": P.CAT_RUN, "location": hku, "name": "Upd"}) == ("regvalue", hku, "Upd")
    ifeo = r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\sethc.exe"
    assert Q.entry_plan({"category": P.CAT_IFEO, "location": ifeo, "name": "sethc.exe → Debugger"})[2] == "Debugger"
    wl = r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"
    assert isinstance(Q.entry_plan({"category": P.CAT_LOGON, "location": wl, "name": "Shell"}), str)   # сломало бы вход
    assert Q.entry_plan({"category": P.CAT_LOGON, "location": r"HKU\S-1\x\Winlogon", "name": "Shell"})[0] == "regvalue"
    assert Q.entry_plan({"category": P.CAT_SERVICE, "location": "k", "name": "EvilSvc"}) == ("service", "EvilSvc", "")
    assert "загрузки" in Q.entry_plan({"category": P.CAT_SERVICE, "location": "k", "name": "RpcSs"})
    assert isinstance(Q.entry_plan({"category": P.CAT_SERVICE, "location": "k", "name": "X (FailureCommand)"}), str)
    assert "незагружаемой" in Q.entry_plan({"category": P.CAT_DRIVER, "location": "k", "name": "evil"})
    assert Q.entry_plan({"category": P.CAT_TASK, "location": r"\Evil\Upd", "name": "Upd"}) == ("task", r"\Evil\Upd", "")
    assert "вручную" in Q.entry_plan({"category": P.CAT_WMI, "location": "root", "name": "x"})
    assert "вручную" in Q.entry_plan({})


def test_disable_and_restore_run_value(qenv):
    q, db, _ = qenv
    name = f"AvTestQ{os.getpid()}"
    loc = rf"HKU\{current_sid()}\{RUN}"
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN, 0, winreg.KEY_SET_VALUE) as k:
        winreg.SetValueEx(k, name, 0, winreg.REG_EXPAND_SZ, r"%TEMP%\avtest.exe /quiet")
    try:
        r = q.add_entry({"category": P.CAT_RUN, "location": loc, "name": name}, "", "тест")
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN) as k:
            with pytest.raises(FileNotFoundError):
                winreg.QueryValueEx(k, name)
        assert db.q_get(r.id)["kind"] == "regvalue" and "удалено" in r.message
        with pytest.raises(Q.QuarantineError, match="нет"):
            q.add_entry({"category": P.CAT_RUN, "location": loc, "name": name}, "", "тест")
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN, 0, winreg.KEY_SET_VALUE) as k:
            winreg.SetValueEx(k, name, 0, winreg.REG_SZ, "другое")
        with pytest.raises(Q.QuarantineError, match="--overwrite"):
            q.restore(r.id)
        q.restore(r.id, overwrite=True)
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN) as k:
            assert winreg.QueryValueEx(k, name) == (r"%TEMP%\avtest.exe /quiet", winreg.REG_EXPAND_SZ)
    finally:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN, 0, winreg.KEY_SET_VALUE) as k:
            try:
                winreg.DeleteValue(k, name)
            except FileNotFoundError:
                pass


@pytest.mark.skipif(is_admin(), reason="от администратора удаление сработало бы по-настоящему")
def test_hklm_value_without_admin_leaves_no_trace(qenv):
    q, db, _ = qenv
    loc = rf"HKLM\{RUN}"
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, RUN, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as k:
        names = [winreg.EnumValue(k, i)[0] for i in range(winreg.QueryInfoKey(k)[1])]
    if not names:
        pytest.skip("в HKLM\\...\\Run нет значений")
    with pytest.raises(Q.QuarantineError, match="администратора"):
        q.add_entry({"category": P.CAT_RUN, "location": loc, "name": names[0]}, "", "тест")
    assert q.items() == []


def test_disable_and_restore_task(qenv, tmp_path):
    q, _, _ = qenv
    name = f"AvTestQ{os.getpid()}"
    exe = tmp_path / "avtest_task.exe"
    shutil.copy(UNSIGNED, exe)
    made = subprocess.run(["schtasks", "/create", "/tn", name, "/tr", str(exe), "/sc", "once", "/st", "23:59", "/f"],
                          capture_output=True)
    if made.returncode:
        pytest.skip("задачу не дали создать: " + made.stderr.decode("cp866", "replace"))
    try:
        r = q.add_entry({"category": P.CAT_TASK, "location": "\\" + name, "name": name}, str(exe), "тест")
        assert "выключена" in r.message and not Q._task("\\" + name).Enabled
        q.restore(r.id)
        assert Q._task("\\" + name).Enabled
    finally:
        subprocess.run(["schtasks", "/delete", "/tn", name, "/f"], capture_output=True)


@pytest.mark.skipif(not is_admin(), reason="службы создаёт и меняет только администратор")
def test_disable_and_restore_service(qenv, tmp_path):
    import win32service
    q, _, _ = qenv
    name = f"AvTestQSvc{os.getpid()}"
    exe = tmp_path / "avtest_svc.exe"
    shutil.copy(UNSIGNED, exe)
    subprocess.run(["sc", "create", name, "binPath=", str(exe), "start=", "auto"], capture_output=True, check=True)
    try:
        r = q.add_entry({"category": P.CAT_SERVICE, "location": "k", "name": name}, str(exe), "тест")
        h = Q._service(name, win32service.SERVICE_QUERY_CONFIG)
        assert win32service.QueryServiceConfig(h)[1] == win32service.SERVICE_DISABLED
        win32service.CloseServiceHandle(h)
        q.restore(r.id)
        h = Q._service(name, win32service.SERVICE_QUERY_CONFIG)
        assert win32service.QueryServiceConfig(h)[1] == win32service.SERVICE_AUTO_START
        win32service.CloseServiceHandle(h)
    finally:
        subprocess.run(["sc", "delete", name], capture_output=True)


def test_autoruns_finding_carries_entry(tmp_path):
    db = Database(tmp_path / "av.db")
    engine = YaraEngine([BUNDLED_RULES], tmp_path / "rules.compiled")
    scanner = files.FileScanner(db, engine, quick_filter=False, max_size=50 * 2**20, use_cache=False, dedup_links=False)
    e = P.Entry(P.CAT_RUN, rf"HKU\S-1\{RUN}", "Upd", "x.exe", "", forced=[(60, "тест")])
    (f,), *_ = P.evaluate([e], scanner, 1)
    db.close()
    assert f.evidence["category"] == P.CAT_RUN and f.evidence["name"] == "Upd"
    assert Q.entry_plan(f.evidence)[0] == "regvalue"


def test_restorepoint_logic(monkeypatch):
    now = datetime.now(timezone.utc)
    calls = []
    monkeypatch.setattr(RP, "is_admin", lambda: True)
    monkeypatch.setattr(RP, "_call", lambda ev, seq=0, desc="": calls.append(ev) or (True, 0, 7))
    lists = iter([[(5, now - timedelta(days=3), "old")], [(5, now - timedelta(days=3), "old"), (7, now, "AV")]])
    monkeypatch.setattr(RP, "_list", lambda: next(lists))
    ok, msg = RP.create("AV")
    assert ok and "№7" in msg and calls == [RP.BEGIN_SYSTEM_CHANGE, RP.END_SYSTEM_CHANGE]
    recent = [(5, now - timedelta(hours=2), "old")]
    monkeypatch.setattr(RP, "_list", lambda: recent)
    ok, msg = RP.create("AV")
    assert ok and "моложе суток" in msg and "№5" in msg
    monkeypatch.setattr(RP, "_list", lambda: [])
    assert RP.create("AV")[0] is False and "Защита системы" in RP.create("AV")[1]
    lists = iter([None, [(9, now, "AV")]])
    monkeypatch.setattr(RP, "_list", lambda: next(lists))
    assert "№9" in RP.create("AV")[1]
    monkeypatch.setattr(RP, "_list", lambda: None)
    monkeypatch.setattr(RP, "_call", lambda ev, seq=0, desc="": (False, 1058, 0))
    assert RP.create("AV") == (False, RP.REASONS[1058])

    def no_srclient(*a, **k):
        raise OSError("module not found")
    monkeypatch.setattr(RP, "_call", no_srclient)
    assert "srclient" in RP.create("AV")[1]
    monkeypatch.setattr(RP, "is_admin", lambda: False)
    assert "администратор" in RP.create("AV")[1]
    assert RP._wmi_time("20261204103000.123456-000") == datetime(2026, 12, 4, 10, 30, tzinfo=timezone.utc)
    assert RP._wmi_time("20261204133000.000000+180") == datetime(2026, 12, 4, 10, 30, tzinfo=timezone.utc)


@pytest.mark.skipif(is_admin(), reason="от администратора создалась бы настоящая точка восстановления")
def test_restorepoint_without_admin():
    assert RP.create("Антивирус: тест") == (False, "точку восстановления создаёт только администратор — запустите "
                                                   "программу от администратора")


def run_cli(data, *args):
    return cli.main(["--data-dir", str(data), *args])


def test_cli_scan_report_cure_restore(tmp_path, monkeypatch, capsys):
    """Сквозной путь: файл становится «известным ВПО» во временной базе → avscan scan → avscan quarantine report
    (последний отчёт) → файл в карантине → list → restore. Плюс запись Run и ручная находка в отчёте."""
    data = tmp_path / "data"
    monkeypatch.setenv("AV_DATA_DIR", str(data))
    bad = tmp_path / "victim" / "invoice.exe"
    bad.parent.mkdir()
    bad.write_bytes(os.urandom(4096))
    db = Database((data.mkdir() or data) / "av.db")
    db.add_hashes([(hashlib.sha256(bad.read_bytes()).digest(), "Test.Harmless (тест)", "test")])
    db.close()
    assert run_cli(data, "scan", str(bad.parent)) == 1
    monkeypatch.setattr("builtins.input", lambda prompt="": "н")            # сначала отказ — ничего не меняется
    assert run_cli(data, "quarantine", "report") == 0 and bad.exists()
    assert run_cli(data, "quarantine", "report", "--yes") == 0              # точку восстановления пробует создать
    out = capsys.readouterr().out
    assert not bad.exists() and "Точка восстановления" in out and "№1" in out
    assert run_cli(data, "quarantine", "list") == 0 and "invoice.exe" in capsys.readouterr().out
    assert run_cli(data, "quarantine", "restore", "1", "--allow") == 0 and bad.exists()
    assert "разрешённые" in capsys.readouterr().out
    assert run_cli(data, "scan", str(bad.parent)) == 0                      # разрешён — больше не находка

    name = f"AvTestQ{os.getpid()}"
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN, 0, winreg.KEY_SET_VALUE) as k:
        winreg.SetValueEx(k, name, 0, winreg.REG_SZ, f'"{bad}"')
    report = {"findings": [
        {"module": "autoruns", "title": f"Автозапуск — Run/RunOnce: {name}", "path": str(bad), "severity": "MEDIUM",
         "confidence": 60, "reasons": ["тест"], "action": "review",
         "evidence": {"category": P.CAT_RUN, "location": rf"HKU\{current_sid()}\{RUN}", "name": name}},
        {"module": "processes", "title": "Процесс", "path": str(bad), "severity": "LOW", "confidence": 30,
         "reasons": ["тест"], "action": "review", "evidence": {}}]}
    (tmp_path / "r.json").write_text(json.dumps(report, ensure_ascii=False), encoding="utf-8")
    try:
        assert run_cli(data, "quarantine", "report", str(tmp_path / "r.json"), "--yes", "--no-restore-point") == 0
        out = capsys.readouterr().out
        assert "только вручную: 1" in out and "ручной проверки" in out and bad.exists()
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN) as k:
            with pytest.raises(FileNotFoundError):
                winreg.QueryValueEx(k, name)
        assert run_cli(data, "quarantine", "restore", "2") == 0
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN) as k:
            assert winreg.QueryValueEx(k, name)[0] == f'"{bad}"'
    finally:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN, 0, winreg.KEY_SET_VALUE) as k:
            try:
                winreg.DeleteValue(k, name)
            except FileNotFoundError:
                pass
    assert run_cli(data, "quarantine", "add", str(bad), "--yes", "--no-restore-point") == 0 and not bad.exists()
    assert run_cli(data, "quarantine", "delete", "3", "--yes") == 0
    assert run_cli(data, "quarantine", "restore", "3") == 2 and run_cli(data, "quarantine", "restore", "x") == 2
