"""Тесты этапа 13: монитор в реальном времени, значок в трее, офлайн-проверка из окна.

Монитор работает на временных папках (roots=…): приманки и «шифрование» — только там. Шифровальщик —
безвредный testkit/ransomsim.py; опасный процесс — копия лаунчера venv, чей хеш временная база считает «известным
ВПО». Без прав администратора проверяется режим без ETW (опрос процессов, счётчики записи); от администратора —
ещё ETW и задача автозапуска. Окно — без экрана (QT_QPA_PLATFORM=offscreen), диалоги подменены.
"""
import ctypes
import hashlib
import os
import shutil
import struct
import subprocess
import sys
import time
import winreg
from pathlib import Path

import psutil
import pytest
import win32api
import win32con

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
from PySide6.QtCore import Qt  # noqa: E402
from PySide6.QtWidgets import QApplication  # noqa: E402

import cli  # noqa: E402
import gui  # noqa: E402
from avcore import config, etw, files, jobs, persistence, realtime, winapi  # noqa: E402
from avcore.db import Database  # noqa: E402
from avcore.models import Severity  # noqa: E402
from avcore.winapi import is_admin  # noqa: E402
from test_stage9 import target  # noqa: E402,F401 — фикстура «выключенной Windows» во временной папке

ROOT = Path(__file__).resolve().parent.parent
ADMIN = is_admin()
CRITICAL_ACTIONS = {"kill", "resume"}


def wait_for(pred, timeout: float):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if r := pred():
            return r
        time.sleep(0.2)
    return None


def sha(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def user_folder(path: Path) -> Path:
    """Папка, куда пользователь пишет сам (как «Документы»). От администратора pytest создаёт tmp_path только для
    администраторов (Python 3.12: mkdir 0o700), а приманки кладутся лишь туда, где файл мог бы создать и сам
    пользователь (ограниченный токен UAC) — без этого тесты приманок от администратора проверяли бы не то."""
    if winapi.is_admin():
        import win32security
        tok = win32security.OpenProcessToken(win32api.GetCurrentProcess(), win32con.TOKEN_QUERY)
        sid = win32security.ConvertSidToStringSid(win32security.GetTokenInformation(tok, win32security.TokenUser)[0])
        subprocess.run([winapi.system_exe("icacls.exe"), str(path), "/grant", f"*{sid}:(OI)(CI)F"], check=True,
                       capture_output=True)
    return path


@pytest.fixture
def mon(tmp_path):
    """Фабрика мониторов на временных папках: docs — сколько папок документов."""
    made = []
    user_folder(tmp_path)

    def make(docs: int = 1, **settings) -> realtime.Monitor:
        data = tmp_path / "data"
        data.mkdir(exist_ok=True)
        roots = [tmp_path / f"docs{i}" for i in range(docs)]
        drop = tmp_path / "drop"
        for d in roots + [drop]:
            d.mkdir(exist_ok=True)
        alerts = []
        m = realtime.Monitor(data, config.Settings(**settings), Database(data / "av.db"), alerts.append,
                             roots=([str(d) for d in roots], [str(drop)]))
        m.alerts, m.doc_dirs, m.drop_dir = alerts, roots, drop
        made.append(m)
        return m

    yield make
    for m in made:
        if m.threads:
            m.stop()
        m.db.close()


# ---------- разбор ETW

def test_etw_structs_and_decode():
    assert (ctypes.sizeof(etw.EVENT_TRACE_PROPERTIES), ctypes.sizeof(etw.EVENT_RECORD),
            ctypes.sizeof(etw.EVENT_TRACE_LOGFILEW)) == (120, 112, 448)
    specs = [("FileObject", 0, etw.IN_POINTER), ("IssuingThreadId", 0, 8), ("MandatoryLabel", 0, etw.IN_SID),
             ("FilePath", 0, etw.IN_UNICODE), ("Extra", etw.P_STRUCT, 0)]
    head = bytearray(112)
    struct.pack_into("<I", head, 104, len(specs))
    props, names = b"", b""
    for name, flags, intype in specs:              # EVENT_PROPERTY_INFO по 24 байта, имена — после них
        props += struct.pack("<IIHHIHH", flags, 112 + 24 * len(specs) + len(names), intype, 0, 0, 1, 0) + bytes(4)
        names += name.encode("utf-16-le") + b"\0\0"
    layout = etw.parse_layout(bytes(head) + props + names)
    assert layout == [("FileObject", etw.IN_POINTER, 0), ("IssuingThreadId", 8, 0), ("MandatoryLabel", etw.IN_SID, 0),
                      ("FilePath", etw.IN_UNICODE, 0), ("Extra", etw.UNPARSED, 0)]
    path = r"\Device\HarddiskVolume3\Users\bob\Documents\отчёт.docx"
    high = bytes([1, 1, 0, 0, 0, 0, 0, 16]) + struct.pack("<I", 0x3000)          # S-1-16-12288: высокий уровень
    data = struct.pack("<QI", 0xFFFF8000DEAD, 1234) + high + path.encode("utf-16-le") + b"\0\0"
    assert etw.decode(layout, data) == {"FileObject": 0xFFFF8000DEAD, "IssuingThreadId": 1234,
                                        "MandatoryLabel": "S-1-16-12288", "FilePath": path}
    assert etw.decode(layout, data[:10]) == {"FileObject": 0xFFFF8000DEAD}         # обрезанное событие — до обрыва
    assert etw.decode(layout, data[:13]) == {"FileObject": 0xFFFF8000DEAD, "IssuingThreadId": 1234}


@pytest.mark.skipif(ADMIN, reason="проверка отказа без прав")
def test_etw_needs_admin():
    with pytest.raises(PermissionError):
        etw.Session("AntivirusMonitorTest", {"process": (etw.KERNEL_PROCESS, etw.PROCESS_KEYWORD,
                                                         {etw.PROCESS_START})}, lambda ev: None).start()


@pytest.mark.skipif(not ADMIN, reason="ETW принимает только администратор")
def test_etw_process_start_event():
    seen = []
    s = etw.Session("AntivirusMonitorTest", {"process": (etw.KERNEL_PROCESS, etw.PROCESS_KEYWORD,
                                                         {etw.PROCESS_START})}, seen.append)
    s.start()
    try:
        p = subprocess.Popen(["cmd.exe", "/c", "exit"], creationflags=0x08000000)
        p.wait(10)
        ev = wait_for(lambda: next((e for e in seen if e.props.get("ProcessID") == p.pid), None), 10)
        assert ev, "событие запуска не пришло"
        assert ev.props["ParentProcessID"] == os.getpid(), ev.props
        assert ev.props.get("ImageName", "").lower().endswith("cmd.exe"), ev.props
    finally:
        s.stop()


# ---------- признаки шифрования

def test_looks_encrypted(tmp_path):
    rnd = os.urandom(8192)
    text = ("обычный текст документа " * 400).encode("utf-8")
    le = realtime.looks_encrypted
    assert le("a.docx", data=rnd)[1] == 1.0                                       # нет заголовка ZIP
    assert le("a.docx", data=b"PK\x03\x04" + rnd) is None                          # настоящий формат — норма
    assert le("a.jpg", data=b"\xff\xd8\xff\xe0" + rnd) is None
    assert le("clip.mp4", data=b"\0\0\0\x18ftypmp42" + rnd) is None
    assert le("a.txt", data=rnd)[1] == 1.0
    assert le("a.txt", data=text) is None                                          # низкая энтропия
    hit = le("a.pdf.avlocked", "a.pdf", data=rnd)
    assert hit[1] == 1.0 and "переименован" in hit[0]
    assert le("cache.bin7", data=rnd)[1] == realtime.WEAK_WEIGHT                   # неизвестное — слабый признак
    assert le("setup.tmp", data=rnd) is None and le("disk.vhdx", data=rnd) is None
    assert le("a.txt", data=rnd[:200]) is None                                     # слишком мало байт
    f = tmp_path / "doc.xlsx"
    f.write_bytes(rnd)
    assert le(str(f))[1] == 1.0


# ---------- кто виноват

def test_culprit_by_write_counters(mon, tmp_path, monkeypatch):
    """Без ETW: выбирается единственный процесс, записавший примерно столько, сколько весят испорченные файлы, и
    только внезапно; большой посторонний писатель (как VS Code в первой пробе) не выбирается никогда."""
    m = mon()
    f = tmp_path / "docs0" / "a.docx"
    f.write_bytes(os.urandom(300_000))
    now = time.monotonic()
    prior = {101: (0, 0), 102: (0, 0), 104: (0, 0), 105: (0, 0)}
    base = {101: (0, 0), 102: (5, 2_000_000), 104: (0, 0), 105: (30, 3_000_000)}
    m.samples.extend([(now - 40, prior), (now - 10, base)])                       # since − 2 ≥ now − 10 > now − 40
    cur = {}
    monkeypatch.setattr(realtime.memory, "write_counters", lambda: cur)
    monkeypatch.setattr(realtime, "proc_info", lambda pid: (f"p{pid}.exe", ""))
    since, paths = now - 3, [str(f)]

    cur.update({101: (40, 700_000), 102: (900, 2_000_000 + 30_000_000)})          # виновник + 30 МБ постороннего
    pid, how, auto = m.culprit(paths, since)
    assert (pid, auto) == (101, True) and "0.3 МБ" in how

    cur.clear()
    cur.update({102: (900, 32_000_000)})                                           # только посторонний
    pid, how, auto = m.culprit(paths, since)
    assert pid is None and not auto and "не определён однозначно" in how and "p102.exe" in how

    cur.update({101: (40, 700_000), 104: (60, 2_000_000)})                         # двое подходящих
    assert m.culprit(paths, since)[0] is None

    cur.clear()
    cur.update({105: (80, 3_000_000 + 1_000_000)})                                 # писал так же и до атаки
    pid, how, auto = m.culprit(paths, since)
    assert (pid, auto) == (105, False) and "до атаки" in how

    cur.clear()
    cur.update({101: (40, 700_000)})
    monkeypatch.setattr(realtime, "proc_info", lambda pid: ("code.exe", r"C:\Program Files\VS Code\Code.exe"))
    monkeypatch.setattr(m, "_look", lambda path: (None, {"ms": True}))
    pid, how, auto = m.culprit(paths, since)
    assert (pid, auto) == (101, False) and "Microsoft" in how

    tiny = tmp_path / "docs0" / "b.txt"
    tiny.write_bytes(os.urandom(3000))
    assert m.culprit([str(tiny)], since)[0] is None                               # мало данных — не угадываем

    m.file_ops.extend([(now - 2, 777, etw.FILE_RENAME, "x")] * 5)                 # события ETW — точно
    pid, how, auto = m.culprit(paths, since)
    assert (pid, auto) == (777, True) and "ETW" in how


def test_act_refuses_reused_pid(tmp_path):
    db = Database(tmp_path / "av.db")
    try:
        for created in (1.0, 0.0):            # время запуска не совпало / неизвестно — PID мог достаться другому
            with pytest.raises(ProcessLookupError):
                realtime.act(db, realtime.Alert("process", 3, "t", pid=os.getpid(), created=created), "kill")
        assert psutil.pid_exists(os.getpid())
    finally:
        db.close()


def test_process_action_checks_start_time_while_holding_handle(monkeypatch):
    """Сначала дескриптор процесса, потом сверка времени запуска, действие — через тот же дескриптор: между
    проверкой и действием PID не достанется другому процессу."""
    p = subprocess.Popen([winapi.system_exe("PING.EXE"), "-n", "30", "127.0.0.1"], stdout=subprocess.DEVNULL)
    try:
        order, real_open = [], realtime.kernel32.OpenProcess
        monkeypatch.setattr(realtime.kernel32, "OpenProcess", lambda *a: order.append("open") or real_open(*a))
        monkeypatch.setattr(realtime, "created", lambda pid: order.append("check") or 1.0)
        with pytest.raises(ProcessLookupError):
            realtime.kill(p.pid, 2.0)                    # время запуска не то — процесс не тронут
        assert order == ["open", "check"] and p.poll() is None
        realtime.kill(p.pid, 1.0)
        assert p.wait(10) == 1
    finally:
        p.kill()


# ---------- монитор целиком

@pytest.mark.parametrize("mode", ["rename", "inplace", "copy"])
def test_ransomsim_detected(mon, mode):
    m = mon()
    assert m.start()
    sim = subprocess.Popen([sys.executable, str(ROOT / "testkit" / "ransomsim.py"),
                            str(m.doc_dirs[0] / "AvRansomTest"), "--mode", mode, "--hold", "25"],
                           stdout=subprocess.PIPE, text=True, encoding="utf-8")
    pid = int(sim.stdout.readline().split()[1])          # PID настоящего интерпретатора (лаунчер venv — родитель)
    try:
        a = wait_for(lambda: next((a for a in m.alerts if a.kind == "ransomware"), None), 25)
        assert a, [x.title for x in m.alerts]
        assert a.severity == Severity.HIGH and any("шифровальщики" in r for r in a.reasons)
        assert a.pid in (0, pid), f"чужой процесс назван виновником: {a.title}"
        if a.pid and m.etw:
            assert "resume" in a.actions
        if "resume" in a.actions:
            assert psutil.Process(pid).status() == psutil.STATUS_STOPPED
            assert realtime.act(m.db, a, "kill") == f"PID {pid}: процесс завершён"
            assert wait_for(lambda: not psutil.pid_exists(pid), 10)
        rows = m.db.ev_list()
        assert any(r["kind"] == "ransomware" for r in rows)
    finally:
        sim.kill()
        subprocess.run(["taskkill", "/F", "/PID", str(pid)], capture_output=True)


def test_decoys_trigger_incident(mon):
    m = mon(docs=2)
    m.start()
    decoys = [d / realtime.DECOY_NAME for d in m.doc_dirs]
    for d in decoys:
        assert d.read_bytes() == realtime.DECOY_DATA
        assert win32api.GetFileAttributes(str(d)) & win32con.FILE_ATTRIBUTE_HIDDEN
    for d in decoys:
        d.rename(d.with_suffix(".locked"))
    a = wait_for(lambda: next((a for a in m.alerts if a.kind == "ransomware"), None), 10)
    assert a and sum("приманка" in r for r in a.reasons) == 2
    assert a.pid == 0 and "мало данных" in "\n".join(a.reasons)          # переименовал pytest — виновник не угадан


def test_decoys_turned_off_in_window_are_no_attack(mon):
    """Приманки выключили в окне (настройки на диске уже без них), и окно убрало их, пока монитор работает в другом
    процессе: это не атака — тревоги нет, монитор их больше не создаёт (с включёнными — test_decoys_trigger_incident)."""
    m = mon(docs=5)                               # 5 удалённых приманок — ровно порог тревоги (так было у пользователя)
    m.start()
    decoys = [d / realtime.DECOY_NAME for d in m.doc_dirs]
    assert all(d.exists() for d in decoys)
    s = config.Settings()
    s.monitor_decoys = False
    config.save_settings(m.data, s)
    assert realtime.remove_decoys([str(d) for d in m.doc_dirs]) == 5
    time.sleep(3)
    assert not [a.title for a in m.alerts if a.kind == "ransomware"]
    assert not m.decoys


def test_remove_decoys_only_intact(tmp_path):
    a, b = user_folder(tmp_path) / "a", tmp_path / "b"
    a.mkdir()
    b.mkdir()
    assert len(realtime.plant_decoys([str(a), str(b)])) == 2
    win32api.SetFileAttributes(str(b / realtime.DECOY_NAME), win32con.FILE_ATTRIBUTE_NORMAL)
    (b / realtime.DECOY_NAME).write_bytes(b"user data")
    assert realtime.remove_decoys([str(a), str(b)]) == 1
    assert not (a / realtime.DECOY_NAME).exists() and (b / realtime.DECOY_NAME).exists()


def test_decoys_only_where_user_could_and_never_through_links(tmp_path, monkeypatch):
    """Монитор с наивысшими правами: приманка — только там, где пользователь сам может создать файл (AccessCheck
    по ограниченному токену), и никогда через ссылку на месте приманки — ни запись, ни удаление."""
    import win32security
    own = win32security.OpenProcessToken(win32api.GetCurrentProcess(), win32con.TOKEN_QUERY | win32con.TOKEN_DUPLICATE)
    limited = winapi._limited_token() or win32security.DuplicateToken(own, win32security.SecurityIdentification)
    for path, could in ((user_folder(tmp_path), True), (winapi.system_dir(windows=True), False)):
        h = winapi.open_handle(str(path), winapi.GENERIC_READ, winapi.FILE_FLAG_BACKUP_SEMANTICS)
        try:
            assert winapi.user_could(h, winapi.FILE_ADD_FILE, limited) is could, path
        finally:
            winapi.kernel32.CloseHandle(h)

    docs, outside = tmp_path / "docs", tmp_path / "outside"
    docs.mkdir()
    outside.mkdir()
    monkeypatch.setattr(realtime, "user_could", lambda h, access: False)
    assert realtime.plant_decoys([str(docs)]) == set() and not (docs / realtime.DECOY_NAME).exists()
    monkeypatch.undo()

    decoy = docs / realtime.DECOY_NAME
    subprocess.run(["cmd", "/d", "/c", "mklink", "/J", str(decoy), str(outside)], check=True, capture_output=True)
    assert realtime.plant_decoys([str(docs)]) == set()   # место занято ссылкой — приманки нет, по ссылке не пишем
    assert list(outside.iterdir()) == []
    (outside / "keep.docx").write_bytes(realtime.DECOY_DATA)
    assert realtime.remove_decoys([str(docs)]) == 0 and (outside / "keep.docx").exists()
    os.rmdir(decoy)
    try:
        os.symlink(outside / "planted.docx", decoy)       # ссылка в никуда: старый код создал бы файл по ней
    except OSError:
        return                                          # нет права создавать symlink (не режим разработчика)
    realtime.plant_decoys([str(docs)])
    assert not (outside / "planted.docx").exists()


def test_new_executable_scanned(mon):
    m = mon()
    m.start()
    data = b"MZ" + os.urandom(4096)
    m.db.add_hashes([(sha(data), "Test.Harmless (тест)", "test")])
    bad = m.drop_dir / "invoice.exe"
    bad.write_bytes(data)
    a = wait_for(lambda: next((a for a in m.alerts if a.kind == "file"), None), 15)
    assert a and a.path == str(bad) and a.finding["severity"] == "CRITICAL"
    assert {"quarantine", "allow"} <= set(a.actions) and "Test.Harmless" in "\n".join(a.reasons)


def test_known_bad_process_suspended(mon, tmp_path):
    """Запуск «известного ВПО» (копия лаунчера venv): процесс приостановлен; «Возобновить — это я» — работает
    дальше, и монитор его больше не трогает."""
    d = tmp_path / "victim"
    d.mkdir()
    exe = d / "victim.exe"
    shutil.copy(sys.executable, exe)
    shutil.copy(Path(sys.prefix) / "pyvenv.cfg", d)
    m = mon()
    m.db.add_hashes([(sha(exe.read_bytes()), "Test.Harmless (тест)", "test")])
    m.start()
    p = subprocess.Popen([str(exe), "-c", "import os, time; print(os.getpid(), flush=True); time.sleep(40)"],
                         stdout=subprocess.PIPE, text=True)
    child = int(p.stdout.readline())
    try:
        a = wait_for(lambda: next((a for a in m.alerts if a.kind == "process" and a.pid == p.pid), None), 15)
        assert a, [x.title for x in m.alerts]
        assert a.severity == Severity.CRITICAL and CRITICAL_ACTIONS <= set(a.actions)
        assert psutil.Process(p.pid).status() == psutil.STATUS_STOPPED
        assert realtime.act(m.db, a, "resume") == f"PID {p.pid}: возобновлён — это вы"
        assert psutil.Process(p.pid).status() == psutil.STATUS_RUNNING
        again = m.check_process(p.pid, os.getpid(), str(exe), realtime.memory.system_processes())
        assert again and "resume" not in again.actions and any("уже возобновили" in r for r in again.reasons)
        assert psutil.Process(p.pid).status() == psutil.STATUS_RUNNING
    finally:
        p.kill()
        subprocess.run(["taskkill", "/F", "/PID", str(child)], capture_output=True)


def test_autorun_diff_reports_new_run_value(mon, tmp_path):
    m = mon()
    m.engine = jobs.prepare(m.data, m.db)[0]
    m.proc_scanner = files.FileScanner(m.db, m.engine, quick_filter=False, max_size=50 * 2**20, use_cache=True,
                                       dedup_links=False)
    m.autorun_base = {realtime.entry_key(e) for e in persistence.collect()[0]}
    exe = tmp_path / "updater.exe"
    shutil.copy(Path(sys.executable).parent / "pytest.exe", exe)              # безвредный неподписанный PE
    name = "AvStage13Test"
    key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run", 0,
                         winreg.KEY_SET_VALUE)
    winreg.SetValueEx(key, name, 0, winreg.REG_SZ, f'"{exe}" --silent')
    try:
        assert not [a for a in m.autorun_diff() if name in a.title]       # слабый признак — по умолчанию не показан
        m.autorun_base = {k for k in m.autorun_base if name.lower() not in str(k)}
        m.settings.show_weak = True
        alerts = m.autorun_diff()
    finally:
        winreg.DeleteValue(key, name)
        key.Close()
    (a,) = [a for a in alerts if name in a.title]
    assert a.kind == "autorun" and "disable" in a.actions and a.finding["evidence"]["name"] == name
    assert any(r["id"] == a.id for r in m.db.ev_list())
    assert not [x for x in m.autorun_diff() if name in x.title]                  # удалённая запись — не новая


def test_cli_monitor_status_and_events(tmp_path, capsys):
    data = str(tmp_path / "data")
    assert cli.main(["--data-dir", data, "monitor", "status"]) == 0
    assert "не запущен" in capsys.readouterr().out
    db = Database(tmp_path / "data" / "av.db")
    db.ev_add("file", 3, "Угроза в новом файле: x.exe", r"C:\x.exe", 0, '{"reasons": ["причина"]}', "новое")
    db.close()
    assert cli.main(["--data-dir", data, "monitor", "events"]) == 0
    out = capsys.readouterr().out
    assert "Угроза в новом файле: x.exe" in out and "причина" in out


@pytest.mark.skipif(ADMIN, reason="проверка отказа без прав")
def test_autostart_needs_admin(monkeypatch):
    monkeypatch.setattr(realtime, "TASK_NAME", "Antivirus Monitor Test")
    with pytest.raises(PermissionError):
        realtime.install_autostart(sys.executable, ["-c", "pass"])
    assert realtime.autostart_info() is None


@pytest.mark.skipif(not ADMIN, reason="задачу с наивысшими правами создаёт только администратор")
def test_autostart_task(monkeypatch, tmp_path):
    monkeypatch.setattr(realtime, "TASK_NAME", "Antivirus Monitor Test")
    exe, args = config.gui_command("--tray", "--data-dir", str(tmp_path))
    realtime.install_autostart(exe, args)
    try:
        info = realtime.autostart_info()
        assert info["highest"] and info["enabled"] and "--tray" in info["command"]
    finally:
        assert realtime.remove_autostart()
    assert not realtime.remove_autostart() and realtime.autostart_info() is None


def test_monitor_thread_restarts_after_error(mon, monkeypatch):
    """Ошибка в потоке (так полная проверка держала базу: «database is locked») не выключает его до перезапуска
    программы — поток запускается снова."""
    monkeypatch.setattr(realtime, "RESTART_DELAY", 0.05)
    m = mon()
    calls = []

    def flaky():
        calls.append(1)
        if len(calls) == 1:
            raise realtime.sqlite3.OperationalError("database is locked")

    m._thread("тест", flaky)
    assert wait_for(lambda: len(calls) == 2, 5)
    m.threads[-1].join(5)
    assert not m.threads[-1].is_alive() and len(calls) == 2      # отработал без ошибки — не перезапускается
    assert any("тест" in p for p in m.problems)


def test_heartbeat_survives_locked_database(mon, monkeypatch):
    m = mon()

    def locked(*a):
        raise realtime.sqlite3.OperationalError("database is locked")

    monkeypatch.setattr(m.db, "set_meta", locked)
    m._heartbeat()                                              # отметка «жив» — в следующий раз


# ---------- окно

@pytest.fixture(scope="module")
def app():
    return QApplication.instance() or QApplication([])


@pytest.fixture
def win(app, tmp_path, monkeypatch):
    said = []
    monkeypatch.setattr(gui, "confirm", lambda parent, text, title="": said.append(text) or True)
    monkeypatch.setattr(gui, "inform", lambda parent, text, error=False: said.append(text))
    monkeypatch.setattr(gui.restorepoint, "create", lambda desc: (False, "тест: точка не создаётся"))
    data = tmp_path / "data"
    data.mkdir()
    made = []

    def make(host: bool = False) -> gui.MainWindow:
        w = gui.MainWindow(data, host=host)
        w.said = said
        made.append(w)
        return w

    yield make
    for w in made:
        w.quitting = True       # окно со значком в трее при закрытии только прячется — база осталась бы открытой
        w.close()


def wait(w) -> None:
    assert w.task.wait(180_000)
    for _ in range(5):
        QApplication.processEvents()


def test_monitor_page_events_and_cure(win, tmp_path):
    w = win()
    bad = tmp_path / "drop" / "invoice.exe"
    bad.parent.mkdir()
    bad.write_bytes(b"MZ" + os.urandom(2048))
    finding = {"module": "files", "title": "Известное ВПО: Test.Harmless", "path": str(bad), "severity": "CRITICAL",
               "confidence": 100, "reasons": ["хеш совпал с базой (тест)"], "evidence": {}, "action": "quarantine"}
    m = realtime.Monitor(w.data, w.settings, w.db, roots=([], []))
    m._emit(realtime.Alert("file", Severity.CRITICAL, "Угроза в новом файле: invoice.exe", str(bad),
                           finding["reasons"], 0, ["quarantine", "allow"], finding))
    m._emit(realtime.Alert("status", Severity.INFO, "Монитор запущен (тест)", notify=False))
    page = w.monitor_page
    page.refresh(force=True)
    assert page.table.rowCount() == 2 and page.table.item(1, 2).text() == "Угроза в новом файле: invoice.exe"
    assert "выключена" in page.headline.text() and page.on_button.isEnabled() and not page.off_button.isEnabled()
    page.table.selectRow(1)
    text = page.detail.toPlainText()
    assert "хеш совпал с базой" in text and "Что можно сделать" in text
    assert page.acts["cure"].isEnabled() and page.acts["allow"].isEnabled()
    assert not page.acts["kill"].isEnabled() and not page.acts["resume"].isEnabled()
    page.cure()
    assert "в карантин: " + str(bad) in w.said[-1]
    wait(w)
    assert not bad.exists() and "✔ №1" in w.said[-1]
    assert w.db.ev_list()[1]["state"] == "обезврежено"
    page.table.selectRow(0)
    assert not page.acts["seen"].isEnabled()                              # служебное событие
    assert "Защита" in [n for n, _ in w.pages]


def test_monitor_no_windows_only_urgent_toasts(win):
    """Монитор в этом процессе: окон поверх работы нет. Уведомление внизу экрана — только о самом опасном
    (приостановленный процесс, критичная угроза); тревога без виновника (удалённые приманки) — значком и в списке.
    Щелчок по уведомлению открывает событие на странице «Защита», там — «Возобновить — это я»."""
    w = win(host=True)
    toasts = []

    class Tray:                                   # в offscreen трея нет — свой, записывающий уведомления
        def showMessage(self, title, text, icon, ms):
            toasts.append((title, text))

        def setIcon(self, icon):
            pass

        def setToolTip(self, text):
            pass

    w.tray, w.toggle_action = Tray(), gui.QAction("x", w)
    assert not hasattr(gui, "decide_dialog")      # окна решения поверх работы больше нет
    m = realtime.Monitor(w.data, w.settings, w.db, w.bridge.alert.emit, roots=([], []))
    m._emit(realtime.Alert("ransomware", Severity.HIGH, "Похоже на шифровальщик", "",
                           ["файл-приманка удалён", "Процесс не определён (тест)"], 0, []))
    QApplication.processEvents()
    assert not toasts and w.attention             # только красный значок и строка в «Защите»
    waiting = set(w.attention)
    p = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(40)"])
    try:
        realtime.suspend(p.pid)
        m._emit(realtime.Alert("process", Severity.CRITICAL, f"Запущен подозрительный процесс: python.exe (PID {p.pid})",
                               "", ["известное ВПО (тест)"], p.pid, ["kill", "resume"]))
        QApplication.processEvents()
        assert len(toasts) == 1 and "приостановлен" in toasts[0][1]
        w.open_toast_event()
        page = w.monitor_page
        assert w.stack.currentWidget() is page and page.current().pid == p.pid
        assert page.acts["resume"].isEnabled() and page.acts["kill"].isEnabled()
        page.act("resume")
        assert psutil.Process(p.pid).status() == psutil.STATUS_RUNNING
        assert w.db.ev_list()[0]["state"] == "возобновлён — это вы" and w.attention == waiting
        assert realtime._trusted(w.db, p.pid)
    finally:
        p.kill()


def test_switches_for_options_checkboxes_for_lists(win):
    """Настройки — переключатели (как в параметрах Windows 11), выбор в списке — флажки."""
    from PySide6.QtWidgets import QCheckBox, QStyle
    import design
    PM, style = QStyle.PixelMetric, design.Style()
    sw, box = design.switch("вкл"), QCheckBox("выбрать")
    assert (style.pixelMetric(PM.PM_IndicatorWidth, None, sw), style.pixelMetric(PM.PM_IndicatorHeight, None, sw)) == (40, 22)
    assert style.pixelMetric(PM.PM_IndicatorWidth, None, box) == 18
    w = win()
    for option in (w.scan_page.no_cache, w.scan_page.deep, w.quarantine_page.allow, w.settings_page.weak):
        assert design.is_switch(option)
    assert not design.is_switch(w.findings_page.check_all)


def test_scan_page_choices(win):
    """Карточки и плитки «Другие проверки» — один выбор; карточка запуска показывает выбранную и её параметры."""
    sp = win().scan_page
    tile = next(b for b in sp.choices.buttons() if b.property("kind") == "memory")
    tile.click()
    assert sp.kind.currentData() == "memory" and sp.other.isChecked() and sp.what.text() == "Процессы и память"
    assert not sp.deep.isHidden() and sp.paths.isHidden() and not sp.hint.isHidden()
    card = next(b for b in sp.choices.buttons() if b.property("kind") == "scan")
    card.click()
    assert sp.kind.currentData() == "scan" and card.isChecked() and not tile.isChecked()
    assert not sp.paths.isHidden() and sp.deep.isHidden() and card.icon.property("on")


def test_tray_icons_and_status(win):
    for state in gui.TRAY:
        assert not gui.shield_icon(state).isNull()
    w = win()
    db = w.db
    db.set_meta("monitor", '{"pid": %d, "at": "%s", "mode": "ограниченный: без прав администратора", "etw": false, '
                           '"lost": 0, "dropped": 0, "overflow": 3, "docs": ["D:\\\\Docs"], "drops": [], "decoys": 1, '
                           '"problems": ["тест"]}' % (os.getpid(), realtime.datetime.now().isoformat(timespec="seconds")))
    state, head, details = gui.monitor_status(db, None)
    assert state == "warn" and "работает" in head and "D:\\Docs" in details and "! тест" in details
    assert "Пропущено событий из-за нагрузки: 3" in details
    w.monitor_page.refresh()
    assert not w.monitor_page.on_button.isEnabled() and not w.monitor_page.off_button.isEnabled()
    w.overview.refresh_monitor()
    assert "Работает в ограниченном режиме" in w.overview.monitor.text()


def test_settings_monitor_folders(win, tmp_path, monkeypatch):
    """Выключение приманок в настройках убирает их — здесь из временной папки: настоящие «Документы» и другие папки
    пользователя тесты не трогают (там приманки его монитора)."""
    docs = user_folder(tmp_path) / "docs"
    docs.mkdir()
    monkeypatch.setattr(realtime, "watch_roots", lambda s: ([str(docs)], []))
    realtime.plant_decoys([str(docs)])
    w = win()
    sp = w.settings_page
    sp.folders.addItem(str(tmp_path))
    sp.decoys.setChecked(False)
    sp.save()
    s = config.load_settings(w.data)
    assert s.monitor_folders == [str(tmp_path)] and s.monitor_decoys is False
    assert not (docs / realtime.DECOY_NAME).exists()


def test_gui_offline_scan(win, target):  # noqa: F811
    w = win()
    sp = w.scan_page
    sp.kind.setCurrentIndex(sp.kind.findData("offline"))
    assert not sp.offline_box.isHidden() and sp.no_cache.isHidden() and sp.paths.isHidden()
    sp.target.clear()
    sp.start()
    assert "Выберите систему" in w.said[-1] and w.task is None
    sp.target.addItem("тест", str(target))
    sp.start()
    wait(w)
    log = sp.log.toPlainText()
    assert "Офлайн-проверка — начало" in log and "VICTIM-PC" in log and "Отчёт:" in log
    assert any("evil.exe" in f["path"].lower() for f in w.findings_page.findings)
    assert w.findings_page.report.currentText().split(" — ")[1] == "Офлайн-проверка"


def test_findings_quarantine_all_dangerous(win, tmp_path):
    """«Все опасные в карантин»: только «Высокий» и «Критично» — тем же планом с подтверждением, что и выбранные;
    «Средний» остаётся (там чаще ложные срабатывания). Нет опасных — нет кнопки."""
    import json
    w = win()
    bad = {}
    for sev in ("CRITICAL", "HIGH", "MEDIUM"):
        bad[sev] = tmp_path / "drop" / f"{sev.lower()}.exe"
        bad[sev].parent.mkdir(exist_ok=True)
        bad[sev].write_bytes(b"MZ" + os.urandom(2048))

    def report(name, sevs):
        p = tmp_path / name
        p.write_text(json.dumps({"findings": [
            {"module": "files", "title": f"Тест {s}", "path": str(bad[s]), "severity": s, "confidence": 90,
             "reasons": ["тест"], "evidence": {}, "action": "review" if s == "MEDIUM" else "quarantine"}
            for s in sevs]}), encoding="utf-8")
        return p

    page = w.findings_page
    page.load(report("all.json", bad))
    assert page.all_button.isVisibleTo(page) and "(2)" in page.all_button.text()
    page.cure_dangerous()
    plan = next(t for t in w.said if "Будет сделано" in t)
    assert str(bad["CRITICAL"]) in plan and str(bad["HIGH"]) in plan and str(bad["MEDIUM"]) not in plan
    wait(w)
    assert not bad["CRITICAL"].exists() and not bad["HIGH"].exists() and bad["MEDIUM"].exists()
    assert [f["severity"] for f in page.findings] == ["MEDIUM"] and not page.all_button.isVisibleTo(page)
    marks = {f["severity"]: f.get("resolved") for f in
             json.loads((tmp_path / "all.json").read_text(encoding="utf-8"))["findings"]}
    assert marks == {"CRITICAL": "quarantine", "HIGH": "quarantine", "MEDIUM": None}     # в отчёте — пометка
    assert "уже обезврежено, разрешено или удалено: 2" in page.summary.text()
    # «Средний» — по выбору и только после отдельного вопроса «всё равно в карантин?»
    page.table.selectRow(0)
    page.cure()
    assert any("не явное ВПО" in t and str(bad["MEDIUM"]) in t for t in w.said)
    wait(w)
    assert not bad["MEDIUM"].exists() and not page.findings and page.body.currentWidget() is page.empty
    # файл удалили не из окна — находка пропадает при открытии страницы
    gone = tmp_path / "drop" / "gone.exe"
    gone.write_bytes(b"MZ")
    bad["CRITICAL"] = gone
    page.load(report("gone.json", ["CRITICAL"]))
    assert len(page.findings) == 1
    gone.unlink()
    w.go(page)
    page.load(page.path)
    assert not page.findings and not page.all_button.isVisibleTo(page)


def test_findings_badge_follows_the_list(win, tmp_path):
    """Находки последнего отчёта обезвредил другой процесс (второе окно), пока это окно открыто: «Угрозы» пустые — и
    число на значке меню тоже 0, а не прежнее."""
    import json
    w = win()
    exe = tmp_path / "drop" / "x.exe"
    exe.parent.mkdir()
    exe.write_bytes(b"MZ" + os.urandom(2048))
    (w.data / "reports").mkdir(exist_ok=True)
    rep = w.data / "reports" / "scan-20261208-152736-quick.json"
    finding = {"module": "files", "title": "Тест", "path": str(exe), "severity": "MEDIUM", "confidence": 45,
               "reasons": ["тест"], "evidence": {}, "action": "review"}
    rep.write_text(json.dumps({"findings": [finding]}), encoding="utf-8")
    w.overview.refresh()
    tile = w.nav.tiles[w.stack.indexOf(w.findings_page)]
    assert tile.badge == 1
    rep.write_text(json.dumps({"findings": [{**finding, "resolved": "quarantine"}]}), encoding="utf-8")
    w.findings_page.load(rep)
    assert w.findings_page.findings == [] and tile.badge == 0


def test_findings_checkboxes(win, tmp_path, monkeypatch):
    """Флажки: отметить несколько находок и обезвредить именно их; «Выбрать все»; подробности — о выделенной строке."""
    import json
    errors = []                       # исключение в слоте Qt только печатается — тест его не заметил бы
    monkeypatch.setattr(sys, "excepthook", lambda *e: errors.append(e))
    w = win()
    paths = []
    for name in ("a.exe", "b.exe", "c.exe"):
        paths.append(tmp_path / "drop" / name)
        paths[-1].parent.mkdir(exist_ok=True)
        paths[-1].write_bytes(b"MZ" + os.urandom(2048))
    rep = tmp_path / "checks.json"
    rep.write_text(json.dumps({"findings": [
        {"module": "files", "title": f"Тест {p.name}", "path": str(p), "severity": "MEDIUM", "confidence": 45,
         "reasons": ["тест"], "evidence": {}, "action": "review"} for p in paths]}), encoding="utf-8")
    page = w.findings_page
    page.load(rep)
    assert page.cure_button.text() == "Обезвредить выбранные…" and not page.check_all.isChecked()
    page.table.item(0, 0).setCheckState(Qt.CheckState.Checked)
    page.table.item(2, 0).setCheckState(Qt.CheckState.Checked)
    page.table.selectRow(1)                                   # выделение строки не меняет отмеченные
    assert "(2)" in page.cure_button.text() and "b.exe" in page.detail.toPlainText()
    assert [f["path"] for f in page.selected()] == [str(paths[0]), str(paths[2])]
    page.check_all.click()
    assert len(page.checked()) == 3 and "(3)" in page.cure_button.text()
    page.check_all.click()
    assert page.checked() == [] and [f["path"] for f in page.selected()] == [str(paths[1])]
    page.table.item(0, 0).setCheckState(Qt.CheckState.Checked)
    page.table.item(2, 0).setCheckState(Qt.CheckState.Checked)
    page.cure()
    wait(w)
    assert not paths[0].exists() and paths[1].exists() and not paths[2].exists()
    assert [f["path"] for f in page.findings] == [str(paths[1])] and page.cure_button.text() == "Обезвредить выбранные…"
    assert not errors


def test_forced_quarantine_spares_windows_folder(tmp_path):
    """Принудительный карантин («всё равно в карантин?») не берёт файлы из папки Windows и записи автозапуска,
    которые отключаются только вручную; опасный сам по себе файл — и без него."""
    from avcore import quarantine
    from avcore.winapi import system_dir
    mine = tmp_path / "tool.exe"
    mine.write_bytes(b"MZ")
    f = lambda path, action="review", module="files", ev=None: {
        "module": module, "title": "t", "path": str(path), "severity": "MEDIUM", "confidence": 60,
        "reasons": [], "evidence": ev or {}, "action": action}
    notepad = Path(system_dir()) / "notepad.exe"
    assert quarantine.cure_plan([f(mine)])[0] == []
    assert quarantine.cure_plan([f(mine)], force=True)[0] == [(f(mine), "file")]
    assert quarantine.cure_plan([f(notepad)], force=True)[0] == []
    driver = f(mine, module="autoruns", ev={"category": "driver", "location": "x", "name": "y"})
    assert quarantine.cure_plan([driver], force=True)[0] == []


def test_logo_icons(app, tmp_path):
    """Значок окна, трея и .exe — логотип в размерах Windows; не полная защита — кружок цвета состояния в углу;
    make_icon.py собирает из логотипа .ico и картинки мастера установки."""
    import importlib.util
    icon = gui.shield_icon("full")
    assert {16, 32, 256} <= {s.width() for s in icon.availableSizes()}
    corner = gui.shield_icon("alert").pixmap(32, 32).toImage().pixelColor(19, 27)      # в кружке, мимо «!»
    assert corner.red() > 150 and corner.green() < 90
    assert gui.shield_icon("full").pixmap(32, 32).toImage().pixelColor(19, 27) != corner
    spec = importlib.util.spec_from_file_location("make_icon", Path(gui.__file__).parent / "packaging" / "make_icon.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    mod.main(str(tmp_path / "app.ico"))
    head = (tmp_path / "app.ico").read_bytes()[:6]
    assert struct.unpack("<HHH", head) == (0, 1, 8)
    assert {p.name for p in tmp_path.glob("wizard-*.png")} == {"wizard-small-58.png", "wizard-small-116.png",
                                                              "wizard-164.png", "wizard-328.png"}
