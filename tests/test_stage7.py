"""Тесты этапа 7: поиск скрытого сравнением двух взглядов (cross-view).

Всё безвредно: перехваты и «скрытая» DLL — в памяти собственного дочернего процесса (testkit/rootsim.py),
куст реестра — отдельный файл приложения (RegLoadAppKey, в реестр Windows не попадает), расхождения файлов,
служб и задач — на синтетических данных. Скрытая служба создаётся и удаляется только в тесте от администратора.
"""
import ctypes
import glob
import os
import random
import struct
import subprocess
import sys
import tracemalloc
import winreg
from ctypes import wintypes
from pathlib import Path

import pytest

import cli
from avcore import crossview as X, hive, memory, rawdisk, report, winapi
from avcore.config import BUNDLED_RULES
from avcore.db import Database
from avcore.signatures import YaraEngine
from test_stage4 import FakeRegistry

ROOT = Path(__file__).resolve().parent.parent
adv = ctypes.WinDLL("advapi32", use_last_error=True)
adv.RegLoadAppKeyW.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(wintypes.HKEY), wintypes.DWORD, wintypes.DWORD,
                               wintypes.DWORD]
admin_only = pytest.mark.skipif(not winapi.is_admin(), reason="нужны права администратора")


def scanner(tmp_path):
    db = Database(tmp_path / "av.db")
    return X.files.FileScanner(db, YaraEngine([BUNDLED_RULES], tmp_path / "rules.compiled"), quick_filter=False,
                               max_size=2**20, use_cache=False, dedup_links=False)


def app_hive(path: Path) -> int:
    """Отдельный файл куста, открытый через RegLoadAppKey; выгружается при закрытии последнего дескриптора."""
    h = wintypes.HKEY()
    rc = adv.RegLoadAppKeyW(str(path), ctypes.byref(h), winreg.KEY_ALL_ACCESS, 0, 0)
    assert rc == 0, rc
    return h.value


class AppKeyApi:
    """Интерфейс LiveRegistry (subkeys/values/exists) поверх открытого куста приложения; корень — 'APP'."""

    def __init__(self, h):
        self.h, self.denied = h, []

    def _open(self, path):
        return winreg.OpenKey(self.h, path.partition("\\")[2])

    def subkeys(self, path):
        with self._open(path) as k:
            return [winreg.EnumKey(k, i) for i in range(winreg.QueryInfoKey(k)[0])]

    def values(self, path):
        with self._open(path) as k:
            return [winreg.EnumValue(k, i)[:2] for i in range(winreg.QueryInfoKey(k)[1])]

    def exists(self, path):
        try:
            self._open(path).Close()
            return True
        except FileNotFoundError:
            return False


def test_marvin32_and_log_replay(tmp_path):
    """Куст читается без API, журнал HvLE применяется к старой копии файла (сверка с тем, что видит Windows)."""
    path = tmp_path / "t.hiv"
    h = app_hive(path)
    for i in range(300):            # много подразделов — список ri/lh в несколько уровней
        with winreg.CreateKey(h, rf"Run\K{i:03d}") as k:
            winreg.SetValueEx(k, "Путь", 0, winreg.REG_SZ, "C:\\x\\" + "y" * i)
            winreg.SetValueEx(k, "n", 0, winreg.REG_DWORD, i)
    with winreg.CreateKey(h, "Run") as k:
        winreg.SetValueEx(k, "", 0, winreg.REG_EXPAND_SZ, r"%TEMP%\a.exe")
        winreg.SetValueEx(k, "abc", 0, winreg.REG_SZ, "ab")
    winreg.CloseKey(h)
    old = path.read_bytes()
    h = app_hive(path)
    winreg.DeleteKey(h, r"Run\K007")
    winreg.CreateKey(h, r"Run\Новый").Close()
    api = sorted(AppKeyApi(h).subkeys(r"APP\Run"))
    winreg.CloseKey(h)

    hv = hive.Hive(path.read_bytes())
    assert sorted(hv.subkeys("run")) == api and len(api) == 300
    assert hv.values("Run") == {"": r"%TEMP%\a.exe", "abc": "ab"}
    assert hv.values(r"Run\K005") == {"Путь": "C:\\x\\yyyyy", "n": None}
    assert hv.subkeys(r"Run\Нет") is None and hv.values("Нет") is None

    logs = [b for f in sorted(glob.glob(str(path) + ".LOG*")) if (b := Path(f).read_bytes())]
    replayed, applied = hive.replay(old, logs)
    assert applied >= 1 and sorted(hive.Hive(replayed).subkeys("Run")) == api
    assert hive.replay(path.read_bytes(), logs)[1] == 0          # всё уже в файле — применять нечего
    torn = [bytearray(b) for b in logs]
    for b in torn:
        b[600] ^= 0xFF                                           # испорченная запись не проходит хеш Marvin32
    assert hive.replay(old, [bytes(b) for b in torn])[1] == 0
    with pytest.raises(hive.HiveError):
        hive.Hive(b"\0" * 8192)


def test_log_replay_keeps_one_copy_of_the_hive(tmp_path):
    """Журнал применяется к одной копии куста: SOFTWARE весит больше 100 МБ, и лишняя копия при возврате поднимала
    пик памяти поиска руткитов до 500 МБ. Двоичные параметры по-прежнему отдаются как bytes."""
    path = tmp_path / "big.hiv"
    h = app_hive(path)
    with winreg.CreateKey(h, "Data") as k:
        for i in range(64):
            winreg.SetValueEx(k, f"blob{i}", 0, winreg.REG_BINARY, bytes([i]) * 2**17)
    winreg.CloseKey(h)
    old = path.read_bytes()
    h = app_hive(path)
    with winreg.CreateKey(h, "Data") as k:
        winreg.SetValueEx(k, "new", 0, winreg.REG_SZ, "x")
    winreg.CloseKey(h)
    logs = [b for f in sorted(glob.glob(str(path) + ".LOG*")) if (b := Path(f).read_bytes())]
    tracemalloc.start()
    try:
        replayed, applied = hive.replay(old, logs)
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert applied >= 1 and len(old) > 8 * 2**20
    assert peak < 1.5 * len(old), (peak, len(old))
    items = dict(hive.Hive(replayed).items("Data"))
    assert items["new"] == "x" and type(items["blob3"]) is bytes and items["blob3"] == b"\3" * 2**17


def test_corrupted_hive_raises_only_hive_error(tmp_path):
    """Испорченный куст (диск выключенной системы, подменённый файл) — только HiveError: её ловят офлайн-режим и
    cross-view и пишут «куст повреждён». Сырой struct.error или бесконечная рекурсия обрывали проверку."""
    path = tmp_path / "t.hiv"
    h = app_hive(path)
    for i in range(50):
        with winreg.CreateKey(h, rf"Run\K{i:02d}") as k:
            winreg.SetValueEx(k, "Путь", 0, winreg.REG_SZ, "C:\\x\\" + "y" * i)
    winreg.CloseKey(h)
    good = path.read_bytes()
    rnd = random.Random(7)
    for _ in range(3000):
        b = bytearray(good)
        for _ in range(rnd.randint(1, 8)):
            i = rnd.randrange(hive.BASE, len(b) - 4)
            b[i:i + 4] = rnd.choice([b"\xff\xff\xff\x7f", b"\x00\x00\x01\x00", rnd.randbytes(4)])
        try:
            hv = hive.Hive(bytes(b))
            for k in hv.subkeys("Run") or []:
                hv.items(rf"Run\{k}")
        except hive.HiveError:
            pass
    nk = hive.BASE + struct.unpack_from("<I", good, 0x24)[0] + 4
    lst = struct.unpack_from("<I", good, nk + 28)[0]
    b = bytearray(good)
    b[hive.BASE + lst + 4:hive.BASE + lst + 12] = b"ri" + struct.pack("<HI", 1, lst)   # список ссылается сам на себя
    with pytest.raises(hive.HiveError):
        hive.Hive(bytes(b)).subkeys("")
    with pytest.raises(hive.HiveError):
        hive.replay(b"regf", [])


def test_diff_hive_finds_hidden_key_and_value(tmp_path):
    """Файл куста на диске ↔ API: раздел и параметр, которых API не показывает, — находки; остальное совпадает."""
    path = tmp_path / "c.hiv"
    h = app_hive(path)
    for sub in ("Visible", "Hidden"):
        with winreg.CreateKey(h, rf"Run\{sub}") as k:
            winreg.SetValueEx(k, "ImagePath", 0, winreg.REG_SZ, rf"C:\{sub}.exe")
    with winreg.CreateKey(h, "Run") as k:
        winreg.SetValueEx(k, "Open", 0, winreg.REG_SZ, "a.exe")
        winreg.SetValueEx(k, "Secret", 0, winreg.REG_SZ, r"C:\evil.exe -q")
    winreg.CloseKey(h)
    raw = hive.Hive(path.read_bytes())       # «диск»: снимок до того, как «руткит» спрятал раздел и параметр
    h = app_hive(path)
    try:
        winreg.DeleteKey(h, r"Run\Hidden")
        with winreg.OpenKey(h, "Run", 0, winreg.KEY_SET_VALUE) as k:
            winreg.DeleteValue(k, "Secret")
        found = X.diff_hive(raw, AppKeyApi(h), "APP", [("Run", 1), ("Нет такого", 0)])
    finally:
        winreg.CloseKey(h)
    assert sorted(found) == [(r"APP\Run", "Secret", r"C:\evil.exe -q", r"C:\evil.exe -q"),
                             (r"APP\Run\Hidden", None, r"параметры: ImagePath=C:\Hidden.exe", r"C:\Hidden.exe")]


def test_find_hidden_synthetic():
    """Перебор номеров: живой процесс вне списка — находка; появившийся в повторном списке и завершившийся — нет."""
    before = {4: [8], 100: [104, 108]}
    state = {200: "alive", 204: "alive", 208: "denied", 212: "exited"}
    threads = {300: (400, True), 304: (100, True), 308: (500, False)}
    hidden, denied = X.find_hidden(before, lambda: {**before, 204: []}, [(600, "1.2.3.4:5 → 6.7.8.9:443"), (100, "x")],
                                   pid_probe=lambda n: state.get(n, "alive" if n in (400, 600) else None),
                                   tid_probe=lambda n: threads.get(n))
    assert set(hidden) == {200, 400, 600}
    assert "OpenProcess" in hidden[200][0] and "TID 300" in hidden[400][0] and "443" in " ".join(hidden[600])
    assert denied == [208]


def test_find_hidden_live():
    """На этой машине скрытых процессов нет: перебор PID/TID и соединения согласуются со списком ядра."""
    snap = lambda: {pid: v[3] for pid, v in memory.system_processes().items()}
    hidden, _ = X.find_hidden(snap(), snap, [])
    assert hidden == {}
    assert X.probe_pid(os.getpid()) == "alive" and X.probe_pid(1) is None
    assert X.probe_tid(ctypes.windll.kernel32.GetCurrentThreadId()) == (os.getpid(), True)


def test_jump_target_patterns():
    mem = {0x1000 + 6 + 0x10: (0x7FF612345678).to_bytes(8, "little"), 0x2000: (0x401000).to_bytes(4, "little")}
    read = lambda a, n: mem.get(a, b"")[:n]
    imm = (0x7FF6AABBCCDD).to_bytes(8, "little")
    assert X.jump_target(b"\xe9\x10\x00\x00\x00", 0x1000, True, read) == 0x1015
    assert X.jump_target(b"\xeb\xfe", 0x1000, True, read) == 0x1000
    assert X.jump_target(b"\xff\x25\x10\x00\x00\x00", 0x1000, True, read) == 0x7FF612345678
    assert X.jump_target(b"\xff\x25\x00\x20\x00\x00", 0x1000, False, read) == 0x401000
    assert X.jump_target(b"\x48\xb8" + imm + b"\xff\xe0", 0, True, read) == 0x7FF6AABBCCDD
    assert X.jump_target(b"\x49\xbb" + imm + b"\x41\xff\xe3", 0, True, read) == 0x7FF6AABBCCDD
    assert X.jump_target(b"\x68\x00\x10\x40\x00\xc3", 0, False, read) == 0x401000
    assert X.jump_target(b"\xb8\x26\x00\x00\x00\xba\xe8\xc4\x18\x0f\xff\xe2\xc2\x10\x00", 0, False, read) == 0x0F18C4E8
    assert X.jump_target(b"\x4c\x8b\xd1\xb8\x26\x00\x00\x00\x0f\x05\xc3", 0, True, read) is None   # обычная заглушка


def test_classify():
    signed = lambda p: {"status": "valid", "signer": "Google LLC"} if p.endswith("chrome.exe") else None
    base = {"export": "", "target": 0x1234, "owner": ""}
    assert X.classify({**base, "where": "image", "owner": r"C:\x\chrome.exe", "export": "NtOpenProcess"}, signed)[0] == 0
    assert X.classify({**base, "where": "image", "owner": r"C:\x\evil.dll"}, signed)[0] == 50
    assert X.classify({**base, "where": "unbacked", "export": "NtQuerySystemInformation"}, signed)[0] == 80
    assert X.classify({**base, "where": "unallocated"}, signed)[0] == 50
    assert X.classify({**base, "where": "", "export": "EtwEventWrite"}, signed)[0] == 60
    assert X.classify({**base, "where": "", "export": "DbgUiRemoteBreakin"}, signed)[0] == 0
    assert X.classify({**base, "where": "", "export": "RtlAllocateHeap"}, signed)[0] == 20


def test_simulator_detected():
    """testkit/rootsim.py: перехват NtQueryDirectoryFileEx, заглушка EtwEventWrite, DLL, вычеркнутая из PEB."""
    proc = subprocess.Popen([sys.executable, str(ROOT / "testkit" / "rootsim.py")], stdin=subprocess.PIPE,
                            stdout=subprocess.PIPE, text=True)
    try:
        line = proc.stdout.readline()        # «PID n ready …» — PID настоящего интерпретатора (лаунчер venv — родитель)
        assert " ready " in line, line
        pid = int(line.split()[1])
        r = X.inspect_process(pid, memory.system_processes()[pid][1])
    finally:
        proc.stdin.close()
        proc.wait(timeout=30)
    hooks = {h["export"]: h for h in r["hooks"]}
    assert hooks["NtQueryDirectoryFileEx"]["where"] == "unbacked"
    assert hooks["NtQueryDirectoryFileEx"]["patch"].startswith("48 b8")
    assert X.classify(hooks["NtQueryDirectoryFileEx"], lambda p: None)[0] == 80
    assert hooks["EtwEventWrite"]["where"] == "" and X.classify(hooks["EtwEventWrite"], lambda p: None)[0] == 60
    assert len(r["hooks"]) == 2 and not r["partial"]
    assert [os.path.basename(u[1]).lower() for u in r["unlinked"]] == ["dbghelp.dll"]


def test_compare_services():
    registry = {"Normal": 0x10, "Fs_Rec": 8, "Hidden": 0x10, "Bypass": 0x10, "Locked": 1}
    scm = {"Normal": True, "Leftover": True, "Stopped": False}
    errors = {"Hidden": 5, "Bypass": 1060, "Locked": 5}
    out, unknown = X.compare_services(registry, scm, errors.get, admin=True)
    got = {name: pts for name, pts, _ in out}
    assert got == {"Hidden": 70, "Locked": 70, "Bypass": 40, "Leftover": 30, "Stopped": 20} and not unknown
    out, unknown = X.compare_services(registry, scm, errors.get, admin=False)
    assert {n for n, _, _ in out} == {"Bypass", "Leftover", "Stopped"} and sorted(unknown) == ["Hidden", "Locked"]


def test_compare_tasks():
    t = X.TREE
    reg = FakeRegistry({
        rf"{t}\Ok": {"Id": "{1}", "SD": b"x", "Index": 3},
        rf"{t}\Tarrask": {"Id": "{2}", "Index": 3},
        rf"{t}\Folder": {},
        rf"{t}\Folder\Invisible": {"Id": "{3}", "SD": b"x"},
        rf"{t}\Locked\Task": {"Id": "{4}", "SD": b"x"},
        rf"{t}\NoFile": {"Id": "{5}", "SD": b"x"},
        rf"{t}\Orphan": {"Id": "{6}", "SD": b"x", "Index": 0},   # остаток удалённой задачи: нет Tasks\{6}
        **{rf"{X.TASKS}\{{{i}}}": {"Actions": b"a"} for i in range(1, 6)},
    })
    tree = X.tree_tasks(reg)
    assert tree == {r"\Ok": (True, "{1}"), r"\Tarrask": (False, "{2}"), r"\Folder\Invisible": (True, "{3}"),
                    r"\Locked\Task": (True, "{4}"), r"\NoFile": (True, "{5}")}
    com = {r"\ok", r"\nofile"}
    diffs = X.compare_tasks(tree, com, ["\\locked\\"], lambda p: p != r"\NoFile")
    assert {p: [s for s, _ in v] for p, v in diffs.items()} == {r"\Tarrask": [80], r"\Folder\Invisible": [60],
                                                                r"\NoFile": [30]}


def test_compare_dirs(tmp_path):
    """Имя есть в MFT, но не видно в папке — находка; служебные файлы NTFS в корне тома — нет."""
    (tmp_path / "a.txt").write_text("x")
    (tmp_path / "sub").mkdir()
    (tmp_path / "sub" / "b.txt").write_text("x")

    class FakeRaw:
        def listdir(self, d):
            names = {n: (1, 1) for n in os.listdir(d)}
            return {**names, "ghost.exe": (7, 2)} if d.endswith("sub") else names

    skipped = []
    found, count = X.compare_dirs(FakeRaw(), [(str(tmp_path), 1)], skipped)
    assert found == {str(tmp_path / "sub"): {"ghost.exe": (7, 2)}} and count == 2 and not skipped
    assert X.raw_only({"$MFT": 0, "$77hidden": 1, "a": 2}, {"A"}, volume_root=True) == {"$77hidden": 1}
    assert X.raw_only({"$MFT": 0}, set(), volume_root=False) == {"$MFT": 0}


def test_scan_on_this_pc(tmp_path, monkeypatch):
    """Живая система: все части отрабатывают без внутренних ошибок, отчёт строится, CLI работает."""
    db = Database(tmp_path / "av.db")
    try:
        r = X.scan(db, YaraEngine([BUNDLED_RULES], tmp_path / "rules.compiled"), max_size=50 * 2**20, workers=8)
    finally:
        db.close()
    rows = {row["check"]: row for row in r.inventory["crossview"]}
    assert set(rows) == {"Процессы", "Перехваты функций", "Скрытые DLL", "Службы", "Задачи планировщика", "Файлы",
                         "Реестр", X.KERNEL_ROW}                     # здесь драйвера этапа 15 нет — одна строка
    assert rows[X.KERNEL_ROW]["status"].startswith("не проверено")
    assert not [row for row in rows.values() if row["status"].startswith("ошибка")]
    assert rows["Процессы"]["hidden"] == 0
    if not winapi.is_admin():
        assert rows["Файлы"]["status"] == X.NEED_ADMIN and rows["Реестр"]["status"] == X.NEED_ADMIN
    assert not [f for f in r.findings if f.action == "quarantine"]
    html = report.render_html(r)
    assert "Поиск скрытого (cross-view)" in html

    data = tmp_path / "data"
    monkeypatch.setenv("AV_DATA_DIR", str(data))
    assert cli.main(["--data-dir", str(data), "rootkit"]) in (0, 1)
    assert list((data / "reports").glob("*rootkit.html"))


@admin_only
def test_hidden_service_admin(tmp_path):
    """Служба с правами, скрывающими её от администраторов: диспетчер служб её не показывает, раздел реестра есть."""
    sim = [sys.executable, str(ROOT / "testkit" / "rootsim.py")]
    subprocess.run(sim + ["service"], check=True, capture_output=True)
    try:
        findings, rows, _ = X.check_services(scanner(tmp_path), X.LiveRegistry(), True, [])
    finally:
        subprocess.run(sim + ["service-remove"], capture_output=True)
    mine = [f for f in findings if f.title == "Скрытая служба AvTestHiddenSvc"]
    assert mine and "SERVICE_QUERY_STATUS" in " ".join(mine[0].reasons)


@admin_only
def test_raw_views_admin(tmp_path):
    """От администратора: кусты с диска и индексы папок сравниваются с API без расхождений на чистой системе."""
    reg = X.LiveRegistry()
    findings, rows, skipped = X.check_registry(reg, True, [], scanner(tmp_path))
    assert "кустов сравнено" in rows[0]["count"] and not findings, [f.reasons for f in findings]
    raw = rawdisk.RawReader()
    try:
        names = raw.listdir(os.environ["SystemRoot"])
        assert "system32" in {n.lower() for n in names}
        ref = next(v for k, v in names.items() if k.lower() == "explorer.exe")
        assert raw.alive(os.path.join(os.environ["SystemRoot"], "explorer.exe"), ref)
    finally:
        raw.close()
