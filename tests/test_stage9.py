"""Тесты этапа 9: офлайн-проверка Windows, которая не запущена.

Во временной папке собирается «выключенная Windows»: кусты SOFTWARE, SYSTEM и NTUSER.DAT (файлы приложения
через RegLoadAppKey — в реестр этого компьютера ничего не попадает), безвредный неподписанный PE (pytest.exe)
в автозапуске, задача, драйвер, настоящий каталог подписей. Проверка этой папки — как диска выключенной системы.
"""
import msvcrt
import os
import shutil
import subprocess
import sys
import winreg
from pathlib import Path

import pytest

import cli
from avcore import cmdline, crossview, offline, persistence, trust
from avcore.config import BUNDLED_RULES
from avcore.db import Database
from avcore.models import Severity
from avcore.signatures import YaraEngine
from test_stage7 import app_hive

ROOT = Path(__file__).resolve().parent.parent
UNSIGNED = Path(sys.executable).parent / "pytest.exe"   # безвредный неподписанный PE (лаунчер pip)
SID = "S-1-5-21-1-2-3-1001"
SYS32 = os.path.join(os.environ["SystemRoot"], "System32")
TASK_XML = """<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Settings><Enabled>true</Enabled></Settings>
  <Actions Context="Author"><Exec><Command>%ProgramData%\\upd.exe</Command><Arguments>-q</Arguments></Exec></Actions>
</Task>"""


def write_hive(path: Path, keys: dict) -> None:
    """{раздел: {параметр: значение}} → файл куста. int — REG_DWORD, bytes — REG_BINARY, «%» — REG_EXPAND_SZ."""
    path.parent.mkdir(parents=True, exist_ok=True)
    h = app_hive(path)
    try:
        for key, values in keys.items():
            with winreg.CreateKey(h, key) as k:
                for name, v in values.items():
                    typ = winreg.REG_DWORD if isinstance(v, int) else winreg.REG_BINARY if isinstance(v, bytes) else \
                        winreg.REG_MULTI_SZ if isinstance(v, list) else \
                        winreg.REG_EXPAND_SZ if "%" in v else winreg.REG_SZ
                    winreg.SetValueEx(k, name, 0, typ, v)
    finally:
        winreg.CloseKey(h)


def host_catalog(path: str) -> str:
    """Файл .cat этого компьютера, которым подписан path (None — файл подписан не каталогом)."""
    with open(path, "rb") as f:
        found = trust._verify_catalog(path, msvcrt.get_osfhandle(f.fileno()))
    return found and found[1]["catalog_file"]


@pytest.fixture(scope="module")
def target(tmp_path_factory) -> Path:
    """Папка с «выключенной Windows», системный диск которой был C:."""
    root = tmp_path_factory.mktemp("offline") / "disk"
    win, bob = root / "Windows", root / "Users" / "bob"
    nt, cv = r"Microsoft\Windows NT\CurrentVersion", r"Microsoft\Windows\CurrentVersion"
    tree = nt + r"\Schedule\TaskCache\Tree"
    write_hive(win / "System32" / "config" / "SOFTWARE", {
        nt: {"SystemRoot": r"C:\Windows", "ProductName": "Windows 10 Pro", "CurrentBuild": "26100",
             "DisplayVersion": "24H2", "UBR": 1000},
        cv: {"ProgramFilesDir": r"C:\Program Files", "ProgramFilesDir (x86)": r"C:\Program Files (x86)"},
        cv + r"\Run": {"Evil": r'"C:\Users\bob\AppData\Roaming\evil.exe" --hidden'},
        nt + r"\ProfileList": {"ProgramData": r"%SystemDrive%\ProgramData", "ProfilesDirectory": r"%SystemDrive%\Users"},
        nt + rf"\ProfileList\{SID}": {"ProfileImagePath": r"C:\Users\bob"},
        tree + r"\Upd": {"Id": "{1}", "SD": b"x", "Index": 3},
        tree + r"\Tarrask": {"Id": "{2}", "Index": 3},
        tree + r"\NoFile": {"Id": "{3}", "SD": b"x", "Index": 3},
        tree + r"\Orphan": {"Id": "{4}", "SD": b"x", "Index": 0},     # остаток удалённой задачи — не находка
        **{nt + rf"\Schedule\TaskCache\Tasks\{{{i}}}": {"Actions": b"a"} for i in (1, 2, 3)},
    })
    services = r"ControlSet002\Services"
    write_hive(win / "System32" / "config" / "SYSTEM", {
        "Select": {"Current": 2},
        r"ControlSet001\Services\Wrong": {"Type": 16, "Start": 2, "ImagePath": r"C:\wrong.exe"},
        services + r"\BadDrv": {"Type": 1, "Start": 1, "ImagePath": r"\SystemRoot\System32\drivers\baddrv.sys"},
        services + r"\UserSvc": {"Type": 16, "Start": 2, "ImagePath": r'"C:\Users\bob\AppData\Roaming\evil.exe" -k x'},
        r"ControlSet002\Control\ComputerName\ComputerName": {"ComputerName": "VICTIM-PC"},
        r"ControlSet002\Control\Session Manager\Environment": {"Path": r"%SystemRoot%\system32;%SystemRoot%",
                                                               "TEMP": r"%SystemRoot%\TEMP"},
    })
    write_hive(bob / "NTUSER.DAT", {r"Software\Microsoft\Windows\CurrentVersion\Run": {"Evil2": r"%APPDATA%\evil.exe"},
                                    "Environment": {"Codes": ["a", "b"]}})
    (bob / "AppData" / "Roaming").mkdir(parents=True)
    shutil.copy(UNSIGNED, bob / "AppData" / "Roaming" / "evil.exe")
    (win / "System32" / "drivers").mkdir(parents=True)
    shutil.copy(UNSIGNED, win / "System32" / "drivers" / "baddrv.sys")
    (win / "System32" / "Tasks").mkdir()
    (win / "System32" / "Tasks" / "Upd").write_bytes(TASK_XML.encode("utf-16"))
    shutil.copy(os.path.join(SYS32, "cmd.exe"), win / "System32" / "cmd.exe")
    cat = host_catalog(os.path.join(SYS32, "cmd.exe"))
    if cat:
        (win / offline.CATROOT).mkdir(parents=True)
        shutil.copy(cat, win / offline.CATROOT)
    return root


def test_hive_items_types(target):
    hv, _ = offline.load_hive(str(target / "Windows" / "System32" / "config" / "SOFTWARE"))
    items = dict(hv.items(r"Microsoft\Windows NT\CurrentVersion"))
    assert items["SystemRoot"] == r"C:\Windows" and items["UBR"] == 1000
    assert dict(hv.items(r"Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\Upd"))["SD"] == b"x"
    hv, _ = offline.load_hive(str(target / "Users" / "bob" / "NTUSER.DAT"))
    assert dict(hv.items("Environment"))["Codes"] == ["a", "b"] and hv.items("Нет") is None


def test_use_target_maps_paths(tmp_path):
    root = str(tmp_path / "disk") + "\\"
    try:
        cmdline.use_target("C:", root, {"SystemRoot": r"C:\Windows", "APPDATA": r"C:\Users\bob\AppData\Roaming",
                                        "PATH": r"C:\Windows\System32"})
        assert cmdline.WINDIR == root + "Windows" and cmdline.ROOT == root
        mapped = cmdline.host(r'"C:\Users\bob\a.exe" /x D:\data c:\b.txt')
        assert mapped == f'"{root}Users\\bob\\a.exe" /x D:\\data {root}b.txt'
        assert cmdline.host(mapped) == mapped                        # повторная замена ничего не портит
        assert cmdline.expand(r"%APPDATA%\x.exe") == root + r"Users\bob\AppData\Roaming\x.exe"
        assert cmdline.expand(r"%NOPE%\x") == r"%NOPE%\x"
        assert cmdline.normalize(r"\SystemRoot\System32\drivers\a.sys") == root + r"Windows\System32\drivers\a.sys"
        cmdline.use_target("E:", "E:\\", {"SystemRoot": r"E:\Windows"})
        assert cmdline.host(r"E:\Windows\x") == r"E:\Windows\x"     # цель на той же букве — пути не меняются
    finally:
        cmdline.use_live()
    assert cmdline.TARGET is None and cmdline.WINDIR.lower() == os.environ["SystemRoot"].lower()


def test_offline_registry_and_environment(target):
    reg = offline.OfflineRegistry(str(target / "Windows"))
    assert reg.ccs == "ControlSet002" and "UserSvc" in reg.subkeys(r"HKLM\SYSTEM\CurrentControlSet\Services")
    assert "Wrong" not in reg.subkeys(r"HKLM\SYSTEM\CurrentControlSet\Services")
    assert reg.value(r"HKLM\SYSTEM\CurrentControlSet\Services\BadDrv", "start") == 1   # имя без учёта регистра
    assert reg.exists(r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run") and not reg.exists(r"HKLM\SOFTWARE\Нет")
    drive, env = offline.environment(reg)
    assert drive == "C:" and env["PROGRAMDATA"] == r"C:\ProgramData" and env["PATH"] == r"C:\Windows\system32;C:\Windows"
    assert offline.describe(reg) == {"Система": "Windows 11 Pro 24H2 (сборка 26100.1000)", "Имя компьютера": "VICTIM-PC"}
    try:
        cmdline.use_target(drive, str(target), env)
        assert reg.profiles() == [(SID, str(target / "Users" / "bob"))]
        assert [u[:2] for u in reg.users()] == [(SID, "bob")]
        assert reg.value(rf"HKU\{SID}\Software\Microsoft\Windows\CurrentVersion\Run", "Evil2") == r"%APPDATA%\evil.exe"
    finally:
        cmdline.use_live()
    assert not reg.problems


def test_open_target_refuses_running_windows():
    with pytest.raises(ValueError, match="работающей Windows"):
        with offline.open_target(os.environ["SystemDrive"] + "\\"):
            pass


@pytest.mark.skipif(not host_catalog(os.path.join(SYS32, "cmd.exe")), reason="cmd.exe подписан не каталогом")
def test_target_catalogs(target):
    """Подпись каталогом проверяется по CatRoot целевой системы, а не по базе этого компьютера."""
    with offline.open_target(str(target)) as t:
        assert trust.CATALOGS and t.info["Каталогов подписей цели (файлов в них)"] == str(len(trust.CATALOGS))
        cmd = os.path.join(cmdline.SYSTEM32, "cmd.exe")
        assert host_catalog(cmd).lower().startswith(str(target).lower())
    assert trust.CATALOGS is None and cmdline.TARGET is None


def test_tasks_from_files_and_registry(target):
    with offline.open_target(str(target)) as t:
        c = offline.OfflineCollector(t.reg, True)
        c.tasks()
    by = {e.name: e for e in c.entries}
    assert by["Upd"].target == str(target / "ProgramData" / "upd.exe")      # переменные — целевой системы
    assert {n: [p for p, _ in by[n].forced] for n in ("Tarrask", "NoFile")} == {"Tarrask": [80, 30], "NoFile": [30]}
    assert by["Tarrask"].location == crossview.TREE + r"\Tarrask" and not c.skipped and "Orphan" not in by


def test_lnk_with_environment_block(tmp_path):
    """Ярлык с «%windir%» в пути: путь берётся из блока переменных окружения — офлайн раскроется по цели."""
    import pythoncom
    from win32com.shell import shell
    pythoncom.CoInitialize()
    link = pythoncom.CoCreateInstance(shell.CLSID_ShellLink, None, pythoncom.CLSCTX_INPROC_SERVER, shell.IID_IShellLink)
    link.SetPath(r"%windir%\System32\cmd.exe")
    link.SetArguments("/c echo 1")
    link.QueryInterface(pythoncom.IID_IPersistFile).Save(str(tmp_path / "a.lnk"), 0)
    path, args = persistence.read_lnk(str(tmp_path / "a.lnk"))
    assert path.lower() == r"%windir%\system32\cmd.exe" and args == "/c echo 1"
    with pytest.raises(ValueError):
        persistence.parse_lnk(b"MZ" + b"\0" * 100)
    data = (tmp_path / "a.lnk").read_bytes()
    for n in range(0x4C, len(data)):          # обрезанный ярлык в автозагрузке не обрывает сбор автозапуска
        try:
            persistence.parse_lnk(data[:n])
        except (ValueError, persistence.struct.error):   # их ловит Collector: «ярлык не прочитан»
            pass


def test_offline_scan_finds_autoruns_and_drivers(target, tmp_path):
    db = Database(tmp_path / "av.db")
    engine = YaraEngine([BUNDLED_RULES], tmp_path / "rules.compiled")
    try:
        with offline.open_target(str(target), workers=4) as t:
            r = persistence.scan(db, engine, max_size=50 * 2**20, workers=4, use_cache=False, reg=t.reg,
                                 cls=offline.OfflineCollector)
            d = offline.drivers_scan(db, engine, t.reg, max_size=50 * 2**20, workers=4)
    finally:
        db.close()
    evil = str(target / r"Users\bob\AppData\Roaming\evil.exe").lower()
    by = {f.title.rsplit(": ", 1)[1]: f for f in r.findings}
    assert by["Evil"].path.lower() == evil and by["Evil2"].path.lower() == evil
    assert any(f"HKU\\{SID}" in x for x in by["Evil2"].reasons)
    assert by["UserSvc"].severity >= Severity.MEDIUM and "BadDrv" in by
    assert "Wrong" not in by and "Tarrask" in by
    assert any("BITS" in s.path for s in r.skipped)
    (drv,) = [f for f in d.findings if "baddrv" in f.path.lower()]
    assert drv.path.lower().startswith(str(target).lower()) and any("зарегистрирован" in x for x in drv.reasons)
    assert not any("не найден" in x for x in drv.reasons)
    assert d.inventory["drivers"] and cmdline.TARGET is None


def test_cli_offline(target, tmp_path, monkeypatch):
    data = tmp_path / "data"
    monkeypatch.setenv("AV_DATA_DIR", str(data))
    assert cli.main(["--data-dir", str(data), "offline", "--list"]) == 0
    assert cli.main(["--data-dir", str(data), "offline", "--target", str(target), "--quick", "--workers", "4"]) == 1
    html = next((data / "reports").glob("*.html")).read_text(encoding="utf-8")
    assert "VICTIM-PC" in html and "evil.exe" in html
    assert cli.main(["--data-dir", str(data), "offline", "--target", os.environ["SystemDrive"] + "\\"]) == 2


@pytest.mark.skipif(not os.environ.get("AV_TEST_WMI_REPO"), reason="AV_TEST_WMI_REPO — папка с файлами репозитория WMI")
def test_wmi_repository_from_files(target, tmp_path):
    """Подписки WMI из файлов репозитория (INDEX.BTR, OBJECTS.DATA, MAPPING*.MAP) другой системы."""
    shutil.copytree(os.environ["AV_TEST_WMI_REPO"], tmp_path / "wbem" / "Repository")
    with offline.open_target(str(target)) as t:
        cmdline.SYSTEM32 = str(tmp_path)          # use_live() при выходе вернёт настоящий
        c = offline.OfflineCollector(t.reg, True)
        c.wmi()
    assert c.entries and not c.skipped and all(e.category == persistence.CAT_WMI for e in c.entries)


def test_winpe_media_folder(target, tmp_path):
    """build.ps1 -Stage: папка \\AV носителя (переносной Python + программа + базы) работает без venv — та же
    офлайн-проверка и меню. Сам образ WinPE (ADK, DISM) так не проверить — только загрузкой в ВМ."""
    av, data = tmp_path / "AV", tmp_path / "data"
    data.mkdir()
    build = ROOT / "winpe" / "build.ps1"
    p = subprocess.run(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(build), "-Stage", str(av),
                        "-Python", sys.executable, "-DataDir", str(data)], capture_output=True, timeout=600)
    assert p.returncode == 0, p.stderr.decode("cp866", "replace")
    assert (av / "python" / "python.exe").exists() and not (av / "python" / "Lib" / "site-packages" / "pytest").exists()
    env = {k: v for k, v in os.environ.items() if not k.startswith(("PYTHON", "VIRTUAL_ENV"))}
    run = lambda *a, **kw: subprocess.run(["cmd", "/c", str(av / "avscan.cmd"), *a], capture_output=True, env=env,
                                          encoding="utf-8", errors="replace", timeout=600, **kw)
    r = run("offline", "--target", str(target), "--quick", "--workers", "4")
    assert r.returncode == 1 and "VICTIM-PC" in r.stderr, r.stdout + r.stderr
    assert list((av / "data" / "reports").glob("*offline.html"))
    r = run(input="4\n")
    assert r.returncode == 0 and r.stdout.count("Выбор:") == 1 and "офлайн-проверка" in r.stdout, r.stdout + r.stderr


def test_find_targets_runs():
    roots, problems = offline.find_targets()
    assert all(os.path.normcase(os.path.join(r, "Windows")) != offline.running_windir() for r in roots)
    assert isinstance(problems, list)
