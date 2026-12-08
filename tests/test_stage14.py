"""Тесты этапа 14: сборка .exe, установка и права папок, запуск окна с запросом прав, удаление.

Без прав администратора: отказы установки/удаления, защита lock от чужих папок, закрытая папка данных (окно
просит UAC, консоль отказывает), автозапуск собранной программы — только из папки установки, проверка одного файла.
От администратора — установка из поддельной сборки во временные папки (без ярлыка, записи в реестре и задачи
автозапуска: настоящие не трогаются) с проверкой владельца и прав, затем удаление. Собранная программа
(packaging\\build.ps1) проверяется, если она есть: EICAR-подобный безвредный маркер через свои YARA-правила.
"""
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
from PySide6.QtWidgets import QApplication  # noqa: E402

import cli  # noqa: E402
import gui  # noqa: E402
from avcore import config, files, install, jobs, progupdate, realtime  # noqa: E402
from avcore.db import Database  # noqa: E402
from avcore.winapi import is_admin  # noqa: E402

ADMIN = is_admin()
BUILT = Path(os.environ.get("AV_BUILD") or Path.home() / "AntivirusBuild" / "dist" / "Antivirus")
MARKER = "AV-STAGE14-HARMLESS-TEST-MARKER-7f3c"


@pytest.fixture(scope="module")
def app():
    return QApplication.instance() or QApplication([])


@pytest.fixture
def frozen(monkeypatch, tmp_path):
    """Как будто это собранный avscan.exe в tmp_path\\app."""
    exe = tmp_path / "app" / "avscan.exe"
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "executable", str(exe))
    return exe


def test_gui_command_frozen(frozen):
    assert config.gui_command("--tray") == (str(frozen.with_name("avgui.exe")), ["--tray"])


def test_writable_false_when_write_denied(tmp_path):
    d = tmp_path / "locked"
    d.mkdir()
    assert config.writable(d)
    subprocess.run(["icacls", str(d), "/deny", "*S-1-1-0:(W)"], check=True, capture_output=True)
    try:
        assert not config.writable(d)
    finally:
        subprocess.run(["icacls", str(d), "/remove:d", "*S-1-1-0"], check=True, capture_output=True)


@pytest.fixture(autouse=True)
def keep_data_env(monkeypatch):
    """main() пишет --data-dir в AV_DATA_DIR — monkeypatch вернёт прежнее значение (или его отсутствие)."""
    monkeypatch.setenv("AV_DATA_DIR", "")       # запоминает исходное состояние, даже если переменной не было
    monkeypatch.delenv("AV_DATA_DIR")


def test_cli_refuses_locked_data(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(config, "writable", lambda d: False)
    assert cli.main(["--data-dir", str(tmp_path), "info"]) == 2
    assert "только администраторам" in capsys.readouterr().err


def test_gui_elevates_when_data_locked(app, monkeypatch, tmp_path):
    calls, said = [], []
    monkeypatch.setattr(gui, "is_admin", lambda: False)
    monkeypatch.setattr(config, "writable", lambda d: False)
    monkeypatch.setattr(gui, "elevate", lambda data, *extra: calls.append((data, extra)) or True)
    monkeypatch.setattr(gui, "inform", lambda parent, text, error=False: said.append((text, error)))
    monkeypatch.setattr(gui, "MainWindow", None)            # окно не должно создаваться
    assert gui.main(["--data-dir", str(tmp_path), "--tray"]) == 0
    assert calls == [(tmp_path, ("--tray",))] and not said
    monkeypatch.setattr(gui, "elevate", lambda data, *extra: False)      # отказ в окне UAC
    assert gui.main(["--data-dir", str(tmp_path)]) == 2
    assert said and said[0][1] and "только администраторам" in said[0][0]


def test_second_launch_shows_the_open_window(app, monkeypatch, tmp_path):
    """Второй запуск не открывает второе окно, а показывает первое; событие с тем же именем, созданное без прав
    администратора, для установленной программы чужое — ему показ не отдаётся."""
    import win32event
    data = tmp_path / "data"
    data.mkdir()
    assert not gui.show_running(data)
    event = gui.own_show_event(data)
    try:
        assert event and gui.own_show_event(data) is None             # второе окно событие не получает
        win = gui.MainWindow(data)
        win.listen_show(event)
        assert gui.show_running(data) and not win.isVisible()
        deadline = time.monotonic() + 5
        while not win.isVisible() and time.monotonic() < deadline:
            app.processEvents()
            time.sleep(0.05)
        assert win.isVisible()
        assert win32event.WaitForSingleObject(event, 0) != win32event.WAIT_OBJECT_0     # сигнал — один раз
        if not ADMIN:                         # установленная: окно с правами, чужое событие — без них
            monkeypatch.setattr(config, "writable", lambda d: False)
            assert not gui.show_running(data)
        win.drop_show()
        win.close()
    finally:
        event.Close()
    assert not gui.show_running(data)


def test_gui_main_does_not_open_a_second_window(app, monkeypatch, tmp_path):
    shown = []
    monkeypatch.setattr(gui, "show_running", lambda data: shown.append(data) or True)
    monkeypatch.setattr(gui, "MainWindow", None)            # окно не должно создаваться
    assert gui.main(["--data-dir", str(tmp_path)]) == 0 and shown == [tmp_path]
    shown.clear()
    monkeypatch.setattr(gui, "elevate", lambda data, *extra: True)
    monkeypatch.setattr(config, "writable", lambda d: False)
    monkeypatch.setattr(gui, "is_admin", lambda: False)
    assert gui.main(["--data-dir", str(tmp_path), "--tray"]) == 0 and shown == []      # монитор — не окно


def test_gui_uninstall(app, monkeypatch, tmp_path):
    calls, said, removed = [], [], []
    monkeypatch.setattr(gui, "elevate", lambda data, *extra: calls.append(extra) or True)
    monkeypatch.setattr(gui, "inform", lambda parent, text, error=False: said.append(text))
    monkeypatch.setattr(install, "uninstall", lambda target=None, data=None: removed.append(data) or ["удалено"])
    monkeypatch.setattr(gui, "is_admin", lambda: False)        # из «Приложений»: без прав → запрос UAC
    assert gui.main(["--data-dir", str(tmp_path), "--uninstall"]) == 0
    assert calls == [("--uninstall",)] and not removed
    monkeypatch.setattr(gui, "is_admin", lambda: True)
    monkeypatch.setattr(sys, "excepthook", sys.excepthook)      # main подменяет его — вернуть после теста
    monkeypatch.setattr(gui, "confirm", lambda parent, text, title="": False)
    assert gui.main(["--data-dir", str(tmp_path), "--uninstall"]) == 1 and not removed
    monkeypatch.setattr(gui, "confirm", lambda parent, text, title="": True)
    assert gui.main(["--data-dir", str(tmp_path), "--uninstall"]) == 0
    assert removed == [tmp_path] and said[-1] == "удалено"


def test_install_uninstall_refuse_without_admin(monkeypatch, tmp_path):
    monkeypatch.setattr(install, "is_admin", lambda: False)
    with pytest.raises(PermissionError):
        install.install(tmp_path, tmp_path / "t", tmp_path / "d")
    with pytest.raises(PermissionError):
        install.uninstall(tmp_path / "t", tmp_path / "d")


def test_install_stops_program_running_from_target(monkeypatch, tmp_path):
    """Установка поверх работающей программы (окно, монитор в трее) сама её останавливает, как обновление из программы,
    а не отказывает с «закройте её и повторите»; монитор потом запускает autostart."""
    import psutil
    p = subprocess.Popen([sys._base_executable, "-c", "import time; time.sleep(60)"])   # без venv-лаунчера: один процесс
    try:
        proc = psutil.Process(p.pid)
        proc.info = {"exe": sys._base_executable}                  # как у process_iter(["exe"]) в running_from
        monkeypatch.setattr(install, "is_admin", lambda: True)
        monkeypatch.setattr(install, "running_from", lambda folder: [proc])
        seen = []

        def stop_here(*a, **kw):                                   # дальше — права папок: проверено, что процесс уже снят
            seen.append(p.poll())
            raise RuntimeError("стоп")
        monkeypatch.setattr(install, "secure_dir", stop_here)
        src = tmp_path / "src"
        src.mkdir()
        for e in install.EXES:
            (src / e).write_bytes(b"")
        with pytest.raises(RuntimeError, match="стоп"):
            install.install(src, tmp_path / "t", tmp_path / "d")
        assert seen and seen[0] is not None
    finally:
        p.kill()


def test_install_needs_built_program(monkeypatch, tmp_path):
    monkeypatch.setattr(install, "is_admin", lambda: True)
    with pytest.raises(RuntimeError, match="собранная программа"):       # из исходников — не устанавливается
        install.install(None, tmp_path / "t", tmp_path / "d")
    with pytest.raises(FileNotFoundError, match="avgui.exe"):            # папка без avgui.exe / avscan.exe
        install.install(tmp_path, tmp_path / "t", tmp_path / "d")
    assert not (tmp_path / "t").exists()                                 # ничего не скопировано


def test_secure_dir_refuses_foreign_and_unsafe_places(tmp_path):
    """Корень диска и папки рядом с ним — не трогаются; чужая папка — не своя; в папку, вложенное в которую может
    удалить или переименовать пользователь (временная папка, «Документы»), программу и данные ставить нельзя:
    подменили бы всю папку, которой монитор доверяет."""
    foreign = tmp_path / "foreign"
    foreign.mkdir()
    (foreign / "notes.txt").write_text("чужое")
    assert not install._ours(foreign)
    for folder in (Path(tmp_path.anchor), Path(tmp_path.anchor) / "Users"):
        with pytest.raises(RuntimeError, match="не меняются"):
            install.secure_dir(folder, users_read=True)
    with pytest.raises(RuntimeError, match="не только администраторы"):
        install.secure_dir(tmp_path / "data", users_read=False)
    assert not (tmp_path / "data").exists()


def test_only_admins_write_reads_owner_and_dacl(tmp_path):
    """Кто может менять: файлы Windows и Program Files — только администраторы; свой файл пользователя — не только;
    в ProgramData пользователи создают папки, но не удаляют чужое; ссылка (junction) — не доверяется никогда."""
    import _winapi
    from avcore.winapi import REPLACE_MASK, path_only_admins_write, system_exe
    (tmp_path / "f.bin").write_bytes(b"x")
    assert path_only_admins_write(system_exe("kernel32.dll"))
    assert path_only_admins_write(os.environ.get("ProgramW6432", r"C:\Program Files"))
    assert not path_only_admins_write(str(tmp_path / "f.bin")) and not path_only_admins_write(str(tmp_path))
    pd = os.environ.get("ProgramData", r"C:\ProgramData")
    assert not path_only_admins_write(pd) and path_only_admins_write(pd, REPLACE_MASK)
    _winapi.CreateJunction(os.environ.get("ProgramW6432", r"C:\Program Files"), str(tmp_path / "j"))
    assert not path_only_admins_write(str(tmp_path / "j"), REPLACE_MASK)
    # причина — в сообщение установки: кто именно может писать
    from avcore.winapi import path_write_problem
    assert path_write_problem(system_exe("kernel32.dll")) == ""
    assert "S-1-5-32-545" in path_write_problem(pd)                    # «Пользователи» создают файлы в ProgramData
    assert "S-1-5-21-" in path_write_problem(str(tmp_path))             # владелец — сам пользователь
    assert "junction" in path_write_problem(str(tmp_path / "j"), REPLACE_MASK)


def test_cli_install_does_not_touch_data_folder_first(monkeypatch, tmp_path):
    """Чистый компьютер: avscan install не создаёт папку данных и не открывает в ней журнал и базу до установки. Иначе
    папка получала права ProgramData (писать могут все), а открытые в ней файлы не давали её отодвинуть — установка
    не проходила никогда («переименовать её не вышло»)."""
    import cli
    from avcore import install
    data, seen = tmp_path / "data", {}
    monkeypatch.setattr(install, "install", lambda source, target, d, **kw: seen.update(exists=d.exists(), data=d) or [])
    assert cli.main(["--data-dir", str(data), "install", "--target", str(tmp_path / "t")]) == 0
    assert seen == {"exists": False, "data": data}


def test_admin_loads_only_admin_written_compiled_rules(tmp_path, monkeypatch):
    """yara.load разбирает скомпилированные правила без проверок: процесс администратора не загружает файл, который
    мог записать пользователь, а компилирует правила из исходников заново."""
    import yara
    from avcore import signatures
    rules = tmp_path / "rules"
    rules.mkdir()
    (rules / "t.yar").write_text('rule T { strings: $a = "stage14-compiled" condition: $a }', encoding="utf-8")
    compiled = tmp_path / "rules.compiled"
    monkeypatch.setattr(signatures, "is_admin", lambda: False)
    signatures.YaraEngine([rules], compiled)
    assert compiled.exists()
    signatures.YaraEngine([rules], compiled)                 # без прав администратора — из кэша
    monkeypatch.setattr(signatures, "is_admin", lambda: True)
    monkeypatch.setattr(yara, "load", lambda **kw: pytest.fail("загружен файл, который мог записать пользователь"))
    engine = signatures.YaraEngine([rules], compiled)
    assert engine.match(b"xx stage14-compiled xx")


def test_running_from_matches_whole_folder(tmp_path):
    scripts = Path(sys.executable).parent
    p = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
    try:
        assert p.pid in {x.pid for x in install.running_from(scripts)}
        assert p.pid not in {x.pid for x in install.running_from(Path(str(scripts)[:-1]))}   # …\Script ≠ …\Scripts
    finally:
        p.kill()


def test_frozen_autostart_only_from_install_folder(frozen, monkeypatch):
    monkeypatch.setattr(install, "registered_target", lambda: None)
    with pytest.raises(PermissionError, match="установленной"):
        realtime.install_autostart(str(frozen.with_name("avgui.exe")), ["--tray"])
    monkeypatch.setattr(install, "registered_target", lambda: frozen.parent)
    monkeypatch.setattr(realtime, "_scheduler", lambda: (_ for _ in ()).throw(RuntimeError("дошло до планировщика")))
    with pytest.raises(RuntimeError, match="планировщика"):           # из папки установки проверка пропускает
        realtime.install_autostart(str(frozen.with_name("avgui.exe")), ["--tray"])


def test_scan_single_file(tmp_path):
    """Цель — файл, а не папка (avscan scan ФАЙЛ): до этапа 14 такие цели молча пропускались."""
    f = tmp_path / "one.txt"
    f.write_text("hello")
    data = tmp_path / "data"
    data.mkdir()
    db = Database(data / "av.db")
    try:
        engine, _, _ = jobs.prepare(data, db)
        result = files.scan([files.Target(str(f))], db=db, yara_engine=engine, profile="scan", quick_filter=False,
                            max_size=2**20, workers=1)
    finally:
        db.close()
    assert result.stats["files"] == 1 and result.stats["scanned"] == 1


def test_utf8_output_for_setup(tmp_path):
    """setup.exe (packaging\\setup.iss) задаёт AV_UTF8_OUTPUT и читает вывод avscan как UTF-8; без неё в трубу
    идёт кодировка ANSI, и ошибки установки в окне установщика были бы нечитаемы."""
    r = subprocess.run([sys.executable, str(Path(__file__).parent.parent / "cli.py"), "--help"], capture_output=True,
                       timeout=60, env={**os.environ, "AV_DATA_DIR": str(tmp_path), "AV_UTF8_OUTPUT": "1"})
    assert "Антивирусный сканер" in r.stdout.decode("utf-8")


@pytest.mark.skipif(not (BUILT / "avscan.exe").is_file(), reason="нет сборки: packaging\\build.ps1")
def test_built_exe_detects(tmp_path):
    """Собранный avscan.exe: свои YARA-правила из папки данных, хеш из базы, один файл и папка в аргументах."""
    import hashlib
    import json
    data, target = tmp_path / "data", tmp_path / "target"
    (data / "rules").mkdir(parents=True)
    target.mkdir()
    (data / "rules" / "stage14.yar").write_text(
        f'rule Stage14_Marker {{ strings: $m = "{MARKER}" condition: $m }}', encoding="utf-8")
    (target / "marker.txt").write_text(f"безвредный файл с маркером {MARKER}", encoding="utf-8")
    victim = tmp_path / "victim.bin"
    victim.write_bytes(os.urandom(4096))
    db = Database(data / "av.db")
    db.add_hashes([(hashlib.sha256(victim.read_bytes()).digest(), "Test.Harmless (тест)", "test")])
    db.close()
    r = subprocess.run([str(BUILT / "avscan.exe"), "--data-dir", str(data), "scan", str(target), str(victim)],
                       capture_output=True, timeout=300)
    assert r.returncode == 1, r.stderr.decode("cp1251", "replace")         # 1 — есть находки
    report = json.loads(max((data / "reports").glob("*.json"), key=os.path.getmtime).read_text(encoding="utf-8"))
    found = {Path(f["path"]).name: " ".join(f["reasons"]) for f in report["findings"]}
    assert set(found) == {"marker.txt", "victim.bin"}, found
    assert "Stage14_Marker" in found["marker.txt"] and "Test.Harmless" in found["victim.bin"]


def _aces(path: Path) -> tuple[str, dict[str, int]]:
    import win32security
    sd = win32security.GetNamedSecurityInfo(str(path), win32security.SE_FILE_OBJECT,
                                            win32security.OWNER_SECURITY_INFORMATION
                                            | win32security.DACL_SECURITY_INFORMATION)
    dacl, aces = sd.GetSecurityDescriptorDacl(), {}
    for i in range(dacl.GetAceCount()):
        (kind, _flags), mask, sid = dacl.GetAce(i)
        assert kind == 0, f"{path}: не только разрешающие записи"
        aces[win32security.ConvertSidToStringSid(sid)] = aces.get(win32security.ConvertSidToStringSid(sid), 0) | mask
    return win32security.ConvertSidToStringSid(sd.GetSecurityDescriptorOwner()), aces


@pytest.fixture
def admin_place(tmp_path):
    """Папка в ProgramData: вложенное в ней пользователи не удалят (во временной папке пользователя secure_dir
    справедливо откажет)."""
    place = Path(os.environ.get("ProgramData", r"C:\ProgramData")) / f"AvStage14Test-{os.getpid()}"
    place.mkdir()
    yield place
    subprocess.run([install.system_exe("cmd.exe"), "/d", "/c", "rmdir", "/s", "/q", str(place)], capture_output=True)


@pytest.mark.skipif(not ADMIN, reason="установка — только от имени администратора")
def test_install_locks_and_uninstall_removes(monkeypatch, tmp_path, admin_place):
    src, target, data = tmp_path / "build", admin_place / "target", admin_place / "data"
    (src / "_internal").mkdir(parents=True)
    for name in ("avgui.exe", "avscan.exe", "_internal/lib.txt"):
        (src / name).write_bytes(b"test")
    monkeypatch.setattr(install, "shortcut_path", lambda: tmp_path / "Антивирус.lnk")
    monkeypatch.setattr(install, "UNINSTALL_KEY", install.UNINSTALL_KEY + "Stage14Test")   # настоящую запись не трогать
    monkeypatch.setattr(realtime, "remove_autostart", lambda: False)                        # и настоящую задачу
    monkeypatch.setattr(realtime, "remove_decoys", lambda roots: 0)                         # и приманки в «Документах»
    monkeypatch.setattr(progupdate, "remove_task", lambda: False)                           # и задачу обновлений
    lines = install.install(src, target, data, autostart=False, shortcut=False, register=False)
    assert (target / "app" / "_internal" / "lib.txt").is_file() and any("скопирована" in x for x in lines)
    for path, users in ((target, True), (target / "app" / "avscan.exe", True), (data, False), (data / "reports", True)):
        owner, aces = _aces(path)
        assert owner == "S-1-5-32-544", path
        assert set(aces) == {"S-1-5-18", "S-1-5-32-544", *(["S-1-5-32-545"] if users else [])}, f"{path}: {aces}"
        assert aces.get("S-1-5-32-545", 0) & 0x2 == 0, f"{path}: у пользователей есть запись"   # FILE_WRITE_DATA
    lines = install.uninstall(target, data)
    assert not target.exists() and data.exists() and any("остались" in x for x in lines)


@pytest.mark.skipif(not ADMIN, reason="установка — только от имени администратора")
def test_install_moves_aside_untrusted_data_and_ignores_planted_links(monkeypatch, tmp_path, admin_place):
    """Папку данных заранее создал пользователь (полный доступ себе, подложенные правила, ссылка на чужую папку):
    её содержимому верить нельзя — она переименовывается целиком, новая создаётся с правами; по ссылке внутри ничего
    не меняется (icacls /T прошёл бы по ней)."""
    import _winapi
    src, target, data, outside = tmp_path / "build", admin_place / "target", admin_place / "data", tmp_path / "outside"
    src.mkdir()
    for name in ("avgui.exe", "avscan.exe"):
        (src / name).write_bytes(b"test")
    outside.mkdir()
    (outside / "victim.txt").write_text("не трогать")
    before = _aces(outside / "victim.txt")
    data.mkdir()
    (data / "settings.json").write_text("{}")
    (data / "rules.compiled").write_bytes(b"planted")
    subprocess.run([install.system_exe("icacls.exe"), str(data), "/grant", "*S-1-5-32-545:(OI)(CI)F"], check=True,
                   capture_output=True)
    _winapi.CreateJunction(str(outside), str(data / "link"))
    monkeypatch.setattr(realtime, "remove_autostart", lambda: False)
    monkeypatch.setattr(realtime, "remove_decoys", lambda roots: 0)
    lines = install.install(src, target, data, autostart=False, shortcut=False, register=False)
    assert any("переименована" in x for x in lines), lines
    assert not (data / "rules.compiled").exists() and not (data / "link").exists()
    assert set(_aces(data)[1]) == {"S-1-5-18", "S-1-5-32-544"}
    assert _aces(outside / "victim.txt") == before and list(admin_place.glob("data.untrusted-*"))


def test_shortcuts_start_menu_and_desktop(tmp_path):
    """Ярлыки в «Пуске» и на рабочем столе (пути — во временной папке, conftest) ведут на app\avgui.exe; ярлык с
    именем на другом языке (прошлая установка) заменяется; удаление ищет оба места и оба имени."""
    import _winapi
    import win32com.client
    target = tmp_path / "Antivirus"
    (target / "versions" / "1.0").mkdir(parents=True)
    _winapi.CreateJunction(str(target / "versions" / "1.0"), str(target / "app"))
    old = install.desktop_path().with_name("Antivirus.lnk" if install.desktop_path().name != "Antivirus.lnk"
                                           else "Антивирус.lnk")
    old.parent.mkdir(parents=True)
    old.write_bytes(b"")
    for path in (install.shortcut_path(), install.desktop_path()):
        install._shortcut(path, target)
        lnk = win32com.client.Dispatch("WScript.Shell").CreateShortcut(str(path))
        assert lnk.TargetPath.lower() == str(target / "app" / "avgui.exe").lower()
    assert not old.exists()
    assert {install.shortcut_path(), install.desktop_path()} <= set(install.shortcut_paths())
    assert old in install.shortcut_paths()


def test_setup_runs_the_installed_program_and_known_flags():
    """Кнопка «Открыть» в конце установки — app\avgui.exe (версии рядом, этап 17), а не avgui.exe в корне папки;
    флаги, которые setup.exe передаёт avscan install, есть в avscan."""
    import re
    iss = (Path(__file__).parent.parent / "packaging" / "setup.iss").read_text(encoding="utf-8")
    assert r'Filename: "{code:InstallDir}\app\avgui.exe"' in iss
    flags = set(re.findall(r"' (--no-[a-z]+)'", iss))
    assert flags >= {"--no-shortcut", "--no-desktop", "--no-autostart"}
    r = subprocess.run([sys.executable, str(Path(__file__).parent.parent / "cli.py"), "install", "--help"],
                       capture_output=True, timeout=60, env={**os.environ, "AV_UTF8_OUTPUT": "1"})
    assert all(f in r.stdout.decode("utf-8") for f in flags)


def test_program_name_from_one_place():
    """Имя на экране — APP_NAME (avcore/__init__.py): ярлыки, «Приложения», установщик (build.ps1 → /DAppName);
    прежние ярлыки «Antivirus»/«Антивирус» удаление и переустановка находят."""
    from avcore import APP_NAME, SETUP_FILE
    assert install.app_name() == APP_NAME and install.shortcut_path().name == f"{APP_NAME}.lnk"
    assert {"Antivirus.lnk", "Антивирус.lnk"} <= {p.name for p in install.shortcut_paths()}
    root = Path(__file__).parent.parent
    iss = (root / "packaging" / "setup.iss").read_text(encoding="utf-8")
    assert "AppName={#AppName}" in iss and "Антивирус" not in iss
    assert 'OutputBaseFilename={#StringChange(AppName, " ", "-")}-Setup' in iss
    assert SETUP_FILE == APP_NAME.replace(" ", "-") + "-Setup.exe"
    assert "/DAppName=$name" in (root / "packaging" / "build.ps1").read_text(encoding="utf-8-sig")
