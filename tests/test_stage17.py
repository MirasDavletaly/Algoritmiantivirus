"""Тесты этапа 17: обновление программы из окна. Без прав администратора, всё во временных папках: версии рядом
(junction app), репозиторий TUF из packaging/release.py с тестовыми ключами, локальный HTTP-сервер."""
import functools
import importlib.util
import json
import os
import shutil
import threading
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
from securesystemslib.signer import CryptoSigner

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")      # окно — без экрана

from avcore import config, install, progupdate, updclient, versions
from avcore.updater import UpdateError

_spec = importlib.util.spec_from_file_location("av_release", Path(__file__).resolve().parent.parent / "packaging" /
                                               "release.py")      # имя packaging занято пакетом PyPI
release = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(release)


def make_version(root, v, files):
    d = root / "versions" / v
    for rel, data in files.items():
        (d / rel).parent.mkdir(parents=True, exist_ok=True)
        (d / rel).write_bytes(data)
    return d


# ---------- задача 1: версии рядом

def test_parse_versions():
    assert versions.parse("0.2") == versions.parse("0.2.0") < versions.parse("0.10.0")
    for bad in ("", "1", "1.x", "1.2.3.4.5", "v1.0", "1..2"):
        with pytest.raises(ValueError):
            versions.parse(bad)


def test_safe_rel():
    assert versions.safe_rel("_internal/PySide6/a.dll").parts == ("_internal", "PySide6", "a.dll")
    for bad in ("", "/x", "../x", "a/../b", "a/./b", "a//b", "a\\b", "C:x", "abusech.key", "ABUSECH.KEY",
                "con", "_internal/NUL.txt", "x ", "x.", "a/b:c"):
        with pytest.raises(ValueError):
            versions.safe_rel(bad)


def test_link_switch_and_repair(tmp_path):
    v1 = make_version(tmp_path, "1.0.0", {"avscan.exe": b"1"})
    v2 = make_version(tmp_path, "2.0.0", {"avscan.exe": b"2"})
    assert versions.current(tmp_path) is None
    versions.link(tmp_path, v1)
    assert versions.current(tmp_path).name == "1.0.0"
    versions.link(tmp_path, v2)
    assert versions.current(tmp_path).name == "2.0.0"
    assert (tmp_path / "app" / "avscan.exe").read_bytes() == b"2"
    assert not os.path.lexists(tmp_path / "app.old") and not os.path.lexists(tmp_path / "app.new")
    os.rename(tmp_path / "app", tmp_path / "app.old")          # сбой между переименованиями
    versions.repair(tmp_path)
    assert versions.current(tmp_path).name == "2.0.0"
    assert (v1 / "avscan.exe").read_bytes() == b"1"            # версии не тронуты


def test_link_refuses_real_folder(tmp_path):
    v1 = make_version(tmp_path, "1.0.0", {"avscan.exe": b"1"})
    (tmp_path / "app").mkdir()
    with pytest.raises(OSError):
        versions.link(tmp_path, v1)


def test_stage_and_cleanup(tmp_path):
    v1 = make_version(tmp_path, "1.0.0", {"avscan.exe": b"old", "_internal/same.dll": b"same",
                                         "abusech.key": b"KEY"})
    versions.link(tmp_path, v1)
    have = {m["sha256"]: v1 / rel for rel, m in versions.file_hashes(v1).items()}
    assert "abusech.key" not in versions.file_hashes(v1)
    new = {"avscan.exe": b"new", "_internal/same.dll": b"same", "_internal/add.dll": b"add"}
    dl = tmp_path / "dl"
    dl.mkdir()
    files = {}
    for rel, data in new.items():
        p = tmp_path / "src" / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
        files[rel] = {"sha256": versions.sha256_file(p), "size": len(data)}
        if files[rel]["sha256"] not in have:
            shutil.copyfile(p, dl / files[rel]["sha256"])
    v2 = versions.stage(tmp_path, "2.0.0", files, have, dl, v1)
    assert v2 == tmp_path / "versions" / "2.0.0"
    assert {rel: m["sha256"] for rel, m in versions.file_hashes(v2).items()} == \
           {rel: m["sha256"] for rel, m in files.items()}
    assert (v2 / "abusech.key").read_bytes() == b"KEY"

    (dl / files["_internal/add.dll"]["sha256"]).write_bytes(b"evil")      # подменённая загрузка
    with pytest.raises(ValueError):
        versions.stage(tmp_path, "3.0.0", files, have, dl, v1)
    assert not (tmp_path / "versions" / "3.0.0").exists()

    versions.link(tmp_path, v2)
    make_version(tmp_path, "0.9.0", {"avscan.exe": b"0"})
    versions.cleanup(tmp_path, {"2.0.0", "1.0.0"})
    assert sorted(p.name for p in (tmp_path / "versions").iterdir()) == ["1.0.0", "2.0.0"]
    versions.cleanup(tmp_path, set())                          # текущую не удаляет никогда
    assert sorted(p.name for p in (tmp_path / "versions").iterdir()) == ["2.0.0"]


# ---------- задача 2: репозиторий выпусков и клиент

def program(tag):
    return {"avscan.exe": f"scan {tag}".encode(), "avgui.exe": f"gui {tag}".encode(), "_internal/a.dll": b"a",
            "_internal/" + tag + ".dll": tag.encode()}


class _Handler(SimpleHTTPRequestHandler):
    def __init__(self, site, *a, **kw):
        self.site = site
        super().__init__(*a, **kw)

    def do_GET(self):
        self.site.requests.append(self.path)
        super().do_GET()

    def log_message(self, *a):
        pass


class Site:
    """Репозиторий выпусков на локальном HTTP-сервере, ключи — тестовые."""

    def __init__(self, path: Path):
        self.path = path
        self.root_key, self.targets_key, self.online_key = (CryptoSigner.generate_ed25519() for _ in range(3))
        self.repo = release.Repo.create(path / "repo", self.root_key, self.targets_key, self.online_key.public_key)
        release.sign_online(self.repo.path, self.online_key)
        self.requests = []
        self.server = ThreadingHTTPServer(("127.0.0.1", 0),
                                          functools.partial(_Handler, self, directory=str(self.repo.path)))
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.server.server_port}"

    def publish(self, version, files=None, channel="stable", **kw):
        src = self.path / "build" / version
        for rel, data in (files or program(version)).items():
            (src / rel).parent.mkdir(parents=True, exist_ok=True)
            (src / rel).write_bytes(data)
        hashes = versions.file_hashes(src)
        self.repo.add_release(version, hashes, src, self.targets_key, channel, **kw)
        release.sign_online(self.repo.path, self.online_key)
        return hashes

    def blob_requests(self):
        return {p.rsplit("/", 1)[1] for p in self.requests if "/blobs/" in p}


@pytest.fixture
def site(tmp_path, monkeypatch):
    s = Site(tmp_path)
    (tmp_path / "update_root.json").write_bytes(s.repo.root_bytes())
    monkeypatch.setattr(updclient, "ROOT_FILE", tmp_path / "update_root.json")
    monkeypatch.setattr(updclient, "mirrors", lambda: [s.url])
    yield s
    s.server.shutdown()
    s.server.server_close()


def test_check_finds_release_and_beta(site, tmp_path):
    hashes = site.publish("1.1.0", notes="Исправления")
    rel = updclient.check(tmp_path / "meta")
    assert (rel.version, rel.notes, rel.files, rel.mirror) == ("1.1.0", "Исправления", hashes, site.url)
    site.publish("1.2.0", channel="beta")
    assert updclient.check(tmp_path / "meta", "beta").version == "1.2.0"
    assert updclient.check(tmp_path / "meta", "stable").version == "1.1.0"
    site.publish("1.3.0")
    assert updclient.check(tmp_path / "meta", "beta").version == "1.3.0"      # stable новее beta — берётся она
    # недоступное зеркало — следующее
    assert updclient.check(tmp_path / "meta2", mirror_list=["http://127.0.0.1:1", site.url]).version == "1.3.0"


def test_tampered_manifest_rejected(site, tmp_path):
    site.publish("1.1.0")
    man = next((site.repo.targets_dir / "releases").glob("*.1.1.0.json"))
    man.write_bytes(man.read_bytes().replace(b"scan", b"evil"))
    with pytest.raises(UpdateError, match="does not match expected hash"):
        updclient.check(tmp_path / "meta")


def test_expired_timestamp_rejected(site, tmp_path):
    site.publish("1.1.0")
    release.sign_online(site.repo.path, site.online_key, days=-1, force=True)
    with pytest.raises(UpdateError, match="xpired"):
        updclient.check(tmp_path / "meta")


def test_foreign_root_rejected(site, tmp_path):
    site.publish("1.1.0")
    other = release.Repo.create(tmp_path / "other", *(CryptoSigner.generate_ed25519() for _ in range(2)),
                                CryptoSigner.generate_ed25519().public_key)
    updclient.ROOT_FILE.write_bytes(other.root_bytes())
    with pytest.raises(UpdateError, match="signed by 0"):
        updclient.check(tmp_path / "meta")


def test_unsafe_manifest_rejected(site, tmp_path):
    md = site.repo.latest("targets")
    files = {"avscan.exe": {"sha256": "0" * 64, "size": 1}, "avgui.exe": {"sha256": "1" * 64, "size": 1},
             "../evil.dll": {"sha256": "2" * 64, "size": 1}}
    site.repo.add_target(md, "releases/1.1.0.json", release._json({"version": "1.1.0", "files": files}))
    site.repo.add_target(md, "channels/stable.json", release._json({"version": "1.1.0"}))
    site.repo.sign_targets(md, site.targets_key)
    release.sign_online(site.repo.path, site.online_key)
    with pytest.raises(UpdateError, match="недопустимый путь"):
        updclient.check(tmp_path / "meta")


def test_download_blobs(site, tmp_path):
    hashes = site.publish("1.1.0")
    need = {m["sha256"]: m["size"] for m in hashes.values()}
    assert updclient.download_blobs(site.url, need, tmp_path / "dl") == sum(need.values())
    assert site.blob_requests() == set(need)
    site.requests.clear()
    assert updclient.download_blobs(site.url, need, tmp_path / "dl") == 0          # уже скачано и сверено
    assert site.blob_requests() == set()
    sha = hashes["avscan.exe"]["sha256"]
    (tmp_path / "dl" / sha).unlink()
    (site.repo.targets_dir / "blobs" / sha).write_bytes(b"scan 1.1.X")          # подменён на сервере
    with pytest.raises(UpdateError, match="SHA-256|больше"):
        updclient.download_blobs(site.url, need, tmp_path / "dl")
    assert sorted(p.name for p in (tmp_path / "dl").iterdir()) == sorted(set(need) - {sha})


# ---------- задача 3: порядок обновления

class FakeMonitor:
    healthy_result = running_result = True
    calls: list = []

    def __init__(self, data):
        pass

    def running(self):
        return self.running_result

    def stop(self, folders):
        type(self).calls.append("stop")

    def start(self):
        type(self).calls.append("start")
        return True

    def healthy(self, since, timeout=60):
        return self.healthy_result


@pytest.fixture
def installed(tmp_path, monkeypatch):
    """Установленная программа 1.0.0 (versions + app) и папка данных; самопроверка и монитор подменены."""
    root = tmp_path / "pf"
    versions.link(root, make_version(root, "1.0.0", {**program("1.0.0"), "abusech.key": b"KEY"}))
    monkeypatch.setattr(versions, "selftest", lambda vdir, data: (True, "ok"))
    mon = type("Mon", (FakeMonitor,), {"calls": []})
    monkeypatch.setattr(progupdate, "Monitor", mon)
    monkeypatch.setattr(progupdate, "install_root", lambda: None)       # не трогать настоящую установку
    return root, tmp_path / "data", mon


def names(root):
    return sorted(p.name for p in (root / "versions").iterdir())


def test_update_installs_only_changed_files(site, installed):
    root, data, mon = installed
    hashes = site.publish("1.1.0", notes="Новое")
    st = progupdate.run(data, config.Settings(update_mode="auto"), "auto", root)
    assert st["error"] is None and st["result"] == "Обновлено до 1.1.0" and st["available"] is None
    assert versions.current(root).name == "1.1.0" and names(root) == ["1.0.0", "1.1.0"]
    assert (root / "app" / "avscan.exe").read_bytes() == b"scan 1.1.0"
    assert (root / "app" / "abusech.key").read_bytes() == b"KEY"                    # не из выпуска — из текущей
    assert site.blob_requests() == {hashes[r]["sha256"] for r in ("avscan.exe", "avgui.exe", "_internal/1.1.0.dll")}
    assert mon.calls == ["stop", "start"]
    assert not (data / "updates" / "download").exists()
    assert progupdate.pop_notice(data) == "Обновлено до 1.1.0" and progupdate.pop_notice(data) is None
    site.publish("1.2.0")
    assert progupdate.run(data, config.Settings(), "install", root)["error"] is None
    assert versions.current(root).name == "1.2.0" and names(root) == ["1.1.0", "1.2.0"]    # текущая и предыдущая


def test_ask_and_manual_modes(site, installed):
    root, data, _ = installed
    site.publish("1.1.0")
    st = progupdate.run(data, config.Settings(), "auto", root)                       # «Спрашивать» — по умолчанию
    assert st["available"]["version"] == "1.1.0" and versions.current(root).name == "1.0.0"
    assert progupdate.pop_notice(data).startswith("Доступна версия 1.1.0")
    assert progupdate.run(data, config.Settings(), "auto", root).get("notice") is None   # не повторяется
    assert progupdate.run(data, config.Settings(update_mode="auto"), "check", root)["available"]
    assert versions.current(root).name == "1.0.0"
    site.requests.clear()
    progupdate.run(data, config.Settings(update_mode="manual"), "auto", root)
    assert site.requests == []                                                       # «Вручную» — без сети


def test_same_or_older_version_not_installed(site, installed):
    root, data, _ = installed
    site.publish("0.9.0")
    st = progupdate.run(data, config.Settings(update_mode="auto"), "install", root)
    assert st["available"] is None and st["result"] == "Установлена последняя версия"
    assert versions.current(root).name == "1.0.0" and names(root) == ["1.0.0"]


def test_failed_selftest_keeps_current(site, installed, monkeypatch):
    root, data, mon = installed
    site.publish("1.1.0")
    monkeypatch.setattr(versions, "selftest", lambda vdir, data: (False, "Traceback\nImportError: x"))
    st = progupdate.run(data, config.Settings(update_mode="auto"), "auto", root)
    assert "самопроверку" in st["error"] and "ImportError" in st["error"] and st["bad"] == ["1.1.0"]
    assert versions.current(root).name == "1.0.0" and names(root) == ["1.0.0"] and mon.calls == []
    assert progupdate.pop_notice(data).startswith("Обновление до 1.1.0 отменено")
    site.requests.clear()
    st = progupdate.run(data, config.Settings(update_mode="auto"), "auto", root)    # авто плохую не ставит
    assert st["error"] is None and "не прошла" in st["result"] and site.blob_requests() == set()


def test_unhealthy_monitor_rolls_back(site, installed):
    root, data, mon = installed
    site.publish("1.1.0")
    mon.healthy_result = False
    st = progupdate.run(data, config.Settings(), "install", root)
    assert "возвращена 1.0.0" in st["error"] and st["bad"] == ["1.1.0"]
    assert versions.current(root).name == "1.0.0" and names(root) == ["1.0.0"]
    assert mon.calls == ["stop", "start", "stop", "start"]


def test_monitor_not_running_is_not_started(site, installed):
    root, data, mon = installed
    site.publish("1.1.0")
    mon.running_result = False
    assert progupdate.run(data, config.Settings(), "install", root)["error"] is None
    assert mon.calls == ["stop"] and versions.current(root).name == "1.1.0"


def test_min_version_requires_installer(site, installed):
    root, data, _ = installed
    site.publish("1.1.0", min_version="1.0.5")
    st = progupdate.run(data, config.Settings(), "install", root)
    assert "установщик" in st["error"] and versions.current(root).name == "1.0.0"


def test_tampered_file_not_installed(site, installed):
    root, data, _ = installed
    hashes = site.publish("1.1.0")
    (site.repo.targets_dir / "blobs" / hashes["avgui.exe"]["sha256"]).write_bytes(b"gui 1.1.X")
    st = progupdate.run(data, config.Settings(), "install", root)
    assert "SHA-256" in st["error"] and versions.current(root).name == "1.0.0" and names(root) == ["1.0.0"]


def test_busy_defers_and_lock_refuses(site, installed):
    root, data, _ = installed
    site.publish("1.1.0")
    progupdate.set_busy(data, True)
    st = progupdate.run(data, config.Settings(update_mode="auto"), "auto", root)
    assert st["available"]["version"] == "1.1.0" and versions.current(root).name == "1.0.0"
    progupdate.set_busy(data, False)
    with progupdate._locked(data / "updates" / "lock"):
        with pytest.raises(UpdateError, match="уже идёт"):
            progupdate.run(data, config.Settings(update_mode="auto"), "auto", root)
    assert progupdate.run(data, config.Settings(update_mode="auto"), "auto", root)["error"] is None
    assert versions.current(root).name == "1.1.0"


def test_not_installed_checks_but_cannot_install(site, installed):
    _, data, _ = installed
    site.publish("1.1.0")
    st = progupdate.run(data, config.Settings(), "install")
    assert st["available"]["version"] == "1.1.0" and "установленной программе" in st["error"]


def test_request_file(tmp_path):
    progupdate.request(tmp_path, "install")
    assert progupdate.take_request(tmp_path) == ("install", None) and progupdate.take_request(tmp_path) is None
    progupdate.request(tmp_path, "install", 2)
    assert progupdate.take_request(tmp_path) == ("install", 2)
    for bad in ("rm -rf", "install x", "install 1 2"):
        (tmp_path / "updates" / "request").write_text(bad)
        assert progupdate.take_request(tmp_path) is None


def test_running_version_is_not_available(tmp_path):
    """Окно открыли раньше, чем задача записала итог установки (или поставили установщиком): «Установить» той же
    версии не предлагается."""
    progupdate.save_state(tmp_path, {"available": {"version": install.__version__}, "result": "Доступна версия"})
    st = progupdate.load_state(tmp_path)
    assert st["available"] is None and st["result"] == "Установлена последняя версия"
    progupdate.save_state(tmp_path, {"available": {"version": "9.9.9"}})
    assert progupdate.load_state(tmp_path)["available"]["version"] == "9.9.9"
    progupdate.save_state(tmp_path, {"available": {"version": "x"}})
    assert progupdate.load_state(tmp_path)["available"] is None


def test_install_request_reopens_window(site, installed, monkeypatch):
    root, data, _ = installed
    site.publish("1.1.0")
    seen = []
    monkeypatch.setattr(progupdate, "reopen_window",
                        lambda r, d, s: seen.append((r, s, progupdate.load_state(d).get("result"))))
    progupdate.run(data, config.Settings(), "check", root, session=3)
    assert seen == []
    progupdate.run(data, config.Settings(), "install", root, session=3)
    assert seen == [(root, 3, "Обновлено до 1.1.0")]                  # итог уже записан — окно не покажет старый


# ---------- задача 4: консоль

def test_cli_selftest(site, tmp_path, capsys):
    import cli
    data = tmp_path / "data"
    data.mkdir()
    assert cli.main(["--data-dir", str(data), "selftest"]) == 0         # root из сайта: подпись проверяется
    assert "самопроверка пройдена" in capsys.readouterr().out
    root = json.loads(updclient.ROOT_FILE.read_bytes())
    root["signed"]["expires"] = "2099-01-01T00:00:00Z"                  # подпись больше не сходится
    updclient.ROOT_FILE.write_text(json.dumps(root))
    assert cli.main(["--data-dir", str(data), "selftest"]) == 2


def test_cli_update_program_check(site, installed, capsys):
    import cli
    _, data, _ = installed
    site.publish("1.1.0")
    data.mkdir()
    assert cli.main(["--data-dir", str(data), "update-program", "--action", "check"]) == 0
    assert "Доступна версия 1.1.0" in capsys.readouterr().out
    progupdate.request(data, "install")         # окно попросило установить, а программа не установлена
    assert cli.main(["--data-dir", str(data), "update-program"]) == 2
    assert "установленной программе" in capsys.readouterr().err


# ---------- задача 5: установка по схеме «версии рядом»

def test_layout_migrates_flat_install_and_keeps_previous(tmp_path, monkeypatch):
    src, target = tmp_path / "build", tmp_path / "pf"
    for root, tag in ((src, "new"), (target, "flat")):
        for rel in ("avgui.exe", "avscan.exe", "_internal/lib.dll", "abusech.key"):
            (root / rel).parent.mkdir(parents=True, exist_ok=True)
            (root / rel).write_text(tag)
    (target / "notes.txt").write_text("чужое — не трогать")
    v = install.__version__
    lines = install._layout(src, target)
    assert any("переведена" in x for x in lines)
    assert sorted(p.name for p in target.iterdir()) == ["app", "notes.txt", "versions"]
    assert versions.current(target).name == v and (target / "app" / "avscan.exe").read_text() == "new"
    assert install.program_dir(target) == target / "app"
    install._layout(src, target)                                    # повторная установка той же версии
    assert names(target) == [v]
    versions.link(target, make_version(target, "0.0.1", {"avscan.exe": b"old"}))
    make_version(target, "0.0.0", {"avscan.exe": b"older"})
    install._layout(src, target)                                    # прежняя текущая остаётся для отката
    assert names(target) == sorted(["0.0.1", v]) and versions.current(target).name == v


def test_is_installed_accepts_version_folders(tmp_path, monkeypatch):
    root = tmp_path / "pf"
    versions.link(root, make_version(root, "1.0.0", {"avscan.exe": b"1"}))
    monkeypatch.setattr(install, "registered_target", lambda: root)
    assert install.is_installed(root) and install.is_installed(root / "app")
    assert install.is_installed(root / "versions" / "1.0.0")
    (tmp_path / "pfx").mkdir()
    assert not install.is_installed(tmp_path / "pfx") and not install.is_installed(tmp_path)


# ---------- задача 6: окно

@pytest.fixture
def win(tmp_path, monkeypatch):
    from PySide6.QtWidgets import QApplication
    import gui
    QApplication.instance() or QApplication([])
    said = []
    monkeypatch.setattr(gui, "confirm", lambda parent, text, title="": said.append(text) or True)
    monkeypatch.setattr(gui, "inform", lambda parent, text, error=False: said.append(text))
    data = tmp_path / "data"
    data.mkdir()
    w = gui.MainWindow(data)
    w.said = said
    yield w
    w.close()


def test_gui_update_card(win, monkeypatch):
    page = win.settings_page
    assert page.upd_mode.currentText() == "Спрашивать перед установкой"
    assert page.upd_status.text().startswith(f"Версия {install.__version__}")
    assert page.upd_install.isHidden() and win.overview.upd_banner.isHidden()
    if not updclient.configured():                # сборка без источника: почему проверка недоступна и что делать
        assert "release.ps1 init" in page.upd_status.text() and not page.upd_check.isEnabled()
    assert win.version_link.text() == f"Версия {install.__version__}"
    win.version_link.click()                      # номер версии внизу меню → «Обновления программы»
    assert win.stack.currentWidget() is page
    assert page.scroll.widget().layout().itemAt(1).widget() is page.prog        # первая карточка после заголовка
    progupdate.save_state(win.data, {"available": {"version": "9.9.9", "notes": "Быстрее проверка\nИсправления"},
                                     "result": "Доступна версия 9.9.9", "checked": "2026-12-08T12:00:00"})
    page.refresh_update()
    win.overview.refresh()
    assert win.version_link.text() == f"Версия {install.__version__} → 9.9.9"
    assert not page.upd_install.isHidden() and page.upd_install.text() == "Установить 9.9.9"
    assert "Быстрее проверка" in page.upd_notes.text()
    assert not win.overview.upd_banner.isHidden() and "9.9.9" in win.overview.upd_text.text()
    page.upd_mode.setCurrentIndex(1)
    page.upd_channel.setCurrentIndex(1)
    page.save()
    assert config.load_settings(win.data).update_mode == "auto"
    assert config.load_settings(win.data).update_channel == "beta"
    monkeypatch.setattr(progupdate, "task_exists", lambda: False)
    page.install_update()
    assert "только в установленной программе" in win.said[-1]
    ran = []
    monkeypatch.setattr(progupdate, "task_exists", lambda: True)
    monkeypatch.setattr(progupdate, "run_task", lambda: ran.append(1))
    page.install_update()
    action, session = progupdate.take_request(win.data)
    assert ran == [1] and action == "install" and isinstance(session, int)
    assert "откроется снова" in win.said[-1] and not page.upd_install.isEnabled()
    assert "откроется снова" in page.upd_status.text()


def test_gui_follows_update_state(win):
    """Итог пишет задача: окно показывает его само, без «Проверить обновления»."""
    page = win.settings_page
    progupdate.save_state(win.data, {"available": {"version": "9.9.9"}, "result": "Доступна версия 9.9.9"})
    win.tick()
    assert not page.upd_install.isHidden() and not win.overview.upd_banner.isHidden()
    page.upd_install.setEnabled(False)                                  # нажали «Установить»
    progupdate.save_state(win.data, {"available": None, "result": "Обновлено до 9.9.9"})
    win.tick()
    assert page.upd_install.isHidden() and win.overview.upd_banner.isHidden()


def test_gui_busy_flag(win):
    win.set_busy(True)
    assert progupdate.busy(win.data)
    win.set_busy(False)
    assert not progupdate.busy(win.data)


# ---------- задача 7: публикация

def test_prune_keeps_recent_and_channel_releases(site):
    site.publish("1.0.0")
    site.publish("1.1.0", channel="beta")
    site.publish("1.2.0")
    site.publish("1.3.0")
    blobs = site.repo.targets_dir / "blobs"
    before = set(os.listdir(blobs))
    dropped = release.prune(site.repo, 1, site.targets_key)
    assert dropped == ["1.0.0", "1.2.0"]                         # 1.1.0 остаётся: на неё указывает beta
    assert sorted(site.repo.releases()) == ["1.1.0", "1.3.0"]
    needed = set()
    for man in (site.repo.targets_dir / "releases").glob("*.json"):
        needed |= {m["sha256"] for m in json.loads(man.read_bytes())["files"].values()}
    assert set(os.listdir(blobs)) == needed and needed < before   # нужное оставшимся — на месте, лишнего нет
    assert len(list((site.repo.targets_dir / "releases").glob("*.json"))) == 2
    release.sign_online(site.repo.path, site.online_key)
    assert updclient.check(site.path / "meta").version == "1.3.0"
    assert updclient.check(site.path / "meta", "beta").version == "1.3.0"


def test_signing_keys_encrypted_with_password(tmp_path):
    key = release.new_key()
    release.save_key(key, tmp_path / "targets.pem", "пароль-1234")
    assert b"ENCRYPTED PRIVATE KEY" in (tmp_path / "targets.pem").read_bytes()
    signer = release.load_key(tmp_path / "targets.pem", "пароль-1234")
    assert signer.public_key.keyid == release.CryptoSigner(key).public_key.keyid
    with pytest.raises(SystemExit, match="неверный пароль"):
        release.load_key(tmp_path / "targets.pem", "другой")
    with pytest.raises(SystemExit, match="init"):
        release.load_key(tmp_path / "нет.pem", "пароль-1234")


def test_workflow_template_is_valid_yaml_shape():
    w = release.WORKFLOW
    assert "${{ secrets.ONLINE_KEY }}" in w and "tools/release.py online --repo ." in w
    assert "\t" not in w and "actions/deploy-pages@v5" in w


# ---------- от администратора (по разрешению пользователя): задача SYSTEM, закрытая папка программы

ADMIN = install.is_admin()
USERS, ADMINS, SYSTEM = "S-1-5-32-545", "S-1-5-32-544", "S-1-5-18"


def _aces(path: Path) -> tuple[str, dict[str, int]]:
    import win32security as ws
    sd = ws.GetNamedSecurityInfo(str(path), ws.SE_FILE_OBJECT,
                                 ws.OWNER_SECURITY_INFORMATION | ws.DACL_SECURITY_INFORMATION)
    dacl, aces = sd.GetSecurityDescriptorDacl(), {}
    for i in range(dacl.GetAceCount()):
        (kind, _), mask, sid = dacl.GetAce(i)
        assert kind == 0, f"{path}: не только разрешающие записи"
        aces[ws.ConvertSidToStringSid(sid)] = aces.get(ws.ConvertSidToStringSid(sid), 0) | mask
    return ws.ConvertSidToStringSid(sd.GetSecurityDescriptorOwner()), aces


@pytest.fixture
def admin_place():
    """Папка в ProgramData (secure_dir требует родителя, где вложенное меняют только администраторы)."""
    import subprocess
    place = Path(os.environ.get("ProgramData", r"C:\ProgramData")) / f"AvStage17Test-{os.getpid()}"
    place.mkdir()
    yield place
    subprocess.run([install.system_exe("cmd.exe"), "/d", "/c", "rmdir", "/s", "/q", str(place)], capture_output=True)


@pytest.mark.skipif(not ADMIN, reason="задача от SYSTEM — только от администратора")
def test_update_task_runs_as_system(monkeypatch, admin_place):
    import time
    monkeypatch.setattr(progupdate, "TASK_NAME", f"AvStage17Test-{os.getpid()}")      # настоящую задачу не трогать
    probe = admin_place / "probe.cmd"
    probe.write_text('@whoami /user /fo csv /nh > "%~dp0who.txt"\r\n@echo %* > "%~dp0args.txt"\r\n', encoding="ascii")
    progupdate.install_task(str(probe), admin_place / "data")
    try:
        d = progupdate._task().Definition
        assert (d.Principal.LogonType, d.Principal.RunLevel) == (5, 1)       # служебная учётная, наивысшие права
        assert d.Triggers.Item(1).Type == 2 and d.Settings.StartWhenAvailable    # ежедневно, пропущенный — потом
        assert d.Triggers.Item(1).Repetition.Interval == "PT4H"
        progupdate.run_task()
        for _ in range(150):
            if (admin_place / "args.txt").exists():
                break
            time.sleep(0.2)
        assert SYSTEM in (admin_place / "who.txt").read_text(encoding="ascii", errors="replace")
        assert "update-program" in (admin_place / "args.txt").read_text(encoding="ascii", errors="replace")
    finally:
        assert progupdate.remove_task()
    assert not progupdate.task_exists() and not progupdate.remove_task()


@pytest.mark.skipif(not ADMIN, reason="закрытая папка программы — только от администратора")
def test_update_switches_inside_locked_install(site, installed, monkeypatch, tmp_path, admin_place):
    from avcore import realtime
    _, _, mon = installed                                   # самопроверка и монитор подменены
    monkeypatch.setattr(install, "shortcut_path", lambda: tmp_path / "Антивирус.lnk")        # настоящий ярлык,
    monkeypatch.setattr(install, "UNINSTALL_KEY", install.UNINSTALL_KEY + "Stage17Test")    # запись «Приложения»,
    monkeypatch.setattr(realtime, "remove_autostart", lambda: False)                         # задачи и приманки
    monkeypatch.setattr(realtime, "remove_decoys", lambda roots: 0)                          # не трогаются
    monkeypatch.setattr(progupdate, "remove_task", lambda: False)
    src, target, data = tmp_path / "build", admin_place / "target", admin_place / "data"
    cur = install.__version__
    for rel, body in {**program(cur), "abusech.key": b"KEY"}.items():
        (src / rel).parent.mkdir(parents=True, exist_ok=True)
        (src / rel).write_bytes(body)
    install.install(src, target, data, autostart=False, shortcut=False, register=False)
    assert versions.current(target).name == cur
    new = ".".join(str(int(x) + (i == 1)) for i, x in enumerate(cur.split(".")))        # 0.1.0 → 0.2.0
    site.publish(new)
    st = progupdate.run(data, config.Settings(), "install", target)
    assert st["error"] is None and versions.current(target).name == new and names(target) == sorted([cur, new])
    assert (target / "app" / "abusech.key").read_bytes() == b"KEY" and mon.calls == ["stop", "start"]
    for path in (target / "versions" / new, target / "app" / "avscan.exe", target / "app" / "_internal" / "a.dll"):
        owner, aces = _aces(path)                           # новая версия унаследовала права закрытой папки
        assert owner in (ADMINS, SYSTEM) and set(aces) == {SYSTEM, ADMINS, USERS}, f"{path}: {aces}"
        assert aces[USERS] & 0x2 == 0, f"{path}: у пользователей есть запись"
    lines = install.uninstall(target, data)
    assert not target.exists() and data.exists() and any("удалена" in x for x in lines)


def test_gui_refreshes_icons_after_update(win, monkeypatch):
    """После обновления Проводник показывает значок из кэша (бывал пустой) — окно просит обновить значки, один раз."""
    import gui
    from datetime import datetime
    calls = []
    monkeypatch.setattr(gui, "refresh_icons", lambda: calls.append(1))
    win.tick()
    assert calls == []
    progupdate.save_state(win.data, {"current": install.__version__,
                                     "updated": datetime.now().isoformat(timespec="seconds")})
    win.tick()
    win.tick()
    assert calls == [1] and gui.just_updated(progupdate.load_state(win.data))
    assert not gui.just_updated({"current": install.__version__, "updated": "2020-01-01T00:00:00"})
    assert not gui.just_updated({"current": "0.0.1", "updated": datetime.now().isoformat()})


def test_release_repo_keeps_files_byte_for_byte(tmp_path):
    """Файлы выпусков в git — байт в байт. С core.autocrlf=true git менял CRLF на LF в лицензиях и
    THIRD-PARTY-NOTICES.txt, Pages отдавал изменённые файлы, и программа отказывалась ставить 0.2.3 («не совпал
    SHA-256»). stage сохраняет байты как есть и не даёт отправить файл, содержимое которого не совпадает с хешем
    в имени."""
    import hashlib
    import subprocess
    repo = tmp_path / "updates"
    blobs = repo / "targets" / "blobs"
    blobs.mkdir(parents=True)

    def git(*args):
        subprocess.run(["git", *args], cwd=repo, check=True, capture_output=True)
    git("init", "-q")
    git("config", "core.autocrlf", "true")
    data = b"License\r\nline two\r\n"
    name = hashlib.sha256(data).hexdigest()
    (blobs / name).write_bytes(data)
    (repo / "targets" / "releases").mkdir()
    rel = b'{"version": "1.0"}\r\n'
    (repo / "targets" / "releases" / f"{hashlib.sha256(rel).hexdigest()}.1.0.json").write_bytes(rel)
    git("add", "-A")                                   # как было: git сохранил LF вместо CRLF
    assert len(release.bad_targets(repo)) == 2
    release.stage(repo)
    assert release.bad_targets(repo) == []
    (blobs / ("0" * 64)).write_bytes(b"not this hash")
    with pytest.raises(SystemExit, match="0000000000"):
        release.stage(repo)
