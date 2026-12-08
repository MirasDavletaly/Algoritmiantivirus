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

from avcore import updclient, versions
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
