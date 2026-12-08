"""Тесты этапа 17: обновление программы из окна. Без прав администратора, всё во временных папках: версии рядом
(junction app), репозиторий TUF из packaging/release.py с тестовыми ключами, локальный HTTP-сервер."""
import os
import shutil

import pytest

from avcore import versions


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
