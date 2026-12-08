"""Тесты этапа 16: базы угроз через подписанный канал. Без сети и прав администратора, всё во временных папках:
репозиторий TUF из packaging/release.py с тестовыми ключами (root, targets, онлайн, ключ баз), сборщик
packaging/bases.py на образцах источников вместо загрузки, «выпуск bases» и метаданные — на локальном HTTP-сервере."""
import functools
import gzip
import hashlib
import importlib.util
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import zipfile
from datetime import datetime, timedelta, timezone
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace

import pytest
from securesystemslib.signer import CryptoSigner
from tuf.api.metadata import Metadata, Targets

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")      # окно — без экрана

from avcore import updater                                  # noqa: E402
from avcore.updater import UpdateError                      # noqa: E402

ROOT = Path(__file__).resolve().parent.parent


def _load(name: str, file: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / "packaging" / file)   # имя packaging занято PyPI
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


release = _load("av_release16", "release.py")


# ---------- задача 1: роль bases

def test_bases_role_in_snapshot(tmp_path):
    root, targets, online, bases_key = (CryptoSigner.generate_ed25519() for _ in range(4))
    repo = release.Repo.create(tmp_path / "repo", root, targets, online.public_key)
    release.sign_online(repo.path, online)
    release.add_delegation(repo, bases_key.public_key, targets)
    role = repo.latest("targets").signed.delegations.roles["bases"]
    assert (role.paths, role.terminating, role.threshold, role.keyids) == \
           (["bases/*"], True, 1, [bases_key.public_key.keyid])
    assert release.sign_online(repo.path, online)                      # targets новее — snapshot заново
    assert set(repo.latest("snapshot").signed.meta) == {"targets.json"}    # bases.json ещё нет
    md = Metadata(Targets(expires=release._expiry(7)))
    md.sign(bases_key)
    repo.write(md, "bases")
    assert release.sign_online(repo.path, online)
    assert repo.latest("snapshot").signed.meta["bases.json"].version == 1
    assert not release.sign_online(repo.path, online)                  # ничего не изменилось
    other = CryptoSigner.generate_ed25519()
    release.add_delegation(repo, other.public_key, targets)           # смена ключа баз: прежнего больше нет
    assert set(repo.latest("targets").signed.delegations.keys) == {other.public_key.keyid}


RULE = 'rule av_stage16_{0} {{ strings: $a = "AVSTAGE16{0}" condition: $a }}\n'


def zipped(name: str, text: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(name, text)
    return buf.getvalue()


# ---------- задача 2: правила YARA из архива

def test_yara_rules_from_zip(tmp_path):
    rules, good = tmp_path / "rules", tmp_path / "good.zip"
    good.write_bytes(zipped("packages/core/yara-rules-core.yar", RULE.format("core")))
    dest = updater.install_yara(rules, "core", updater.yara_rules(good))
    assert dest == rules / "yara-forge-core.yar" and b"AVSTAGE16core" in dest.read_bytes()
    (rules / "yara-forge-full.yar").write_text("old", encoding="ascii")        # другой пакет — убирается
    updater.install_yara(rules, "core", updater.yara_rules(good))
    assert sorted(p.name for p in rules.iterdir()) == ["yara-forge-core.yar"]
    bad = tmp_path / "bad.zip"
    bad.write_bytes(zipped("packages/core/yara-rules-core.yar", "rule broken {"))
    with pytest.raises(UpdateError, match="не компилируются"):
        updater.yara_rules(bad)
    page = tmp_path / "page.zip"
    page.write_bytes(b"<html>503</html>")
    with pytest.raises(UpdateError, match="не zip"):
        updater.yara_rules(page)
