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
builder = _load("av_bases", "bases.py")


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


def sha(i: int) -> str:
    return hashlib.sha256(str(i).encode()).hexdigest()


def md5(i: int) -> str:
    return hashlib.md5(str(i).encode()).hexdigest()


def mb_csv(n: int, start: int = 0) -> str:
    """Выгрузка MalwareBazaar: заголовок — строка-комментарий, как у настоящей."""
    head = ('# "first_seen_utc","sha256_hash","md5_hash","sha1_hash","reporter","file_name","file_type_guess",'
            '"mime_type","signature"\n')
    return head + "".join(f'"2026-12-01 00:00:00","{sha(i)}","{md5(i)}","-","r","f{i}.exe","exe","app","Fam{i % 3}"\n'
                          for i in range(start, start + n))


CSCB = ('# "first_seen_utc","cert_serial","cert_thumbprint","cert_thumbprint_algorithm","subject_cn","reason"\n'
        + "".join(f'"2026-01-01","0{i}","{hashlib.sha1(str(i).encode()).hexdigest()}","SHA1","Evil {i}","Malware"\n'
                  for i in range(4)))
LOL = json.dumps([
    {"Id": "d1", "Category": "vulnerable driver", "Verified": "TRUE", "Tags": ["vuln.sys"],
     "KnownVulnerableSamples": [{"SHA256": hashlib.sha256(b"v").hexdigest(), "MD5": hashlib.md5(b"v").hexdigest()}]},
    {"Id": "d2", "Category": "malicious", "Verified": "FALSE", "Tags": ["evil.sys"],
     "KnownVulnerableSamples": [{"SHA256": hashlib.sha256(b"e").hexdigest()}]}])
DROP4 = ('{"cidr":"192.0.2.0/24","sblid":"SBL1","rir":"arin"}\n'
         '{"type":"metadata","timestamp":1765000000,"records":1,"copyright":"(c) 2026 The Spamhaus Project SLU",'
         '"terms":"https://www.spamhaus.org/drop/terms/"}')                     # без перевода строки в конце
DROP6 = '{"cidr":"2001:db8::/32","sblid":"SBL2","rir":"ripencc"}\n'
ALL = sorted(["hashes-full.tsv.gz", "hashes-new.tsv.gz", "certs.tsv.gz", "drivers.tsv.gz", "network.jsonl.gz",
              "yara-core.zip", "yara-extended.zip", "yara-full.zip"])


class Feeds:
    """Источники вместо интернета: по части адреса — образец; остальное (прежний hashes-new с «выпуска») — настоящей
    загрузкой с локального сервера."""

    def __init__(self):
        self.calls = []
        self.data = {"full.csv.zip": zipped("full.csv", mb_csv(100)), "recent.csv": mb_csv(5, 100).encode(),
                     "cscb.csv": CSCB.encode(), "loldrivers": LOL.encode(), "drop_v4": DROP4.encode(),
                     "drop_v6": DROP6.encode(),
                     **{f"rules-{p}.zip": zipped(f"packages/{p}/yara-rules-{p}.yar", RULE.format(p))
                        for p in updater.YARA_PACKAGES}}

    def fetch(self, url, dest, label):
        self.calls.append(url)
        for part, body in self.data.items():
            if part in url:
                dest.write_bytes(body)
                return dest
        return updater.download(url, dest, label)


class _Handler(SimpleHTTPRequestHandler):
    def __init__(self, site, *a, **kw):
        self.site = site
        super().__init__(*a, **kw)

    def do_GET(self):
        self.site.requests.append(self.path)
        super().do_GET()

    def log_message(self, *a):
        pass


class Channel:
    """Репозиторий выпусков с ролью bases (тестовые ключи) и «выпуск bases»: web/repo — метаданные (как Pages),
    web/releases/bases — файлы баз (как выпуск GitHub); всё на локальном HTTP-сервере."""

    def __init__(self, path: Path):
        self.path, web = path, path / "web"
        self.root_key, self.targets_key, self.online_key, self.bases_key = (CryptoSigner.generate_ed25519()
                                                                             for _ in range(4))
        self.repo = release.Repo.create(web / "repo", self.root_key, self.targets_key, self.online_key.public_key)
        release.add_delegation(self.repo, self.bases_key.public_key, self.targets_key)
        release.sign_online(self.repo.path, self.online_key)
        self.assets = web / "releases" / "bases"
        self.assets.mkdir(parents=True)
        self.feeds, self.requests = Feeds(), []
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), functools.partial(_Handler, self, directory=str(web)))
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        url = f"http://127.0.0.1:{self.server.server_port}"
        self.meta_url, self.files_url = f"{url}/repo", f"{url}/releases"

    def build(self, now: datetime | None = None) -> list[str]:
        """Как bases.yml: собрать, «загрузить» изменившееся в выпуск, удалить ненужное → имена загруженных."""
        with tempfile.TemporaryDirectory(dir=self.path) as work:
            files, st = builder.collect(self.repo.path, Path(work), "test-key", self.files_url, self.feeds.fetch, now)
        up = builder.publish(self.repo.path, self.path / "out", files, st, self.bases_key, self.online_key)
        for p in up:
            shutil.move(p, self.assets / p.name)
        needed = builder.keep(self.repo.path)
        for p in self.assets.iterdir():
            if p.name not in needed:
                p.unlink()
        return sorted(p.name.split(".", 1)[1] for p in up)


@pytest.fixture
def channel(tmp_path):
    ch = Channel(tmp_path)
    yield ch
    ch.server.shutdown()
    ch.server.server_close()


# ---------- задача 3: сборка баз

def test_build_publishes_all_then_only_changes(channel):
    assert channel.build() == ALL
    md = channel.repo.latest("bases")
    assert md.signed.version == 1 and {p.split("/")[1] for p in md.signed.targets} == set(ALL)
    assert channel.repo.latest("snapshot").signed.meta["bases.json"].version == 1
    net = next(channel.assets.glob("*.network.jsonl.gz"))
    assert b"The Spamhaus Project" in gzip.decompress(net.read_bytes())          # их строка с копирайтом — как есть
    st = builder.load_state(channel.repo.path)
    assert st["counts"]["hashes-full.tsv.gz"] == 100 and st["counts"]["network.jsonl.gz"] == 2

    assert channel.build() == ["hashes-new.tsv.gz"]                              # в тот же день — только новое
    assert sum("drop_v4" in u for u in channel.feeds.calls) == 1                # DROP — не чаще раза в 20 часов
    channel.feeds.data["recent.csv"] = mb_csv(5, 300).encode()
    assert channel.build() == ["hashes-new.tsv.gz"]
    sha_new = channel.repo.latest("bases").signed.targets["bases/hashes-new.tsv.gz"].hashes["sha256"]
    new = gzip.decompress((channel.assets / f"{sha_new}.hashes-new.tsv.gz").read_bytes())
    assert len(new.splitlines()) == 10                                           # прежний файл + свежая выгрузка
    assert len(list(channel.assets.glob("*.hashes-new.tsv.gz"))) == 2            # текущий и предыдущий bases.json
    assert len(list(channel.repo.meta_dir.glob("*.bases.json"))) == 2

    channel.feeds.data["full.csv.zip"] = zipped("full.csv", mb_csv(120))
    later = builder._now() + timedelta(days=7, hours=1)
    assert channel.build(later) == ["hashes-full.tsv.gz", "hashes-new.tsv.gz"]  # неделя — новая полная копия


def test_build_refuses_bad_sources(channel):
    channel.build()
    channel.feeds.data["full.csv.zip"] = zipped("full.csv", mb_csv(80))          # меньше 90% прежней
    with pytest.raises(builder.BuildError, match="обрезанный"):
        channel.build(builder._now() + timedelta(days=8))
    channel.feeds.data["full.csv.zip"] = zipped("full.csv", mb_csv(100))
    channel.feeds.data["rules-full.zip"] = zipped("packages/full/yara-rules-full.yar", "rule broken {")
    with pytest.raises(builder.BuildError, match="YARA Forge full"):
        channel.build()
    channel.feeds.data["rules-full.zip"] = zipped("packages/full/yara-rules-full.yar", RULE.format("full"))
    channel.feeds.data["cscb.csv"] = CSCB.splitlines(keepends=True)[0].encode()  # только заголовок
    with pytest.raises(builder.BuildError, match="ни одной записи"):
        channel.build()
    assert channel.repo.latest("bases").signed.version == 1 and not list((channel.path / "out").iterdir())
