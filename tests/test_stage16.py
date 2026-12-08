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

from avcore import bases, config, updater, updclient        # noqa: E402
from avcore.db import EICAR_SHA256, Database               # noqa: E402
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
def channel(tmp_path, monkeypatch):
    ch = Channel(tmp_path)
    (tmp_path / "update_root.json").write_bytes(ch.repo.root_bytes())
    monkeypatch.setattr(updclient, "ROOT_FILE", tmp_path / "update_root.json")
    monkeypatch.setattr(updclient, "bases_mirrors", lambda: [(ch.meta_url, ch.files_url)])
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


@pytest.fixture
def client(tmp_path):
    data = tmp_path / "data"
    data.mkdir()
    db = Database(data / "av.db")
    yield data, db
    db.close()


def pull(client, package="core", only=None):
    data, db = client
    said = []
    ok = bases.update(db, data, package, only, lambda text, good: said.append((text, good)))
    return ok, said


# ---------- задача 4: программа берёт базы из канала

def test_mirror_list_formats():
    updclient.MIRRORS_FILE.write_text(json.dumps([
        "https://a.example/", {"metadata": "https://b.example", "bases": "https://github.com/o/r/releases/download/"},
        {"metadata": "http://c.example", "bases": "https://d.example"}, {"metadata": "https://e.example"}, 5]),
        encoding="utf-8")
    assert updclient.mirrors() == ["https://a.example", "https://b.example", "https://e.example"]
    assert updclient.bases_mirrors() == [("https://b.example", "https://github.com/o/r/releases/download")]


def test_client_applies_then_downloads_only_changes(channel, client):
    data, db = client
    channel.build()
    channel.requests.clear()
    ok, said = pull(client)
    assert ok and len(said) == 6 and all(good for _, good in said)
    assert db.lookup_hash(bytes.fromhex(sha(0)), b"") == ("Fam0", "MalwareBazaar")
    assert db.cert_count() == 4 and db.driver_count() == 3 and db.net_count() == 2
    assert b"AVSTAGE16core" in (data / "rules" / "yara-forge-core.yar").read_bytes()
    assert not any("yara-full" in r or "yara-extended" in r for r in channel.requests)    # только свой пакет YARA
    built = datetime.fromisoformat(db.get_meta("bases_built"))
    assert abs(datetime.now(timezone.utc) - built) < timedelta(minutes=5) and db.get_meta("bases_error") == ""

    channel.feeds.data["recent.csv"] = mb_csv(5, 300).encode()
    channel.build()
    channel.requests.clear()
    ok, said = pull(client)
    files = [r for r in channel.requests if r.startswith("/releases/")]
    assert ok and len(files) == 1 and files[0].endswith(".hashes-new.tsv.gz")
    assert db.lookup_hash(bytes.fromhex(sha(300)), b"")
    ok, said = pull(client)
    assert ok and len(said) == 1 and "уже последние" in said[0][0]


def test_full_copy_replaces_only_malwarebazaar(channel, client):
    data, db = client
    db.add_hashes([(b"\x01" * 32, "свой", "manual")])
    channel.build()
    pull(client)
    channel.feeds.data["full.csv.zip"] = zipped("full.csv", mb_csv(100, 1))   # образец 0 MalwareBazaar убрал
    channel.build(builder._now() + timedelta(days=7, hours=1))
    ok, _ = pull(client)
    assert ok and db.lookup_hash(bytes.fromhex(sha(0)), bytes.fromhex(md5(0))) is None
    assert db.lookup_hash(bytes.fromhex(sha(100)), b"") and db.lookup_hash(b"\x01" * 32, b"")
    assert db.lookup_hash(EICAR_SHA256, b"")                                   # встроенный EICAR не тронут


def test_other_yara_package_after_switch(channel, client):
    data, db = client
    channel.build()
    pull(client, "core")
    pull(client, "full")
    assert sorted(p.name for p in (data / "rules").glob("*.yar")) == ["yara-forge-full.yar"]
    ok, _ = pull(client, "core")                                # обратно: core качается снова, а не «уже есть»
    assert ok and sorted(p.name for p in (data / "rules").glob("*.yar")) == ["yara-forge-core.yar"]


def test_tampered_file_rejected(channel, client):
    data, db = client
    channel.build()
    f = next(channel.assets.glob("*.certs.tsv.gz"))
    body = bytearray(f.read_bytes())
    body[-1] ^= 1                                               # та же длина, другой SHA-256
    f.write_bytes(bytes(body))
    with pytest.raises(UpdateError, match="does not match expected hash"):
        pull(client)
    assert db.cert_count() == 0 and "does not match" in db.get_meta("bases_error")


def test_foreign_and_rotated_key_rejected(channel, client):
    data, db = client
    old = channel.bases_key
    channel.bases_key = CryptoSigner.generate_ed25519()         # ключ, которому targets.json не делегировал
    channel.build()
    before = db.hash_count()
    with pytest.raises(UpdateError, match="signed by 0"):
        pull(client)
    assert db.hash_count() == before
    release.add_delegation(channel.repo, channel.bases_key.public_key, channel.targets_key)   # смена ключа баз
    release.sign_online(channel.repo.path, channel.online_key)
    assert pull(client)[0]
    channel.bases_key = old                                     # прежний ключ после смены — уже чужой
    channel.build()
    with pytest.raises(UpdateError, match="signed by 0"):
        pull(client)


def test_expired_bases_json_rejected(channel, client, monkeypatch):
    monkeypatch.setattr(builder, "DAYS", -1)
    channel.build()
    with pytest.raises(UpdateError, match="xpired"):
        pull(client)


def test_bases_key_cannot_sign_program(channel, tmp_path):
    """Ключ баз подписал указатель канала beta — программа его не видит: делегирование только на bases/*."""
    md = Metadata(Targets(expires=release._expiry(7)))
    channel.repo.add_target(md, "channels/beta.json", release._json({"version": "9.9.9"}))
    md.sign(channel.bases_key)
    channel.repo.write(md, "bases")
    release.sign_online(channel.repo.path, channel.online_key)
    with pytest.raises(UpdateError, match="ещё нет выпусков"):
        updclient.check(tmp_path / "meta", "beta", mirror_list=[channel.meta_url])


def test_problem_only_when_channel_used(client, monkeypatch):
    data, db = client
    s = config.Settings()
    db.set_meta("bases_built", (datetime.now(timezone.utc) - timedelta(days=4)).isoformat())
    assert bases.problem(db, s) is None                         # канал не настроен
    monkeypatch.setattr(bases, "configured", lambda: True)
    assert "4 дн" in bases.problem(db, s)
    db.set_meta("bases_error", "базы не обновлены — x")
    assert bases.problem(db, s) == "базы не обновлены — x"
    s.abusech_key = "own"
    assert bases.problem(db, s) is None and not bases.in_use(s)  # свой ключ — базы напрямую


# ---------- задача 5: выбор источника и расписание

def test_update_chooses_channel_or_direct(tmp_path, monkeypatch):
    from avcore import jobs
    calls = []
    monkeypatch.setattr(jobs.bases, "update", lambda db, data, pkg, only, say: calls.append(("channel", pkg, only)) or True)
    monkeypatch.setattr(jobs.updater, "update_yara", lambda rules, pkg: calls.append(("direct", pkg)) or rules / "x.yar")
    monkeypatch.setattr(jobs.bases, "configured", lambda: True)
    db = Database(tmp_path / "av.db")
    try:
        s = config.Settings(yara_package="full")
        assert jobs.update(db, tmp_path, s, only="yara") and calls[-1] == ("channel", "full", "yara")
        assert jobs.update(db, tmp_path, s, only="yara", direct=True) and calls[-1] == ("direct", "full")
        s.abusech_key = "own"                                   # свой ключ — напрямую
        assert jobs.update(db, tmp_path, s, only="yara") and calls[-1] == ("direct", "full")
        s.abusech_key = ""
        monkeypatch.setattr(jobs.bases, "update", lambda *a: (_ for _ in ()).throw(UpdateError("подпись не та")))
        said = []
        assert not jobs.update(db, tmp_path, s, say=lambda text, ok: said.append((text, ok)))
        assert said == [("Канал баз: подпись не та", False)]
    finally:
        db.close()


def test_auto_update_only_channel_and_not_too_often(tmp_path, monkeypatch):
    from avcore import jobs
    calls = []
    monkeypatch.setattr(jobs, "update", lambda db, data, settings, **kw: calls.append(1) or True)
    db, s = Database(tmp_path / "av.db"), config.Settings()
    try:
        assert jobs.auto_update(db, tmp_path, s) is None and not calls          # канала нет
        monkeypatch.setattr(jobs.bases, "configured", lambda: True)
        assert jobs.auto_update(db, tmp_path, s) is True and len(calls) == 1
        assert jobs.auto_update(db, tmp_path, s) is None and len(calls) == 1    # 3,5 часа ещё не прошли
        db.set_meta("bases_auto_at", (datetime.now(timezone.utc) - timedelta(hours=4)).isoformat())
        assert jobs.auto_update(db, tmp_path, s) and len(calls) == 2
    finally:
        db.close()


def test_cli_direct_and_task_order(tmp_path, monkeypatch):
    import cli
    from avcore import progupdate
    got, order = [], []
    monkeypatch.setattr(cli.jobs, "update", lambda db, data, settings, only, full, say, direct=False:
                        got.append((only, direct)) or True)
    assert cli.main(["--data-dir", str(tmp_path / "d"), "update", "--direct", "--only", "yara"]) == 0
    assert got == [("yara", True)]
    monkeypatch.setattr(cli.jobs, "auto_update", lambda db, data, settings: order.append("bases"))
    monkeypatch.setattr(progupdate, "run", lambda data, settings, action, session=None: order.append(action) or {"result": "ok"})
    assert cli.main(["--data-dir", str(tmp_path / "d"), "update-program"]) == 0 and order == ["bases", "auto"]
    order.clear()
    assert cli.main(["--data-dir", str(tmp_path / "d"), "update-program", "--action", "check"]) == 0
    assert order == ["check"]                                   # кнопка окна — без баз


def test_program_checked_once_a_day_by_task(tmp_path, monkeypatch):
    from avcore import __version__, progupdate
    checks = []
    rel = updclient.Release(__version__, "", "", None, {}, "https://x")
    monkeypatch.setattr(progupdate.updclient, "check", lambda meta, channel: checks.append(channel) or rel)
    data, s = tmp_path / "data", config.Settings()
    for action in ("auto", "auto", "check"):
        assert progupdate.run(data, s, action, tmp_path)["error"] is None
    assert len(checks) == 2                                     # второй запуск задачи — рано; кнопка окна — всегда
    st = progupdate.load_state(data)
    st["checked"] = (datetime.now() - timedelta(hours=21)).isoformat(timespec="seconds")
    progupdate.save_state(data, st)
    progupdate.run(data, s, "auto", tmp_path)
    assert len(checks) == 3


def test_update_does_not_carry_abusech_key_with_channel(tmp_path, monkeypatch):
    from avcore import progupdate
    got = []

    def stage(root, version, files, have, dl, keep_from):
        got.append(keep_from)
        raise ValueError("стоп")

    monkeypatch.setattr(progupdate.versions, "stage", stage)
    monkeypatch.setattr(progupdate.updclient, "download_blobs", lambda mirror, need, dest: 0)
    rel = updclient.Release("9.0.0", "", "", None, {}, "https://x")
    cur = tmp_path / "versions" / "1.0.0"
    cur.mkdir(parents=True)
    for on in (False, True):
        monkeypatch.setattr(progupdate.bases, "configured", lambda on=on: on)
        with pytest.raises(ValueError):
            progupdate._install(tmp_path / "data", rel, tmp_path, cur, "1.0.0", {})
    assert got == [cur, None]


# ---------- задача 6: монитор

def test_monitor_reloads_rules(tmp_path):
    from avcore import realtime
    data = tmp_path / "data"
    (data / "rules").mkdir(parents=True)
    db = Database(data / "av.db")
    try:
        m = realtime.Monitor(data, config.Settings(), db, roots=([], []))
        m.scanner, m.proc_scanner = SimpleNamespace(yara=None), SimpleNamespace(yara=None)
        m._yara_at = db.get_meta("yara_at")
        assert m._check_rules() is None                         # правила не менялись
        (data / "rules" / "yara-forge-core.yar").write_text(RULE.format("mon"), encoding="ascii")
        db.set_meta("yara_at", "2026-12-08T00:00:00+00:00")
        m._check_rules().join(60)
        assert "yara-forge-core" in m.engine.files and m.scanner.yara is m.proc_scanner.yara is m.engine
        assert m._check_rules() is None                         # второй раз — уже подхвачено
    finally:
        db.close()


# ---------- задача 7: окно

def test_window_shows_channel_state(tmp_path, monkeypatch):
    from PySide6.QtWidgets import QApplication
    import gui
    QApplication.instance() or QApplication([])
    monkeypatch.setattr(gui.bases, "configured", lambda: True)
    data = tmp_path / "data"
    data.mkdir()
    w = gui.MainWindow(data)
    try:
        ov, now = w.overview, datetime.now(timezone.utc)
        ov.refresh()
        assert ov.bases_banner.isHidden()
        w.db.set_meta("bases_built", (now - timedelta(days=4)).isoformat())
        ov.refresh()
        assert not ov.bases_banner.isHidden() and "4 дн" in ov.bases_text.text()
        w.db.set_meta("bases_built", now.isoformat())
        w.db.set_meta("bases_error", "подпись bases.json не прошла проверку")
        ov.refresh()
        assert "подпись bases.json" in ov.bases_text.text()
        w.db.set_meta("bases_error", "")
        ov.refresh()
        assert ov.bases_banner.isHidden() and "Собраны" in ov.bases_sum.text()
    finally:
        w.close()


# ---------- задача 8: копия инструментов для репозитория выпусков

def test_tools_run_without_sources(channel, tmp_path):
    """tools/ репозитория выпусков работает сам по себе: bases.py находит avcore и release.py рядом с собой."""
    release.copy_tools(tmp_path / "tools")
    assert sorted(p.name for p in (tmp_path / "tools" / "avcore").glob("*.py")) == \
           ["__init__.py", "db.py", "i18n.py", "updater.py"]
    channel.build()
    r = subprocess.run([sys.executable, "-I", str(tmp_path / "tools" / "bases.py"), "keep", "--repo",
                        str(channel.repo.path)], capture_output=True, text=True, encoding="utf-8", cwd=tmp_path)
    assert r.returncode == 0, r.stderr
    assert set(r.stdout.split()) == builder.keep(channel.repo.path)


def test_workflows_take_latest_main(tmp_path):
    """Задачи подписи и баз в одной очереди: каждая берёт свежий main (а не коммит запуска) и подтягивает чужие
    коммиты перед отправкой. Файлы workflow обновляются при каждой отправке; bases.yml — только после bases-init."""
    for w in (release.WORKFLOW, release.BASES_WORKFLOW):
        assert "ref: main" in w and "git pull --rebase && git push" in w
    release.write_workflows(tmp_path)
    wf = tmp_path / ".github" / "workflows"
    assert sorted(p.name for p in wf.iterdir()) == ["sign.yml"]
    (wf / "bases.yml").write_text("old", encoding="utf-8")
    release.write_workflows(tmp_path)
    assert (wf / "bases.yml").read_text(encoding="utf-8") == release.BASES_WORKFLOW
