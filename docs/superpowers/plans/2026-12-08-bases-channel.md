# Этап 16: базы угроз через подписанный канал — план реализации

> **Для исполнителя:** обязательный навык — superpowers:subagent-driven-development (рекомендуется) или
> superpowers:executing-plans. Задачи по порядку, TDD: тест → падает → код → проходит → коммит. Шаги — чекбоксы.

**Цель:** программа берёт все базы (MalwareBazaar, блок-лист сертификатов, LOLDrivers, Spamhaus DROP, YARA Forge) из
подписанного канала TUF: автоматика GitHub собирает и подписывает их отдельным ключом баз, программа проверяет подписи
и качает только изменившееся; прямые источники — запасной путь.

**Архитектура:** роль TUF `bases` делегирована ключом выпусков только на пути `bases/*` (`packaging/release.py`);
сборщик `packaging/bases.py` (в репозитории выпусков — `tools/bases.py` с копией `avcore/updater.py`) собирает файлы,
проверяет их и подписывает `bases.json`; клиент `avcore/bases.py` — TUF-обновление тем же root и метаданными, что у
программы, файлы качаются с адреса выпусков GitHub и применяются в SQLite и папку правил. `jobs.update` выбирает канал
или прямые источники; задача «Antivirus Update» запускает базы каждые 4 часа.

**Технологии:** Python 3.12, tuf 7.0.1 (ngclient, api.metadata: `Delegations`, `DelegatedRole`), securesystemslib
(CryptoSigner), yara-python, SQLite, pywin32 (планировщик), PySide6; GitHub Actions + `gh`.

**Спецификация:** `docs/superpowers/specs/2026-12-08-bases-channel-design.md`

## Общие ограничения

- Программа ничего не удаляет и не помещает в карантин без щелчка пользователя; обновление баз меняет только таблицы
  баз в `av.db`, свой файл правил `rules\yara-forge-*.yar` и `<данные>\updates\metadata`.
- Только HTTPS в настоящих зеркалах (`update_mirrors.json`); тесты подменяют список зеркал адресами http://127.0.0.1.
- `abusech.key` не попадает в выпуски, репозиторий выпусков и вывод: только секрет `ABUSECH_KEY`. Ключи не печатать.
- Ключ выпусков — только `%USERPROFILE%\AntivirusKeys` (PEM, пароль); `BASES_KEY` и `ONLINE_KEY` — только секреты
  GitHub, на диск не пишутся.
- `release.ps1 init` и `release.ps1 bases-init` создают публичный репозиторий и секреты — их запускает только
  пользователь. Исполнитель их не запускает.
- Язык: каждая строка, которую видит пользователь, в `avcore/`, `gui.py`, `cli.py` — `tr(ru, en)`; `tr()` не при
  импорте модуля; записи журнала (`log.info(...)`) и docstring — без перевода (`tests/test_i18n.py`). `packaging/` —
  инструменты разработчика, по-русски без `tr`.
- Тесты — без интернета и прав администратора, всё во временных папках; тексты сверяются по-русски (conftest).
- Ошибки обновления для пользователя — `avcore.updater.UpdateError` с понятным текстом.
- Код с обратной косой чертой — через Edit/Write, не через heredoc Bash (heredoc съедает `\`).
- Один коммит на задачу, в конце сообщения `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.
- Тесты: `PYTHONIOENCODING=utf-8 "$USERPROFILE/.venvs/antivirus/Scripts/python.exe" -m pytest -q -p no:cacheprovider`
  (Bash); весь набор — около 5 минут.

## Файлы

- Создать: `packaging/bases.py` (сборщик), `avcore/bases.py` (клиент), `tests/test_stage16.py`.
- Изменить: `packaging/release.py`, `packaging/release.ps1`, `packaging/build.ps1`, `avcore/updater.py`,
  `avcore/updclient.py`, `avcore/db.py`, `avcore/config.py`, `avcore/jobs.py`, `avcore/progupdate.py`,
  `avcore/realtime.py`, `cli.py`, `gui.py`, `tests/conftest.py`, `tests/test_stage17.py`, `README.md`.

---

### Задача 1: роль `bases` в репозитории выпусков

**Файлы:** изменить `packaging/release.py`; создать `tests/test_stage16.py`.

**Интерфейс:**
- `release.add_delegation(repo: Repo, key: Key, signer: Signer) -> None` — делегирование `bases` (ключ, пути
  `["bases/*"]`, terminating, порог 1) заменяет прежнее; targets.json переподписан (`sign_targets`).
- `release.sign_online(...)` — snapshot перечисляет `targets.json` и `<роль>.json` каждой делегированной роли, у
  которой уже есть метаданные (`Repo.latest(role)`); переподписывает, если версии изменились.

- [ ] **Шаг 1: тест.** Создать `tests/test_stage16.py`:

```python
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
```

- [ ] **Шаг 2: убедиться, что падает.** `... -m pytest -q -p no:cacheprovider tests/test_stage16.py` →
  `AttributeError: ... has no attribute 'add_delegation'`.

- [ ] **Шаг 3: код в `packaging/release.py`.**
  - В docstring модуля после абзаца про роли добавить: «Роль bases (этап 16): ключ баз, ему делегированы только пути
    bases/* — подписывает bases.json (базы угроз), не программу. Ключ — только в секрете BASES_KEY.»
  - Импорт: `from tuf.api.metadata import DelegatedRole, Delegations, Key, MetaFile, Metadata, Root, Snapshot,
    TargetFile, Targets, Timestamp`.
  - Перед `def sign_online` вставить:

```python
def add_delegation(repo: Repo, key: Key, signer: Signer) -> None:
    """Роль bases в targets.json: ключ баз, только пути bases/*, terminating; подпись ключом выпусков. Прежнее
    делегирование заменяется целиком — так ключ баз меняют при утечке: старый больше не принимается."""
    md = repo.latest("targets")
    md.signed.delegations = Delegations(keys={key.keyid: key}, roles={
        "bases": DelegatedRole("bases", [key.keyid], 1, True, ["bases/*"])})
    repo.sign_targets(md, signer)


def _snapshot_meta(repo: Repo, targets: Metadata) -> dict[str, MetaFile]:
    """targets.json и делегированные роли, у которых уже есть метаданные (bases.json — после первой сборки баз)."""
    meta = {"targets.json": MetaFile(targets.signed.version)}
    roles = targets.signed.delegations.roles if targets.signed.delegations else None
    for role in roles or {}:
        if md := repo.latest(role):
            meta[f"{role}.json"] = MetaFile(md.signed.version)
    return meta
```

  - В `sign_online` заменить условие и создание snapshot:

```python
    meta = _snapshot_meta(repo, targets)
    if (force or snap is None or {k: m.version for k, m in snap.signed.meta.items()} != {k: m.version for k, m in meta.items()}
            or snap.signed.expires <= soon):
        snap = Metadata(Snapshot(version=snap.signed.version + 1 if snap else 1, expires=_expiry(days), meta=meta))
```

- [ ] **Шаг 4: проходит.** `tests/test_stage16.py tests/test_stage17.py` — всё зелёное (обновление программы не
  сломано).

- [ ] **Шаг 5: коммит.**

```bash
git add packaging/release.py tests/test_stage16.py
git commit -q -F - <<'EOF'
feat(release): bases role delegated to its own key, listed in the snapshot

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
EOF
```

---

### Задача 2: правила YARA из архива — общий путь для канала и прямого обновления

**Файлы:** изменить `avcore/updater.py` (функция `update_yara`); тест — `tests/test_stage16.py`.

**Интерфейс:**
- `updater.yara_rules(zip_path: Path) -> bytes` — `.yar` из архива YARA Forge, только если компилируется; не zip,
  нет `.yar`, больше `MAX_IN_MEMORY`, не компилируется → `UpdateError`.
- `updater.install_yara(rules_dir: Path, package: str, data: bytes) -> Path` — атомарно
  `rules_dir/yara-forge-<package>.yar`, файлы других пакетов удаляются.
- `updater.update_yara(rules_dir, package)` — как раньше, теперь через эти две функции.

- [ ] **Шаг 1: тест.** Дописать в `tests/test_stage16.py`:

```python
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
```

- [ ] **Шаг 2: падает** — `AttributeError: module 'avcore.updater' has no attribute 'install_yara'`.

- [ ] **Шаг 3: код.** В `avcore/updater.py` заменить `def update_yara(...)` целиком на:

```python
def yara_rules(zip_path: Path) -> bytes:
    """Файл правил из архива YARA Forge — только если компилируется: рабочие правила не подменяются сломанными."""
    try:
        zf = zipfile.ZipFile(zip_path)
    except zipfile.BadZipFile:                     # страница ошибки или обрыв вместо архива
        raise UpdateError(tr(f"{zip_path.name}: не zip-архив YARA Forge",
                             f"{zip_path.name}: not a YARA Forge zip archive")) from None
    with zf:
        member = next((n for n in zf.namelist() if n.lower().endswith(".yar")), None)
        if member is None:
            raise UpdateError(tr("в архиве YARA Forge нет .yar", "no .yar file in the YARA Forge archive"))
        if zf.getinfo(member).file_size > MAX_IN_MEMORY:
            raise UpdateError(tr(f"{member} в архиве YARA Forge больше {MAX_IN_MEMORY >> 20} МБ — не читается",
                                 f"{member} in the YARA Forge archive is larger than {MAX_IN_MEMORY >> 20} MB "
                                 f"— not read"))
        data = zf.read(member)
    try:
        yara.compile(source=data.decode("utf-8", "replace"), includes=False)
    except yara.Error as e:
        raise UpdateError(tr(f"правила YARA Forge не компилируются: {e}", f"YARA Forge rules do not compile: {e}")) from None
    return data


def install_yara(rules_dir: Path, package: str, data: bytes) -> Path:
    """Правила пакета — в rules_dir атомарной заменой; один пакет за раз, иначе правила дублируются."""
    rules_dir.mkdir(parents=True, exist_ok=True)
    dest = rules_dir / f"yara-forge-{package}.yar"
    tmp_dest = dest.with_suffix(".tmp")
    tmp_dest.write_bytes(data)
    os.replace(tmp_dest, dest)
    for old in rules_dir.glob("yara-forge-*.yar"):
        if old != dest:
            old.unlink()
    return dest


def update_yara(rules_dir: Path, package: str) -> Path:
    if package not in YARA_PACKAGES:
        raise UpdateError(tr(f"неизвестный пакет YARA Forge: {package} (есть {', '.join(YARA_PACKAGES)})",
                             f"unknown YARA Forge package: {package} (available: {', '.join(YARA_PACKAGES)})"))
    rules_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=rules_dir.parent) as tmp:
        data = yara_rules(download(YARA_FORGE.format(pkg=package), Path(tmp) / "yara-forge.zip", "YARA Forge"))
    return install_yara(rules_dir, package, data)
```

- [ ] **Шаг 4: проходит.** `tests/test_stage16.py tests/test_stage6.py tests/test_i18n.py` — зелёные.

- [ ] **Шаг 5: коммит** `refactor(updater): YARA rules from an archive and their install are separate steps`
  (файлы: `avcore/updater.py tests/test_stage16.py`; сообщение — как в задаче 1, с `Co-Authored-By`).

---

### Задача 3: сборщик баз `packaging/bases.py`

**Файлы:** создать `packaging/bases.py`; тест — `tests/test_stage16.py`.

**Интерфейс (его используют задачи 4 и 8):**
- `collect(repo: Path, work: Path, key: str, base_url: str, fetch=updater.download, now: datetime | None = None)
  -> tuple[dict[str, bytes], dict]` — {имя файла канала: содержимое} пересобранного в этот раз и новое состояние;
  проверка не прошла → `BuildError`.
- `publish(repo, out_dir, files, st, bases_signer, online_signer) -> list[Path]` — изменившиеся файлы в
  `out_dir/<sha256>.<имя>`, `N.bases.json` (версия + 1, срок `DAYS`), snapshot/timestamp, `bases-state.json`.
- `keep(repo: Path) -> set[str]` — имена файлов выпуска из текущего и предыдущего `bases.json`.
- `load_state(repo) -> dict`, `_now() -> datetime` (UTC, без микросекунд), `DAYS = 7`, `class BuildError`.
- Форматы: `hashes-*.tsv.gz` — `sha256\tmd5\tимя\n` (хеш может быть пустым), `certs.tsv.gz` —
  `отпечаток\tимя\tпричина\n`, `drivers.tsv.gz` — `хеш\tимя\tкатегория\tId\tподтверждена\n`, `network.jsonl.gz` —
  строки Spamhaus как есть, `yara-<пакет>.zip` — архив YARA Forge как есть. gzip с `mtime=0`.

- [ ] **Шаг 1: тест.** Дописать в `tests/test_stage16.py` (после `release = _load(...)` — строка
  `builder = _load("av_bases", "bases.py")`):

```python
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
```

- [ ] **Шаг 2: падает** — `FileNotFoundError` (нет `packaging/bases.py`) при загрузке модуля.

- [ ] **Шаг 3: код.** Создать `packaging/bases.py` (LF):

```python
"""Сборка баз угроз для подписанного канала (этап 16) — автоматика репозитория выпусков, в программу не входит.

GitHub Actions (bases.yml из release.py, каждые 4 часа):
  build — скачать источники и проверить их; изменившиеся файлы — в out/<sha256>.<имя> (их загружает в выпуск bases
          gh release upload), bases.json — ключом баз (BASES_KEY), snapshot и timestamp — онлайн-ключом (ONLINE_KEY);
  keep  — имена файлов выпуска, на которые ссылаются текущий и предыдущий bases.json (остальные удаляются).
Разбор источников — avcore/updater.py; в репозитории выпусков рядом лежит его копия (tools/avcore, release.copy_tools).
Состояние (когда была полная копия MalwareBazaar и Spamhaus DROP, сколько было записей) — bases-state.json.

ThreatFox сюда не входит: abuse.ch не подтвердил, что его выгрузку можно публиковать в открытом репозитории. Когда
разрешит — ещё один файл по образцу network.jsonl.gz (у программы — Database.replace_net("threatfox", …))."""
import argparse
import gzip
import json
import os
import sys
import tempfile
import urllib.parse
from datetime import datetime, timedelta, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent      # tools/ репозитория выпусков (avcore рядом) или packaging/ (avcore выше)
sys.path[:0] = [str(HERE)] + ([] if (HERE / "avcore").is_dir() else [str(HERE.parent)])

import release                                                  # noqa: E402
from avcore import updater                                      # noqa: E402
from securesystemslib.signer import CryptoSigner, Signer        # noqa: E402
from tuf.api.metadata import Metadata, TargetFile, Targets      # noqa: E402

DAYS = 7                                  # срок подписи bases.json; программа: время сборки = срок − DAYS
FULL_EVERY = timedelta(days=7)            # полная копия MalwareBazaar
MIN_SHARE = {"hashes-full.tsv.gz": 0.9}   # новая копия — не меньше этой доли прежней; остальные — 0.5
MAX_ASSET = 2 << 30                       # предел файла выпуска GitHub
STATE = "bases-state.json"


class BuildError(Exception):
    pass


def _now() -> datetime:
    return datetime.now(timezone.utc).replace(microsecond=0)


def _gz(lines) -> bytes:
    """Одинаковое содержимое → одинаковые байты (mtime=0): неизменившийся файл не загружается и не качается заново."""
    return gzip.compress("".join(lines).encode("utf-8"), compresslevel=9, mtime=0)


def _tsv(rows) -> list[str]:
    """Строки через табуляцию; табуляции и переводы строк внутри поля — пробелом."""
    return ["\t".join(" ".join(str(v).split()) for v in row) + "\n" for row in rows]


def _mb_rows(path: Path) -> set[str]:
    return set(_tsv((s.hex() if s else "", m.hex() if m else "", sig)
                    for s, m, sig in updater.parse_mb_csv(updater._lines(path))))


def _check(name: str, count: int, st: dict) -> None:
    before = st.get("counts", {}).get(name, 0)
    if count == 0:
        raise BuildError(f"{name}: ни одной записи — источник прислал не то (формат изменился?)")
    if count < before * MIN_SHARE.get(name, 0.5):
        raise BuildError(f"{name}: записей {count}, было {before} — похоже на обрезанный ответ источника")


def _due(st: dict, key: str, every: timedelta, now: datetime) -> bool:
    return not st.get(key) or now - datetime.fromisoformat(st[key]) >= every


def load_state(repo: Path) -> dict:
    try:
        st = json.loads((repo / STATE).read_text(encoding="utf-8"))
        return st if isinstance(st, dict) else {}
    except (OSError, ValueError):
        return {}


def collect(repo: Path, work: Path, key: str, base_url: str, fetch=updater.download,
            now: datetime | None = None) -> tuple[dict[str, bytes], dict]:
    """Скачать и проверить источники → ({имя файла канала: содержимое} пересобранного в этот раз, новое состояние).
    Любая проверка не прошла → BuildError: не публикуется ничего. fetch(url, dest, label) → dest — загрузка."""
    now = now or _now()
    st = load_state(repo)
    prev = release.Repo(repo).latest("bases")
    old = prev.signed.targets if prev else {}
    out, counts = {}, dict(st.get("counts", {}))
    get = lambda url, name: fetch(url, work / name, name)
    mb = lambda name: get(updater.MB_EXPORT.format(key=urllib.parse.quote(key, safe=""), name=name), name)

    if "bases/hashes-full.tsv.gz" not in old or _due(st, "mb_full_at", FULL_EVERY, now):
        rows = _mb_rows(mb("full.csv.zip"))
        _check("hashes-full.tsv.gz", len(rows), st)
        out["hashes-full.tsv.gz"], out["hashes-new.tsv.gz"] = _gz(sorted(rows)), _gz([])
        counts["hashes-full.tsv.gz"], counts["hashes-new.tsv.gz"] = len(rows), 0
        st["mb_full_at"] = now.isoformat()
    else:
        rows = _mb_rows(mb("recent.csv"))
        if not rows:
            raise BuildError("recent.csv: ни одной записи — источник прислал не то")
        tf = old.get("bases/hashes-new.tsv.gz")
        if tf:                                   # прежний файл — с выпуска; сверка с bases.json: это вход сборки
            data = get(f"{base_url}/bases/{tf.hashes['sha256']}.hashes-new.tsv.gz", "prev-new.tsv.gz").read_bytes()
            tf.verify_length_and_hashes(data)
            rows |= set(gzip.decompress(data).decode("utf-8").splitlines(keepends=True))
        out["hashes-new.tsv.gz"] = _gz(sorted(rows))
        counts["hashes-new.tsv.gz"] = len(rows)

    certs = _tsv((t.hex(), who, why) for t, who, why in updater.parse_cscb(updater._lines(mb("cscb.csv"))))
    _check("certs.tsv.gz", len(certs), st)
    out["certs.tsv.gz"], counts["certs.tsv.gz"] = _gz(sorted(certs)), len(certs)

    try:
        entries = json.loads(get(updater.LOLDRIVERS, "drivers.json").read_bytes())
    except ValueError as e:
        raise BuildError(f"LOLDrivers: ответ не JSON ({e})") from None
    drivers = _tsv((h.hex(), name, cat, ref, ok) for h, name, cat, ref, ok
                   in updater.parse_loldrivers(entries if isinstance(entries, list) else []))
    _check("drivers.tsv.gz", len(drivers), st)
    out["drivers.tsv.gz"], counts["drivers.tsv.gz"] = _gz(drivers), len(drivers)    # порядок: вредоносные первыми

    if "bases/network.jsonl.gz" not in old or _due(st, "drop_at", updater.DROP_INTERVAL, now):
        lines = []
        for i, url in enumerate(updater.SPAMHAUS_DROP):
            lines += [s if s.endswith("\n") else s + "\n" for s in updater._lines(get(url, f"drop{i}.json"))]
        nets = sum(1 for _ in updater.parse_drop(lines))
        _check("network.jsonl.gz", nets, st)
        out["network.jsonl.gz"], counts["network.jsonl.gz"] = _gz(lines), nets    # их строки как есть: с копирайтом
        st["drop_at"] = now.isoformat()

    for pkg in updater.YARA_PACKAGES:
        path = get(updater.YARA_FORGE.format(pkg=pkg), f"yara-{pkg}.zip")
        try:
            updater.yara_rules(path)            # .yar в архиве есть и компилируется
        except updater.UpdateError as e:
            raise BuildError(f"YARA Forge {pkg}: {e}") from None
        out[f"yara-{pkg}.zip"] = path.read_bytes()

    for name, data in out.items():
        if len(data) > MAX_ASSET:
            raise BuildError(f"{name}: {len(data) >> 20} МБ — больше предела файла выпуска GitHub")
    st["counts"] = counts
    return out, st


def publish(repo: Path, out_dir: Path, files: dict[str, bytes], st: dict, bases_signer: Signer,
            online_signer: Signer) -> list[Path]:
    """Изменившиеся файлы → out_dir/<sha256>.<имя>; bases.json (версия + 1, срок DAYS) — ключом баз; snapshot и
    timestamp — онлайн-ключом; состояние сборки. → файлы для загрузки в выпуск bases."""
    r = release.Repo(repo)
    prev = r.latest("bases")
    targets = dict(prev.signed.targets) if prev else {}
    out_dir.mkdir(parents=True, exist_ok=True)
    upload = []
    for name, data in files.items():
        tf = TargetFile.from_data(f"bases/{name}", data, ["sha256"])
        was = targets.get(tf.path)
        if was is None or was.hashes != tf.hashes:
            upload.append(out_dir / f"{tf.hashes['sha256']}.{name}")
            upload[-1].write_bytes(data)
        targets[tf.path] = tf
    md = Metadata(Targets(version=prev.signed.version + 1 if prev else 1, expires=release._expiry(DAYS),
                          targets=targets))
    md.sign(bases_signer)
    r.write(md, "bases")
    for f in sorted(r.meta_dir.glob("*.bases.json"), key=lambda f: int(f.name.split(".")[0]))[:-2]:
        f.unlink()                              # нужны текущий и предыдущий (клиент, начавший по прежним, докачает)
    release.sign_online(repo, online_signer)
    (repo / STATE).write_text(json.dumps(st, indent=1, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    return upload


def keep(repo: Path) -> set[str]:
    """Имена файлов выпуска, на которые ссылаются оставшиеся bases.json."""
    names = set()
    for f in release.Repo(repo).meta_dir.glob("*.bases.json"):
        for path, tf in Metadata.from_file(str(f)).signed.targets.items():
            names.add(f"{tf.hashes['sha256']}.{path.rpartition('/')[2]}")
    return names


def _signer(var: str) -> Signer:
    from cryptography.hazmat.primitives.serialization import load_pem_private_key
    pem = os.environ.get(var, "")
    if not pem:
        sys.exit(f"нет {var} (секрет репозитория выпусков)")
    return CryptoSigner(load_pem_private_key(pem.encode(), None))


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="bases", description="Базы угроз для подписанного канала (этап 16)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build", help="собрать, проверить и подписать (GitHub Actions)")
    b.add_argument("--repo", default=".")
    b.add_argument("--out", default="out", help="куда сложить изменившиеся файлы для gh release upload")
    b.add_argument("--base-url", required=True, help="адрес файлов выпусков: https://github.com/<репо>/releases/download")
    k = sub.add_parser("keep", help="имена файлов выпуска bases, которые ещё нужны")
    k.add_argument("--repo", default=".")
    args = ap.parse_args(argv)
    repo = Path(args.repo)
    if args.cmd == "keep":
        print("\n".join(sorted(keep(repo))))
        return 0
    key = os.environ.get("ABUSECH_KEY", "").strip()
    if not key:
        sys.exit("нет ABUSECH_KEY (секрет репозитория выпусков)")
    bases_signer, online_signer = _signer("BASES_KEY"), _signer("ONLINE_KEY")      # до долгих загрузок
    with tempfile.TemporaryDirectory() as work:
        try:
            files, st = collect(repo, Path(work), key, args.base_url.rstrip("/"))
        except (BuildError, updater.UpdateError) as e:
            sys.exit(f"не опубликовано: {e}")
    upload = publish(repo, Path(args.out), files, st, bases_signer, online_signer)
    print(f"bases.json подписан, файлов к загрузке: {len(upload)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
```

- [ ] **Шаг 4: проходит.** `tests/test_stage16.py` — зелёный.

- [ ] **Шаг 5: коммит** `feat(bases): builder of the signed databases channel` (`packaging/bases.py tests/test_stage16.py`).

---

### Задача 4: программа берёт базы из канала

**Файлы:** изменить `avcore/updclient.py`, `avcore/db.py`, `avcore/config.py`, `cli.py` (одна строка),
`tests/conftest.py`; создать `avcore/bases.py`; тест — `tests/test_stage16.py`.

**Интерфейс (его используют задачи 5, 7):**
- `updclient.mirrors() -> list[str]` — строки и `{"metadata": ...}`; `updclient.bases_mirrors() -> list[tuple[str, str]]`
  — (адрес метаданных, адрес файлов баз), только https, оба поля.
- `Database.replace_hashes(source: str, rows) -> int` — одной транзакцией; → строк источника.
- `config.own_key(settings) -> str` — свой ключ (настройки или `ABUSECH_AUTH_KEY`), без стандартного.
- `bases.configured() -> bool`, `bases.in_use(settings) -> bool`, `bases.wanted(package, only=None) -> list[str]`,
  `bases.update(db, data, package, only=None, say=...) -> bool` (все зеркала не прошли → `UpdateError`),
  `bases.problem(db, settings) -> str | None`; `bases.DAYS = 7`, `bases.STALE = timedelta(days=3)`.
- meta: `bases_sha:<имя>`, `bases_built` (ISO, UTC), `bases_error` (пусто — всё хорошо).

- [ ] **Шаг 1: тест.** В шапку `tests/test_stage16.py`: `from avcore import bases, config, updclient` и
  `from avcore.db import EICAR_SHA256, Database`. Фикстуру `channel` заменить на:

```python
@pytest.fixture
def channel(tmp_path, monkeypatch):
    ch = Channel(tmp_path)
    (tmp_path / "update_root.json").write_bytes(ch.repo.root_bytes())
    monkeypatch.setattr(updclient, "ROOT_FILE", tmp_path / "update_root.json")
    monkeypatch.setattr(updclient, "bases_mirrors", lambda: [(ch.meta_url, ch.files_url)])
    yield ch
    ch.server.shutdown()
    ch.server.server_close()
```

  Дописать:

```python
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
```

- [ ] **Шаг 2: падает** — `ImportError: cannot import name 'bases' from 'avcore'`.

- [ ] **Шаг 3: код.**
  - `tests/conftest.py` — дописать:

```python
@pytest.fixture(autouse=True)
def no_real_update_channel(tmp_path, monkeypatch):
    """Канал обновлений сборки разработчика (avcore/update_root.json и update_mirrors.json после release.ps1 init)
    тестам не виден: иначе обновление баз в тестах пошло бы в настоящий канал вместо подставных источников."""
    from avcore import updclient
    monkeypatch.setattr(updclient, "ROOT_FILE", tmp_path / "no-update_root.json")
    monkeypatch.setattr(updclient, "MIRRORS_FILE", tmp_path / "no-update_mirrors.json")
```

  - `avcore/updclient.py` — заменить `def mirrors()` на:

```python
def _entries() -> list:
    try:
        raw = json.loads(MIRRORS_FILE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    return raw if isinstance(raw, list) else []


def _https(url) -> bool:
    return isinstance(url, str) and url.lower().startswith("https://")


def mirrors() -> list[str]:
    """Зеркала программы: строка или {"metadata": ..., "bases": ...} (этап 16) — только https."""
    urls = (m.get("metadata") if isinstance(m, dict) else m for m in _entries())
    return [u.rstrip("/") for u in urls if _https(u)]


def bases_mirrors() -> list[tuple[str, str]]:
    """(адрес метаданных, адрес файлов баз — выпуски GitHub) зеркал, у которых есть базы."""
    return [(m["metadata"].rstrip("/"), m["bases"].rstrip("/")) for m in _entries()
            if isinstance(m, dict) and _https(m.get("metadata")) and _https(m.get("bases"))]
```

  - `avcore/db.py` — после `add_hashes` (тот же SQL, что у неё):

```python
    def replace_hashes(self, source: str, rows: Iterable[tuple[bytes, str, str]]) -> int:
        """Заменить все хеши источника одной транзакцией: база не бывает пустой на время загрузки, другие источники
        (встроенный EICAR, свои) не трогаются. → строк источника."""
        sql = ("INSERT INTO badhash(hash, name, source) VALUES(?, ?, ?) "
               "ON CONFLICT(hash) DO UPDATE SET name=excluded.name "
               "WHERE badhash.name='' AND excluded.name<>''")
        with self._conn() as c:
            c.execute("DELETE FROM badhash WHERE source = ?", (source,))
            c.executemany(sql, rows)
            return c.execute("SELECT COUNT(*) FROM badhash WHERE source = ?", (source,)).fetchone()[0]
```

  - `avcore/config.py` — перед `def abusech_key`:

```python
def own_key(settings: Settings) -> str:
    """Свой ключ abuse.ch пользователя (настройки или ABUSECH_AUTH_KEY) — не стандартный из сборки."""
    return settings.abusech_key or os.environ.get("ABUSECH_AUTH_KEY", "")
```

    и тело `abusech_key`: `return own_key(settings) or builtin_key()`.
  - `cli.py`, `cmd_info`: `own = settings.abusech_key or os.environ.get("ABUSECH_AUTH_KEY")` → `own = config.own_key(settings)`.
  - Создать `avcore/bases.py` (LF):

```python
"""Базы угроз через подписанный канал (этап 16). bases.json подписан ключом баз; ключ выпусков делегировал ему только
пути bases/* — подменить им программу нельзя. TUF проверяет подписи, сроки и откат версий метаданных (тот же root и
папка метаданных, что у обновления программы), файлы качаются с адреса выпусков GitHub и сверяются по размеру и
SHA-256 из bases.json.

Применение: файл — одна транзакция SQLite или атомарная замена файла правил YARA; применённое помнится по SHA-256
(meta bases_sha:<имя>) — в следующий раз качается только изменившееся. Время сборки = срок bases.json − DAYS."""
import gzip
import sqlite3
import tempfile
import urllib.parse
from collections.abc import Callable, Iterator
from datetime import datetime, timedelta, timezone
from pathlib import Path

from . import config, updclient, updater
from .db import Database
from .i18n import tr
from .updater import UpdateError

DAYS = 7                              # срок подписи bases.json (packaging/bases.py)
STALE = timedelta(days=3)             # старше — предупреждение на главной
MAX_FILE = 2 << 30
GROUPS = {"hashes": ("hashes-full.tsv.gz", "hashes-new.tsv.gz", "certs.tsv.gz"),
          "loldrivers": ("drivers.tsv.gz",), "network": ("network.jsonl.gz",)}


def configured() -> bool:
    return updclient.ROOT_FILE.is_file() and bool(updclient.bases_mirrors())


def in_use(settings: config.Settings) -> bool:
    """Базы — из канала: он настроен в этой сборке, и пользователь не задал свой ключ abuse.ch."""
    return configured() and not config.own_key(settings)


def wanted(package: str, only: str | None = None) -> list[str]:
    """Файлы канала в порядке применения (полная копия хешей — раньше добавленного), только свой пакет YARA."""
    names = [n for group, ns in GROUPS.items() if only in (None, group) for n in ns]
    return names + ([f"yara-{package}.zip"] if only in (None, "yara") else [])


def _lines(path: Path) -> Iterator[str]:
    with gzip.open(path, "rt", encoding="utf-8", newline="") as f:
        yield from f


def _fields(path: Path, n: int) -> Iterator[list[str]]:
    for line in _lines(path):
        parts = line.rstrip("\r\n").split("\t")
        if len(parts) == n:
            yield parts


def _hashes(path: Path) -> Iterator[tuple[bytes, str, str]]:
    for sha, md5, name in _fields(path, 3):
        for h, size in ((sha, 64), (md5, 32)):
            if len(h) == size:
                yield bytes.fromhex(h), name, "MalwareBazaar"


def _apply(db: Database, data: Path, name: str, path: Path, package: str) -> str:
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    if name == "hashes-full.tsv.gz":
        n = db.replace_hashes("MalwareBazaar", _hashes(path))
        db.set_meta("mb_full_at", now)
        return tr(f"MalwareBazaar, полная копия: хешей {n}, всего в базе {db.hash_count()}",
                  f"MalwareBazaar, full copy: {n} hashes, {db.hash_count()} in the database")
    if name == "hashes-new.tsv.gz":
        added = db.add_hashes(_hashes(path))
        db.set_meta("mb_recent_at", now)
        return tr(f"MalwareBazaar, новое: хешей добавлено {added}, всего в базе {db.hash_count()}",
                  f"MalwareBazaar, new: {added} hashes added, {db.hash_count()} in the database")
    if name == "certs.tsv.gz":
        n = db.replace_certs([(bytes.fromhex(t), who, why) for t, who, why in _fields(path, 3)])
        db.set_meta("cscb_at", now)
        return tr(f"Блок-лист сертификатов abuse.ch: {n} отпечатков",
                  f"abuse.ch certificate blocklist: {n} thumbprints")
    if name == "drivers.tsv.gz":
        n = db.replace_drivers([(bytes.fromhex(h), who, cat, ref, int(ok)) for h, who, cat, ref, ok in _fields(path, 5)])
        db.set_meta("loldrivers_at", now)
        return tr(f"LOLDrivers: {n} хешей уязвимых и вредоносных драйверов",
                  f"LOLDrivers: {n} hashes of vulnerable and malicious drivers")
    if name == "network.jsonl.gz":
        n = db.replace_net("spamhaus-drop", list(updater.parse_drop(_lines(path))))
        db.set_meta("drop_at", now)
        return tr(f"Spamhaus DROP: {n} сетей", f"Spamhaus DROP: {n} networks")
    dest = updater.install_yara(data / "rules", package, updater.yara_rules(path))
    db.set_meta("yara_at", now)
    for p in updater.YARA_PACKAGES:             # файл другого пакета install_yara убрал — его отметка больше не верна
        if p != package:
            db.set_meta(f"bases_sha:yara-{p}.zip", "")
    return f"YARA Forge ({package}): {dest}"


def _update(db: Database, data: Path, package: str, only: str | None, say: Callable[[str, bool], None],
            meta_url: str, files_url: str, root: bytes) -> list[str]:
    """Одно зеркало. Ошибка TUF или загрузки → исключение (следующее зеркало); ошибка применения файла — в список,
    остальные файлы применяются. → ошибки применения."""
    from tuf.api.metadata import Metadata
    from tuf.ngclient import Updater
    meta_dir = data / "updates" / "metadata"
    meta_dir.mkdir(parents=True, exist_ok=True)
    failed, changed = [], 0
    with tempfile.TemporaryDirectory(dir=data) as tmp:
        up = Updater(str(meta_dir), f"{meta_url}/metadata/", target_dir=tmp, fetcher=updclient._fetcher(),
                     bootstrap=root)
        up.refresh()
        for name in wanted(package, only):
            info = up.get_targetinfo(f"bases/{name}")
            if info is None:
                failed.append(tr(f"{name}: нет в канале баз", f"{name}: not in the databases channel"))
                continue
            sha = info.hashes["sha256"]
            if db.get_meta(f"bases_sha:{name}") == sha:
                continue
            if info.length > MAX_FILE:
                raise UpdateError(tr(f"{name}: слишком большой", f"{name}: too large"))
            path = Path(up.download_target(info, str(Path(tmp) / name), files_url))
            try:
                say(_apply(db, data, name, path, package), True)
            except (UpdateError, ValueError, OSError, sqlite3.Error) as e:
                failed.append(f"{name}: {e}")
                continue
            finally:
                path.unlink(missing_ok=True)
            db.set_meta(f"bases_sha:{name}", sha)
            changed += 1
        built = Metadata.from_file(str(meta_dir / "bases.json")).signed.expires - timedelta(days=DAYS)
    db.set_meta("bases_built", built.isoformat())
    if not changed and not failed:
        say(tr(f"Базы уже последние (собраны {built:%d.%m.%Y %H:%M} UTC)",
               f"The databases are up to date (built {built:%Y-%m-%d %H:%M} UTC)"), True)
    return failed


def update(db: Database, data: Path, package: str, only: str | None = None,
           say: Callable[[str, bool], None] = lambda text, ok: None) -> bool:
    """Обновить базы из канала (only — hashes, yara, loldrivers, network). Зеркала по порядку: ошибка проверки
    (подпись, срок, хеш) или сети — следующее; все не прошли → UpdateError, базы прежние. → применились ли все файлы."""
    try:
        root = updclient.ROOT_FILE.read_bytes()
    except OSError:
        raise UpdateError(tr("канал баз не настроен (нет update_root.json)",
                             "the databases channel is not set up (no update_root.json)")) from None
    errors = []
    for meta_url, files_url in updclient.bases_mirrors():
        try:
            failed = _update(db, data, package, only, say, meta_url, files_url, root)
        except Exception as e:      # tuf, сеть — следующее зеркало
            errors.append(f"{urllib.parse.urlsplit(meta_url).netloc}: {e or type(e).__name__}")
            continue
        for f in failed:
            say(f, False)
        db.set_meta("bases_error", "; ".join(failed))
        return not failed
    msg = (tr("базы не обновлены — ", "databases not updated — ") + "; ".join(errors) if errors
           else tr("нет зеркал баз", "no database mirrors"))
    db.set_meta("bases_error", msg)
    raise UpdateError(msg)


def problem(db: Database, settings: config.Settings) -> str | None:
    """Почему базы канала не свежие (для главной окна) или None — всё в порядке или канал не используется."""
    if not in_use(settings):
        return None
    if err := db.get_meta("bases_error"):
        return err
    built = db.get_meta("bases_built")
    if built:
        age = datetime.now(timezone.utc) - datetime.fromisoformat(built)
        if age > STALE:
            return tr(f"последняя сборка баз — {age.days} дн. назад", f"the last database build was {age.days} days ago")
    return None
```

- [ ] **Шаг 4: проходит.** `tests/test_stage16.py tests/test_stage17.py tests/test_stage12.py tests/test_i18n.py`.

- [ ] **Шаг 5: коммит** `feat(bases): the program takes threat databases from the signed channel`
  (`avcore/bases.py avcore/updclient.py avcore/db.py avcore/config.py cli.py tests/conftest.py tests/test_stage16.py`).

---

### Задача 5: выбор источника, `--direct`, расписание задачи

**Файлы:** изменить `avcore/jobs.py`, `avcore/progupdate.py`, `cli.py`, `tests/test_stage17.py`; тест —
`tests/test_stage16.py`.

**Интерфейс:**
- `jobs.update(db, data, settings, only=None, full=False, say=..., direct=False) -> bool` — канал, если
  `not direct and bases.in_use(settings)`; ошибка канала → `say("Канал баз: …", False)`, `False`.
- `jobs.auto_update(db, data, settings) -> bool | None` — только при `bases.in_use`, не чаще `AUTO_EVERY`
  (3,5 часа, meta `bases_auto_at`); `None` — не время или канал не используется.
- `progupdate.CHECK_EVERY = timedelta(hours=20)` — `action="auto"` проверяет программу не чаще.
- Задача «Antivirus Update»: ежедневный триггер, повтор `PT4H` на `P1D`.
- `progupdate._install`: канал настроен → `keep_from=None` (abusech.key в новую версию не переносится).

- [ ] **Шаг 1: тест.** Дописать в `tests/test_stage16.py`:

```python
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
    monkeypatch.setattr(progupdate, "run", lambda data, settings, action: order.append(action) or {"result": "ok"})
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
```

- [ ] **Шаг 2: падает** — `AttributeError: module 'avcore.jobs' has no attribute 'bases'`.

- [ ] **Шаг 3: код.**
  - `avcore/jobs.py`: импорт `from . import bases, boot, config, ...`; `from datetime import datetime, timedelta,
    timezone`; константа `AUTO_EVERY = timedelta(hours=3, minutes=30)  # задача — каждые 4 часа, с запасом на опоздание`.
    Начало `update`:

```python
def update(db: Database, data: Path, settings: config.Settings, only: str | None = None, full: bool = False,
           say: Callable[[str, bool], None] = lambda text, ok: None, direct: bool = False) -> bool:
    """Обновить базы (only — один источник: hashes, yara, loldrivers, network). Из подписанного канала (этап 16),
    если он используется (bases.in_use) и не direct; иначе напрямую из источников. say(строка, успех) — о каждом
    источнике или файле. → все ли обновились."""
    if not direct and bases.in_use(settings):
        try:
            return bases.update(db, data, settings.yara_package, only, say)
        except updater.UpdateError as e:
            say(tr(f"Канал баз: {e}", f"Databases channel: {e}"), False)
            return False
    key = config.abusech_key(settings)
```

    (дальше — прежнее тело без изменений). После `update`:

```python
def auto_update(db: Database, data: Path, settings: config.Settings) -> bool | None:
    """Базы по расписанию — задача «Antivirus Update» (каждые 4 часа): только из канала (напрямую из каждой
    установки — нет: общий ключ и лимиты источников), не чаще AUTO_EVERY. → None — не время или канала нет."""
    if not bases.in_use(settings):
        return None
    now = datetime.now(timezone.utc)
    last = db.get_meta("bases_auto_at")
    if last and now - datetime.fromisoformat(last) < AUTO_EVERY:
        return None

    def note(text: str, good: bool) -> None:
        if good:
            log.info("Базы: %s", text)
        else:
            log.warning("Базы: %s", text)

    ok = update(db, data, settings, say=note)
    if ok:
        db.set_meta("bases_auto_at", now.isoformat(timespec="seconds"))
    return ok
```

  - `cli.py`: в парсере `update` —
    `u.add_argument("--direct", action="store_true", help=tr("напрямую из источников, мимо подписанного канала", "straight from the sources, bypassing the signed channel"))`;
    в `cmd_update` вызов — `jobs.update(db, data, settings, args.only, args.full, say=..., direct=args.direct)`;
    в `cmd_update_program` перед `try: st = progupdate.run(...)`:

```python
    if action == "auto":
        jobs.auto_update(db, data, settings)        # базы — каждый запуск задачи (4 часа); программа — раз в сутки
```

  - `avcore/progupdate.py`: импорт `from . import __version__, bases, install, realtime, updclient, versions`,
    `from datetime import datetime, timedelta`; константа `CHECK_EVERY = timedelta(hours=20)  # задача — каждые 4 часа
    (базы), программа — раз в сутки`; в docstring модуля «раз в день» → «каждые 4 часа (базы, jobs.auto_update;
    программа — раз в сутки)». Начало `_run`:

```python
    if action == "auto":
        if settings.update_mode == "manual":
            return
        if st.get("checked") and datetime.now() - datetime.fromisoformat(st["checked"]) < CHECK_EVERY:
            return
```

    В `_install`:

```python
    keep = None if bases.configured() else cur_dir   # канал баз: ключ abuse.ch программе не нужен — не переносится
    vdir = versions.stage(root, rel.version, rel.files, have, dl, keep)
```

    В `install_task`: docstring — «Каждые 4 часа (базы; программа — раз в сутки, CHECK_EVERY), пропущенный запуск —
    при первой возможности, и по кнопке окна. …»; описание задачи —
    `tr("Обновление баз угроз (каждые 4 часа) и программы (раз в сутки, режим — в её настройках)", "Updates threat databases (every 4 hours) and the program (once a day, the mode is in its settings)")`;
    триггер:

```python
    trigger = td.Triggers.Create(2)                                                       # ежедневно
    trigger.StartBoundary = datetime.now().strftime("%Y-%m-%dT00:00:00")
    trigger.DaysInterval, trigger.RandomDelay = 1, "PT30M"
    trigger.Repetition.Interval, trigger.Repetition.Duration = "PT4H", "P1D"           # каждые 4 часа весь день
```

  - `tests/test_stage17.py`, `test_update_task_runs_as_system`: после строки с `Type == 2` добавить
    `assert d.Triggers.Item(1).Repetition.Interval == "PT4H"`.

- [ ] **Шаг 4: проходит.** `tests/test_stage16.py tests/test_stage17.py tests/test_stage12.py tests/test_stage10.py tests/test_i18n.py`.

- [ ] **Шаг 5: коммит** `feat(update): databases every 4 hours through the channel, --direct as the fallback`
  (`avcore/jobs.py avcore/progupdate.py cli.py tests/test_stage16.py tests/test_stage17.py`).

---

### Задача 6: монитор подхватывает новые правила YARA

**Файлы:** изменить `avcore/realtime.py`; тест — `tests/test_stage16.py`.

**Интерфейс:** `Monitor._check_rules() -> threading.Thread | None` (вызывается из `_heartbeat`),
`Monitor._reload_rules() -> None`.

- [ ] **Шаг 1: тест.**

```python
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
```

- [ ] **Шаг 2: падает** — `AttributeError: 'Monitor' object has no attribute '_yara_at'` (или `_check_rules`).

- [ ] **Шаг 3: код (`avcore/realtime.py`).**
  - Импорт: `from .signatures import YaraEngine`.
  - `__init__`: после `self.decoys: set[str] = set()` — `self._yara_at = ""`.
  - `start()`: первой строкой — `self._yara_at = self.db.get_meta("yara_at")`.
  - `_heartbeat()`: перед `self.db.set_meta("monitor", ...)` — `self._check_rules()`.
  - Методы после `_heartbeat`:

```python
    def _check_rules(self) -> threading.Thread | None:
        """Обновление баз сменило правила YARA (meta yara_at) — собрать новый движок в отдельном потоке: компиляция
        большого пакета — десятки секунд, разбор событий не ждёт. → поток сборки или None."""
        at = self.db.get_meta("yara_at")
        if at == self._yara_at:
            return None
        self._yara_at = at
        t = threading.Thread(target=self._reload_rules, name="rules", daemon=True)
        t.start()
        return t

    def _reload_rules(self) -> None:
        try:
            engine = YaraEngine([config.BUNDLED_RULES, self.data / "rules"], self.data / "rules.compiled")
        except Exception:
            log.exception("Монитор: правила YARA не перезагружены")
            return
        self.engine = self.scanner.yara = self.proc_scanner.yara = engine     # движок подменяется целиком
        log.info("Монитор: правила YARA перезагружены (%s)", engine.version)
```

- [ ] **Шаг 4: проходит.** `tests/test_stage16.py tests/test_stage13.py tests/test_i18n.py`.

- [ ] **Шаг 5: коммит** `feat(monitor): picks up new YARA rules without a restart` (`avcore/realtime.py tests/test_stage16.py`).

---

### Задача 7: окно — время сборки и предупреждение

**Файлы:** изменить `gui.py`, `avcore/jobs.py` (`db_info`); тест — `tests/test_stage16.py`.

**Интерфейс:** `Overview.bases_banner` (QFrame), `Overview.bases_text` (QLabel); строка `db_info`
«Базы собраны (подписанный канал)» — только если есть `bases_built`.

- [ ] **Шаг 1: тест.**

```python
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
```

- [ ] **Шаг 2: падает** — `AttributeError: module 'gui' has no attribute 'bases'`.

- [ ] **Шаг 3: код.**
  - `avcore/jobs.py`, `db_info` — в словарь перед строкой `tr("Обновление MalwareBazaar (полное)", ...)`:

```python
            **({tr("Базы собраны (подписанный канал)", "Databases built (signed channel)"): db.get_meta("bases_built")}
               if db.get_meta("bases_built") else {}),
```

  - `gui.py`: `from avcore import updater, updclient` → `from avcore import bases, updater, updclient`.
  - `Overview.__init__`, после строки с `self.upd_banner, self.upd_text = ...`:

```python
        self.bases_banner, self.bases_text = self.notice("warn", button(tr("Обновить базы", "Update databases"),
                                                                        win.settings_page.update, kind="link"))
```

    и цикл `for w in (self.banner, self.upd_banner):` → `for w in (self.banner, self.upd_banner, self.bases_banner):`.
  - `Overview.refresh()`, после `self.refresh_update()`:

```python
        problem = bases.problem(self.win.db, self.win.settings)
        self.bases_banner.setVisible(bool(problem))
        if problem:
            self.bases_text.setText(tr(f"Базы не обновлены: {problem}", f"Databases not updated: {problem}"))
```

    и итог карточки (вместо прежнего `self.bases_sum.setText(...)`):

```python
        built = local_time(self.win.db.get_meta("bases_built")) if bases.in_use(self.win.settings) else None
        when = (tr(f"Собраны: {built:%d.%m.%Y}", f"Built: {built:%d.%m.%Y}") if built else
                tr(f"Обновлены: {max(dates):%d.%m.%Y}", f"Updated: {max(dates):%d.%m.%Y}") if dates else "")
        self.bases_sum.setText(tr(f"Хешей в базе: {hashes}\n{when}", f"Hashes in database: {hashes}\n{when}") if dates
                               else tr("Базы не загружены — обновите их, это несколько минут.",
                                       "Databases are not loaded. Update them, it takes a few minutes."))
```

- [ ] **Шаг 4: проходит.** `tests/test_stage16.py tests/test_stage12.py tests/test_i18n.py`.

- [ ] **Шаг 5: коммит** `feat(gui): databases build time and a warning when they are stale` (`gui.py avcore/jobs.py tests/test_stage16.py`).

---

### Задача 8: `bases-init`, копия инструментов, сборка без ключа, README

**Файлы:** изменить `packaging/release.py`, `packaging/release.ps1`, `packaging/build.ps1`, `README.md`; тест —
`tests/test_stage16.py`.

**Интерфейс:** `release.TOOLS: dict[str, Path]`, `release.copy_tools(dest: Path) -> None`, `release.BASES_WORKFLOW`,
`release.cmd_bases_init() -> None` (команда `bases-init`; не тестируется — нужен `gh` и настоящий GitHub).

- [ ] **Шаг 1: тест.**

```python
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
```

- [ ] **Шаг 2: падает** — `AttributeError: ... has no attribute 'copy_tools'`.

- [ ] **Шаг 3: код.**
  - `packaging/release.py`:
    - после `REPO_NAME = ...`:

```python
TOOLS = {"release.py": SRC / "packaging" / "release.py", "bases.py": SRC / "packaging" / "bases.py",
         **{f"avcore/{n}": SRC / "avcore" / n for n in ("__init__.py", "i18n.py", "db.py", "updater.py")}}
```

    - `BASES_WORKFLOW` после `WORKFLOW`:

```python
BASES_WORKFLOW = """\
# Базы угроз (этап 16): каждые 4 часа скачать источники, проверить, загрузить изменившиеся файлы в выпуск bases,
# подписать bases.json ключом баз (BASES_KEY), snapshot и timestamp — онлайн-ключом (ONLINE_KEY), выложить на Pages.
# Ключ баз подписывает только пути bases/*: его кража позволяет подделать базы, но не программу.
name: bases
on:
  schedule:
    - cron: "23 */4 * * *"
  workflow_dispatch:
permissions:
  contents: write
  pages: write
  id-token: write
concurrency:
  group: sign
  cancel-in-progress: false
jobs:
  bases:
    runs-on: ubuntu-latest
    timeout-minutes: 90
    environment:
      name: github-pages
      url: ${{ steps.deploy.outputs.page_url }}
    env:
      GH_TOKEN: ${{ github.token }}
    steps:
      - uses: actions/checkout@v7
      - uses: actions/setup-python@v7
        with:
          python-version: "3.12"
      - run: pip install tuf==7.0.1 cryptography yara-python
      - run: python tools/bases.py build --repo . --out out --base-url "https://github.com/${{ github.repository }}/releases/download"
        env:
          ABUSECH_KEY: ${{ secrets.ABUSECH_KEY }}
          BASES_KEY: ${{ secrets.BASES_KEY }}
          ONLINE_KEY: ${{ secrets.ONLINE_KEY }}
      - run: |
          if [ -n "$(ls -A out)" ]; then gh release upload bases out/* --clobber; fi
          rm -rf out
      - run: |
          git config user.name "github-actions[bot]"
          git config user.email "41898282+github-actions[bot]@users.noreply.github.com"
          git add metadata bases-state.json
          git diff --cached --quiet || (git commit -m "bases" && git pull --rebase && git push)
      - uses: actions/configure-pages@v6
      - uses: actions/upload-pages-artifact@v5
        with:
          path: .
      - id: deploy
        uses: actions/deploy-pages@v5
      - run: |
          python tools/bases.py keep --repo . > "$RUNNER_TEMP/keep.txt"
          test -s "$RUNNER_TEMP/keep.txt"
          gh release view bases --json assets -q '.assets[].name' > "$RUNNER_TEMP/all.txt"
          grep -vxF -f "$RUNNER_TEMP/keep.txt" "$RUNNER_TEMP/all.txt" | while read -r name; do gh release delete-asset bases "$name" -y; done || true
"""
```

    - перед `def _push`:

```python
def copy_tools(dest: Path) -> None:
    """Инструменты для репозитория выпусков: release.py, сборщик баз и нужная ему часть avcore (без Windows)."""
    for rel, src in TOOLS.items():
        (dest / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src, dest / rel)
```

    - `_push`: `shutil.copyfile(__file__, REPO_DIR / "tools" / "release.py")` → `copy_tools(REPO_DIR / "tools")`;
      в `cmd_init`: строки `(REPO_DIR / "tools").mkdir()` и `shutil.copyfile(__file__, REPO_DIR / "tools" / "release.py")`
      → одна `copy_tools(REPO_DIR / "tools")`.
    - после `cmd_prune`:

```python
def cmd_bases_init() -> None:
    """Канал баз (один раз после init; повтор — смена ключа баз): ключ баз и ключ abuse.ch — в секреты, делегирование
    bases/* в targets.json (пароль ключей выпусков), выпуск bases, workflow bases.yml и первая сборка."""
    if not shutil.which("gh"):
        sys.exit("нужен GitHub CLI: winget install GitHub.cli, затем gh auth login")
    _run("gh", "auth", "status")
    if not (REPO_DIR / "metadata").is_dir():
        sys.exit(f"нет {REPO_DIR} — сначала release.ps1 init")
    keyfile = Path.home() / "AntivirusBuild" / "abusech.key"
    try:
        abuse = keyfile.read_text(encoding="utf-8").strip()
    except OSError:
        abuse = ""
    if not abuse:
        sys.exit(f"нет ключа abuse.ch в {keyfile} — он нужен сборке баз (секрет ABUSECH_KEY)")
    _run("git", "pull", "-q", "--rebase", cwd=REPO_DIR)
    name = _run("gh", "repo", "view", "--json", "nameWithOwner", "-q", ".nameWithOwner", cwd=REPO_DIR).strip()
    signer = load_key(KEYS_DIR / "targets.pem", _ask_password(False))
    from cryptography.hazmat.primitives import serialization as ser
    key = new_key()                                  # ключ баз — только в секрете, на диск не пишется
    pem = key.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption()).decode()
    _run("gh", "secret", "set", "BASES_KEY", "--repo", name, input_text=pem)
    _run("gh", "secret", "set", "ABUSECH_KEY", "--repo", name, input_text=abuse)
    add_delegation(Repo(REPO_DIR), CryptoSigner(key).public_key, signer)
    (REPO_DIR / ".github" / "workflows" / "bases.yml").write_text(BASES_WORKFLOW, encoding="utf-8", newline="\n")
    if subprocess.run(["gh", "release", "view", "bases", "--repo", name], capture_output=True).returncode:
        _run("gh", "release", "create", "bases", "--repo", name, "--title", "Базы угроз", "--latest=false",
             "--notes", "Файлы баз угроз (этап 16). Подписи — metadata/N.bases.json на Pages, программа проверяет их сама.")
    _push("bases channel: delegation to the database key")
    _run("gh", "workflow", "run", "bases.yml", "--repo", name)
    owner = name.split("/")[0]
    mirror = {"metadata": f"https://{owner.lower()}.github.io/{REPO_NAME}",
              "bases": f"https://github.com/{name}/releases/download"}
    (SRC / "avcore" / "update_mirrors.json").write_text(json.dumps([mirror], indent=1) + "\n", encoding="utf-8")
    print("Готово: ключ баз — в секрете BASES_KEY (на диске его нет), ключ abuse.ch — в секрете ABUSECH_KEY; первая\n"
          "сборка баз идёт в GitHub Actions (10–20 минут). Закоммитьте avcore/update_mirrors.json и выпустите версию\n"
          "(release.ps1 publish <версия>): с ней программа берёт базы из канала, abusech.key в сборку не кладётся.\n"
          "Сменить ключ баз — снова release.ps1 bases-init.")
```

    - `main`: `sub.add_parser("bases-init", help="один раз после init: канал баз (ключ баз, секреты, сборка каждые 4 часа)")`
      и ветка `elif args.cmd == "bases-init": cmd_bases_init()`.
  - `packaging/release.ps1`: `ValidateSet("init", "publish", "refresh", "prune", "bases-init")`; в `.DESCRIPTION`:

```
  bases-init — один раз после init (повтор — смена ключа баз): базы угроз через подписанный канал (этап 16). Ключ
              баз — в секрет BASES_KEY (на диск не пишется), %USERPROFILE%\AntivirusBuild\abusech.key — в секрет
              ABUSECH_KEY, workflow bases.yml (сборка каждые 4 часа). Пишет avcore\update_mirrors.json — закоммитить
              и выпустить версию: с ней программа берёт базы из канала.
```

    и пример `.\packaging\release.ps1 bases-init`.
  - `packaging/build.ps1` — вместо двух строк копирования ключа (`if (Test-Path $key) { Copy-Item ... }` / `else {...}`):

```powershell
# Канал баз настроен (release.ps1 bases-init: в update_mirrors.json есть "bases") — ключ abuse.ch программе не нужен
$mirrors = Join-Path $PSScriptRoot "..\avcore\update_mirrors.json"
$channel = (Test-Path $mirrors) -and ((Get-Content $mirrors -Raw) -match '"bases"')
if ($channel) { Write-Host "Канал баз настроен — abusech.key в сборку не кладётся" }
elseif (Test-Path $key) { Copy-Item $key (Join-Path $app "abusech.key") -Force -ErrorAction Stop }
else { Write-Host "Нет $key — программа собирается без стандартного ключа abuse.ch" }
```

    и проверку: `if ((Test-Path $key) -and -not ($info -match ...` → `if (-not $channel -and (Test-Path $key) -and -not ($info -match ...`.
  - Проверка синтаксиса обоих скриптов (PowerShell):

```powershell
foreach ($f in "packaging\build.ps1", "packaging\release.ps1") { $e = $null; $null = [System.Management.Automation.Language.Parser]::ParseFile((Resolve-Path $f), [ref]$null, [ref]$e); "$f : $($e.Count) ошибок" }
```

    Ожидается `0 ошибок` у обоих.
  - Лицензия LOLDrivers: `gh api repos/magicsword-io/LOLDrivers/license -q .license.spdx_id` (Bash). Ответ — в README.
  - `README.md`:
    - в «Команды» рядом с `avscan update` — строка про `avscan update --direct` (напрямую из источников, мимо канала);
    - в «Обновление программы из окна (этап 17)» — задача теперь каждые 4 часа: базы; программа — раз в сутки;
    - в списке того, что ставит установка, строка «задачу «Antivirus Update» (SYSTEM): раз в день проверяет
      обновления программы» → «каждые 4 часа обновляет базы из канала, раз в сутки проверяет обновления программы»;
    - перед «Безопасность самого антивируса» — три раздела:

```markdown
## Базы угроз через подписанный канал (этап 16)

Базы (хеши MalwareBazaar, блок-лист сертификатов abuse.ch, правила YARA Forge, LOLDrivers, Spamhaus DROP) программа
берёт из подписанного канала — того же репозитория выпусков, что и обновления программы (этап 17):

- **Сборка** — GitHub Actions репозитория выпусков (`bases.yml`) каждые 4 часа: скачивает источники (ключ abuse.ch —
  в секрете `ABUSECH_KEY`), проверяет их (новая полная копия хешей — не меньше 90% прежней, остальные списки — 50%,
  правила YARA компилируются), кладёт изменившиеся файлы в выпуск `bases` и подписывает `bases.json` отдельным ключом
  баз (секрет `BASES_KEY`). Ключ выпусков доверил ключу баз только пути `bases/*`: им не подменить программу.
- **Программа** проверяет подписи (TUF: подпись, срок, откат версий), размер и SHA-256 каждого файла и качает только
  изменившееся — обычно около 1 МБ, полная копия хешей — раз в неделю. Ключа abuse.ch у программы больше нет.
- **Автоматически** — задача «Antivirus Update» (от SYSTEM) каждые 4 часа; вручную — «Обновить базы» или
  `avscan update`. Монитор подхватывает новые правила YARA сам.
- **Запасной путь** — напрямую из источников: `avscan update --direct`, свой ключ abuse.ch в «Настройках» (тогда канал
  не используется) или сборка, где канал не настроен.
- На главной — предупреждение, если базам больше 3 дней (по времени сборки) или канал не прошёл проверку.

Включить (один раз, после `release.ps1 init`; нужны GitHub CLI и `%USERPROFILE%\AntivirusBuild\abusech.key`):

    .\packaging\release.ps1 bases-init

Команда спросит пароль ключей выпусков, создаст ключ баз (он попадает только в секрет `BASES_KEY`), положит ключ
abuse.ch в секрет `ABUSECH_KEY`, добавит `bases.yml` и запустит первую сборку. Затем закоммитьте
`avcore/update_mirrors.json` и выпустите версию (`release.ps1 publish <версия>`): с ней программа берёт базы из
канала, а `build.ps1` больше не кладёт `abusech.key` в сборку. Ключ баз утёк — снова `bases-init`.

## Как проверить этап 16

    $env:PYTHONIOENCODING = "utf-8"
    & "$env:USERPROFILE\.venvs\antivirus\Scripts\python.exe" -m pytest -q -p no:cacheprovider tests\test_stage16.py

Без интернета и прав администратора: настоящий репозиторий TUF с тестовыми ключами, сборщик на образцах источников,
«выпуск» на локальном HTTP-сервере. Проверяется: первая загрузка всех баз, затем только изменившегося; недельная
полная копия заменяет хеши MalwareBazaar (встроенные и свои не трогает); отказ при подменённом файле, `bases.json`
чужим ключом, прежним ключом после смены, с истёкшим сроком; ключ баз не может подписать программу; сборка не
публикует обрезанную копию, пустой список и сломанные правила; монитор подхватывает правила; окно предупреждает.

## Ограничения этапа 16 (честно)

- Канал работает только после `release.ps1 init`, `bases-init` и выпуска версии с новым `update_mirrors.json`. До
  этого — как раньше: напрямую, со стандартным ключом в каждой установке.
- Кража ключа баз позволяет разослать поддельные базы — ложные тревоги или пропуски (удалить или поместить в карантин
  без щелчка пользователя программа всё равно ничего не может; правила YARA не выполняют код). Лечение — `bases-init`
  с новым ключом. Кража `ONLINE_KEY` только задерживает обновления.
- ThreatFox в канал не входит, пока abuse.ch не подтвердит, что выгрузку можно публиковать. Со своим ключом ThreatFox
  обновляется напрямую, как раньше.
- Свой ключ abuse.ch в «Настройках» выключает канал целиком: базы — напрямую и только по кнопке.
- Сборка зависит от источников и GitHub: источники недоступны больше 3 дней — окно предупреждает; через 7 дней подпись
  `bases.json` истекает, и канал отказывает до следующей удачной сборки. Расписание GitHub Actions может опаздывать
  на десятки минут.
```

    - в «Лицензии зависимостей» — строки о базах: MalwareBazaar — CC0; YARA Forge — архив без изменений, у каждого
      правила своя лицензия в метаданных; LOLDrivers — лицензия из ответа `gh api` выше; Spamhaus DROP — бесплатно по
      условиям https://www.spamhaus.org/drop/terms/, их строка метаданных (копирайт, дата) сохраняется в файле канала.

- [ ] **Шаг 4: проходит весь набор.**
  `PYTHONIOENCODING=utf-8 "$USERPROFILE/.venvs/antivirus/Scripts/python.exe" -m pytest -q -p no:cacheprovider`
  (фоном, около 5 минут) — без падений.

- [ ] **Шаг 5: коммит** `feat(release): bases-init, release tools copy, build without abusech.key once the channel is set`
  (`packaging/release.py packaging/release.ps1 packaging/build.ps1 README.md tests/test_stage16.py`).

---

## После задач

- Проверка секретов в изменениях перед отправкой: ключ из `AntivirusBuild\abusech.key` и известные шаблоны ключей
  (`grep -cF -f`, без вывода самих значений) — ноль совпадений.
- Настоящий запуск — только у пользователя: `release.ps1 init` (если ещё не было), `release.ps1 bases-init`, коммит
  `avcore/update_mirrors.json`, `release.ps1 publish <версия>`.
