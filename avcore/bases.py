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
