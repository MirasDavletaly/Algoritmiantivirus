"""Проверка и загрузка обновлений программы: TUF проверяет метаданные и манифест выпуска (подписи, сроки, откат
версий метаданных), файлы программы качаются по SHA-256 из манифеста. Порядок обновления — progupdate.

Вшито в программу: update_root.json (первый root репозитория выпусков, только открытые ключи) и update_mirrors.json
(адреса зеркал). Их пишет packaging\\release.py init; без них обновления программы не настроены."""
import hashlib
import json
import os
import re
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path

from . import versions
from .i18n import tr
from .updater import USER_AGENT, UpdateError, opener

ROOT_FILE = Path(__file__).with_name("update_root.json")
MIRRORS_FILE = Path(__file__).with_name("update_mirrors.json")
MAX_FILE = 512 * 2**20              # один файл программы
MAX_JSON = 2**20                    # указатель канала, манифест
_SHA256 = re.compile(r"[0-9a-f]{64}")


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


def configured() -> bool:
    return ROOT_FILE.is_file() and bool(mirrors())


def _fetcher():
    """Загрузчик TUF на urllib — как у обновления баз: системный прокси, только https при перенаправлении.
    tuf импортируется здесь, а не при загрузке модуля: окно и монитор стартуют на ~0,25 с быстрее."""
    from tuf.api import exceptions as tuf_errors
    from tuf.ngclient import FetcherInterface

    class Fetcher(FetcherInterface):
        def _fetch(self, url: str):
            req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
            try:
                resp = opener().open(req, timeout=30)
            except urllib.error.HTTPError as e:
                raise tuf_errors.DownloadHTTPError(f"HTTP {e.code}", e.code) from None
            except TimeoutError as e:
                raise tuf_errors.SlowRetrievalError from e
            except (urllib.error.URLError, OSError, UpdateError) as e:
                raise tuf_errors.DownloadError(str(getattr(e, "reason", e))) from e

            def chunks():
                with resp:
                    try:
                        while b := resp.read(65536):
                            yield b
                    except OSError as e:
                        raise tuf_errors.DownloadError(str(e)) from e
            return chunks()

    return Fetcher()


@dataclass
class Release:
    version: str
    notes: str
    date: str
    min_version: str | None
    files: dict                     # {путь через /: {sha256, size}}
    mirror: str


def _release(man, version: str, mirror: str) -> Release:
    """Манифест подписан (TUF), но его поля всё равно проверяются: по ним пишутся файлы от SYSTEM."""
    if not isinstance(man, dict) or man.get("version") != version:
        raise UpdateError(tr(f"манифест выпуска {version} — не той версии",
                             f"the release manifest {version} is for a different version"))
    files = man.get("files")
    if not isinstance(files, dict) or not files:
        raise UpdateError(tr("в манифесте выпуска нет файлов", "the release manifest has no files"))
    if len({k.lower() for k in files}) != len(files):
        raise UpdateError(tr("в манифесте выпуска файлы, различающиеся только регистром",
                             "the release manifest has files that differ only in letter case"))
    for rel, m in files.items():
        try:
            versions.safe_rel(rel)
        except ValueError as e:
            raise UpdateError(str(e)) from None
        if not (isinstance(m, dict) and isinstance(m.get("sha256"), str) and _SHA256.fullmatch(m["sha256"])
                and type(m.get("size")) is int and 0 <= m["size"] <= MAX_FILE):
            raise UpdateError(tr(f"в манифесте выпуска неверная запись файла {rel}",
                                 f"the release manifest has an invalid file entry {rel}"))
    for exe in ("avscan.exe", "avgui.exe"):
        if exe not in files:
            raise UpdateError(tr(f"в выпуске нет {exe}", f"the release has no {exe}"))
    min_version, notes = man.get("min_version"), man.get("notes", "")
    try:
        if min_version is not None:
            versions.parse(min_version)
    except ValueError as e:
        raise UpdateError(tr(f"манифест выпуска: {e}", f"release manifest: {e}")) from None
    return Release(version, notes[:20000] if isinstance(notes, str) else "", str(man.get("date", ""))[:20],
                   min_version, files, mirror)


def _check(mirror: str, metadata_dir: Path, channel: str, root: bytes) -> Release:
    from tuf.ngclient import Updater
    metadata_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=metadata_dir.parent) as tmp:
        up = Updater(str(metadata_dir), f"{mirror}/metadata/", tmp, f"{mirror}/targets/", fetcher=_fetcher(),
                     bootstrap=root)
        up.refresh()

        def target(path: str):
            info = up.get_targetinfo(path)
            if info is None:
                return None
            if info.length > MAX_JSON:
                raise UpdateError(tr(f"{path}: слишком большой", f"{path}: too large"))
            return json.loads(Path(up.download_target(info)).read_bytes())

        found = []
        for ch in ("stable", "beta") if channel == "beta" else ("stable",):
            ptr = target(f"channels/{ch}.json")
            if ptr is not None:
                v = ptr.get("version") if isinstance(ptr, dict) else None
                versions.parse(v)
                found.append(v)
        if not found:
            raise UpdateError(tr("в канале обновлений ещё нет выпусков", "there are no releases in the update channel yet"))
        version = max(found, key=versions.parse)
        man = target(f"releases/{version}.json")
        if man is None:
            raise UpdateError(tr(f"нет манифеста выпуска {version}", f"no release manifest for {version}"))
        return _release(man, version, mirror)


def check(metadata_dir: Path, channel: str = "stable", mirror_list: list[str] | None = None) -> Release:
    """Последний выпуск канала. Зеркала по порядку: любая ошибка проверки (подпись, срок, хеш, сеть) — следующее;
    все не прошли → UpdateError с причинами."""
    try:
        root = ROOT_FILE.read_bytes()
    except OSError:
        raise UpdateError(tr("обновления программы не настроены (нет update_root.json)",
                             "program updates are not set up (no update_root.json)")) from None
    errors = []
    for m in mirrors() if mirror_list is None else mirror_list:
        try:
            return _check(m, metadata_dir, channel, root)
        except Exception as e:      # tuf, сеть, JSON, проверка манифеста — следующее зеркало
            errors.append(f"{urllib.parse.urlsplit(m).netloc}: {e or type(e).__name__}")
    raise UpdateError(tr("обновления не проверены — ", "could not check for updates — ") + "; ".join(errors) if errors
                      else tr("нет зеркал обновлений", "no update mirrors"))


def _get(url: str, out: Path, size: int, sha: str) -> None:
    part = out.with_name(out.name + ".part")
    h, n = hashlib.sha256(), 0
    try:
        with opener().open(urllib.request.Request(url, headers={"User-Agent": USER_AGENT}), timeout=60) as resp, \
                open(part, "wb") as f:
            while b := resp.read(1 << 20):
                n += len(b)
                if n > size:
                    raise UpdateError(tr(f"файл {sha[:12]}… больше, чем записано в манифесте",
                                         f"file {sha[:12]}… is larger than the manifest says"))
                h.update(b)
                f.write(b)
        if n != size or h.hexdigest() != sha:
            raise UpdateError(tr(f"файл {sha[:12]}…: не совпал SHA-256 — повреждён или подменён",
                                 f"file {sha[:12]}…: SHA-256 does not match — damaged or tampered with"))
    except urllib.error.HTTPError as e:
        part.unlink(missing_ok=True)
        raise UpdateError(tr(f"файл {sha[:12]}…: HTTP {e.code}", f"file {sha[:12]}…: HTTP {e.code}")) from None
    except (urllib.error.URLError, OSError) as e:
        part.unlink(missing_ok=True)
        why = getattr(e, 'reason', e)
        raise UpdateError(tr(f"файл {sha[:12]}… не скачан: {why}", f"file {sha[:12]}… not downloaded: {why}")) from None
    except BaseException:
        part.unlink(missing_ok=True)
        raise
    os.replace(part, out)


def download_blobs(mirror: str, need: dict[str, int], dest: Path) -> int:
    """Скачать файлы {sha256: размер} в dest/<sha256>. Уже скачанные и сверенные — не качаются (повтор после
    обрыва). → сколько байт скачано."""
    dest.mkdir(parents=True, exist_ok=True)
    total = 0
    for sha, size in sorted(need.items()):
        out = dest / sha
        if out.is_file() and out.stat().st_size == size and versions.sha256_file(out) == sha:
            continue
        _get(f"{mirror}/targets/blobs/{sha}", out, size, sha)
        total += size
    return total
