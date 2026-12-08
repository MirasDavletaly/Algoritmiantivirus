"""Версии программы рядом друг с другом (A/B): Program Files\\Antivirus\\versions\\<v>\\ и junction app → текущая.

Ярлык, задачи и запись «Приложения» указывают на app\\: переключение версии — это замена одной ссылки, откат —
то же в обратную сторону. Здесь только файловая система; сеть и подписи — updclient, порядок — progupdate."""
import _winapi
import hashlib
import os
import re
import shutil
import subprocess
from pathlib import Path, PurePosixPath

from .i18n import tr

KEEP_FILES = ("abusech.key",)       # не входит в выпуски (репозиторий публичный): копируется из текущей версии
_VERSION = re.compile(r"\d{1,6}(\.\d{1,6}){1,3}")
_DEVICES = {"con", "prn", "aux", "nul", *(f"com{i}" for i in range(10)), *(f"lpt{i}" for i in range(10))}
_BAD_CHARS = re.compile(r'[<>:"|?*\\\x00-\x1f]')


def parse(v: str) -> tuple[int, int, int, int]:
    """'0.2' → (0, 2, 0, 0): сравнимо, '0.2' == '0.2.0'."""
    if not isinstance(v, str) or not _VERSION.fullmatch(v):
        raise ValueError(tr(f"неверная версия: {v!r}", f"invalid version: {v!r}"))
    t = tuple(map(int, v.split(".")))
    return t + (0,) * (4 - len(t))


def safe_rel(rel: str) -> PurePosixPath:
    """Путь файла из манифеста выпуска → безопасный относительный путь; иначе ValueError. Манифест подписан, но
    проверка не лишняя: файл вне папки версии (../, C:, имя устройства) был бы записью куда угодно от SYSTEM."""
    parts = rel.split("/") if isinstance(rel, str) else [""]
    for part in parts:
        if (not part or part in (".", "..") or _BAD_CHARS.search(part) or part[-1] in ". "
                or part.split(".")[0].lower() in _DEVICES):
            raise ValueError(tr(f"недопустимый путь в выпуске: {rel!r}", f"path not allowed in a release: {rel!r}"))
    if rel.lower() in KEEP_FILES:
        raise ValueError(tr(f"{rel} не может входить в выпуск", f"{rel} cannot be part of a release"))
    return PurePosixPath(rel)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while b := f.read(1 << 20):
            h.update(b)
    return h.hexdigest()


def file_hashes(folder: Path) -> dict[str, dict]:
    """Файлы папки версии → {путь через /: {sha256, size}}, без KEEP_FILES. Тем же считается манифест выпуска."""
    out = {}
    for dirpath, _, names in os.walk(folder):
        for name in names:
            p = Path(dirpath, name)
            rel = p.relative_to(folder).as_posix()
            if rel.lower() not in KEEP_FILES:
                out[rel] = {"sha256": sha256_file(p), "size": p.stat().st_size}
    return dict(sorted(out.items()))


def current(root: Path) -> Path | None:
    """Папка текущей версии (куда указывает app) или None — установка не по схеме A/B."""
    app = root / "app"
    return Path(os.path.realpath(app)) if os.path.isjunction(app) else None


def link(root: Path, vdir: Path) -> None:
    """Сделать vdir текущей версией. Между двумя переименованиями app нет — repair() это чинит при следующем запуске."""
    app, new, old = root / "app", root / "app.new", root / "app.old"
    if os.path.lexists(app) and not os.path.isjunction(app):
        raise OSError(tr(f"{app} — обычная папка, а не ссылка на версию: переключать нечего",
                         f"{app} is a regular folder, not a link to a version: nothing to switch"))
    for j in (new, old):
        if os.path.isjunction(j):
            os.rmdir(j)                         # rmdir на junction удаляет ссылку, папка версии остаётся
    _winapi.CreateJunction(str(vdir), str(new))
    if os.path.isjunction(app):
        os.rename(app, old)
    os.rename(new, app)
    if os.path.isjunction(old):
        os.rmdir(old)


def repair(root: Path) -> None:
    """Сбой посреди link(): вернуть app (на ту версию, что была) и убрать недоделанную ссылку."""
    app, new, old = root / "app", root / "app.new", root / "app.old"
    if not os.path.lexists(app) and os.path.isjunction(old):
        os.rename(old, app)
    for j in (new, old):
        if os.path.isjunction(j):
            os.rmdir(j)


def stage(root: Path, version: str, files: dict, have: dict[str, Path], downloads: Path,
          keep_from: Path | None) -> Path:
    """Собрать версию: файл с тем же SHA-256 — из текущей версии (have), остальное — из загрузки. Каждый файл
    сверяется после записи; при несовпадении — ValueError, versions\\<v> не появляется."""
    vers = root / "versions"
    final, tmp = vers / version, vers / f".staging-{version}"
    cur = current(root)
    if cur and os.path.normcase(str(cur)) == os.path.normcase(str(final)):
        raise ValueError(tr(f"версия {version} — текущая", f"version {version} is the current one"))
    for d in (final, tmp):                      # остатки прерванной попытки: эта версия ещё не была текущей
        if d.exists():
            shutil.rmtree(d)
    try:
        for rel, m in files.items():
            dst = tmp.joinpath(*safe_rel(rel).parts)
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(have.get(m["sha256"]) or downloads / m["sha256"], dst)
            if dst.stat().st_size != m["size"] or sha256_file(dst) != m["sha256"]:
                raise ValueError(tr(f"{rel}: после записи не совпал SHA-256 — файл повреждён или подменён",
                                    f"{rel}: SHA-256 does not match after writing — the file is damaged or tampered with"))
        for name in KEEP_FILES:
            if keep_from and (keep_from / name).is_file():
                shutil.copyfile(keep_from / name, tmp / name)
        os.rename(tmp, final)
    except BaseException:
        shutil.rmtree(tmp, ignore_errors=True)
        raise
    return final


def cleanup(root: Path, keep: set[str]) -> None:
    """Удалить версии, кроме keep и текущей; занятые файлы (процесс старой версии ещё жив) — в следующий раз."""
    cur = current(root)
    for d in (root / "versions").iterdir():
        if d.name in keep or (cur and os.path.normcase(str(d)) == os.path.normcase(str(cur))):
            continue
        if d.is_dir() and not os.path.isjunction(d):
            shutil.rmtree(d, ignore_errors=True)


def selftest(vdir: Path, data: Path) -> tuple[bool, str]:
    """Запустить новую версию без переключения: импорт всех модулей (и Qt), база, правила. → (прошла, вывод)."""
    try:
        r = subprocess.run([str(vdir / "avscan.exe"), "--data-dir", str(data), "selftest"], capture_output=True,
                           text=True, encoding="utf-8", errors="replace", timeout=120,
                           env={**os.environ, "AV_UTF8_OUTPUT": "1"}, creationflags=subprocess.CREATE_NO_WINDOW)
    except (OSError, subprocess.TimeoutExpired) as e:
        return False, str(e)
    return r.returncode == 0, (r.stdout + r.stderr).strip()[-2000:]
