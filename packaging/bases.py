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
