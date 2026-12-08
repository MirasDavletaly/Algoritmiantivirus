"""Репозиторий выпусков программы (TUF) и публикация на GitHub Pages — для разработчика, не входит в программу.

Роли TUF: root (3 года) и targets (ключ выпусков, 1 год) — ключи в %USERPROFILE%\\AntivirusKeys, PEM зашифрован
паролем; snapshot и timestamp — общий онлайн-ключ, он только в секрете ONLINE_KEY репозитория выпусков, подпись
делает GitHub Actions (команда online). consistent_snapshot: имена метаданных и целей неизменяемы
(N.targets.json, <sha256>.<имя>) — кэш GitHub Pages не смешивает версии.

Файлы программы — не цели TUF, а targets/blobs/<sha256>: их SHA-256 и размер записаны в манифесте выпуска
releases/<v>.json, который и есть цель TUF. channels/<канал>.json — указатель {"version": ...}.

Этот файл копируется в репозиторий выпусков как tools/release.py: на верхнем уровне — только stdlib, tuf и
cryptography (их ставит workflow)."""
import argparse
import json
import os
import shutil
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

from securesystemslib.signer import CryptoSigner, Signer
from tuf.api.metadata import Key, MetaFile, Metadata, Root, Snapshot, TargetFile, Targets, Timestamp
from tuf.api.serialization.json import JSONSerializer

EXPIRY_DAYS = {"root": 3 * 365, "targets": 365}
ONLINE_DAYS, RESIGN_BEFORE_DAYS = 14, 7


def _expiry(days: float) -> datetime:
    return datetime.now(timezone.utc).replace(microsecond=0) + timedelta(days=days)


def _json(obj) -> bytes:
    return json.dumps(obj, ensure_ascii=False, indent=1, sort_keys=True).encode("utf-8")


class Repo:
    def __init__(self, path: Path):
        self.path = Path(path)
        self.meta_dir, self.targets_dir = self.path / "metadata", self.path / "targets"

    def latest(self, role: str) -> Metadata | None:
        if role == "timestamp":
            p = self.meta_dir / "timestamp.json"
            return Metadata.from_file(str(p)) if p.exists() else None
        files = sorted(self.meta_dir.glob(f"*.{role}.json"), key=lambda p: int(p.name.split(".")[0]))
        return Metadata.from_file(str(files[-1])) if files else None

    def write(self, md: Metadata, role: str) -> None:
        name = "timestamp.json" if role == "timestamp" else f"{md.signed.version}.{role}.json"
        md.to_file(str(self.meta_dir / name), JSONSerializer(compact=False))

    @classmethod
    def create(cls, path: Path, root_signer: Signer, targets_signer: Signer, online_key: Key) -> "Repo":
        repo = cls(path)
        repo.meta_dir.mkdir(parents=True)
        repo.targets_dir.mkdir()
        root = Root(expires=_expiry(EXPIRY_DAYS["root"]), consistent_snapshot=True)
        root.add_key(root_signer.public_key, "root")
        root.add_key(targets_signer.public_key, "targets")
        root.add_key(online_key, "snapshot")
        root.add_key(online_key, "timestamp")
        md = Metadata(root)
        md.sign(root_signer)
        repo.write(md, "root")
        targets = Metadata(Targets(expires=_expiry(EXPIRY_DAYS["targets"])))
        targets.sign(targets_signer)
        repo.write(targets, "targets")
        return repo

    def root_bytes(self) -> bytes:
        """Первый root.json — его вшивают в программу (avcore/update_root.json)."""
        return (self.meta_dir / "1.root.json").read_bytes()

    def add_target(self, md: Metadata, path: str, data: bytes) -> None:
        tf = TargetFile.from_data(path, data, ["sha256"])
        folder, _, name = path.rpartition("/")
        out = self.targets_dir / folder / f"{tf.hashes['sha256']}.{name}"
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_bytes(data)
        md.signed.targets[path] = tf

    def sign_targets(self, md: Metadata, signer: Signer) -> None:
        md.signed.version += 1
        md.signed.expires = _expiry(EXPIRY_DAYS["targets"])
        md.sign(signer)                             # append=False: прежние подписи заменяются
        self.write(md, "targets")

    def releases(self) -> list[str]:
        md = self.latest("targets")
        return [p[len("releases/"):-len(".json")] for p in md.signed.targets if p.startswith("releases/")]

    def add_release(self, version: str, files: dict, source: Path, signer: Signer, channel: str = "stable",
                    notes: str = "", min_version: str | None = None, date: str | None = None) -> None:
        blobs = self.targets_dir / "blobs"
        blobs.mkdir(parents=True, exist_ok=True)
        for rel, m in files.items():
            if not (blobs / m["sha256"]).exists():
                shutil.copyfile(Path(source, *rel.split("/")), blobs / m["sha256"])
        manifest = {"version": version, "date": date or datetime.now().strftime("%Y-%m-%d"), "notes": notes,
                    "min_version": min_version, "files": files}
        md = self.latest("targets")
        self.add_target(md, f"releases/{version}.json", _json(manifest))
        self.add_target(md, f"channels/{channel}.json", _json({"version": version}))
        self.sign_targets(md, signer)


def sign_online(path: Path, signer: Signer, *, days: float = ONLINE_DAYS, force: bool = False) -> bool:
    """Подписать snapshot и timestamp онлайн-ключом, если targets новее или до истечения меньше недели.
    → было ли что подписывать."""
    repo = Repo(path)
    targets, snap, ts = repo.latest("targets"), repo.latest("snapshot"), repo.latest("timestamp")
    soon = datetime.now(timezone.utc) + timedelta(days=RESIGN_BEFORE_DAYS)
    changed = False
    if (force or snap is None or snap.signed.meta["targets.json"].version != targets.signed.version
            or snap.signed.expires <= soon):
        snap = Metadata(Snapshot(version=snap.signed.version + 1 if snap else 1, expires=_expiry(days),
                                 meta={"targets.json": MetaFile(targets.signed.version)}))
        snap.sign(signer)
        repo.write(snap, "snapshot")
        changed = True
    if changed or ts is None or ts.signed.expires <= soon:
        ts = Metadata(Timestamp(version=ts.signed.version + 1 if ts else 1, expires=_expiry(days),
                                snapshot_meta=MetaFile(snap.signed.version)))
        ts.sign(signer)
        repo.write(ts, "timestamp")
        changed = True
    return changed


def _online_signer() -> Signer:
    from cryptography.hazmat.primitives.serialization import load_pem_private_key
    pem = os.environ.get("ONLINE_KEY", "")
    if not pem:
        sys.exit("нет ONLINE_KEY (секрет репозитория выпусков)")
    return CryptoSigner(load_pem_private_key(pem.encode(), None))


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="release", description="Выпуски антивируса: репозиторий TUF и публикация")
    sub = ap.add_subparsers(dest="cmd", required=True)
    o = sub.add_parser("online", help="подписать snapshot/timestamp онлайн-ключом (GitHub Actions, ONLINE_KEY)")
    o.add_argument("--repo", default=".")
    args = ap.parse_args(argv)
    if args.cmd == "online":
        print("подписано" if sign_online(Path(args.repo), _online_signer()) else "подпись ещё действует")
    return 0


if __name__ == "__main__":
    sys.exit(main())
