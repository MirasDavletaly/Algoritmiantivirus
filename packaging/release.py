"""Репозиторий выпусков программы (TUF) и публикация на GitHub Pages — для разработчика, не входит в программу.

Роли TUF: root (3 года) и targets (ключ выпусков, 1 год) — ключи в %USERPROFILE%\\AntivirusKeys, PEM зашифрован
паролем; snapshot и timestamp — общий онлайн-ключ, он только в секрете ONLINE_KEY репозитория выпусков, подпись
делает GitHub Actions (команда online). Роль bases (этап 16): ключ баз, ему делегированы только пути bases/* —
подписывает bases.json (базы угроз), не программу. Ключ — только в секрете BASES_KEY. consistent_snapshot: имена метаданных и целей неизменяемы
(N.targets.json, <sha256>.<имя>) — кэш GitHub Pages не смешивает версии.

Файлы программы — не цели TUF, а targets/blobs/<sha256>: их SHA-256 и размер записаны в манифесте выпуска
releases/<v>.json, который и есть цель TUF. channels/<канал>.json — указатель {"version": ...}.

Этот файл копируется в репозиторий выпусков как tools/release.py: на верхнем уровне — только stdlib, tuf и
cryptography (их ставит workflow)."""
import argparse
import getpass
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

from securesystemslib.signer import CryptoSigner, Signer
from tuf.api.metadata import (DelegatedRole, Delegations, Key, MetaFile, Metadata, Root, Snapshot, TargetFile,
                              Targets, Timestamp)
from tuf.api.serialization.json import JSONSerializer

EXPIRY_DAYS = {"root": 3 * 365, "targets": 365}
ONLINE_DAYS, RESIGN_BEFORE_DAYS = 14, 7
KEYS_DIR = Path.home() / "AntivirusKeys"                       # не OneDrive и не репозиторий
REPO_DIR = Path.home() / "AntivirusBuild" / "updates-repo"     # локальная копия репозитория выпусков
DIST = Path.home() / "AntivirusBuild" / "dist" / "Antivirus"
SRC = Path(__file__).resolve().parent.parent                   # исходники антивируса (только для init/publish)
REPO_NAME = "antivirus-updates"
TOOLS = {"release.py": SRC / "packaging" / "release.py", "bases.py": SRC / "packaging" / "bases.py",
         **{f"avcore/{n}": SRC / "avcore" / n for n in ("__init__.py", "i18n.py", "db.py", "updater.py")}}

WORKFLOW = """\
# Онлайн-подпись (snapshot, timestamp) и публикация на GitHub Pages. Ключ — секрет ONLINE_KEY.
# Его кража позволяет только задержать обновления: файлы программы подписаны ключом выпусков (targets).
name: sign
on:
  push:
    branches: [main]
    paths: ["metadata/*.targets.json"]
  schedule:
    - cron: "17 3 * * *"
  workflow_dispatch:
permissions:
  contents: write
  pages: write
  id-token: write
concurrency:
  group: sign
  cancel-in-progress: false
jobs:
  sign:
    runs-on: ubuntu-latest
    environment:
      name: github-pages
      url: ${{ steps.deploy.outputs.page_url }}
    steps:
      - uses: actions/checkout@v7
        with:
          ref: main
      - uses: actions/setup-python@v7
        with:
          python-version: "3.12"
      - run: pip install tuf==7.0.1 cryptography
      - run: python tools/release.py online --repo .
        env:
          ONLINE_KEY: ${{ secrets.ONLINE_KEY }}
      - run: |
          git config user.name "github-actions[bot]"
          git config user.email "41898282+github-actions[bot]@users.noreply.github.com"
          git add metadata
          git diff --cached --quiet || (git commit -m "online signature" && git pull --rebase && git push)
      - uses: actions/configure-pages@v6
      - uses: actions/upload-pages-artifact@v5
        with:
          path: .
      - id: deploy
        uses: actions/deploy-pages@v5
"""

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
        with:
          ref: main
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

REPO_README = """\
# Выпуски антивируса (подписанный репозиторий TUF)

Здесь только подписанные файлы выпусков: metadata/ (роли TUF), targets/releases/ (манифесты), targets/channels/
(указатели каналов), targets/blobs/ (файлы программы по SHA-256). Программа проверяет подписи сама; этот репозиторий
можно зеркалировать куда угодно — подменить в нём файл незаметно нельзя.
"""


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


def sign_online(path: Path, signer: Signer, *, days: float = ONLINE_DAYS, force: bool = False) -> bool:
    """Подписать snapshot и timestamp онлайн-ключом, если targets или делегированная роль новее или до истечения
    меньше недели. → было ли что подписывать."""
    repo = Repo(path)
    targets, snap, ts = repo.latest("targets"), repo.latest("snapshot"), repo.latest("timestamp")
    soon = datetime.now(timezone.utc) + timedelta(days=RESIGN_BEFORE_DAYS)
    changed = False
    meta = _snapshot_meta(repo, targets)
    if (force or snap is None or {k: m.version for k, m in snap.signed.meta.items()} != {k: m.version for k, m in meta.items()}
            or snap.signed.expires <= soon):
        snap = Metadata(Snapshot(version=snap.signed.version + 1 if snap else 1, expires=_expiry(days), meta=meta))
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


def _vkey(v: str) -> tuple:
    t = tuple(int(x) for x in v.split("."))
    return t + (0,) * (4 - len(t))


def _target_file(repo: "Repo", path: str, tf: TargetFile) -> Path:
    folder, _, name = path.rpartition("/")
    return repo.targets_dir / folder / f"{tf.hashes['sha256']}.{name}"


def prune(repo: "Repo", keep: int, signer: Signer) -> list[str]:
    """Оставить последние keep выпусков (и те, на которые указывают каналы), убрать файлы, нужные только удалённым
    (лимит GitHub Pages — 1 ГБ), переподписать targets. → удалённые версии. История git файлы хранит — это нормально."""
    md = repo.latest("targets")
    targets = md.signed.targets
    pinned = {json.loads(_target_file(repo, p, tf).read_bytes())["version"]
              for p, tf in targets.items() if p.startswith("channels/")}
    rels = sorted(repo.releases(), key=_vkey)
    drop = [v for v in rels if v not in set(rels[-keep:]) | pinned] if keep > 0 else []
    for v in drop:
        del targets[f"releases/{v}.json"]
    blobs = set()
    for p, tf in targets.items():
        if p.startswith("releases/"):
            blobs |= {m["sha256"] for m in json.loads(_target_file(repo, p, tf).read_bytes())["files"].values()}
    live = {_target_file(repo, p, tf) for p, tf in targets.items()}
    for folder in ("releases", "channels"):
        for f in (repo.targets_dir / folder).glob("*.json"):
            if f not in live:
                f.unlink()
    for f in (repo.targets_dir / "blobs").iterdir():
        if f.name not in blobs:
            f.unlink()
    repo.sign_targets(md, signer)
    for role in ("targets", "snapshot"):        # старые версии метаданных не нужны никому (кроме последних двух)
        for f in sorted(repo.meta_dir.glob(f"*.{role}.json"), key=lambda f: int(f.name.split(".")[0]))[:-2]:
            f.unlink()
    return drop


def new_key():
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    return Ed25519PrivateKey.generate()


def save_key(key, path: Path, password: str) -> None:
    from cryptography.hazmat.primitives import serialization as ser
    path.write_bytes(key.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8,
                                       ser.BestAvailableEncryption(password.encode("utf-8"))))


def load_key(path: Path, password: str) -> Signer:
    from cryptography.hazmat.primitives.serialization import load_pem_private_key
    try:
        return CryptoSigner(load_pem_private_key(path.read_bytes(), password.encode("utf-8")))
    except FileNotFoundError:
        sys.exit(f"нет ключа {path} — сначала release.ps1 init")
    except (ValueError, TypeError):
        sys.exit(f"{path.name}: неверный пароль")


def private_dir(path: Path) -> None:
    """Папка ключей: доступ только текущему пользователю (наследование снято, остальные записи убраны)."""
    path.mkdir(parents=True, exist_ok=True)
    user = f"{os.environ.get('USERDOMAIN', '')}\\{os.environ['USERNAME']}".lstrip("\\")
    subprocess.run(["icacls", str(path), "/inheritance:r", "/grant:r", f"{user}:(OI)(CI)F"], check=True,
                   capture_output=True)


def _ask_password(new: bool) -> str:
    if not new:
        return getpass.getpass("Пароль ключей выпусков: ")
    while True:
        pw = getpass.getpass("Новый пароль ключей (от 8 символов; без него выпуск не подписать): ")
        if len(pw) < 8:
            print("Слишком короткий.")
        elif pw != getpass.getpass("Ещё раз: "):
            print("Не совпали.")
        else:
            return pw


def _run(*cmd, cwd=None, input_text=None) -> str:
    r = subprocess.run(list(map(str, cmd)), cwd=cwd, input=input_text, capture_output=True, text=True,
                       encoding="utf-8", errors="replace")
    if r.returncode:
        sys.exit(f"{' '.join(map(str, cmd[:3]))}: {(r.stderr or r.stdout).strip()}")
    return r.stdout


def copy_tools(dest: Path) -> None:
    """Инструменты для репозитория выпусков: release.py, сборщик баз и нужная ему часть avcore (без Windows)."""
    for rel, src in TOOLS.items():
        (dest / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src, dest / rel)


def _dispatch(name: str, workflow: str) -> None:
    """Запустить workflow. Только что загруженный GitHub находит не сразу (HTTP 404) — несколько попыток; не вышло —
    подсказка, а не ошибка: всё остальное уже сделано."""
    for _ in range(12):
        r = subprocess.run(["gh", "workflow", "run", workflow, "--repo", name], capture_output=True, text=True,
                           encoding="utf-8", errors="replace")
        if not r.returncode:
            return
        time.sleep(5)
    print(f"{workflow} не запущен ({(r.stderr or r.stdout).strip()}) — запустите сами: "
          f"gh workflow run {workflow} --repo {name}")


def write_workflows(repo: Path) -> None:
    """Файлы workflow из этого release.py: sign.yml всегда, bases.yml — если канал баз уже включён (bases-init)."""
    wf = repo / ".github" / "workflows"
    wf.mkdir(parents=True, exist_ok=True)
    (wf / "sign.yml").write_text(WORKFLOW, encoding="utf-8", newline="\n")
    if (wf / "bases.yml").exists():
        (wf / "bases.yml").write_text(BASES_WORKFLOW, encoding="utf-8", newline="\n")


# Файлы выпусков — байт в байт: с core.autocrlf=true git менял CRLF на LF в лицензиях, Pages отдавал изменённые
# файлы, и программы отказывались ставить выпуск (SHA-256 не сходился). metadata/ не трогаем: его пишет и GitHub
# Actions, а здесь git при получении переводит его в CRLF — в git он верный, на диске нет (TUF это не мешает)
GITATTRIBUTES = "targets/** -text\n"
HASH_NAME = re.compile(r"[0-9a-f]{64}")


def bad_targets(repo: Path) -> list[str]:
    """Файлы в индексе git, содержимое которых не совпадает с SHA-256 в начале имени (targets/blobs/<хеш>,
    targets/releases/<хеш>.<версия>.json): такие Pages отдал бы испорченными."""
    ls = subprocess.run(["git", "ls-files", "-s", "-z", "--", "targets"], cwd=repo, capture_output=True,
                        check=True).stdout
    items = []
    for rec in filter(None, ls.split(b"\0")):
        meta, path = rec.split(b"\t", 1)
        name = path.decode("utf-8").rsplit("/", 1)[-1].split(".", 1)[0]
        if HASH_NAME.fullmatch(name):
            items.append((meta.split()[1].decode(), name, path.decode("utf-8")))
    bad = []
    with tempfile.TemporaryFile() as ids:
        ids.write("".join(oid + "\n" for oid, _, _ in items).encode())
        ids.seek(0)
        with subprocess.Popen(["git", "cat-file", "--batch"], cwd=repo, stdin=ids, stdout=subprocess.PIPE) as p:
            for _, name, path in items:
                data = p.stdout.read(int(p.stdout.readline().split()[2]))
                p.stdout.read(1)                                    # перевод строки после содержимого
                if hashlib.sha256(data).hexdigest() != name:
                    bad.append(path)
    return bad


def stage(repo: Path) -> None:
    """git add всего репозитория выпусков; файлы выпусков — байт в байт, иначе выход без коммита."""
    (repo / ".gitattributes").write_text(GITATTRIBUTES, encoding="utf-8", newline="")
    _run("git", "add", "-A", cwd=repo)
    _run("git", "add", "--renormalize", "targets", cwd=repo)    # файлы, которые git уже хранил изменёнными
    if bad := bad_targets(repo):
        sys.exit(f"файлы выпусков не совпадают со своим SHA-256, не отправлено: {', '.join(bad[:5])}")


def _push(message: str) -> None:
    copy_tools(REPO_DIR / "tools")
    write_workflows(REPO_DIR)
    stage(REPO_DIR)
    _run("git", "commit", "-q", "-m", message, cwd=REPO_DIR)
    _run("git", "pull", "-q", "--rebase", cwd=REPO_DIR)       # подписи GitHub Actions могли прийти за время сборки
    _run("git", "push", "-q", cwd=REPO_DIR)


def cmd_init(owner: str) -> None:
    if not shutil.which("gh"):
        sys.exit("нужен GitHub CLI: winget install GitHub.cli, затем gh auth login")
    _run("gh", "auth", "status")
    if (KEYS_DIR / "root.pem").exists() or REPO_DIR.exists():
        sys.exit(f"уже настроено ({KEYS_DIR} или {REPO_DIR} есть) — второй root сделал бы старые программы слепыми")
    password = _ask_password(True)
    name = f"{owner}/{REPO_NAME}"
    # Сначала то, где GitHub может отказать (права токена), и только потом — ключи на диске: иначе отказ оставил бы
    # ключи без онлайн-ключа (он только в памяти), а повторный init — «уже настроено».
    r = subprocess.run(["gh", "repo", "create", name, "--public", "--description",
                        "Подписанные выпуски антивируса (TUF)"], capture_output=True, text=True, encoding="utf-8",
                       errors="replace")
    if r.returncode:
        sys.exit(f"gh repo create: {(r.stderr or r.stdout).strip()}\nВход gh по токену (github_pat_…) без права "
                 f"создавать репозитории — войдите через браузер: gh auth logout, затем gh auth login → Login with a "
                 f"web browser. Пустой {name} от прошлой попытки удалите на GitHub. Ключей на диске ещё нет.")
    root_key, targets_key, online_key = new_key(), new_key(), new_key()
    from cryptography.hazmat.primitives import serialization as ser
    pem = online_key.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption()).decode()
    _run("gh", "secret", "set", "ONLINE_KEY", "--repo", name, input_text=pem)       # на диск не пишется
    private_dir(KEYS_DIR)
    save_key(root_key, KEYS_DIR / "root.pem", password)
    save_key(targets_key, KEYS_DIR / "targets.pem", password)
    online = CryptoSigner(online_key)
    repo = Repo.create(REPO_DIR, CryptoSigner(root_key), CryptoSigner(targets_key), online.public_key)
    sign_online(REPO_DIR, online)
    write_workflows(REPO_DIR)
    (REPO_DIR / "README.md").write_text(REPO_README, encoding="utf-8", newline="\n")
    _run("git", "init", "-q", "-b", "main", cwd=REPO_DIR)
    copy_tools(REPO_DIR / "tools")
    _run("git", "add", "-A", cwd=REPO_DIR)
    _run("git", "commit", "-q", "-m", "repository of signed releases", cwd=REPO_DIR)
    _run("git", "remote", "add", "origin", f"https://github.com/{name}.git", cwd=REPO_DIR)
    _run("git", "push", "-q", "-u", "origin", "main", cwd=REPO_DIR)
    (SRC / "avcore" / "update_root.json").write_bytes(repo.root_bytes())
    mirror = f"https://{owner.lower()}.github.io/{REPO_NAME}"
    (SRC / "avcore" / "update_mirrors.json").write_text(json.dumps([mirror], indent=1) + "\n", encoding="utf-8")
    _run("gh", "api", "-X", "POST", f"repos/{name}/pages", "-f", "build_type=workflow")
    _dispatch(name, "sign.yml")
    print(f"Готово. Репозиторий https://github.com/{name}, зеркало {mirror}.\n"
          f"Ключи: {KEYS_DIR} (root.pem, targets.pem — сделайте копию на флешку, пароль не храните рядом).\n"
          f"Закоммитьте avcore/update_root.json и avcore/update_mirrors.json; выпуск — release.ps1 publish <версия>.")


def _avcore():
    sys.path.insert(0, str(SRC))
    import avcore.versions
    return avcore.versions


def cmd_publish(version: str, notes: str, channel: str, min_version: str | None, build: bool) -> None:
    versions = _avcore()
    import avcore
    versions.parse(version)
    if not (SRC / "avcore" / "update_root.json").is_file():
        sys.exit("обновления не настроены: сначала release.ps1 init")
    _run("git", "pull", "-q", "--rebase", cwd=REPO_DIR)
    repo = Repo(REPO_DIR)
    newest = max(repo.releases(), key=versions.parse, default=None)
    if newest and versions.parse(version) <= versions.parse(newest):
        sys.exit(f"версия должна быть больше опубликованной {newest}")
    signer = load_key(KEYS_DIR / "targets.pem", _ask_password(False))     # пароль — до долгой сборки
    init = SRC / "avcore" / "__init__.py"
    text = init.read_text(encoding="utf-8")
    init.write_text("\n".join(f'__version__ = "{version}"' if line.startswith("__version__") else line
                              for line in text.split("\n")), encoding="utf-8", newline="")
    if build:
        r = subprocess.run(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File",
                            str(SRC / "packaging" / "build.ps1")])
        if r.returncode:
            sys.exit("сборка не удалась")
    os.environ["AV_UTF8_OUTPUT"] = "1"              # вывод avscan в канал — UTF-8
    with tempfile.TemporaryDirectory() as data:     # собранная программа запускается и знает свою версию
        out = _run(DIST / "avscan.exe", "--data-dir", data, "selftest")
    if f"{avcore.APP_NAME} {version}:" not in out:
        sys.exit(f"сборка в {DIST} — не версия {version}: {out.strip()}")
    files = versions.file_hashes(DIST)              # без abusech.key (KEEP_FILES)
    repo.add_release(version, files, DIST, signer, channel, notes, min_version)
    _push(f"release {version} ({channel})")
    print(f"Выпуск {version} ({channel}) отправлен: файлов {len(files)}. Онлайн-подпись и публикация — GitHub "
          f"Actions (несколько минут). Установщик для новых установок: {DIST.parent.parent / avcore.SETUP_FILE}.\n"
          f"Закоммитьте avcore/__init__.py (версия {version}).")


def cmd_refresh() -> None:
    _run("git", "pull", "-q", "--rebase", cwd=REPO_DIR)
    repo = Repo(REPO_DIR)
    repo.sign_targets(repo.latest("targets"), load_key(KEYS_DIR / "targets.pem", _ask_password(False)))
    _push("targets: new expiry")
    print("targets.json переподписан на год вперёд.")


def cmd_prune(keep: int) -> None:
    _run("git", "pull", "-q", "--rebase", cwd=REPO_DIR)
    dropped = prune(Repo(REPO_DIR), keep, load_key(KEYS_DIR / "targets.pem", _ask_password(False)))
    _push(f"prune: keep {keep}")
    print("Удалены выпуски: " + (", ".join(dropped) or "нет"))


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
    _dispatch(name, "bases.yml")
    owner = name.split("/")[0]
    mirror = {"metadata": f"https://{owner.lower()}.github.io/{REPO_NAME}",
              "bases": f"https://github.com/{name}/releases/download"}
    (SRC / "avcore" / "update_mirrors.json").write_text(json.dumps([mirror], indent=1) + "\n", encoding="utf-8")
    print("Готово: ключ баз — в секрете BASES_KEY (на диске его нет), ключ abuse.ch — в секрете ABUSECH_KEY; первая\n"
          "сборка баз идёт в GitHub Actions (10–20 минут). Закоммитьте avcore/update_mirrors.json и выпустите версию\n"
          "(release.ps1 publish <версия>): с ней программа берёт базы из канала, abusech.key в сборку не кладётся.\n"
          "Сменить ключ баз — снова release.ps1 bases-init.")


def _online_signer() -> Signer:
    from cryptography.hazmat.primitives.serialization import load_pem_private_key
    pem = os.environ.get("ONLINE_KEY", "")
    if not pem:
        sys.exit("нет ONLINE_KEY (секрет репозитория выпусков)")
    return CryptoSigner(load_pem_private_key(pem.encode(), None))


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="release", description="Выпуски антивируса: репозиторий TUF и публикация")
    sub = ap.add_subparsers(dest="cmd", required=True)
    i = sub.add_parser("init", help="один раз: ключи, репозиторий выпусков на GitHub, Pages (нужен gh)")
    i.add_argument("--owner", required=True, help="логин GitHub")
    p = sub.add_parser("publish", help="собрать и опубликовать версию")
    p.add_argument("version")
    p.add_argument("--notes", default="", help="что нового (видно в окне программы)")
    p.add_argument("--channel", default="stable", choices=("stable", "beta"))
    p.add_argument("--min-version", help="ставится только поверх этой версии и новее (иначе — установщик)")
    p.add_argument("--no-build", action="store_true", help="не собирать: уже собрано build.ps1")
    sub.add_parser("refresh", help="переподписать targets.json (срок — год) без выпуска")
    r = sub.add_parser("prune", help="оставить последние N выпусков")
    r.add_argument("--keep", type=int, default=5)
    sub.add_parser("bases-init", help="один раз после init: канал баз (ключ баз, секреты, сборка каждые 4 часа)")
    o = sub.add_parser("online", help="подписать snapshot/timestamp онлайн-ключом (GitHub Actions, ONLINE_KEY)")
    o.add_argument("--repo", default=".")
    args = ap.parse_args(argv)
    if args.cmd == "online":
        print("подписано" if sign_online(Path(args.repo), _online_signer()) else "подпись ещё действует")
    elif args.cmd == "init":
        cmd_init(args.owner)
    elif args.cmd == "publish":
        cmd_publish(args.version, args.notes, args.channel, args.min_version, not args.no_build)
    elif args.cmd == "refresh":
        cmd_refresh()
    elif args.cmd == "prune":
        cmd_prune(args.keep)
    elif args.cmd == "bases-init":
        cmd_bases_init()
    return 0


if __name__ == "__main__":
    sys.exit(main())
