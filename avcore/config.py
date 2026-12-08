"""Папка данных программы и пользовательские настройки (settings.json)."""
import json
import os
import sys
from dataclasses import asdict, dataclass, field, fields
from pathlib import Path

# Встроенные правила лежат рядом с пакетом; в собранной программе — в папке _internal (packaging/antivirus.spec
# кладёт их туда же относительно avcore, поэтому путь тот же).
BUNDLED_RULES = Path(__file__).resolve().parent.parent / "rules"


def data_path() -> Path:
    """%ProgramData%\\Antivirus или AV_DATA_DIR (для тестов и офлайн-режима) — без создания папки."""
    override = os.environ.get("AV_DATA_DIR")
    return Path(override) if override else Path(os.environ.get("ProgramData", r"C:\ProgramData")) / "Antivirus"


def data_dir() -> Path:
    base = data_path()
    base.mkdir(parents=True, exist_ok=True)
    return base


@dataclass
class Settings:
    abusech_key: str = ""          # Auth-Key с auth.abuse.ch (нужен для MalwareBazaar)
    yara_package: str = "core"     # core | extended | full (YARA Forge)
    max_file_size_mb: int = 128    # файлы больше — в «не проверено»
    workers: int = 0               # 0 = авто
    monitor_folders: list = field(default_factory=list)   # монитор: свои папки (как «Документы»)
    monitor_decoys: bool = True    # монитор: скрытые файлы-приманки для шифровальщиков в папках документов
    show_weak: bool = False        # показывать слабые признаки (уровень «Низкий»): среди них бывают ложные тревоги
    update_mode: str = "ask"       # обновления программы: ask (проверять, ставить по кнопке) | auto | manual
    update_channel: str = "stable" # stable | beta
    theme: str = "system"          # оформление окна: system (как в Windows) | light | dark
    language: str = "en"           # язык интерфейса: en | ru (avcore.i18n)

    def worker_count(self) -> int:
        # libyara допускает не больше 32 одновременных сканов одним набором правил
        return min(32, self.workers or (os.cpu_count() or 4) * 2)


def load_settings(directory: Path) -> Settings:
    path = directory / "settings.json"
    if not path.exists():
        return Settings()
    raw = json.loads(path.read_text(encoding="utf-8"))
    known = {f.name for f in fields(Settings)}
    return Settings(**{k: v for k, v in raw.items() if k in known})


def builtin_key_file() -> Path:
    """Стандартный ключ abuse.ch: в собранной программе — abusech.key рядом с .exe (его кладёт packaging\\build.ps1),
    из исходников — тот же файл в папке сборки. В репозитории ключа нет: иначе он попал бы в историю git и в OneDrive."""
    if getattr(sys, "frozen", False):
        return Path(sys.executable).with_name("abusech.key")
    return Path.home() / "AntivirusBuild" / "abusech.key"


def builtin_key() -> str:
    try:
        return builtin_key_file().read_text(encoding="ascii").strip()
    except (OSError, UnicodeDecodeError):
        return ""


def own_key(settings: Settings) -> str:
    """Свой ключ abuse.ch пользователя (настройки или ABUSECH_AUTH_KEY) — не стандартный из сборки."""
    return settings.abusech_key or os.environ.get("ABUSECH_AUTH_KEY", "")


def abusech_key(settings: Settings) -> str:
    """Свой ключ из настроек или ABUSECH_AUTH_KEY, иначе стандартный."""
    return own_key(settings) or builtin_key()


def save_settings(directory: Path, settings: Settings) -> None:
    path = directory / "settings.json"
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(asdict(settings), ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(tmp, path)


def writable(directory: Path) -> bool:
    """Можно ли писать в папку (после установки папка данных доступна на запись только администраторам).
    Не tempfile: в Windows он принимает отказ в доступе за занятое имя и перебирает имена ~2 млрд раз."""
    try:
        fd = os.open(directory / f".write-test-{os.getpid()}-{os.urandom(6).hex()}",
                     os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_TEMPORARY)     # O_TEMPORARY — удалится при закрытии
    except OSError:
        return False
    os.close(fd)
    return True


def gui_command(*args: str) -> tuple[str, list[str]]:
    """Как запустить окно (или монитор в трее — с --tray): (программа, аргументы). Собранная программа — avgui.exe
    рядом с avgui.exe/avscan.exe; из исходников — pythonw.exe (без окна консоли) и gui.py рядом с пакетом."""
    if getattr(sys, "frozen", False):
        return str(Path(sys.executable).with_name("avgui.exe")), list(args)
    windowless = Path(sys.executable).with_name("pythonw.exe")
    return (str(windowless if windowless.exists() else sys.executable),
            [str(Path(__file__).resolve().parent.parent / "gui.py"), *args])
