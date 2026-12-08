"""THIRD-PARTY-NOTICES.txt и папка licenses в собранной программе (вызывает antivirus.spec после COLLECT).

Компоненты — установленные пакеты, чьи модули PyInstaller положил в сборку (имена из Analysis), плюс сам Python.
Файлы лицензий берутся из dist-info пакетов; чего там нет — из packaging/licenses: LGPL-3.0 (вместе с GPL-3.0,
которую она дополняет) для Qt/PySide6 — в их колёсах только ссылка на коммерческую лицензию Qt; BSD-лицензия
YARA — libyara вшита в yara-python, а в пакете лежит только лицензия обёртки (Apache-2.0).
"""
import importlib.metadata as md
import shutil
import sys
from pathlib import Path, PurePath

HERE = Path(__file__).resolve().parent
TEXTS = HERE / "licenses"
EXTRA = {"pyside6-essentials": ("LGPL-3.0.txt", "GPL-3.0.txt"), "shiboken6": ("LGPL-3.0.txt", "GPL-3.0.txt"),
         "yara-python": ("YARA-COPYING.txt",)}
SKIP = "LicenseRef-Qt-Commercial"

HEADER = """\
Antivirus includes the third-party components listed below. Each is distributed under its own license;
the license texts are in the "licenses" folder next to this file.

Qt for Python (PySide6, shiboken6) and the Qt libraries are used under the GNU LGPL v3. They are separate files in
_internal\\PySide6 and _internal\\shiboken6: you may replace them with your own modified versions. Source code:
https://code.qt.io/cgit/pyside/pyside-setup.git and https://download.qt.io/official_releases/qt/
Licenses of the components bundled inside Qt: https://doc.qt.io/qt-6/licenses-used-in-qt.html

dissect.ntfs and dissect.cim are licensed under the GNU AGPL v3 or later; their source code is at the URLs below.
"""


def _key(name: str) -> str:
    return name.lower().replace("_", "-").replace(".", "-")


def toplevel(*tocs) -> set[str]:
    """Имена верхнего уровня из списков Analysis: модуль «dissect.ntfs.mft», файл «PySide6/Qt6Core.dll»,
    «yara.cp312-win_amd64.pyd»."""
    return {PurePath(e[0].replace("\\", "/")).parts[0].split(".")[0] for toc in tocs for e in toc}


def components(modules: set[str]) -> list[md.Distribution]:
    """Пакеты, которым принадлежат эти модули; стандартная библиотека и сама программа ни к одному не относятся."""
    owners = md.packages_distributions()
    names = {_key(n): n for m in modules for n in owners.get(m, [])}
    return sorted((md.distribution(n) for n in names.values()), key=lambda d: d.metadata["Name"].lower())


def _source(m) -> str:
    urls = {k.lower(): v for k, v in (u.split(", ", 1) for u in m.get_all("Project-URL") or [] if ", " in u)}
    return next((urls[k] for k in ("source", "source code", "code", "repository", "homepage") if k in urls),
                m.get("Home-page") or next(iter(urls.values()), ""))


def _license_files(d: md.Distribution):
    """Файлы лицензий из dist-info с путём внутри него: у pywin32 несколько License.txt в разных папках."""
    for f in d.files or []:
        parts = f.parts
        at = next((i for i, p in enumerate(parts) if p.endswith(".dist-info")), None)
        if at is None or SKIP in f.name or not any(k in f.name.upper() for k in ("LICEN", "COPYING", "NOTICE")):
            continue
        rel = parts[at + 1:]
        yield d.locate_file(f), Path(*(rel[1:] if rel[0] == "licenses" and len(rel) > 1 else rel))


def write(dest: Path, modules: set[str]) -> None:
    lic = dest / "licenses"
    shutil.rmtree(lic, ignore_errors=True)
    py = f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"
    (lic / f"Python-{py}").mkdir(parents=True)
    shutil.copy2(Path(sys.base_prefix) / "LICENSE.txt", lic / f"Python-{py}" / "LICENSE.txt")
    lines = [HEADER, f"Python {py} - PSF License (with the licenses of OpenSSL, libffi, zlib, SQLite and other "
                     f"components of the Windows build) - https://www.python.org/downloads/source/"]
    for d in components(modules):
        m = d.metadata
        folder = lic / f"{m['Name']}-{m['Version']}"
        for src, rel in _license_files(d):
            (folder / rel).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, folder / rel)
        for name in EXTRA.get(_key(m["Name"]), ()):
            folder.mkdir(parents=True, exist_ok=True)
            shutil.copy2(TEXTS / name, folder / name)
        license_ = m.get("License-Expression") or m.get("License") or ""
        if len(license_) > 60 or not license_:      # в поле License бывает весь текст — тогда берётся классификатор
            license_ = ", ".join(c.split(" :: ")[-1] for c in m.get_all("Classifier") or [] if c.startswith("License"))
        lines.append(f"{m['Name']} {m['Version']} - {license_} - {_source(m)}")
    (dest / "THIRD-PARTY-NOTICES.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
