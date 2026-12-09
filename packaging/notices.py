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


def _rust(lic: Path) -> list[str]:
    """avnative.pyd — часть программы на Rust (native\\). В него вкомпилированы стандартная библиотека Rust, крейты
    из native\\Cargo.lock и части среды MinGW-w64 (libgcc, winpthreads). Тексты — из реестра cargo и из набора Rust,
    которым шла сборка; чего-то нет — сборка останавливается, а не выходит без лицензий."""
    import subprocess
    import tomllib
    rustc = shutil.which("rustc") or str(Path.home() / ".cargo" / "bin" / "rustc.exe")
    sysroot = Path(subprocess.run([rustc, "--print", "sysroot"], capture_output=True, text=True,
                                  check=True).stdout.strip())
    docs = sysroot / "share" / "doc"
    out = lic / "rust"
    std = out / "rust-std"
    std.mkdir(parents=True)
    for f in (docs / "rust" / "COPYRIGHT-library.html", docs / "rust" / "licenses" / "MIT.txt",
              docs / "rust" / "licenses" / "Apache-2.0.txt"):
        shutil.copy2(f, std / f.name)
    mingw = out / "mingw-w64"
    mingw.mkdir()
    for f in (docs / "COPYING.RUNTIME", docs / "COPYING3", docs / "README.txt"):
        shutil.copy2(f, mingw / f.name)
    lines = ["", "avnative (part of this program, written in Rust) contains:",
             "Rust standard library - MIT OR Apache-2.0 - https://github.com/rust-lang/rust",
             "MinGW-w64 runtime and libgcc - GPL-3.0 with the GCC Runtime Library Exception 3.1 - "
             "https://www.mingw-w64.org/"]
    registry = Path.home() / ".cargo" / "registry" / "src"
    lock = tomllib.loads((HERE.parent / "native" / "Cargo.lock").read_text(encoding="utf-8"))
    for pkg in lock["package"]:
        if "source" not in pkg:                      # сам avnative
            continue
        name, version = pkg["name"], pkg["version"]
        src = next(registry.glob(f"*/{name}-{version}"))
        meta = tomllib.loads((src / "Cargo.toml").read_text(encoding="utf-8"))["package"]
        folder = out / f"{name}-{version}"
        folder.mkdir()
        files = [f for f in src.iterdir()
                 if f.is_file() and any(k in f.name.upper() for k in ("LICEN", "COPYING", "NOTICE"))]
        if not files:
            raise FileNotFoundError(f"no license file in crate {name} {version}")
        for f in files:
            shutil.copy2(f, folder / f.name)
        lines.append(f"{name} {version} (Rust crate) - {meta.get('license', '')} - "
                     f"{meta.get('repository') or f'https://crates.io/crates/{name}'}")
    return lines


def write(dest: Path, modules: set[str]) -> None:
    lic = dest / "licenses"
    shutil.rmtree(lic, ignore_errors=True)
    py = f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"
    (lic / f"Python-{py}").mkdir(parents=True)
    shutil.copy2(Path(sys.base_prefix) / "LICENSE.txt", lic / f"Python-{py}" / "LICENSE.txt")
    lines = [HEADER, f"Python {py} - PSF License (with the licenses of OpenSSL, libffi, zlib, SQLite and other "
                     f"components of the Windows build) - https://www.python.org/downloads/source/"]
    for d in components(modules - {"avnative"}):     # avnative — сама программа; что в него вкомпилировано — ниже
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
    if "avnative" in modules:
        lines += _rust(lic)
    (dest / "THIRD-PARTY-NOTICES.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
