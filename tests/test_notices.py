"""Лицензии сторонних компонентов в собранной программе (packaging/notices.py) — нужны для раздачи установщика."""
import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("notices", ROOT / "packaging" / "notices.py")
notices = importlib.util.module_from_spec(spec)
spec.loader.exec_module(notices)

# так выглядят записи Analysis: модули (a.pure), файлы (a.binaries, a.datas)
PURE = [("dissect.ntfs.mft", "", "PYMODULE"), ("dissect.cim", "", "PYMODULE"), ("tuf.ngclient", "", "PYMODULE"),
        ("urllib3", "", "PYMODULE"), ("cryptography.hazmat", "", "PYMODULE"), ("json", "", "PYMODULE"),
        ("avcore.db", "", "PYMODULE"), ("win32com.client", "", "PYMODULE")]
BINARIES = [("PySide6\\Qt6Core.dll", "", "BINARY"), ("shiboken6/shiboken6.abi3.dll", "", "BINARY"),
            ("yara.cp312-win_amd64.pyd", "", "EXTENSION"), ("win32\\win32api.pyd", "", "EXTENSION"),
            ("libcrypto-3.dll", "", "BINARY")]


def test_toplevel_names_from_analysis():
    assert notices.toplevel(PURE, BINARIES) == {"dissect", "tuf", "urllib3", "cryptography", "json", "avcore",
                                                "PySide6", "shiboken6", "yara", "win32", "win32com", "libcrypto-3"}


def test_every_bundled_component_has_its_license(tmp_path):
    notices.write(tmp_path, notices.toplevel(PURE, BINARIES))
    text = (tmp_path / "THIRD-PARTY-NOTICES.txt").read_text(encoding="utf-8")
    lic = tmp_path / "licenses"
    for name in ("PySide6_Essentials", "shiboken6", "dissect.ntfs", "dissect.cim", "yara-python", "tuf",
                 "cryptography", "urllib3", "pywin32", "Python"):
        assert name in text
        folder = next(lic.glob(f"{name}-*"))
        assert any(f.is_file() and f.stat().st_size > 500 for f in folder.rglob("*")), folder
    assert "AGPL-3.0" in text and "LGPL-3.0" in text
    pyside = next(lic.glob("PySide6_Essentials-*"))
    assert "LESSER GENERAL PUBLIC" in (pyside / "LGPL-3.0.txt").read_text(encoding="utf-8")
    assert not list(pyside.rglob("LicenseRef-Qt-Commercial*"))    # без коммерческой лицензии Qt — мы по LGPL
    assert "The YARA Authors" in (next(lic.glob("yara-python-*")) / "YARA-COPYING.txt").read_text(encoding="utf-8")
    assert len(list(next(lic.glob("pywin32-*")).rglob("*.txt"))) > 2     # одноимённые License.txt не затёрли друг друга
    assert not any(n in text for n in ("pytest", "pyinstaller", "pefile"))   # только то, что в сборке
