# PyInstaller: одна папка Antivirus с тремя программами и общими библиотеками в _internal.
#   avscan.exe — консоль (CLI), avgui.exe — окно и монитор в трее (без консоли), avpe.exe — разборщик EXE/DLL.
# Сборка — packaging\build.ps1 (он же делает значок). Одна папка, а не один .exe: так Qt (LGPL) остаётся
# заменяемым, программа не распаковывается во временную папку при каждом запуске и меньше похожа на упаковщик ВПО.
# Права администратора не запрашиваются манифестом (asInvoker): окно само просит их, когда нужно (UAC).
import os
from pathlib import Path

ROOT = Path(SPECPATH).parent
ICON = os.environ.get("AV_ICON") or None
EXCLUDES = ["tkinter", "unittest", "pydoc_data", "pytest", "IPython", "matplotlib", "numpy",
            "PySide6.QtNetwork",            # сеть — urllib; Qt-модуль тянул Qt6Network и плагины TLS
            "win32ui", "pywin"]             # MFC — только для окна прогресса makepy, программа его не вызывает
# Окну нужны только QtCore/QtGui/QtWidgets с растровой отрисовкой; значки рисуются, логотип — PNG (встроен в QtGui).
# Не нужны: программный OpenGL (20 МБ), переводы Qt (QTranslator не ставится — 7 МБ), SVG, лишние форматы картинок
# и платформы. qoffscreen остаётся — окно без экрана (тесты), qico — на случай значка .ico.
DROP_DIRS = ("PySide6/translations/", "PySide6/plugins/tls/", "PySide6/plugins/networkinformation/",
             "PySide6/plugins/generic/", "PySide6/plugins/iconengines/")
DROP_FILES = {"PySide6/opengl32sw.dll", "PySide6/Qt6Network.dll", "PySide6/Qt6Svg.dll",
              "PySide6/plugins/platforms/qdirect2d.dll", "PySide6/plugins/platforms/qminimal.dll",
              *(f"PySide6/plugins/imageformats/q{n}.dll" for n in ("gif", "icns", "jpeg", "svg", "tga", "tiff", "wbmp",
                                                                   "webp"))}


def lean(toc):
    keep = lambda dest: dest not in DROP_FILES and not dest.startswith(DROP_DIRS)
    return [e for e in toc if keep(e[0].replace("\\", "/"))]
# Встроенные правила: avcore.config.BUNDLED_RULES = <папка avcore>/../rules → _internal\rules
DATAS = [(str(ROOT / "rules" / "eicar.yar"), "rules"), (str(ROOT / "avcore" / "logo.png"), "avcore")]
# Обновление программы: открытые ключи и зеркала (их пишет packaging\release.py init). Без них сборка обновляется
# только установщиком
DATAS += [(str(ROOT / "avcore" / n), "avcore") for n in ("update_root.json", "update_mirrors.json")
          if (ROOT / "avcore" / n).is_file()]


def analysis(script):
    a = Analysis([str(ROOT / script)], pathex=[str(ROOT)], datas=DATAS, excludes=EXCLUDES,
                 hiddenimports=["win32timezone"])        # pywin32 (COM-даты планировщика) подгружает его неявно
    a.binaries, a.datas = lean(a.binaries), lean(a.datas)
    return a


def program(a, name, console):
    return EXE(PYZ(a.pure), a.scripts, [], exclude_binaries=True, name=name, console=console, icon=ICON,
               upx=False, uac_admin=False)


cli, gui, pe = analysis("cli.py"), analysis("gui.py"), analysis("pework.py")
# avpe.exe — разборщик EXE/DLL для проверки файлов (avcore.pepool): консольный (stdin/stdout — канал к программе),
# программа запускает его без окна
COLLECT(program(cli, "avscan", True), cli.binaries, cli.datas,
        program(gui, "avgui", False), gui.binaries, gui.datas,
        program(pe, "avpe", True), pe.binaries, pe.datas,
        name="Antivirus", upx=False)

# Для раздачи: THIRD-PARTY-NOTICES.txt и licenses\ рядом с .exe — лицензии всего, что попало в сборку (LGPL Qt, AGPL dissect…)
import sys
sys.path.insert(0, SPECPATH)
import notices
notices.write(Path(DISTPATH) / "Antivirus",
              notices.toplevel(*(toc for a in (cli, gui, pe) for toc in (a.pure, a.binaries, a.datas))))
