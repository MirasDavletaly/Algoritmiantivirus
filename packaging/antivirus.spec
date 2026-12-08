# PyInstaller: одна папка Antivirus с двумя программами и общими библиотеками в _internal.
#   avscan.exe — консоль (CLI), avgui.exe — окно и монитор в трее (без консоли).
# Сборка — packaging\build.ps1 (он же делает значок). Одна папка, а не один .exe: так Qt (LGPL) остаётся
# заменяемым, программа не распаковывается во временную папку при каждом запуске и меньше похожа на упаковщик ВПО.
# Права администратора не запрашиваются манифестом (asInvoker): окно само просит их, когда нужно (UAC).
import os
from pathlib import Path

ROOT = Path(SPECPATH).parent
ICON = os.environ.get("AV_ICON") or None
EXCLUDES = ["tkinter", "unittest", "pydoc_data", "pytest", "IPython", "matplotlib", "numpy"]
# Встроенные правила: avcore.config.BUNDLED_RULES = <папка avcore>/../rules → _internal\rules
DATAS = [(str(ROOT / "rules" / "eicar.yar"), "rules"), (str(ROOT / "avcore" / "logo.png"), "avcore")]
# Обновление программы: открытые ключи и зеркала (их пишет packaging\release.py init). Без них сборка обновляется
# только установщиком
DATAS += [(str(ROOT / "avcore" / n), "avcore") for n in ("update_root.json", "update_mirrors.json")
          if (ROOT / "avcore" / n).is_file()]


def analysis(script):
    return Analysis([str(ROOT / script)], pathex=[str(ROOT)], datas=DATAS, excludes=EXCLUDES,
                    hiddenimports=["win32timezone"])     # pywin32 (COM-даты планировщика) подгружает его неявно


def program(a, name, console):
    return EXE(PYZ(a.pure), a.scripts, [], exclude_binaries=True, name=name, console=console, icon=ICON,
               upx=False, uac_admin=False)


cli, gui = analysis("cli.py"), analysis("gui.py")
COLLECT(program(cli, "avscan", True), cli.binaries, cli.datas,
        program(gui, "avgui", False), gui.binaries, gui.datas,
        name="Antivirus", upx=False)

# Для раздачи: THIRD-PARTY-NOTICES.txt и licenses\ рядом с .exe — лицензии всего, что попало в сборку (LGPL Qt, AGPL dissect…)
import sys
sys.path.insert(0, SPECPATH)
import notices
notices.write(Path(DISTPATH) / "Antivirus",
              notices.toplevel(*(toc for a in (cli, gui) for toc in (a.pure, a.binaries, a.datas))))
