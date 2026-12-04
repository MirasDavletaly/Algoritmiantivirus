"""Установка собранной программы (packaging/build.ps1 → папка с avgui.exe и avscan.exe) и удаление.

Установка: копия в Program Files, папки программы и данных — запись только SYSTEM и администраторам (иначе ВПО с
правами пользователя подменило бы программу, которую монитор запускает с наивысшими правами, разрешило бы себя
в базе или выключило приманки), ярлык в меню «Пуск» для всех, запись в «Приложения и возможности», запуск
монитора при входе (задача планировщика) и сразу. Удаление — обратно; данные и карантин остаются.
"""
import os
import shutil
import subprocess
import sys
import winreg
from pathlib import Path

import psutil

from . import __version__, config, realtime
from .db import Database
from .winapi import is_admin

APP = "Антивирус"
EXES = ("avgui.exe", "avscan.exe")
UNINSTALL_KEY = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Antivirus"
SYSTEM, ADMINS, USERS = "*S-1-5-18", "*S-1-5-32-544", "*S-1-5-32-545"


def default_target() -> Path:
    return Path(os.environ.get("ProgramW6432") or os.environ.get("ProgramFiles") or r"C:\Program Files") / "Antivirus"


def shortcut_path() -> Path:
    return Path(os.environ.get("ProgramData", r"C:\ProgramData")) / r"Microsoft\Windows\Start Menu\Programs" / f"{APP}.lnk"


def registered_target() -> Path | None:
    """Папка установки из записи «Приложения и возможности» (HKLM: пишут только администраторы, после lock)."""
    try:
        with winreg.OpenKeyEx(winreg.HKEY_LOCAL_MACHINE, UNINSTALL_KEY, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as k:
            return Path(winreg.QueryValueEx(k, "InstallLocation")[0])
    except OSError:
        return None


def installed_target() -> Path:
    return registered_target() or default_target()


def is_installed(folder: Path) -> bool:
    """Это папка установленной программы (закрытая на запись для пользователей)?"""
    reg = registered_target()
    return reg is not None and os.path.normcase(str(reg.resolve())) == os.path.normcase(str(folder.resolve()))


def built_dir() -> Path:
    """Папка собранной программы, из которой запущен avscan.exe."""
    if not getattr(sys, "frozen", False):
        raise RuntimeError("устанавливается собранная программа: соберите её (packaging\\build.ps1) и запустите "
                           "avscan.exe install из папки сборки")
    return Path(sys.executable).parent


def _icacls(*args) -> None:
    r = subprocess.run(["icacls", *map(str, args)], capture_output=True, text=True, encoding="oem", errors="replace",
                       creationflags=subprocess.CREATE_NO_WINDOW)
    if r.returncode:
        raise OSError(f"icacls {args[0]}: {(r.stdout + r.stderr).strip()}")


def lock(folder: Path) -> None:
    """Владелец — Администраторы; полный доступ — SYSTEM и администраторам, пользователям — только чтение.
    Наследование от родителя отключается, вложенные файлы получают права папки. Только папка программы или данных
    (пустая или с avgui.exe / av.db / settings.json) не ближе двух уровней к корню диска — чужое не трогается."""
    folder.mkdir(parents=True, exist_ok=True)
    own = not any(folder.iterdir()) or any((folder / n).exists() for n in ("avgui.exe", "av.db", "settings.json"))
    if len(folder.resolve().parts) < 3 or not own:
        raise RuntimeError(f"права папки {folder} не меняются: это не папка программы или её данных")
    _icacls(folder, "/setowner", ADMINS, "/T", "/C", "/Q")
    _icacls(folder, "/inheritance:r", "/grant:r", f"{SYSTEM}:(OI)(CI)F", f"{ADMINS}:(OI)(CI)F", f"{USERS}:(OI)(CI)RX",
            "/Q")
    if any(folder.iterdir()):
        _icacls(folder / "*", "/reset", "/T", "/C", "/Q")


def running_from(folder: Path) -> list[psutil.Process]:
    """Процессы, запущенные из файлов этой папки (кроме этого)."""
    prefix = os.path.normcase(str(folder)) + "\\"
    out = []
    for p in psutil.process_iter(["exe"]):
        if p.pid != os.getpid() and os.path.normcase(p.info["exe"] or "").startswith(prefix):
            out.append(p)
    return out


def _shortcut(target: Path) -> None:
    import win32com.client
    lnk = win32com.client.Dispatch("WScript.Shell").CreateShortcut(str(shortcut_path()))
    lnk.TargetPath, lnk.WorkingDirectory = str(target / "avgui.exe"), str(target)
    lnk.Description = "Антивирус: проверки, находки, карантин, монитор"
    lnk.Save()


def _register(target: Path) -> None:
    with winreg.CreateKeyEx(winreg.HKEY_LOCAL_MACHINE, UNINSTALL_KEY, 0, winreg.KEY_SET_VALUE | winreg.KEY_WOW64_64KEY) as k:
        for name, value in {"DisplayName": APP, "DisplayVersion": __version__, "Publisher": APP,
                            "InstallLocation": str(target), "DisplayIcon": str(target / "avgui.exe"),
                            # окно само запросит права (UAC), спросит подтверждение и покажет итог
                            "UninstallString": f'"{target / "avgui.exe"}" --uninstall'}.items():
            winreg.SetValueEx(k, name, 0, winreg.REG_SZ, value)
        for name in ("NoModify", "NoRepair"):
            winreg.SetValueEx(k, name, 0, winreg.REG_DWORD, 1)


def install(source: Path | None = None, target: Path | None = None, data: Path | None = None, *,
            autostart: bool = True, shortcut: bool = True, register: bool = True) -> list[str]:
    """→ строки о сделанном. Без прав администратора — PermissionError; ошибки — OSError/RuntimeError."""
    if not is_admin():
        raise PermissionError("установка — только от имени администратора")
    source, target = source or built_dir(), target or default_target()
    data = data or config.data_dir()
    missing = [e for e in EXES if not (source / e).is_file()]
    if missing:
        raise FileNotFoundError(f"в {source} нет {', '.join(missing)} — это не папка собранной программы")
    out = []
    if os.path.normcase(str(source.resolve())) != os.path.normcase(str(target.resolve())):
        if busy := running_from(target):
            raise RuntimeError(f"программа из {target} сейчас работает ({', '.join(sorted({p.name() for p in busy}))}) "
                               f"— закройте её (монитор: значок в трее → «Выход») и повторите")
        shutil.rmtree(target / "_internal", ignore_errors=True)      # библиотеки прошлой версии
        shutil.copytree(source, target, dirs_exist_ok=True)
        out.append(f"Программа скопирована в {target}")
    lock(target)
    lock(data)
    out.append(f"Папки {target} и {data}: запись — только администраторам и SYSTEM, пользователям — чтение")
    if shortcut:
        _shortcut(target)
        out.append(f"Ярлык в меню «Пуск»: {shortcut_path()}")
    if register:
        _register(target)
        out.append("Запись в «Приложения и возможности» — удаление оттуда или avscan uninstall от администратора")
    if autostart:
        realtime.install_autostart(str(target / "avgui.exe"), ["--tray", "--data-dir", str(data)])
        db = Database(data / "av.db")
        try:
            running = realtime.state(db)
        finally:
            db.close()
        if not running:
            realtime.run_autostart()
        out.append(f"Монитор запускается при входе в Windows с наивысшими правами (задача «{realtime.TASK_NAME}»)"
                   + ("; уже работает монитор PID " + str(running["pid"]) + " — новый запустится при следующем входе"
                      if running else "; запущен сейчас — значок в трее"))
    return out


def uninstall(target: Path | None = None, data: Path | None = None) -> list[str]:
    """Убрать задачу, ярлык, запись «Приложения», остановить монитор из папки программы, удалить её.
    Папка данных (база, отчёты, карантин) остаётся."""
    if not is_admin():
        raise PermissionError("удаление — только от имени администратора")
    target = target or installed_target()
    data = data or config.data_dir()
    out = ["Задача автозапуска монитора удалена" if realtime.remove_autostart() else "Задачи автозапуска не было"]
    if shortcut_path().exists():
        shortcut_path().unlink()
        out.append("Ярлык из меню «Пуск» удалён")
    try:
        winreg.DeleteKeyEx(winreg.HKEY_LOCAL_MACHINE, UNINSTALL_KEY, winreg.KEY_WOW64_64KEY)
        out.append("Запись в «Приложения и возможности» удалена")
    except FileNotFoundError:
        pass
    for p in running_from(target):
        try:
            p.kill()
            out.append(f"Остановлен {p.name()} (PID {p.pid})")
        except psutil.Error:
            pass
    try:        # завершённый монитор не убрал свои скрытые приманки из папок документов (нетронутые — удаляются)
        if n := realtime.remove_decoys(realtime.watch_roots(config.load_settings(data))[0]):
            out.append(f"Файлы-приманки монитора убраны из папок документов: {n}")
    except (OSError, ValueError):
        pass
    if os.path.normcase(sys.executable).startswith(os.path.normcase(str(target)) + "\\"):
        # себя не удалить — папку удалит PowerShell, когда этот процесс завершится
        quoted = str(target).replace("'", "''")
        subprocess.Popen(["powershell", "-NoProfile", "-NonInteractive", "-Command",
                          f"Wait-Process -Id {os.getpid()} -Timeout 3600 -ErrorAction SilentlyContinue; "
                          f"Remove-Item -LiteralPath '{quoted}' -Recurse -Force"],
                         creationflags=subprocess.CREATE_NO_WINDOW | subprocess.DETACHED_PROCESS)
        out.append(f"Папка {target} удалится, когда закроется это окно")
    elif (target / "avscan.exe").is_file():             # только папка программы, не что-то по ошибочному пути
        shutil.rmtree(target)
        out.append(f"Папка {target} удалена")
    out.append(f"Данные, отчёты и карантин остались в {data} — удалите папку вручную, если они не нужны "
               f"(сначала верните нужное из карантина)")
    return out
