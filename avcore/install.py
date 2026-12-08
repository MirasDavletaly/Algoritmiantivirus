"""Установка собранной программы (packaging/build.ps1 → папка с avgui.exe и avscan.exe) и удаление.

Установка: копия в Program Files\\Antivirus\\versions\\<версия> и ссылка app на неё (версии рядом — обновление из
программы переключает ссылку, см. progupdate), папки программы и данных — запись только SYSTEM и администраторам (иначе ВПО с
правами пользователя подменило бы программу, которую монитор запускает с наивысшими правами, разрешило бы себя
в базе или выключило приманки), ярлык в меню «Пуск» для всех, запись в «Приложения и возможности», запуск
монитора при входе (задача планировщика) и сразу. Удаление — обратно; данные и карантин остаются.
"""
import os
import shutil
import subprocess
import sys
import winreg
from datetime import datetime
from pathlib import Path

import psutil

from . import APP_NAME, PUBLISHER, __version__, config, realtime, versions
from .db import Database
from .i18n import tr
from .winapi import REPLACE_MASK, is_admin, path_only_admins_write, path_write_problem, system_dir, system_exe

# имена ярлыка: нынешнее и прежние (до Algoritmi — на языке установки); удаление и переустановка ищут любое
APP_NAMES = (APP_NAME, "Antivirus", "Антивирус")     # i18n: keep
EXES = ("avgui.exe", "avscan.exe")
UNINSTALL_KEY = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Antivirus"
SYSTEM, ADMINS, USERS = "*S-1-5-18", "*S-1-5-32-544", "*S-1-5-32-545"


def default_target() -> Path:
    return Path(os.environ.get("ProgramW6432") or os.environ.get("ProgramFiles") or r"C:\Program Files") / "Antivirus"


def app_name() -> str:
    """Имя программы для ярлыка и «Приложений»."""
    return APP_NAME


def shortcut_path() -> Path:
    folder = Path(os.environ.get("ProgramData", r"C:\ProgramData")) / r"Microsoft\Windows\Start Menu\Programs"
    return folder / f"{app_name()}.lnk"


def desktop_path() -> Path:
    """Ярлык на общем рабочем столе — для всех пользователей, как и в «Пуске»."""
    from win32com.shell import shell, shellcon
    return Path(shell.SHGetFolderPath(0, shellcon.CSIDL_COMMON_DESKTOPDIRECTORY, None, 0)) / f"{app_name()}.lnk"


def shortcut_paths() -> list[Path]:
    """Ярлыки в «Пуске» и на рабочем столе — с именами на всех языках (остались от установки на другом языке)."""
    return [p.with_name(f"{n}.lnk") for p in (shortcut_path(), desktop_path()) for n in APP_NAMES]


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
    """Это папка установленной программы или её версии (app, versions\\<v>) — закрытая на запись для пользователей?"""
    reg = registered_target()
    if reg is None:
        return False
    r, f = os.path.normcase(str(reg.resolve())), os.path.normcase(str(folder.resolve()))
    return f == r or f.startswith(r + "\\")


def program_dir(target: Path) -> Path:
    """Откуда запускается программа: target\\app (версии рядом) или сама target (установка 0.1.0, на месте)."""
    return target / "app" if os.path.isjunction(target / "app") else target


def built_dir() -> Path:
    """Папка собранной программы, из которой запущен avscan.exe."""
    if not getattr(sys, "frozen", False):
        raise RuntimeError(tr("устанавливается собранная программа: соберите её (packaging\\build.ps1) и запустите "
                              "avscan.exe install из папки сборки",
                              "only the built program can be installed: build it (packaging\\build.ps1) and run "
                              "avscan.exe install from the build folder"))
    return Path(sys.executable).parent


def _icacls(*args) -> None:
    r = subprocess.run([system_exe("icacls.exe"), *map(str, args)], capture_output=True, text=True, encoding="oem",
                       errors="replace", creationflags=subprocess.CREATE_NO_WINDOW)
    if r.returncode:
        raise OSError(f"icacls {args[0]}: {(r.stdout + r.stderr).strip()}")


def _descriptor(users_read: bool):
    """Владелец — Администраторы; DACL только из своих записей и защищённая (от родителя не наследуется):
    полный доступ — SYSTEM и администраторам, пользователям — чтение и запуск (users_read) или ничего."""
    import ntsecuritycon as con
    import win32security as ws
    sid = ws.ConvertStringSidToSid
    dacl = ws.ACL()
    inherit = ws.OBJECT_INHERIT_ACE | ws.CONTAINER_INHERIT_ACE
    for s in ("S-1-5-18", "S-1-5-32-544"):
        dacl.AddAccessAllowedAceEx(ws.ACL_REVISION, inherit, con.FILE_ALL_ACCESS, sid(s))
    if users_read:
        dacl.AddAccessAllowedAceEx(ws.ACL_REVISION, inherit, con.FILE_GENERIC_READ | con.FILE_GENERIC_EXECUTE,
                                   sid("S-1-5-32-545"))
    sd = ws.SECURITY_DESCRIPTOR()
    sd.SetSecurityDescriptorOwner(sid("S-1-5-32-544"), False)
    sd.SetSecurityDescriptorDacl(True, dacl, False)
    sd.SetSecurityDescriptorControl(ws.SE_DACL_PROTECTED, ws.SE_DACL_PROTECTED)
    return sd


def _ours(folder: Path) -> bool:
    """Папка программы или данных: пустая или с avgui.exe / av.db / settings.json — чужое не трогается."""
    return not any(folder.iterdir()) or any((folder / n).exists() for n in ("avgui.exe", "versions", "av.db",
                                                                             "settings.json"))


def lock(folder: Path, users_read: bool = True, readable: tuple[str, ...] = ()) -> None:
    """Права своей папки, которой уже можно доверять (её меняли только администраторы, см. secure_dir): DACL
    заменяется целиком — чужие записи, в том числе явные, не остаются; вложенное получает права папки. readable —
    вложенные папки, которые пользователи читают всегда (отчёты: их открывает браузер без прав администратора)."""
    import win32security as ws
    sd = _descriptor(users_read)
    ws.SetNamedSecurityInfo(str(folder), ws.SE_FILE_OBJECT, ws.OWNER_SECURITY_INFORMATION | ws.DACL_SECURITY_INFORMATION
                            | ws.PROTECTED_DACL_SECURITY_INFORMATION, sd.GetSecurityDescriptorOwner(), None,
                            sd.GetSecurityDescriptorDacl(), None)
    if any(folder.iterdir()):       # /T идёт и по ссылкам внутри — поэтому только в папке, которой доверяют
        _icacls(folder / "*", "/setowner", ADMINS, "/T", "/C", "/Q")
        _icacls(folder / "*", "/reset", "/T", "/C", "/Q")
    _readable(folder, readable)


def _readable(folder: Path, names: tuple[str, ...]) -> None:
    for name in names:
        (folder / name).mkdir(exist_ok=True)
        _icacls(folder / name, "/grant", f"{USERS}:(OI)(CI)RX", "/Q")


def secure_dir(folder: Path, users_read: bool, readable: tuple[str, ...] = ()) -> list[str]:
    """Папка программы или данных, которую могут менять только администраторы → строки о сделанном.

    Монитор работает с наивысшими правами и доверяет этим папкам: подложенная библиотека, скомпилированные правила
    YARA или разрешение в базе — код или пропуск ВПО с правами администратора. Поэтому: папки на пути не должны давать
    другим удалить или переименовать вложенное (подменили бы всю папку); если папка уже была и писать в неё мог
    кто-то ещё (её создал пользователь, в ней ссылка), её содержимому верить нельзя — она переименовывается в
    сторону, а новая создаётся сразу с правами, без промежутка, в который можно что-то подложить."""
    import pywintypes
    import win32file
    import win32security as ws
    folder = Path(os.path.abspath(folder))
    if len(folder.parts) < 3:
        raise RuntimeError(tr(f"права папки {folder} не меняются: она слишком близко к корню диска",
                              f"the permissions of {folder} are not changed: it is too close to the drive root"))
    for parent in list(folder.parents)[:-1]:            # без корня диска
        if not parent.is_dir() or not path_only_admins_write(str(parent), REPLACE_MASK):
            raise RuntimeError(f"{parent}: " + (tr("такой папки нет", "no such folder") if not parent.is_dir() else
                               tr("удалить или переименовать вложенное в ней могут не только администраторы",
                                  "not only administrators can delete or rename items in it"))
                               + tr(f" — для {folder.name} нужна папка, которую меняют только администраторы "
                                    f"(например, Program Files)",
                                    f" — {folder.name} needs a folder that only administrators can change "
                                    f"(for example, Program Files)"))
    out = []
    if os.path.lexists(folder):
        link = bool(os.lstat(folder).st_file_attributes & 0x400) or not folder.is_dir()   # ссылка или не папка
        if not link and not _ours(folder):
            raise RuntimeError(tr(f"права папки {folder} не меняются: это не папка программы или её данных",
                                  f"the permissions of {folder} are not changed: it is not the program or data folder"))
        why = tr("это ссылка или не папка", "it is a link or not a folder") if link else path_write_problem(str(folder))
        if not why:
            lock(folder, users_read, readable)
            return out
        aside = folder.with_name(f"{folder.name}.untrusted-{datetime.now():%Y%m%d-%H%M%S}")
        try:
            os.rename(folder, aside)
        except OSError as e:
            # не «удалите её»: там карантин с ключом — без них файлы из карантина не вернуть
            raise RuntimeError(tr(f"в {folder} могли писать не только администраторы ({why}), и её нужно отодвинуть в "
                                  f"сторону, а переименовать её не вышло ({e.strerror or e}): файлы в ней открыты — "
                                  f"обычно самой программой. Закройте программу (значок в трее → «Выход») и повторите. "
                                  f"Папку не удаляйте: в ней карантин и его ключ",
                                  f"not only administrators could write to {folder} ({why}), so it must be moved aside, "
                                  f"but it could not be renamed ({e.strerror or e}): files in it are open, usually by "
                                  f"the program itself. Close the program (tray icon → \"Exit\") and try again. Do not "
                                  f"delete the folder: it holds the quarantine and its key")) from None
        out.append(tr(f"В {folder} могли писать не только администраторы ({why}) — её содержимому нельзя доверять: она "
                      f"переименована в {aside.name}, создана новая",
                      f"Not only administrators could write to {folder} ({why}), so its contents cannot be trusted: it "
                      f"was renamed to {aside.name} and a new one was created"))
    sa = ws.SECURITY_ATTRIBUTES()
    sa.SECURITY_DESCRIPTOR = _descriptor(users_read)
    try:
        win32file.CreateDirectory(str(folder), sa)      # есть уже (подложили между шагами) — ошибка, а не чужая папка
    except pywintypes.error as e:
        raise RuntimeError(tr(f"папка {folder} не создана: {e.strerror}",
                              f"folder {folder} was not created: {e.strerror}")) from None
    _readable(folder, readable)
    return out


def running_from(folder: Path) -> list[psutil.Process]:
    """Процессы, запущенные из файлов этой папки (кроме этого)."""
    prefix = os.path.normcase(str(folder)) + "\\"
    out = []
    for p in psutil.process_iter(["exe"]):
        if p.pid != os.getpid() and os.path.normcase(p.info["exe"] or "").startswith(prefix):
            out.append(p)
    return out


def _shortcut(path: Path, target: Path) -> None:
    import win32com.client
    for n in APP_NAMES:                         # имя на другом языке — от прошлой установки
        path.with_name(f"{n}.lnk").unlink(missing_ok=True)
    path.parent.mkdir(parents=True, exist_ok=True)
    lnk = win32com.client.Dispatch("WScript.Shell").CreateShortcut(str(path))
    app = program_dir(target)
    lnk.TargetPath, lnk.WorkingDirectory = str(app / "avgui.exe"), str(app)
    lnk.Description = APP_NAME + tr(": проверки, находки, карантин, монитор",
                                    ": scans, findings, quarantine, monitor")
    lnk.Save()


def _refresh_icons() -> None:
    """Сказать Проводнику, что значки сменились: путь к avgui.exe (app\\ — ссылка на версию) остаётся прежним, и без
    этого панель задач и ярлыки показывают старый значок из кэша."""
    from win32com.shell import shell, shellcon
    shell.SHChangeNotify(shellcon.SHCNE_ASSOCCHANGED, shellcon.SHCNF_IDLIST, None, None)


def _register(target: Path) -> None:
    app = program_dir(target)
    with winreg.CreateKeyEx(winreg.HKEY_LOCAL_MACHINE, UNINSTALL_KEY, 0, winreg.KEY_SET_VALUE | winreg.KEY_WOW64_64KEY) as k:
        for name, value in {"DisplayName": app_name(), "DisplayVersion": __version__, "Publisher": PUBLISHER,
                            "InstallLocation": str(target), "DisplayIcon": str(app / "avgui.exe"),
                            # окно само запросит права (UAC), спросит подтверждение и покажет итог
                            "UninstallString": f'"{app / "avgui.exe"}" --uninstall'}.items():
            winreg.SetValueEx(k, name, 0, winreg.REG_SZ, value)
        for name in ("NoModify", "NoRepair"):
            winreg.SetValueEx(k, name, 0, winreg.REG_DWORD, 1)


def set_display_version(target: Path, version: str) -> None:
    """Версия в «Приложениях» после обновления из программы — только у зарегистрированной установки."""
    if not is_installed(target):
        return
    with winreg.OpenKeyEx(winreg.HKEY_LOCAL_MACHINE, UNINSTALL_KEY, 0, winreg.KEY_SET_VALUE | winreg.KEY_WOW64_64KEY) as k:
        winreg.SetValueEx(k, "DisplayVersion", 0, winreg.REG_SZ, version)


def _layout(source: Path, target: Path) -> list[str]:
    """Копия сборки в target\\versions\\<__version__> и app → она; остаются текущая (до установки) и эта версия.
    Плоская установка 0.1.0 (exe и _internal прямо в target) переводится на эту схему: её файлы удаляются."""
    out = []
    if not os.path.isjunction(target / "app") and (target / "avscan.exe").is_file():
        for name in (*EXES, "_internal", *versions.KEEP_FILES):
            p = target / name
            if p.is_dir() and not os.path.isjunction(p):
                shutil.rmtree(p)
            elif os.path.lexists(p):
                p.unlink()
        out.append(tr(f"Прежняя установка в {target} переведена на схему «версии рядом» (обновление из программы)",
                      f"The previous installation in {target} was moved to the side-by-side versions layout "
                      f"(program updates)"))
    prev = versions.current(target)
    vdir = target / "versions" / __version__
    if vdir.exists():
        shutil.rmtree(vdir)                     # повторная установка той же версии (её процессы уже остановлены)
    shutil.copytree(source, vdir)
    versions.link(target, vdir)
    versions.cleanup(target, {vdir.name} | ({prev.name} if prev else set()))
    out.append(tr(f"Программа скопирована в {vdir}, запускается через {target / 'app'}",
                  f"The program was copied to {vdir} and starts through {target / 'app'}"))
    return out


def install(source: Path | None = None, target: Path | None = None, data: Path | None = None, *,
            autostart: bool = True, shortcut: bool = True, desktop: bool = True, register: bool = True,
            language: str = "") -> list[str]:
    """→ строки о сделанном. language — язык программы из установщика (en | ru): сохраняется в настройках.
    Без прав администратора — PermissionError; ошибки — OSError/RuntimeError."""
    if not is_admin():
        raise PermissionError(tr("установка — только от имени администратора", "install only as administrator"))
    source, target = source or built_dir(), target or default_target()
    data = data or config.data_path()             # не data_dir(): та создаёт папку без нужных прав
    missing = [e for e in EXES if not (source / e).is_file()]
    if missing:
        raise FileNotFoundError(tr(f"в {source} нет {', '.join(missing)} — это не папка собранной программы",
                                   f"{source} has no {', '.join(missing)} — it is not a built program folder"))
    out = []
    in_place = os.path.normcase(str(source.resolve())) == os.path.normcase(str(target.resolve()))
    if in_place and not path_only_admins_write(str(target)):
        raise RuntimeError(tr(f"установка на месте — только в папку, которую меняют лишь администраторы; {target} не "
                              f"такая — укажите другую папку (--target)",
                              f"installing in place needs a folder that only administrators can change; {target} is "
                              f"not one — choose another folder (--target)"))
    if not in_place:
        # прежняя версия (окно, монитор в трее) держит свои файлы и базу: установщик сам её останавливает, как
        # обновление из программы (progupdate.Updater.stop); монитор в конце запускает autostart
        if busy := running_from(target):
            names = ', '.join(sorted({os.path.basename(p.info["exe"]) for p in busy}))
            for p in busy:
                try:
                    p.kill()
                except psutil.Error:
                    pass
            if psutil.wait_procs(busy, timeout=15)[1]:
                raise RuntimeError(tr(f"программа из {target} работает ({names}), и остановить её не вышло — закройте "
                                      f"её (монитор: значок в трее → «Выход») и повторите",
                                      f"the program from {target} is running ({names}) and could not be stopped — "
                                      f"close it (monitor: tray icon → \"Exit\") and try again"))
            out.append(tr(f"Остановлена работавшая программа ({names})", f"Stopped the running program ({names})"))
        out += secure_dir(target, users_read=True)             # до копирования: в чужую папку не копируем
        out += _layout(source, target)
    else:
        lock(target)
    out += secure_dir(data, users_read=False, readable=("reports",))
    if language:                # после secure_dir: недоверенная папка данных уже отодвинута, настройки — в новой
        try:
            settings = config.load_settings(data)
        except (ValueError, TypeError, AttributeError):     # сломанный settings.json программа всё равно не прочла бы
            settings = config.Settings()
        settings.language = language
        config.save_settings(data, settings)
    out.append(tr(f"Права: {target} — запись только администраторам и SYSTEM, пользователям — чтение и запуск; {data} "
                  f"(база, карантин и его ключ, настройки, журналы) — только администраторам и SYSTEM, пользователи "
                  f"читают лишь отчёты (reports)",
                  f"Permissions: {target} — only administrators and SYSTEM can write, users can read and run; {data} "
                  f"(database, quarantine and its key, settings, logs) — administrators and SYSTEM only, users "
                  f"can read only the reports (reports)"))
    if shortcut:
        _shortcut(shortcut_path(), target)
        out.append(tr(f"Ярлык в меню «Пуск»: {shortcut_path()}", f"\"Start\" menu shortcut: {shortcut_path()}"))
    if desktop:
        _shortcut(desktop_path(), target)
        out.append(tr(f"Ярлык на рабочем столе: {desktop_path()}", f"Desktop shortcut: {desktop_path()}"))
    if shortcut or desktop:
        _refresh_icons()
    if register:
        _register(target)
        out.append(tr("Запись в «Приложения и возможности» — удаление оттуда или avscan uninstall от администратора",
                      "Entry in \"Apps & features\" — uninstall from there or with avscan uninstall as administrator"))
    app = program_dir(target)
    if register and app != target:              # задача от SYSTEM — только для зарегистрированной установки
        from . import progupdate
        progupdate.install_task(str(app / "avscan.exe"), data)
        out.append(tr(f"Обновления программы: задача «{progupdate.TASK_NAME}» (SYSTEM) раз в день; режим — в "
                      f"«Настройках» окна (по умолчанию — спрашивать перед установкой)",
                      f"Program updates: task \"{progupdate.TASK_NAME}\" (SYSTEM) once a day; the mode is in the "
                      f"window's \"Settings\" (by default it asks before installing)"))
    if autostart:
        realtime.install_autostart(str(app / "avgui.exe"), ["--tray", "--data-dir", str(data)])
        db = Database(data / "av.db")
        try:
            running = realtime.state(db)
        finally:
            db.close()
        if not running:
            realtime.run_autostart()
        task = realtime.TASK_NAME
        out.append(tr(f"Монитор запускается при входе в Windows с наивысшими правами (задача «{task}»)",
                      f"The monitor starts at Windows sign-in with highest privileges (task \"{task}\")")
                   + (tr(f"; уже работает монитор PID {running['pid']} — новый запустится при следующем входе",
                         f"; a monitor is already running, PID {running['pid']} — the new one starts at the next sign-in")
                      if running else tr("; запущен сейчас — значок в трее", "; started now — icon in the tray")))
    return out


def uninstall(target: Path | None = None, data: Path | None = None) -> list[str]:
    """Убрать задачу, ярлык, запись «Приложения», остановить монитор из папки программы, удалить её.
    Папка данных (база, отчёты, карантин) остаётся."""
    if not is_admin():
        raise PermissionError(tr("удаление — только от имени администратора", "uninstall only as administrator"))
    target = target or installed_target()
    data = data or config.data_dir()
    from . import progupdate
    out = [tr("Задача автозапуска монитора удалена", "Monitor autorun task removed") if realtime.remove_autostart()
           else tr("Задачи автозапуска не было", "There was no autorun task")]
    if progupdate.remove_task():
        out.append(tr(f"Задача обновлений «{progupdate.TASK_NAME}» удалена",
                      f"Update task \"{progupdate.TASK_NAME}\" removed"))
    if lnks := [p for p in shortcut_paths() if p.exists()]:
        for p in lnks:
            p.unlink()
        out.append(tr("Ярлыки в меню «Пуск» и на рабочем столе удалены", "\"Start\" menu and desktop shortcuts removed"))
    try:
        winreg.DeleteKeyEx(winreg.HKEY_LOCAL_MACHINE, UNINSTALL_KEY, winreg.KEY_WOW64_64KEY)
        out.append(tr("Запись в «Приложения и возможности» удалена", "\"Apps & features\" entry removed"))
    except FileNotFoundError:
        pass
    for p in running_from(target):
        try:
            p.kill()
            out.append(tr(f"Остановлен {p.name()} (PID {p.pid})", f"Stopped {p.name()} (PID {p.pid})"))
        except psutil.Error:
            pass
    try:        # завершённый монитор не убрал свои скрытые приманки из папок документов (нетронутые — удаляются)
        if n := realtime.remove_decoys(realtime.watch_roots(config.load_settings(data))[0]):
            out.append(tr(f"Файлы-приманки монитора убраны из папок документов: {n}",
                          f"Monitor decoy files removed from document folders: {n}"))
    except (OSError, ValueError):
        pass
    if os.path.normcase(sys.executable).startswith(os.path.normcase(str(target)) + "\\"):
        # себя не удалить — папку удалит PowerShell, когда этот процесс завершится
        # rmdir /s не идёт по ссылкам внутри (Remove-Item -Recurse в PowerShell 5.1 идёт); /d — без AutoRun из реестра
        quoted, cmd = str(target).replace("'", "''"), system_exe("cmd.exe").replace("'", "''")
        subprocess.Popen([os.path.join(system_dir(), r"WindowsPowerShell\v1.0\powershell.exe"), "-NoProfile",
                          "-NonInteractive", "-Command",
                          f"Wait-Process -Id {os.getpid()} -Timeout 3600 -ErrorAction SilentlyContinue; "
                          f"& '{cmd}' /d /c rmdir /s /q '{quoted}'"],
                         creationflags=subprocess.CREATE_NO_WINDOW | subprocess.DETACHED_PROCESS)
        out.append(tr(f"Папка {target} удалится, когда закроется это окно",
                      f"Folder {target} will be deleted when this window closes"))
    elif (program_dir(target) / "avscan.exe").is_file():    # только папка программы, не что-то по ошибочному пути
        if os.path.isjunction(target / "app"):
            os.rmdir(target / "app")                        # ссылку — до rmtree: удаляется она, а не версия дважды
        shutil.rmtree(target)
        out.append(tr(f"Папка {target} удалена", f"Folder {target} deleted"))
    out.append(tr(f"Данные, отчёты и карантин остались в {data} — удалите папку вручную, если они не нужны "
                  f"(сначала верните нужное из карантина)",
                  f"Data, reports and quarantine remain in {data} — delete the folder yourself if you don't need "
                  f"them (first restore what you need from quarantine)"))
    return out
