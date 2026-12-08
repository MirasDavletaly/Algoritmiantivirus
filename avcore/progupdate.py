"""Обновление программы из окна: проверка (TUF), загрузка изменённых файлов, сборка версии рядом с текущей,
самопроверка, переключение app, проверка монитора и откат.

Устанавливает задача «Antivirus Update» от SYSTEM (avscan update-program): каждые 4 часа (базы, jobs.auto_update;
программа — раз в сутки) и по кнопке окна (окно пишет
updates\\request и запускает задачу). Проверку без установки окно делает само. Состояние — <данные>\\updates\\state.json,
журнал — logs\\update.log."""
import json
import os
import shutil
import subprocess
import sys
import time
from contextlib import contextmanager
from datetime import datetime, timedelta
from pathlib import Path

import msvcrt
import psutil
import pywintypes

from . import __version__, bases, install, realtime, updclient, versions
from .db import Database
from .i18n import tr
from .updater import UpdateError

TASK_NAME = "Antivirus Update"
CHECK_EVERY = timedelta(hours=20)   # задача — каждые 4 часа (базы), программа — раз в сутки
HEALTH_TIMEOUT = 60                 # с: новый монитор должен отметиться «жив»


def _now() -> str:
    return datetime.now().isoformat(timespec="seconds")


def _dir(data: Path) -> Path:
    return data / "updates"


def load_state(data: Path) -> dict:
    """Состояние; «доступна» версия, которая уже работает, — не доступна: окно открыли раньше, чем задача записала
    итог установки, или новую версию поставили установщиком."""
    try:
        st = json.loads((_dir(data) / "state.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    if not isinstance(st, dict):
        return {}
    try:
        if st.get("available") and versions.parse(st["available"]["version"]) <= versions.parse(__version__):
            st["available"] = None
            st["result"] = tr("Установлена последняя версия", "The latest version is installed")
    except (TypeError, KeyError, ValueError):
        st["available"] = None
    return st


def save_state(data: Path, st: dict) -> None:
    p = _dir(data) / "state.json"
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_suffix(".tmp")
    tmp.write_text(json.dumps(st, ensure_ascii=False, indent=1), encoding="utf-8")
    os.replace(tmp, p)


def _log(data: Path, msg: str) -> None:
    p = data / "logs" / "update.log"
    try:
        p.parent.mkdir(parents=True, exist_ok=True)
        if p.exists() and p.stat().st_size > 2**20:
            os.replace(p, p.with_suffix(".log.1"))
        with open(p, "a", encoding="utf-8") as f:
            f.write(f"{_now()} {msg}\n")
    except OSError:
        pass


@contextmanager
def _locked(path: Path):
    """Одно обновление за раз (задача, окно): замок на файле, снимается и при падении процесса."""
    fd = os.open(path, os.O_RDWR | os.O_CREAT)
    try:
        try:
            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
        except OSError:
            raise UpdateError(tr("обновление программы уже идёт", "a program update is already running")) from None
        yield
    finally:
        os.close(fd)


def request(data: Path, action: str, session: int | None = None) -> None:
    """Окно → задача: что сделать при следующем запуске ("check" | "install") и в каком сеансе Windows снова открыть
    окно после установки (установка его закрывает)."""
    _dir(data).mkdir(parents=True, exist_ok=True)
    (_dir(data) / "request").write_text(action if session is None else f"{action} {session}", encoding="ascii")


def take_request(data: Path) -> tuple[str, int | None] | None:
    """→ (действие, сеанс окна или None) или None."""
    p = _dir(data) / "request"
    try:
        words = p.read_text(encoding="ascii").split()
        p.unlink()
    except (OSError, UnicodeDecodeError):
        return None
    if not 1 <= len(words) <= 2 or words[0] not in ("check", "install") or not all(w.isdigit() for w in words[1:]):
        return None
    return words[0], int(words[1]) if len(words) == 2 else None


def reopen_window(root: Path | None, data: Path, session: int) -> None:
    """Окно — снова в сеансе пользователя, который нажал «Установить» (у задачи от SYSTEM своего рабочего стола
    нет). С правами этого пользователя; открыто окно или работает монитор в трее — покажется оно (одно окно на
    папку данных, gui)."""
    import win32con
    import win32process
    import win32profile
    import win32ts
    if not root:
        return
    exe = root / "app" / "avgui.exe"
    try:
        token = win32ts.WTSQueryUserToken(session)
        try:
            si = win32process.STARTUPINFO()
            si.lpDesktop = r"winsta0\default"
            proc, thread, _, _ = win32process.CreateProcessAsUser(
                token, str(exe), subprocess.list2cmdline([str(exe), "--data-dir", str(data)]), None, None, False,
                win32con.CREATE_UNICODE_ENVIRONMENT, win32profile.CreateEnvironmentBlock(token, False),
                str(exe.parent), si)
            proc.Close()
            thread.Close()
        finally:
            token.Close()
    except pywintypes.error as e:
        _log(data, f"окно не открыто снова: {e.strerror}")                 # i18n: keep — журнал


def set_busy(data: Path, on: bool) -> None:
    """Окно проверяет файлы: автоматическая установка ждёт (иначе остановила бы проверку вместе с окном)."""
    p = _dir(data) / "busy"
    try:
        if on:
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(str(os.getpid()), encoding="ascii")
        else:
            p.unlink(missing_ok=True)
    except OSError:
        pass


def busy(data: Path) -> bool:
    try:
        return psutil.pid_exists(int((_dir(data) / "busy").read_text(encoding="ascii")))
    except (OSError, ValueError):
        return False


def pop_notice(data: Path) -> str | None:
    """Сообщение для трея («Обновлено до X», «Доступна версия X», «Обновление отменено: …») — один раз."""
    try:
        with _locked(_dir(data) / "lock"):
            st = load_state(data)
            notice = st.pop("notice", None)
            if notice:
                save_state(data, st)
            return notice
    except (UpdateError, OSError):
        return None


def install_root() -> Path | None:
    """Папка установленной программы по схеме A/B (versions\\ + app) или None."""
    reg = install.registered_target()
    return reg if reg and versions.current(reg) else None


class Monitor:
    """Монитор — задача при входе пользователя (realtime.TASK_NAME): остановить, запустить, дождаться «жив»."""

    def __init__(self, data: Path):
        self.data = data

    def _state(self) -> dict | None:
        db = Database(self.data / "av.db")
        try:
            return realtime.state(db)
        finally:
            db.close()

    def running(self) -> bool:
        return self._state() is not None

    def stop(self, folders: list[Path]) -> None:
        skip = {os.getppid()}               # app\avscan.exe, который перезапустил это обновление из настоящей папки
        procs = list({p.pid: p for f in folders for p in install.running_from(f) if p.pid not in skip}.values())
        for p in procs:
            try:
                p.kill()
            except psutil.Error:
                pass
        psutil.wait_procs(procs, timeout=15)

    def start(self) -> bool:
        """Запустить задачу монитора, если её пользователь сейчас в Windows (иначе монитор стартует при входе)."""
        try:
            task = realtime._scheduler().GetFolder("\\").GetTask(realtime.TASK_NAME)
            user = (task.Definition.Principal.UserId or "").rpartition("\\")[2].lower()
            if not task.Enabled or user not in {u.name.lower() for u in psutil.users()}:
                return False
            task.Run(None)
            return True
        except pywintypes.com_error:
            return False

    def healthy(self, since: float, timeout: float = HEALTH_TIMEOUT) -> bool:
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            st = self._state()
            try:
                if st and psutil.Process(st["pid"]).create_time() >= since - 1:
                    return True
            except psutil.Error:
                pass
            time.sleep(2)
        return False


def _mark_bad(st: dict, version: str) -> None:
    st["bad"] = sorted(set(st.get("bad", [])) | {version}, key=versions.parse)[-20:]


def _install(data: Path, rel: updclient.Release, root: Path, cur_dir: Path | None, cur: str, st: dict) -> None:
    if rel.min_version and versions.parse(cur) < versions.parse(rel.min_version):
        raise UpdateError(tr(f"версия {rel.version} ставится только поверх {rel.min_version} и новее — "
                             f"скачайте установщик",
                             f"version {rel.version} installs only over {rel.min_version} or newer — "
                             f"download the installer"))
    if cur_dir is None:
        raise UpdateError(tr("установить обновление можно только в установленной программе (установщик или "
                             "avscan install)",
                             "an update can be installed only in an installed program (installer or "
                             "avscan install)"))
    have: dict[str, Path] = {}
    for path, m in versions.file_hashes(cur_dir).items():
        have.setdefault(m["sha256"], cur_dir / path)
    need = {m["sha256"]: m["size"] for m in rel.files.values() if m["sha256"] not in have}
    dl = _dir(data) / "download"
    got = updclient.download_blobs(rel.mirror, need, dl)
    _log(data, f"{rel.version}: файлов {len(rel.files)}, новых {len(need)}, скачано {got // 1024} КБ")  # i18n: keep — журнал
    keep = None if bases.configured() else cur_dir   # канал баз: ключ abuse.ch программе не нужен — не переносится
    vdir = versions.stage(root, rel.version, rel.files, have, dl, keep)
    ok, out = versions.selftest(vdir, data)
    if not ok:
        shutil.rmtree(vdir, ignore_errors=True)
        _mark_bad(st, rel.version)
        _log(data, f"{rel.version}: самопроверка не прошла:\n{out}")         # i18n: keep — журнал
        raise UpdateError(tr(f"версия {rel.version} не прошла самопроверку, оставлена {cur}",
                             f"version {rel.version} failed the self-test, {cur} is kept")
                          + (f": {out.splitlines()[-1]}" if out else ""))
    mon = Monitor(data)
    was_running = mon.running()
    mon.stop([cur_dir, root / "app"])
    since = time.time()
    versions.link(root, vdir)
    install.set_display_version(root, rel.version)
    _log(data, f"переключено на {rel.version}")                             # i18n: keep — журнал
    if was_running:
        if not mon.start():
            _log(data, "монитор не перезапущен: его задачи нет или пользователь вышел — запустится при входе")  # i18n: keep
        elif not mon.healthy(since):
            mon.stop([vdir, root / "app"])
            versions.link(root, cur_dir)
            install.set_display_version(root, cur)
            mon.start()
            shutil.rmtree(vdir, ignore_errors=True)
            _mark_bad(st, rel.version)
            raise UpdateError(tr(f"монитор версии {rel.version} не запустился за {HEALTH_TIMEOUT} с — возвращена {cur}",
                                 f"the monitor of version {rel.version} did not start within {HEALTH_TIMEOUT} s — "
                                 f"{cur} is restored"))
    versions.cleanup(root, {vdir.name, cur_dir.name})
    shutil.rmtree(dl, ignore_errors=True)
    done = tr(f"Обновлено до {rel.version}", f"Updated to {rel.version}")
    st.update(current=rel.version, available=None, result=done, updated=_now(), notice=done)
    _log(data, f"обновлено до {rel.version}")                               # i18n: keep — журнал


def _run(data: Path, settings, action: str, root: Path | None, st: dict) -> None:
    if action == "auto":
        if settings.update_mode == "manual":
            return
        pending = settings.update_mode == "auto" and st.get("available")   # отложенная установка — каждый запуск
        if not pending and st.get("checked") and datetime.now() - datetime.fromisoformat(st["checked"]) < CHECK_EVERY:
            return
    root = root or install_root()
    cur_dir = None
    if root:
        versions.repair(root)
        cur_dir = versions.current(root)
    cur = cur_dir.name if cur_dir else __version__
    st["current"] = cur
    rel = updclient.check(_dir(data) / "metadata", settings.update_channel)
    st["checked"] = _now()
    newer = versions.parse(rel.version) > versions.parse(cur)
    was = (st.get("available") or {}).get("version")
    st["available"] = {"version": rel.version, "notes": rel.notes, "date": rel.date} if newer else None
    st["result"] = (tr(f"Доступна версия {rel.version}", f"Version {rel.version} is available") if newer
                    else tr("Установлена последняя версия", "The latest version is installed"))
    _log(data, f"проверено: текущая {cur}, в канале {settings.update_channel} — {rel.version}")   # i18n: keep
    if not newer or action == "check" or (action == "auto" and settings.update_mode != "auto"):
        if newer and action == "auto" and rel.version != was:
            st["notice"] = tr(f"Доступна версия {rel.version} — установить: «Настройки» → «Обновления программы»",
                              f"Version {rel.version} is available — to install: \"Settings\" → \"Program updates\"")
        return
    if action == "auto" and rel.version in st.get("bad", []):
        st["result"] = tr(f"Версия {rel.version} не прошла проверку при установке — ждём следующую",
                          f"Version {rel.version} failed the check during installation — waiting for the next one")
        return
    if action == "auto" and busy(data):
        _log(data, "установка отложена: окно проверяет файлы")              # i18n: keep — журнал
        return
    try:
        _install(data, rel, root, cur_dir, cur, st)
    except (UpdateError, OSError, ValueError) as e:
        st["notice"] = tr(f"Обновление до {rel.version} отменено: {e}", f"Update to {rel.version} cancelled: {e}")
        raise


def run(data: Path, settings, action: str = "auto", root: Path | None = None, session: int | None = None) -> dict:
    """action: auto (задача по расписанию: режим из настроек), check, install. → состояние (error — причина
    неудачи). Второй одновременный запуск → UpdateError. session — сеанс окна, которое попросило установить: после
    установки (и после неудачной) окно открывается там снова."""
    _dir(data).mkdir(parents=True, exist_ok=True)
    with _locked(_dir(data) / "lock"):
        st = load_state(data)
        st["error"] = None
        try:
            _run(data, settings, action, root, st)
        except (UpdateError, OSError, ValueError) as e:
            st["error"] = str(e)
            _log(data, f"ошибка: {e}")                                      # i18n: keep — журнал
        st["finished"] = _now()
        save_state(data, st)
    if action == "install" and session is not None:     # после записи итога: новое окно читает уже его
        reopen_window(root or install_root(), data, session)
    return st


# ---------- задача «Antivirus Update» (SYSTEM)

def _task():
    return realtime._scheduler().GetFolder("\\").GetTask(TASK_NAME)


def install_task(exe: str, data: Path) -> None:
    """Каждые 4 часа (базы; программа — раз в сутки, CHECK_EVERY), пропущенный запуск — при первой возможности,
    и по кнопке окна.
    Только из установленной программы: задача от SYSTEM из папки, куда пишет пользователь, — повышение прав."""
    if getattr(sys, "frozen", False) and not install.is_installed(Path(exe).parent):
        raise PermissionError(tr("задача обновлений создаётся только для установленной программы",
                                 "the update task is created only for an installed program"))
    svc = realtime._scheduler()
    td = svc.NewTask(0)
    td.RegistrationInfo.Description = tr("Обновление баз угроз (каждые 4 часа) и программы (раз в сутки, режим — в её "
                                         "настройках)", "Updates threat databases (every 4 hours) and the program "
                                         "(once a day, the mode is in its settings)")
    td.Principal.UserId, td.Principal.LogonType, td.Principal.RunLevel = "SYSTEM", 5, 1      # служебная учётная
    s = td.Settings
    s.DisallowStartIfOnBatteries = s.StopIfGoingOnBatteries = False
    s.StartWhenAvailable = True
    s.ExecutionTimeLimit, s.MultipleInstances = "PT2H", 2
    trigger = td.Triggers.Create(2)                                                       # ежедневно
    trigger.StartBoundary = datetime.now().strftime("%Y-%m-%dT00:00:00")
    trigger.DaysInterval, trigger.RandomDelay = 1, "PT30M"
    trigger.Repetition.Interval, trigger.Repetition.Duration = "PT4H", "P1D"           # каждые 4 часа весь день
    action = td.Actions.Create(0)
    action.Path = exe
    action.Arguments = subprocess.list2cmdline(["--data-dir", str(data), "update-program"])
    action.WorkingDirectory = os.path.dirname(exe)
    try:
        svc.GetFolder("\\").RegisterTaskDefinition(TASK_NAME, td, 6, "SYSTEM", None, 5)
    except pywintypes.com_error as e:
        raise realtime._com_error(e) from None


def task_exists() -> bool:
    try:
        _task()
        return True
    except pywintypes.com_error:
        return False


def run_task() -> None:
    try:
        _task().Run(None)
    except pywintypes.com_error as e:
        raise realtime._com_error(e) from None


def remove_task() -> bool:
    try:
        realtime._scheduler().GetFolder("\\").DeleteTask(TASK_NAME, 0)
        return True
    except pywintypes.com_error as e:
        if realtime._scode(e) == -2147024894:                  # задачи нет
            return False
        raise realtime._com_error(e) from None
