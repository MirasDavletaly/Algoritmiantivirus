"""Карантин (этап 11).

Файл: копия шифруется AES-256-GCM (цель — чтобы файл нельзя было случайно запустить и чтобы его не находили
другие антивирусы; ключ лежит рядом, это не секретность), копия проверяется расшифровкой и только потом оригинал
удаляется. Занятый файл: процесс с этим файлом можно завершить (если пользователь согласился), иначе удаление при
перезагрузке. Файлы, подписанные Microsoft, не трогаются никогда.

Запись автозапуска: значение реестра удаляется (тип и данные сохраняются), служба отключается (прежний тип
запуска сохраняется), задача планировщика выключается. Всё возвращается командой restore.

Модуль ничего не решает сам: что помещать в карантин, решает пользователь (CLI и GUI спрашивают).
"""
import ctypes
import hashlib
import json
import logging
import msvcrt
import os
import stat
import winreg
from collections.abc import Callable, Iterable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

import psutil
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from . import cmdline, files, persistence as P, trust
from .db import Database
from .models import Severity
from .rawdisk import RawReader
from .winapi import flush_volume, is_admin, kernel32, open_shared, split_stream

log = logging.getLogger(__name__)

MAGIC, CHUNK = b"AVQ1", 1 << 20
RAW_LIMIT = 512 << 20                  # занятый файл читается через MFT целиком в память
MOVEFILE_DELAY_UNTIL_REBOOT = 4
KEEP_ATTRS = 0x1 | 0x2 | 0x4 | 0x20    # только чтение, скрытый, системный, архивный
LOGON_VALUES = {"autorun", "userinitmprlogonscript", "load", "run"}
# Без этих служб Windows не загрузится или не даст войти — их не отключаем даже по просьбе
CRITICAL_SERVICES = {"rpcss", "dcomlaunch", "lsm", "samss", "plugplay", "power", "eventlog", "winmgmt", "profsvc",
                     "schedule", "brokerinfrastructure", "systemeventsbroker", "coremessagingregistrar", "gpsvc"}

KillFn = Callable[[list[tuple[int, str]]], bool]


class QuarantineError(Exception):
    pass


class Conflict(QuarantineError):
    """На прежнем месте уже есть файл или значение: восстановить можно поверх (overwrite) или в другую папку."""


@dataclass
class Result:
    id: int
    state: str
    message: str


def processes_with_image(path: str) -> list[tuple[int, str]]:
    """[(PID, имя)] процессов, запущенных из этого файла."""
    want = os.path.normcase(os.path.abspath(path))
    return [(p.info["pid"], p.info["name"]) for p in psutil.process_iter(["pid", "name", "exe"], ad_value=None)
            if p.info["exe"] and os.path.normcase(p.info["exe"]) == want]


def entry_plan(ev: dict) -> tuple[str, str, str] | str:
    """Что можно сделать с записью автозапуска из находки: (вид, где, имя значения) или строка — почему только
    вручную."""
    cat, loc, name = ev.get("category", ""), ev.get("location", ""), ev.get("name", "")
    reg = loc.upper().startswith(("HKLM\\", "HKU\\"))
    if cat == P.CAT_RUN and reg:
        return "regvalue", loc, name
    if cat == P.CAT_IFEO and reg and " → " in name:
        return "regvalue", loc, name.split(" → ", 1)[1]
    if cat == P.CAT_LOGON and reg and (name.lower() in LOGON_VALUES or (name == "Shell" and loc.upper().startswith("HKU\\"))):
        return "regvalue", loc, name
    if cat == P.CAT_SERVICE and "(" not in name:
        if name.lower() in CRITICAL_SERVICES:
            return f"служба {name} нужна для загрузки Windows — отключать её нельзя"
        return "service", name, ""
    if cat == P.CAT_TASK:
        return "task", loc, ""
    if cat == P.CAT_STARTUP and os.path.isfile(files.to_long(loc)):
        return "file", loc, ""
    if cat == P.CAT_DRIVER:
        return ("отключение драйвера может сделать Windows незагружаемой — проверьте его (avscan drivers, офлайн) и "
                "отключите вручную: sc config ИМЯ start= disabled")
    return f"запись «{cat}» отключается только вручную — где она, сказано в находке («Где: …»)"


def _reg_key(path: str, write: bool):
    root, _, sub = path.partition("\\")
    hive = {"HKLM": winreg.HKEY_LOCAL_MACHINE, "HKU": winreg.HKEY_USERS}[root.upper()]
    access = winreg.KEY_READ | (winreg.KEY_SET_VALUE if write else 0) | winreg.KEY_WOW64_64KEY
    return winreg.OpenKey(hive, sub, 0, access)


def _to_json(data):
    return {"hex": data.hex()} if isinstance(data, bytes) else data


def _from_json(data):
    return bytes.fromhex(data["hex"]) if isinstance(data, dict) else data


class Quarantine:
    def __init__(self, data_dir: Path, db: Database):
        self.dir, self.db = Path(data_dir) / "quarantine", db
        self.dir.mkdir(parents=True, exist_ok=True)
        self.key = self._key()

    def _key(self) -> bytes:
        path = self.dir / "quarantine.key"
        try:
            with open(path, "xb") as f:
                f.write(os.urandom(32))
        except FileExistsError:
            pass
        key = path.read_bytes()
        if len(key) != 32:
            raise QuarantineError(f"ключ карантина {path} повреждён — восстановить копии без него нельзя")
        return key

    def blob(self, qid: int) -> Path:
        return self.dir / f"{qid}.bin"

    # --- шифрование: заголовок MAGIC + 8 байт префикса nonce, далее куски «длина (4) + шифртекст с тегом».
    # nonce = префикс + номер куска; в AAD — признак последнего куска, поэтому обрезанная копия не расшифруется.
    def _encrypt(self, chunks: Iterable[bytes], dst: Path) -> tuple[bytes, int]:
        aes, prefix, h, size = AESGCM(self.key), os.urandom(8), hashlib.sha256(), 0
        it = iter(chunks)
        cur, i = next(it, b""), 0
        with open(dst, "xb") as out:
            out.write(MAGIC + prefix)
            while True:
                nxt = next(it, None)
                h.update(cur)
                size += len(cur)
                ct = aes.encrypt(prefix + i.to_bytes(4, "big"), cur, MAGIC + (b"\0" if nxt is not None else b"\1"))
                out.write(len(ct).to_bytes(4, "little") + ct)
                if nxt is None:
                    return h.digest(), size
                cur, i = nxt, i + 1

    def _decrypt(self, src: Path) -> Iterator[bytes]:
        aes = AESGCM(self.key)
        with open(src, "rb") as f:
            head = f.read(12)
            if head[:4] != MAGIC:
                raise QuarantineError(f"{src.name} — не копия карантина")
            prefix, i = head[4:], 0
            while True:
                n = f.read(4)
                if len(n) < 4:
                    raise QuarantineError("копия в карантине обрезана")
                ct = f.read(int.from_bytes(n, "little"))
                more = f.read(1)
                if more:
                    f.seek(-1, os.SEEK_CUR)
                try:
                    yield aes.decrypt(prefix + i.to_bytes(4, "big"), ct, MAGIC + (b"\0" if more else b"\1"))
                except InvalidTag:
                    raise QuarantineError("копия в карантине повреждена или ключ не тот") from None
                if not more:
                    return
                i += 1

    def _digest(self, src: Path) -> bytes:
        h = hashlib.sha256()
        for chunk in self._decrypt(src):
            h.update(chunk)
        return h.digest()

    # --- файлы
    def add_file(self, path: str, reason: str, kill: KillFn | None = None) -> Result:
        """Зашифрованная копия → проверка копии → удаление оригинала. QuarantineError — ничего не изменено."""
        path = os.path.abspath(path)
        long = files.to_long(path)
        if os.path.isdir(long):
            raise QuarantineError("это папка — в карантин помещаются файлы")
        if not os.path.exists(long):
            raise QuarantineError("файла нет")
        stream = bool(split_stream(path)[1])
        st = os.stat(long)
        src, data, t = None, None, None
        try:
            src = open_shared(long)
            t = trust.verify(long, msvcrt.get_osfhandle(src.fileno()))
        except OSError as e:
            if src is not None:
                src.close()
                raise QuarantineError(f"подпись файла не проверена: {e}") from None
            if getattr(e, "winerror", 0) not in (files.ERROR_SHARING_VIOLATION, files.ERROR_LOCK_VIOLATION) or not is_admin():
                raise QuarantineError(f"файл не прочитан: {files.skip_reason(e)}") from None
            try:
                flush_volume(path)
                data = RawReader().read(path, RAW_LIMIT)
            except OSError as e2:
                raise QuarantineError(f"файл занят и не прочитан через MFT: {e2}") from None
        try:
            if t and t["status"] == "valid" and t.get("ms"):
                raise QuarantineError(f"файл подписан Microsoft ({t['signer']}) — в карантин не помещается, чтобы не "
                                      "сломать Windows")
            if t is None and os.path.normcase(path).startswith(os.path.normcase(cmdline.WINDIR + "\\")):
                raise QuarantineError("файл в папке Windows занят, и его подпись не проверить — в карантин не "
                                      "помещается, чтобы не сломать Windows")
            detail = {"attrs": st.st_file_attributes & KEEP_ATTRS, "atime_ns": st.st_atime_ns,
                      "mtime_ns": st.st_mtime_ns, "stream": stream, "read_via": "mft" if data is not None else "file",
                      "signature": trust.signature_text(t) if t else "не проверена (файл занят)"}
            qid = self.db.q_add("file", path, "", json.dumps(detail, ensure_ascii=False), reason, "copying")
            try:
                chunks = iter(lambda: src.read(CHUNK), b"") if src else (data[i:i + CHUNK] for i in range(0, len(data), CHUNK))
                sha256, size = self._encrypt(chunks, self.blob(qid))
                if self._digest(self.blob(qid)) != sha256:
                    raise QuarantineError("копия не прошла проверку расшифровкой")
            except BaseException:
                self.blob(qid).unlink(missing_ok=True)
                self.db.q_delete(qid)
                raise
        finally:
            if src:
                src.close()
        self.db.q_update(qid, sha256=sha256, size=size, state="copied")
        state, message = self._delete(path, stream, detail["attrs"], kill)
        self.db.q_update(qid, state=state)
        log.info("карантин #%d %s: %s (%s)", qid, path, state, message)
        return Result(qid, state, message)

    def _delete(self, path: str, stream: bool, attrs: int, kill: KillFn | None) -> tuple[str, str]:
        long, err, killed = files.to_long(path), None, []
        for attempt in (1, 2):
            try:
                if attrs & stat.FILE_ATTRIBUTE_READONLY and not stream:
                    os.chmod(long, stat.S_IWRITE)
                os.remove(long)
                return "quarantined", "оригинал удалён" + (f" (завершены процессы: {', '.join(killed)})" if killed else "")
            except OSError as e:
                err = e
                if attrs & stat.FILE_ATTRIBUTE_READONLY and not stream and os.path.exists(long):
                    os.chmod(long, stat.S_IREAD)
            procs = processes_with_image(path) if attempt == 1 and kill else []
            if not procs or not kill(procs):
                break
            for pid, name in procs:
                try:
                    p = psutil.Process(pid)
                    p.terminate()
                    p.wait(10)
                    killed.append(f"{name} ({pid})")
                except psutil.Error as e:
                    log.warning("процесс %s (%d) не завершён: %s", name, pid, e)
        why = files.skip_reason(err)
        if not stream and is_admin() and kernel32.MoveFileExW(long, None, MOVEFILE_DELAY_UNTIL_REBOOT):
            return "pending_reboot", f"оригинал не удалён сейчас ({why}) — Windows удалит его при перезагрузке"
        return "copied", (f"копия в карантине, но оригинал не удалён: {why}"
                          + ("" if is_admin() else " — повторите от администратора или завершите программу, которая "
                                                   "держит файл"))

    # --- записи автозапуска
    def add_entry(self, ev: dict, path: str, reason: str, kill: KillFn | None = None) -> Result:
        """Отключить запись автозапуска из находки (ev — evidence находки, path — её файл)."""
        plan = entry_plan(ev)
        if isinstance(plan, str):
            raise QuarantineError(plan)
        kind, where, name = plan
        if kind == "file":
            return self.add_file(where, reason, kill)
        with _errors(where, name):
            vname, detail, apply = self._prepare(kind, where, name)
            qid = self.db.q_add(kind, where, vname, json.dumps(detail, ensure_ascii=False), reason, "copying")
            try:
                message = apply()
            except BaseException:
                self.db.q_delete(qid)
                raise
        self.db.q_update(qid, state="quarantined")
        log.info("карантин #%d %s %s: %s", qid, kind, where, message)
        return Result(qid, "quarantined", message)

    @staticmethod
    def _prepare(kind: str, where: str, name: str):
        """→ (имя значения для базы, состояние до отключения, функция отключения → текст для пользователя)."""
        if kind == "regvalue":
            vname = "" if name == "(по умолчанию)" else name
            with _reg_key(where, False) as k:
                data, typ = winreg.QueryValueEx(k, vname)

            def apply():
                with _reg_key(where, True) as k:
                    winreg.DeleteValue(k, vname)
                return f"значение «{name}» удалено из {where} (сохранено для восстановления)"
            return vname, {"type": typ, "data": _to_json(data)}, apply
        if kind == "service":
            import win32service
            h = _service(where, win32service.SERVICE_QUERY_CONFIG)
            try:
                old = win32service.QueryServiceConfig(h)[1]
            finally:
                win32service.CloseServiceHandle(h)

            def apply():
                h = _service(where, win32service.SERVICE_CHANGE_CONFIG | win32service.SERVICE_QUERY_STATUS)
                try:
                    _set_start(h, win32service.SERVICE_DISABLED)
                    running = win32service.QueryServiceStatus(h)[1] == win32service.SERVICE_RUNNING
                finally:
                    win32service.CloseServiceHandle(h)
                return f"служба {where} отключена" + (
                    f" — она сейчас работает и остановится после перезагрузки (или сейчас: sc stop {where})" if running else "")
            return "", {"start": old}, apply
        task = _task(where)

        def apply():
            task.Enabled = False
            return f"задача {where} выключена"
        return "", {"enabled": bool(task.Enabled)}, apply

    # --- восстановление и удаление
    def restore(self, qid: int, to: str | None = None, overwrite: bool = False, allow: bool = False) -> str:
        row = self.db.q_get(qid)
        if row is None:
            raise QuarantineError(f"в карантине нет №{qid}")
        if row["state"] not in ("quarantined", "pending_reboot", "copied"):
            raise QuarantineError(f"№{qid} уже {'восстановлен' if row['state'] == 'restored' else 'удалён'}")
        d = json.loads(row["detail"])
        with _errors(row["original"], row["name"]):
            msg = self._restore(row, d, to, overwrite, allow)
        self.db.q_update(qid, state="restored")
        self.blob(qid).unlink(missing_ok=True)
        log.info("карантин #%d восстановлен: %s", qid, msg)
        return msg

    def _restore(self, row: dict, d: dict, to: str | None, overwrite: bool, allow: bool) -> str:
        if row["kind"] == "file":
            msg = self._restore_file(row, d, to, overwrite)
            if allow:
                self.db.allow_add(row["sha256"], f"восстановлен из карантина: {os.path.basename(row['original'])}")
                msg += "; файл добавлен в разрешённые (больше не будет находкой, пока не изменится)"
        elif row["kind"] == "regvalue":
            with _reg_key(row["original"], True) as k:
                try:
                    cur = winreg.QueryValueEx(k, row["name"])
                except FileNotFoundError:
                    cur = None
                if cur is not None and cur != (_from_json(d["data"]), d["type"]) and not overwrite:
                    raise Conflict("значение уже создано заново с другими данными — восстановить поверх: --overwrite")
                winreg.SetValueEx(k, row["name"], 0, d["type"], _from_json(d["data"]))
            msg = f"значение «{row['name'] or '(по умолчанию)'}» возвращено в {row['original']}"
        elif row["kind"] == "service":
            import win32service
            h = _service(row["original"], win32service.SERVICE_CHANGE_CONFIG)
            try:
                _set_start(h, d["start"])
            finally:
                win32service.CloseServiceHandle(h)
            msg = f"служба {row['original']} включена с прежним типом запуска"
        else:
            _task(row["original"]).Enabled = d["enabled"]
            msg = f"задача {row['original']} снова {'включена' if d['enabled'] else 'в прежнем (выключенном) состоянии'}"
        return msg

    def _restore_file(self, row: dict, d: dict, to: str | None, overwrite: bool) -> str:
        dest = os.path.join(to, os.path.basename(row["original"]).replace(":", "_")) if to else row["original"]
        long = files.to_long(dest)
        if row["state"] == "pending_reboot" and not to and os.path.exists(long):
            raise QuarantineError("оригинал ещё на месте и будет удалён при перезагрузке — восстановите после "
                                  "перезагрузки или в другую папку (--to)")
        if row["state"] == "copied" and not to and os.path.exists(long) and not overwrite:
            return "оригинал не удалялся и на месте — восстанавливать нечего; запись карантина закрыта"
        if os.path.exists(long) and not overwrite:
            raise Conflict(f"по пути {dest} уже есть файл — заменить: --overwrite, или в другую папку: --to")
        if self._digest(self.blob(row["id"])) != row["sha256"]:      # сначала проверка, потом запись
            raise QuarantineError("копия повреждена: хеш не совпал — файл не восстановлен")
        os.makedirs(os.path.dirname(long), exist_ok=True)
        with open(long, "wb" if overwrite else "xb") as out:
            for chunk in self._decrypt(self.blob(row["id"])):
                out.write(chunk)
        if not d.get("stream"):                     # у потока ADS время и атрибуты — это свойства самого файла
            os.utime(long, ns=(d["atime_ns"], d["mtime_ns"]))
            if d["attrs"] and not to:
                kernel32.SetFileAttributesW(long, d["attrs"])
        return f"файл восстановлен: {dest}"

    def forget(self, qid: int) -> str:
        """Удалить копию из карантина навсегда (запись в истории остаётся)."""
        row = self.db.q_get(qid)
        if row is None:
            raise QuarantineError(f"в карантине нет №{qid}")
        self.blob(qid).unlink(missing_ok=True)
        self.db.q_update(qid, state="deleted")
        return f"№{qid} удалён из карантина навсегда"

    def items(self) -> list[dict]:
        return self.db.q_list()


@contextmanager
def _errors(where: str, name: str = ""):
    """Ошибки реестра, диспетчера служб и планировщика → QuarantineError с понятным текстом."""
    import pywintypes
    try:
        yield
    except QuarantineError:
        raise
    except FileNotFoundError:
        raise QuarantineError(f"записи нет: {where} {name}".strip()) from None
    except PermissionError:
        raise QuarantineError("нет прав — запустите от администратора") from None
    except pywintypes.com_error as e:
        raise QuarantineError(f"планировщик: {e.excepinfo[2] if e.excepinfo and e.excepinfo[2] else e.strerror}") from None
    except pywintypes.error as e:
        raise QuarantineError(f"{e.strerror} (код {e.winerror}) — нет прав или записи") from None


def _service(name: str, access: int):
    import win32service
    scm = win32service.OpenSCManager(None, None, win32service.SC_MANAGER_CONNECT)
    try:
        return win32service.OpenService(scm, name, access)
    finally:
        win32service.CloseServiceHandle(scm)


def _set_start(h, start: int) -> None:
    import win32service
    nc = win32service.SERVICE_NO_CHANGE
    win32service.ChangeServiceConfig(h, nc, start, nc, None, None, 0, None, None, None, None)


def _task(path: str):
    import pythoncom
    import win32com.client
    pythoncom.CoInitialize()
    svc = win32com.client.Dispatch("Schedule.Service")
    svc.Connect()
    folder, _, name = path.rpartition("\\")
    return svc.GetFolder(folder or "\\").GetTask(name)


kernel32.MoveFileExW.argtypes = [ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_uint32]
kernel32.SetFileAttributesW.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32]


QSTATE = {"quarantined": "в карантине", "pending_reboot": "удалится при перезагрузке",
          "copied": "копия есть, оригинал на месте", "restored": "восстановлен", "deleted": "удалён навсегда",
          "copying": "не завершено"}
QKIND = {"file": "файл", "regvalue": "значение реестра", "service": "служба", "task": "задача"}


def cure_plan(findings: list[dict]) -> tuple[list[tuple[dict, str]], list[tuple[dict, str]]]:
    """Находки отчёта → ([(находка, «entry» | «file»)] — что можно сделать, [(находка, почему только вручную)]).
    Сначала отключаются записи автозапуска, потом файлы — чтобы запись не запустила файл снова."""
    rank = {s.name: s for s in Severity}
    entries, filelist, manual = [], [], []
    for f in sorted(findings, key=lambda f: -rank.get(f["severity"], 0)):
        plan = entry_plan(f["evidence"]) if f["module"] == "autoruns" else None
        if isinstance(plan, tuple):
            entries.append((f, "entry"))
        exists = os.path.isfile(files.to_long(f["path"])) if os.path.isabs(f["path"]) else False
        if f["action"] == "quarantine" and exists and not (isinstance(plan, tuple) and plan[0] == "file"):
            filelist.append((f, "file"))
        elif not isinstance(plan, tuple):
            manual.append((f, plan if isinstance(plan, str) else
                           "файла уже нет" if f["action"] == "quarantine" else
                           "требует ручной проверки: карантин предлагается только для файлов, опасных сами по себе"))
    return entries + filelist, manual
