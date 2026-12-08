"""Карантин (этап 11).

Файл: копия шифруется AES-256-GCM (цель — чтобы файл нельзя было случайно запустить и чтобы его не находили
другие антивирусы; ключ лежит рядом, это не секретность), копия проверяется расшифровкой и только потом оригинал
удаляется. Занятый файл: процесс с этим файлом можно завершить (если пользователь согласился), иначе файл удаляется
при следующем запуске антивируса (finish_pending). Файлы, подписанные Microsoft, не трогаются никогда.

Всё с файлами — по дескриптору, не по пути: оригинал открывается один раз, у дескриптора проверяется настоящий путь
(ссылка junction/symlink в пути — отказ), копия, проверка подписи и удаление идут через него. Иначе между проверкой и
удалением папку подменяют ссылкой, и удаление от администратора уходит на чужой файл. По той же причине нет удаления
при перезагрузке (MoveFileEx по пути — от SYSTEM при загрузке): отложенный файл находится по ID NTFS и сверяется по
хешу. Восстановление создаёт файл внутри открытой и проверенной папки (FILE_CREATE), не проходя по ссылкам.

Запись автозапуска: значение реестра удаляется (тип и данные сохраняются), служба отключается (прежний тип
запуска сохраняется), задача планировщика выключается. Всё возвращается командой restore.

Модуль ничего не решает сам: что помещать в карантин, решает пользователь (CLI и GUI спрашивают).
"""

import hashlib
import json
import logging
import msvcrt
import os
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
from .i18n import Texts, tr
from .models import Severity
from .rawdisk import RawReader
from .winapi import (DELETE, ERROR_LOCK_VIOLATION, ERROR_SHARING_VIOLATION, FILE_ATTRIBUTE_DIRECTORY, FILE_CREATE,
                     FILE_DIRECTORY_FILE, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_SEQUENTIAL_SCAN, FILE_NON_DIRECTORY_FILE,
                     FILE_OPEN, FILE_READ_ATTRIBUTES, FILE_WRITE_ATTRIBUTES, GENERIC_READ, GENERIC_WRITE, basic_info,
                     delete_by_handle, file_id, file_key, filetime_ns, final_path, flush_volume, is_admin, kernel32, open_at,
                     open_by_id, open_handle, opened_elsewhere, set_basic, split_stream, system_dir, volume_guid,
                     volume_root, wrap)

log = logging.getLogger(__name__)

MAGIC, CHUNK = b"AVQ1", 1 << 20
RAW_LIMIT = 512 << 20                  # занятый файл читается через MFT целиком в память
BUSY = (ERROR_SHARING_VIOLATION, ERROR_LOCK_VIOLATION)
ID_GONE = (2, 3, 87)                   # файла с таким ID больше нет (87 — ID не найден в MFT)
FULL = GENERIC_READ | DELETE | FILE_WRITE_ATTRIBUTES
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
            return tr(f"служба {name} нужна для загрузки Windows — отключать её нельзя",
                      f"service {name} is needed for Windows to start — it must not be disabled")
        return "service", name, ""
    if cat == P.CAT_TASK:
        return "task", loc, ""
    if cat == P.CAT_STARTUP and os.path.isfile(files.to_long(loc)):
        return "file", loc, ""
    if cat == P.CAT_DRIVER:
        return tr("отключение драйвера может сделать Windows незагружаемой — проверьте его (avscan drivers, офлайн) и "
                  "отключите вручную: sc config ИМЯ start= disabled",
                  "disabling a driver can leave Windows unable to start — check it (avscan drivers, offline) and "
                  "disable it manually: sc config NAME start= disabled")
    return tr(f"запись «{cat}» отключается только вручную — где она, сказано в находке («Где: …»)",
              f"the \"{P.CATEGORY_NAME.get(cat, cat)}\" entry can only be disabled manually — the finding says "
              "where it is (\"Where: …\")")


def _reg_key(path: str, write: bool):
    root, _, sub = path.partition("\\")
    hive = {"HKLM": winreg.HKEY_LOCAL_MACHINE, "HKU": winreg.HKEY_USERS}[root.upper()]
    access = winreg.KEY_READ | (winreg.KEY_SET_VALUE if write else 0) | winreg.KEY_WOW64_64KEY
    return winreg.OpenKey(hive, sub, 0, access)


def _to_json(data):
    return {"hex": data.hex()} if isinstance(data, bytes) else data


def _from_json(data):
    return bytes.fromhex(data["hex"]) if isinstance(data, dict) else data


def _handle(f) -> int:
    return msvcrt.get_osfhandle(f.fileno())


def _open_checked(path: str, access: int):
    """Открыть файл и убедиться, что открыт именно path. Путь через ссылку (junction, symlink, подменённая папка) —
    отказ: копия и удаление от администратора ушли бы на другой файл."""
    long = files.to_long(path)
    f = wrap(open_handle(long, access, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_SEQUENTIAL_SCAN))
    try:
        real = opened_elsewhere(_handle(f), long)
        if real:
            shown = files.to_display(real)
            raise QuarantineError(tr(f"путь проходит через ссылку (junction или symlink) и ведёт в {shown}"
                                     " — файл не тронут; если это тот самый файл, укажите этот путь",
                                     f"the path goes through a link (junction or symlink) and leads to {shown}"
                                     " — the file was not touched; if that is the right file, give this path"))
        if not split_stream(path)[1] and basic_info(_handle(f)).FileAttributes & FILE_ATTRIBUTE_DIRECTORY:
            raise QuarantineError(tr("это папка — в карантин помещаются файлы",
                                     "this is a folder — only files can be quarantined"))
    except BaseException:
        f.close()
        raise
    return f


def _sha256(f) -> bytes:
    h = hashlib.sha256()
    for chunk in iter(lambda: f.read(CHUNK), b""):
        h.update(chunk)
    return h.digest()


def _missing(qid: int) -> str:
    return tr(f"в карантине нет №{qid}", f"there is no #{qid} in quarantine")


def _exists(dest: str) -> str:
    return tr(f"по пути {dest} уже есть файл — заменить: --overwrite, или в другую папку: --to",
              f"a file already exists at {dest} — to replace it: --overwrite, or to another folder: --to")


def _create_at(dest: str, overwrite: bool):
    """Файл dest для записи, создан без перехода по ссылкам: ближайшая существующая папка открывается и проверяется,
    недостающие папки и сам файл создаются внутри открытых дескрипторов (FILE_CREATE). overwrite: прежний файл
    удаляется через дескриптор; если на его месте ссылка — удаляется ссылка, а не то, куда она ведёт."""
    parent, name = os.path.split(os.path.abspath(dest))
    missing = []
    while not os.path.isdir(files.to_long(parent)):
        parent, comp = os.path.split(parent)
        if not comp:
            raise QuarantineError(tr(f"диска {parent} нет", f"drive {parent} does not exist"))
        missing.append(comp)
    long = files.to_long(parent)
    d = open_handle(long, GENERIC_READ, FILE_FLAG_BACKUP_SEMANTICS)
    try:
        real = opened_elsewhere(d, long)
        if real:
            shown = files.to_display(real)
            raise QuarantineError(tr(f"папка {parent} — ссылка (junction или symlink) на {shown}; файл не "
                                     "восстановлен — восстановите его в другую папку",
                                     f"folder {parent} is a link (junction or symlink) to {shown}; the file was not "
                                     "restored — restore it to another folder"))
        try:
            for comp in reversed(missing):
                nd = open_at(d, comp, GENERIC_READ, FILE_CREATE, FILE_DIRECTORY_FILE)
                kernel32.CloseHandle(d)
                d = nd
        except OSError as e:
            why = files.skip_reason(e)
            raise QuarantineError(tr(f"папка {comp} в {parent} не создана: {why}",
                                     f"folder {comp} in {parent} was not created: {why}")) from None
        if overwrite:
            try:
                old = open_at(d, name, DELETE, FILE_OPEN, FILE_NON_DIRECTORY_FILE)
            except FileNotFoundError:
                old = None
            if old:
                try:
                    delete_by_handle(old)
                finally:
                    kernel32.CloseHandle(old)
        try:
            h = open_at(d, name, GENERIC_WRITE | FILE_WRITE_ATTRIBUTES | DELETE, FILE_CREATE, FILE_NON_DIRECTORY_FILE)
        except FileExistsError:
            raise Conflict(_exists(dest)) from None
    finally:
        kernel32.CloseHandle(d)
    return wrap(h, "wb")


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
            raise QuarantineError(tr(f"ключ карантина {path} повреждён — восстановить копии без него нельзя",
                                     f"quarantine key {path} is damaged — copies cannot be restored without it"))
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
                raise QuarantineError(tr(f"{src.name} — не копия карантина", f"{src.name} is not a quarantine copy"))
            prefix, i = head[4:], 0
            while True:
                n = f.read(4)
                if len(n) < 4:
                    raise QuarantineError(tr("копия в карантине обрезана", "the quarantine copy is truncated"))
                ct = f.read(int.from_bytes(n, "little"))
                more = f.read(1)
                if more:
                    f.seek(-1, os.SEEK_CUR)
                try:
                    yield aes.decrypt(prefix + i.to_bytes(4, "big"), ct, MAGIC + (b"\0" if more else b"\1"))
                except InvalidTag:
                    raise QuarantineError(tr("копия в карантине повреждена или ключ не тот",
                                             "the quarantine copy is damaged or the key is wrong")) from None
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
        """Зашифрованная копия → проверка копии → удаление оригинала через тот же дескриптор. QuarantineError — ничего
        не изменено."""
        path = os.path.abspath(path)
        long = files.to_long(path)
        stream = bool(split_stream(path)[1])
        if os.path.isdir(long) and not stream:
            raise QuarantineError(tr("это папка — в карантин помещаются файлы",
                                     "this is a folder — only files can be quarantined"))
        if not os.path.exists(long):
            raise QuarantineError(tr("файла нет", "the file does not exist"))
        src, data, t, held = None, None, None, None     # held — почему src открыт без права удаления
        for access in (FULL, GENERIC_READ):
            try:
                src = _open_checked(path, access)
                break
            except PermissionError as e:                # нет права DELETE или файл держат без FILE_SHARE_DELETE
                held = e
            except OSError as e:
                held = e
                break
        if src is None:
            if getattr(held, "winerror", 0) not in BUSY or not is_admin():
                why = files.skip_reason(held)
                raise QuarantineError(tr(f"файл не прочитан: {why}", f"the file was not read: {why}")) from None
            try:
                flush_volume(path)
                data = RawReader().read(path, RAW_LIMIT)
            except OSError as e2:
                raise QuarantineError(tr(f"файл занят и не прочитан через MFT: {e2}",
                                         f"the file is in use and was not read via the MFT: {e2}")) from None
        try:
            if src:
                try:
                    t = trust.verify(long, _handle(src))
                    info = basic_info(_handle(src))
                except OSError as e:
                    raise QuarantineError(tr(f"подпись файла не проверена: {e}",
                                             f"the file signature was not checked: {e}")) from None
                attrs, atime, mtime = info.FileAttributes, filetime_ns(info.LastAccessTime), filetime_ns(info.LastWriteTime)
            else:                                       # прочитан через MFT: свойства — только для восстановления
                st = os.stat(long)
                attrs, atime, mtime = st.st_file_attributes, st.st_atime_ns, st.st_mtime_ns
            if t and t["status"] == "valid" and t.get("ms"):
                raise QuarantineError(tr(f"файл подписан Microsoft ({t['signer']}) — в карантин не помещается, чтобы не "
                                         "сломать Windows",
                                         f"the file is signed by Microsoft ({t['signer']}) — it is not quarantined so "
                                         "as not to break Windows"))
            if t is None and os.path.normcase(path).startswith(os.path.normcase(cmdline.WINDIR + "\\")):
                raise QuarantineError(tr("файл в папке Windows занят, и его подпись не проверить — в карантин не "
                                         "помещается, чтобы не сломать Windows",
                                         "the file in the Windows folder is in use and its signature cannot be checked "
                                         "— it is not quarantined so as not to break Windows"))
            detail = {"attrs": attrs & KEEP_ATTRS, "atime_ns": atime, "mtime_ns": mtime, "stream": stream,
                      "read_via": "mft" if data is not None else "file",
                      "signature": trust.signature_text(t) if t else tr("не проверена (файл занят)",
                                                                        "not checked (the file is in use)")}
            qid = self.db.q_add("file", path, "", json.dumps(detail, ensure_ascii=False), reason, "copying")
            try:
                chunks = iter(lambda: src.read(CHUNK), b"") if src else (data[i:i + CHUNK] for i in range(0, len(data), CHUNK))
                sha256, size = self._encrypt(chunks, self.blob(qid))
                if self._digest(self.blob(qid)) != sha256:
                    raise QuarantineError(tr("копия не прошла проверку расшифровкой",
                                             "the copy failed the decryption check"))
            except BaseException:
                self.blob(qid).unlink(missing_ok=True)
                self.db.q_delete(qid)
                raise
            self.db.q_update(qid, sha256=sha256, size=size, state="copied")
            state, message, pending = self._delete(src, path, stream, sha256, held, kill)
        finally:
            if src:
                src.close()
        if pending:
            detail.update(pending)
            self.db.q_update(qid, detail=json.dumps(detail, ensure_ascii=False))
        self.db.q_update(qid, state=state)
        log.info("карантин #%d %s: %s (%s)", qid, path, state, message)
        return Result(qid, state, message)

    def _delete(self, src, path: str, stream: bool, sha256: bytes, held: OSError | None,
                kill: KillFn | None) -> tuple[str, str, dict]:
        """Удалить оригинал через проверенный дескриптор src → (состояние, текст, сведения для отложенного удаления).
        Файл занят или src без права удаления → с согласия пользователя завершаются процессы этого образа, и файл
        открывается заново: снова сверяются путь и содержимое (между закрытием и открытием его могли подменить)."""
        err, killed, can_delete = held, [], held is None
        try:
            for attempt in (1, 2):
                try:
                    if attempt == 2:
                        if src:
                            src.close()
                        src, can_delete = None, False
                        src = _open_checked(path, FULL)
                        can_delete = True
                        if _sha256(src) != sha256:
                            return "copied", tr("копия в карантине, но оригинал изменился после копирования и не удалён — "
                                                "проверьте его ещё раз",
                                                "the copy is in quarantine, but the original changed after copying and "
                                                "was not deleted — scan it again"), {}
                    if can_delete:
                        delete_by_handle(_handle(src))
                        ended = ", ".join(killed)
                        return "quarantined", tr("оригинал удалён", "original deleted") + (
                            tr(f" (завершены процессы: {ended})", f" (processes ended: {ended})") if killed else ""), {}
                except QuarantineError as e:
                    return "copied", tr(f"копия в карантине, но оригинал не удалён: {e}",
                                        f"the copy is in quarantine, but the original was not deleted: {e}"), {}
                except OSError as e:
                    err = e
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
            why = files.skip_reason(err) if err else tr("нет доступа", "access denied")
            # занят: право удаления есть, а удалить нельзя (запущенный образ) или файл держат без общего доступа
            busy = can_delete or getattr(err, "winerror", 0) in BUSY
            pending = self._identity(src, path) if busy and not stream else None
            if pending:
                return "pending_delete", tr(f"оригинал занят ({why}) — будет удалён при следующем запуске антивируса "
                                            "(защита запускается при входе в Windows)",
                                            f"the original is in use ({why}) — it will be deleted the next time the "
                                            "antivirus starts (protection starts when you sign in to Windows)"), pending
            return "copied", (tr(f"копия в карантине, но оригинал не удалён: {why}",
                                 f"the copy is in quarantine, but the original was not deleted: {why}")
                              + ("" if is_admin() else tr(" — повторите от администратора или завершите программу, которая "
                                                          "держит файл",
                                                          " — try again as administrator or close the program that is "
                                                          "holding the file"))), {}
        finally:
            if src:
                src.close()          # удаление по дескриптору срабатывает при закрытии

    @staticmethod
    def _identity(src, path: str) -> dict | None:
        """Том и ID NTFS оригинала — по ним finish_pending найдёт именно этот файл, куда бы ни вёл путь."""
        f = None
        try:
            f = src if src and not src.closed else _open_checked(path, FILE_READ_ATTRIBUTES)   # атрибуты — и у занятого
            h = _handle(f)
            return {"volume": volume_guid(volume_root(files.to_display(final_path(h)))), "file_id": file_id(h).hex()}
        except (OSError, QuarantineError) as e:
            log.warning("ID файла %s не получен — отложенного удаления не будет: %s", path, e)
            return None
        finally:
            if f is not None and f is not src:
                f.close()

    def finish_pending(self) -> list[str]:
        """Удалить оригиналы, которые были заняты: файл ищется по ID NTFS (не по пути), содержимое сверяется с копией,
        удаление — через дескриптор. Вызывается при запуске окна (и монитора в нём) и консоли."""
        out = []
        for row in self.db.q_list():
            if row["state"] == "pending_reboot":       # отложено старым способом (MoveFileEx) — Windows уже удалила?
                if not os.path.lexists(files.to_long(row["original"])):
                    self.db.q_update(row["id"], state="quarantined")
                continue
            if row["state"] != "pending_delete":
                continue
            d = json.loads(row["detail"])
            try:
                vol = open_handle(d["volume"], FILE_READ_ATTRIBUTES, FILE_FLAG_BACKUP_SEMANTICS)
            except OSError:
                continue                                # том не подключён (флешка) — в другой раз
            # найти по ID, где файл сейчас (открытие ради атрибутов проходит и у занятого файла)
            try:
                with wrap(open_by_id(vol, bytes.fromhex(d["file_id"]), FILE_READ_ATTRIBUTES)) as f:
                    key, where = file_key(_handle(f)), files.to_display(final_path(_handle(f)))
            except OSError as e:
                if getattr(e, "winerror", 0) in ID_GONE:
                    self.db.q_update(row["id"], state="quarantined")
                    out.append(tr(f"№{row['id']}: оригинала {row['original']} уже нет",
                                  f"#{row['id']}: the original {row['original']} no longer exists"))
                continue
            finally:
                kernel32.CloseHandle(vol)
            # удалить можно, только открыв по пути: путь без ссылок и тот же файл (ключ) — иначе подменён между шагами
            try:
                with _open_checked(where, FULL) as f:
                    if file_key(_handle(f)) != key:
                        continue
                    if _sha256(f) != row["sha256"]:
                        self.db.q_update(row["id"], state="copied")
                        out.append(tr(f"№{row['id']}: {where} изменился после копирования — не удалён",
                                      f"#{row['id']}: {where} changed after copying — not deleted"))
                        continue
                    delete_by_handle(_handle(f))
            except (OSError, QuarantineError):
                continue                                # занят или путь через ссылку — в другой раз
            self.db.q_update(row["id"], state="quarantined")
            out.append(tr(f"№{row['id']}: отложенное удаление выполнено — {row['original']}",
                          f"#{row['id']}: delayed deletion done — {row['original']}"))
        for line in out:
            log.info("карантин: %s", line)
        return out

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
            vname = "" if name == "(по умолчанию)" else name     # i18n: keep — имя из находки (persistence)
            with _reg_key(where, False) as k:
                data, typ = winreg.QueryValueEx(k, vname)

            def apply():
                with _reg_key(where, True) as k:
                    winreg.DeleteValue(k, vname)
                return tr(f"значение «{name}» удалено из {where} (сохранено для восстановления)",
                          f"value \"{name}\" deleted from {where} (saved for restoring)")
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
                return tr(f"служба {where} отключена", f"service {where} disabled") + (
                    tr(f" — она сейчас работает и остановится после перезагрузки (или сейчас: sc stop {where})",
                       f" — it is running now and will stop after a restart (or now: sc stop {where})") if running else "")
            return "", {"start": old}, apply
        task = _task(where)

        def apply():
            task.Enabled = False
            return tr(f"задача {where} выключена", f"scheduled task {where} turned off")
        return "", {"enabled": bool(task.Enabled)}, apply

    # --- восстановление и удаление
    def restore(self, qid: int, to: str | None = None, overwrite: bool = False, allow: bool = False) -> str:
        row = self.db.q_get(qid)
        if row is None:
            raise QuarantineError(_missing(qid))
        if row["state"] not in ("quarantined", "pending_reboot", "pending_delete", "copied"):
            raise QuarantineError(tr(f"№{qid} уже восстановлен", f"#{qid} is already restored") if row["state"] == "restored"
                                  else tr(f"№{qid} уже удалён", f"#{qid} is already deleted"))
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
                name = os.path.basename(row['original'])
                self.db.allow_add(row["sha256"], tr(f"восстановлен из карантина: {name}",
                                                    f"restored from quarantine: {name}"))
                msg += tr("; файл добавлен в разрешённые (больше не будет находкой, пока не изменится)",
                          "; the file was added to the allowed list (it will not be a finding again unless it changes)")
        elif row["kind"] == "regvalue":
            with _reg_key(row["original"], True) as k:
                try:
                    cur = winreg.QueryValueEx(k, row["name"])
                except FileNotFoundError:
                    cur = None
                if cur is not None and cur != (_from_json(d["data"]), d["type"]) and not overwrite:
                    raise Conflict(tr("значение уже создано заново с другими данными — восстановить поверх: --overwrite",
                                      "the value was created again with other data — to restore over it: --overwrite"))
                winreg.SetValueEx(k, row["name"], 0, d["type"], _from_json(d["data"]))
            msg = tr(f"значение «{row['name'] or '(по умолчанию)'}» возвращено в {row['original']}",
                     f"value \"{row['name'] or '(default)'}\" returned to {row['original']}")
        elif row["kind"] == "service":
            import win32service
            h = _service(row["original"], win32service.SERVICE_CHANGE_CONFIG)
            try:
                _set_start(h, d["start"])
            finally:
                win32service.CloseServiceHandle(h)
            msg = tr(f"служба {row['original']} включена с прежним типом запуска",
                     f"service {row['original']} turned back on with its previous startup type")
        else:
            _task(row["original"]).Enabled = d["enabled"]
            msg = (tr(f"задача {row['original']} снова включена", f"scheduled task {row['original']} is on again")
                   if d["enabled"] else
                   tr(f"задача {row['original']} снова в прежнем (выключенном) состоянии",
                      f"scheduled task {row['original']} is back in its previous (off) state"))
        return msg

    def _restore_file(self, row: dict, d: dict, to: str | None, overwrite: bool) -> str:
        dest = os.path.join(to, os.path.basename(row["original"]).replace(":", "_")) if to else row["original"]
        long = files.to_long(dest)
        if row["state"] == "pending_reboot" and not to and os.path.lexists(long):
            raise QuarantineError(tr("оригинал ещё на месте и будет удалён при перезагрузке — восстановите после "
                                     "перезагрузки или в другую папку (--to)",
                                     "the original is still in place and will be deleted on restart — restore it after "
                                     "the restart or to another folder (--to)"))
        if row["state"] in ("copied", "pending_delete") and not to and os.path.lexists(long) and not overwrite:
            return (tr("оригинал не удалялся и на месте — восстанавливать нечего; ",
                       "the original was not deleted and is in place — nothing to restore; ")
                    + (tr("отложенное удаление отменено", "delayed deletion cancelled") if row["state"] == "pending_delete"
                       else tr("запись карантина закрыта", "quarantine record closed")))
        if os.path.lexists(long) and not overwrite:
            raise Conflict(_exists(dest))
        if self._digest(self.blob(row["id"])) != row["sha256"]:      # сначала проверка, потом запись
            raise QuarantineError(tr("копия повреждена: хеш не совпал — файл не восстановлен",
                                     "the copy is damaged: the hash does not match — the file was not restored"))
        out = _create_at(dest, overwrite)
        with out:
            try:
                for chunk in self._decrypt(self.blob(row["id"])):
                    out.write(chunk)
                if not d.get("stream"):             # у потока ADS время и атрибуты — это свойства самого файла
                    set_basic(_handle(out), d["atime_ns"], d["mtime_ns"], d["attrs"] if not to else 0)
            except BaseException:
                delete_by_handle(_handle(out))      # недописанный файл не оставляем
                raise
        return tr(f"файл восстановлен: {dest}", f"file restored: {dest}")

    def forget(self, qid: int) -> str:
        """Удалить копию из карантина навсегда (запись в истории остаётся)."""
        row = self.db.q_get(qid)
        if row is None:
            raise QuarantineError(_missing(qid))
        self.blob(qid).unlink(missing_ok=True)
        self.db.q_update(qid, state="deleted")
        left = row["state"] in ("pending_delete", "pending_reboot", "copied") and os.path.lexists(
            files.to_long(row["original"]))
        return tr(f"№{qid} удалён из карантина навсегда", f"#{qid} deleted from quarantine for good") + (
            tr(f"; оригинал {row['original']} ещё на месте (был занят) — удалите его или поместите в карантин снова",
               f"; the original {row['original']} is still in place (it was in use) — delete it or quarantine it again")
            if left else "")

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
        raise QuarantineError(tr(f"записи нет: {where} {name}", f"no such entry: {where} {name}").strip()) from None
    except PermissionError:
        raise QuarantineError(tr("нет прав — запустите от администратора",
                                 "access denied — run as administrator")) from None
    except pywintypes.com_error as e:
        why = e.excepinfo[2] if e.excepinfo and e.excepinfo[2] else e.strerror
        raise QuarantineError(tr(f"планировщик: {why}", f"Task Scheduler: {why}")) from None
    except pywintypes.error as e:
        raise QuarantineError(tr(f"{e.strerror} (код {e.winerror}) — нет прав или записи",
                                 f"{e.strerror} (code {e.winerror}) — access denied or no such entry")) from None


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


QSTATE = Texts({"quarantined": ("в карантине", "in quarantine"),
                "pending_reboot": ("удалится при перезагрузке", "will be deleted on restart"),
                "pending_delete": ("удалится при следующем запуске", "will be deleted on next start"),
                "copied": ("копия есть, оригинал на месте", "copy made, original still in place"),
                "restored": ("восстановлен", "restored"), "deleted": ("удалён навсегда", "deleted for good"),
                "copying": ("не завершено", "not finished")})
QKIND = Texts({"file": ("файл", "file"), "regvalue": ("значение реестра", "registry value"),
               "service": ("служба", "service"), "task": ("задача", "scheduled task")})


def in_windows(path: str) -> bool:
    """Файл в папке Windows: принудительный карантин (cure_plan, force) его не трогает."""
    win = os.path.normcase(system_dir(windows=True)).rstrip("\\") + "\\"
    return os.path.normcase(os.path.abspath(split_stream(path)[0])).startswith(win)


def cure_plan(findings: list[dict], force: bool = False) -> tuple[list[tuple[dict, str]], list[tuple[dict, str]]]:
    """Находки отчёта → ([(находка, «entry» | «file»)] — что можно сделать, [(находка, почему только вручную)]).
    Сначала отключаются записи автозапуска, потом файлы — чтобы запись не запустила файл снова.
    force — в карантин и файлы, не опасные сами по себе («проверьте сами»): пользователь решил это сам после отдельного
    предупреждения. Кроме файлов в папке Windows и записей автозапуска, которые отключаются только вручную."""
    rank = {s.name: s for s in Severity}
    entries, filelist, manual = [], [], []
    for f in sorted(findings, key=lambda f: -rank.get(f["severity"], 0)):
        plan = entry_plan(f["evidence"]) if f["module"] == "autoruns" else None
        if isinstance(plan, tuple):
            entries.append((f, "entry"))
        exists = os.path.isfile(files.to_long(f["path"])) if os.path.isabs(f["path"]) else False
        wanted = f["action"] == "quarantine" or (force and plan is None and exists and not in_windows(f["path"]))
        if wanted and exists and not (isinstance(plan, tuple) and plan[0] == "file"):
            filelist.append((f, "file"))
        elif not isinstance(plan, tuple):
            manual.append((f, plan if isinstance(plan, str) else
                           tr("файла уже нет", "the file no longer exists") if f["action"] == "quarantine" else
                           tr("требует ручной проверки: карантин предлагается только для файлов, опасных сами по себе",
                              "needs a manual check: quarantine is offered only for files that are dangerous in "
                              "themselves")))
    return entries + filelist, manual
