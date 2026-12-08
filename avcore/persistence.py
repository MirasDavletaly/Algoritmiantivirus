"""Автозапуск (как Sysinternals Autoruns): места, откуда Windows сама запускает код.

collect() собирает записи Entry: где (ключ/файл/задача), что запускается (команда) и какой файл реально выполняется
(для rundll32/powershell/cmd — DLL или скрипт из аргументов, см. cmdline). evaluate() проверяет каждый файл тем же
движком, что и сканер файлов (хеши, YARA, подпись, PE-эвристика), и добавляет признаки места:
  extra  — контекст, относящийся к файлу (неподписанный файл в автозапуске, пакет LSA): снижается подписью,
           для кода Microsoft не учитывается;
  forced — признаки самой настройки (Debugger у sethc.exe, лишняя программа в Winlogon\\Shell, -EncodedCommand):
           учитываются всегда, даже если запускается подписанный Microsoft powershell.exe.
Модуль только читает: реестр, файлы, WMI, планировщик. Ничего не изменяет и не удаляет.
"""
import logging
import os
import re
import struct
import subprocess
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime

from . import cmdline, files, trust, winapi
from .i18n import Texts, tr
from .models import SEVERITY_NAME, ScanResult, Skipped
from .registry import LiveRegistry

log = logging.getLogger(__name__)

CV = r"SOFTWARE\Microsoft\Windows\CurrentVersion"
CV32 = r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion"
NT = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion"
NT32 = r"SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion"
CCS = r"HKLM\SYSTEM\CurrentControlSet"
HKLM_CLASSES = r"HKLM\SOFTWARE\Classes"
TASK_NS = {"t": "http://schemas.microsoft.com/windows/2004/02/mit/task"}
GUID = re.compile(r"\{[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}\}", re.I)

ACCESSIBILITY = ("sethc.exe", "utilman.exe", "osk.exe", "magnify.exe", "narrator.exe", "displayswitch.exe", "atbroker.exe")
EXE_CLASSES = ("exefile", "comfile", "batfile", "cmdfile", "piffile")
SHELLEX_TYPES = ("*", "Directory", r"Directory\Background", "Folder", "Drive", "AllFilesystemObjects")
SHELLEX_HANDLERS = ("ContextMenuHandlers", "CopyHookHandlers", "DragDropHandlers", "PropertySheetHandlers")
RUN_KEYS = ("Run", "RunOnce", "RunServices", "RunServicesOnce", r"Policies\Explorer\Run")

# Категории — данные, не текст интерфейса: хранятся в находках (evidence) и по ним лечение выбирает способ
# (quarantine.entry_plan), монитор сравнивает по ним записи. Показывать — CATEGORY_NAME[категория].
CAT_RUN, CAT_LOGON, CAT_STARTUP = "Run/RunOnce", "Вход в систему", "Папка автозагрузки"     # i18n: keep
CAT_SERVICE, CAT_DRIVER, CAT_TASK = "Службы", "Драйверы", "Планировщик заданий"     # i18n: keep
CAT_WMI, CAT_BITS, CAT_IFEO = "WMI-подписки", "Задания BITS", "IFEO (подмена запуска программ)"     # i18n: keep
CAT_ACCESS, CAT_INJECT = "Экран входа: специальные возможности", "Внедрение DLL в процессы"     # i18n: keep
CAT_LSA = "LSA (пароли и вход)"     # i18n: keep
CAT_PROVIDERS, CAT_EXPLORER, CAT_COM = "Системные провайдеры", "Расширения Проводника", "Перехват COM"     # i18n: keep
CAT_HIJACK, CAT_PS, CAT_GPO = "Перехват запуска файлов", "Профили PowerShell", "Сценарии групповой политики"  # i18n: keep
CATEGORY_NAME = Texts({
    CAT_RUN: (CAT_RUN, "Run/RunOnce"), CAT_LOGON: (CAT_LOGON, "Logon"), CAT_STARTUP: (CAT_STARTUP, "Startup folder"),
    CAT_SERVICE: (CAT_SERVICE, "Services"), CAT_DRIVER: (CAT_DRIVER, "Drivers"), CAT_TASK: (CAT_TASK, "Task Scheduler"),
    CAT_WMI: (CAT_WMI, "WMI subscriptions"), CAT_BITS: (CAT_BITS, "BITS jobs"),
    CAT_IFEO: (CAT_IFEO, "IFEO (program launch hijacking)"),
    CAT_ACCESS: (CAT_ACCESS, "Logon screen: accessibility tools"), CAT_INJECT: (CAT_INJECT, "DLL injection into processes"),
    CAT_LSA: (CAT_LSA, "LSA (passwords and logon)"), CAT_PROVIDERS: (CAT_PROVIDERS, "System providers"),
    CAT_EXPLORER: (CAT_EXPLORER, "Explorer extensions"), CAT_COM: (CAT_COM, "COM hijacking"),
    CAT_HIJACK: (CAT_HIJACK, "File launch hijacking"), CAT_PS: (CAT_PS, "PowerShell profiles"),
    CAT_GPO: (CAT_GPO, "Group Policy scripts"),
})


@dataclass
class Entry:
    category: str
    location: str              # ключ реестра / файл / задача / объект WMI
    name: str
    command: str = ""          # как записано
    target: str = ""           # файл, который реально выполняется ("" — нет файла)
    user: str = ""             # чей профиль (для записей из HKU)
    enabled: bool = True
    extra: list = field(default_factory=list)
    forced: list = field(default_factory=list)
    must_be_ms: bool = False   # системный файл: любая подпись, кроме Microsoft, — подмена
    note: str = ""


def from_command(category: str, location: str, name: str, command: str, *, user: str = "", profile: str = "",
                 enabled: bool = True, extra=(), forced=(), note: str = "") -> Entry:
    p = cmdline.parse(command, profile)
    if p.decoded:
        note = (note + "; " if note else "") + tr(f"раскодированная команда PowerShell: {p.decoded[:300]}",
                                                  f"decoded PowerShell command: {p.decoded[:300]}")
    return Entry(category, location, name, command, p.target, user, enabled, list(extra), list(forced) + p.rules,
                 note=note)


def _norm(path: str) -> str:
    return os.path.normcase(cmdline.expand(str(path).strip().strip('"')))


def task_entries(path: str, xml: str, enabled: bool | None, clsid_server=lambda clsid: ("", "")) -> list[Entry]:
    """Записи из XML задачи планировщика: действия Exec (команда) и ComHandler (COM-объект).
    enabled = None — включена ли, берётся из самого XML (офлайн: файл задачи без службы планировщика)."""
    # expat в Python 3.12 не загружает внешние сущности и ограничивает «billion laughs» — defusedxml не нужен
    # (офлайн XML читается из файлов System32\Tasks целевой системы).
    root = ET.fromstring(re.sub(r"^\s*<\?xml[^>]*\?>", "", xml))   # строка с encoding="UTF-16" не парсится как есть
    if enabled is None:
        enabled = root.findtext("t:Settings/t:Enabled", "true", TASK_NS).strip().lower() != "false"
    hidden = root.findtext("t:Settings/t:Hidden", "", TASK_NS).strip().lower() == "true"
    user = root.findtext("t:Principals/t:Principal/t:UserId", "", TASK_NS).strip()
    extra = [(10, tr("задача скрыта (Hidden): не видна в Планировщике заданий без особой настройки",
                     "the task is hidden (Hidden): it is not shown in Task Scheduler without special settings"))] \
        if hidden else []
    note = (tr(f"от имени {user}", f"as {user}") if user else "") + (tr("; скрытая", "; hidden") if hidden else "")
    out = []
    for ex in root.findall("t:Actions/t:Exec", TASK_NS):
        cmd = ex.findtext("t:Command", "", TASK_NS).strip().strip('"')
        args = ex.findtext("t:Arguments", "", TASK_NS).strip()
        if cmd:
            out.append(from_command(CAT_TASK, path, os.path.basename(path), f'"{cmd}" {args}'.strip(),
                                    enabled=enabled, extra=extra, note=note))
    for ch in root.findall("t:Actions/t:ComHandler", TASK_NS):
        clsid = ch.findtext("t:ClassId", "", TASK_NS).strip()
        kind, server = clsid_server(clsid)
        target = cmdline.find_file(cmdline.expand(server.strip('"'))) if kind == "InprocServer32" else \
            cmdline.parse(server).target if server else ""
        # i18n: keep — команда (как записано) входит в ключ записи монитора (realtime.entry_key)
        command = f"COM {clsid}: {server or 'путь не найден в реестре'}"     # i18n: keep
        out.append(Entry(CAT_TASK, path, os.path.basename(path), command,
                         target, enabled=enabled, extra=list(extra), note=note))
    return out


def wmi_entry(ns: str, cls: str, props: dict, filters: list | None) -> Entry:
    """Потребитель WMI-событий. filters — запросы привязанных фильтров (None — не привязан, не срабатывает)."""
    name = str(props.get("Name") or "?")
    location = f'WMI {ns}: {cls}.Name="{name}"'
    enabled = filters is not None
    note = (tr("фильтр: ", "filter: ") + "; ".join(filters)) if filters else tr(
        "не привязан к фильтру — не срабатывает", "not bound to a filter, never fires")
    if cls == "CommandLineEventConsumer":
        cmd = str(props.get("CommandLineTemplate") or props.get("ExecutablePath") or "")
        return from_command(CAT_WMI, location, name, cmd, enabled=enabled, note=note, forced=[(
            60, tr("WMI-подписка запускает команду по системному событию — бесфайловый способ закрепления, "
                   "в обычных программах почти не встречается",
                   "a WMI subscription runs a command on a system event: a fileless way to persist, almost never "
                   "used by normal programs"))])
    if cls == "ActiveScriptEventConsumer":
        script, text = str(props.get("ScriptFileName") or ""), str(props.get("ScriptText") or "")
        forced = [(70, tr("WMI-подписка выполняет скрипт (ActiveScriptEventConsumer) — приём бесфайловых бэкдоров",
                          "a WMI subscription runs a script (ActiveScriptEventConsumer): a fileless backdoor technique"))]
        return Entry(CAT_WMI, location, name, f"{props.get('ScriptingEngine')}: {script or text[:300]}",
                     cmdline.expand(script), enabled=enabled, forced=forced + cmdline.text_rules(text), note=note)
    # Журнал событий, файл журнала, почта — кода не запускают
    return Entry(CAT_WMI, location, name, cls, enabled=enabled, note=note)


def bits_entries(text: str) -> list[Entry]:
    """Задания BITS с командой уведомления (из вывода bitsadmin /list /allusers /verbose)."""
    out, job = [], None
    for line in text.splitlines():
        line = line.strip()
        m = re.match(r"GUID:\s*(\{[^}]+\})\s*DISPLAY:\s*'?(.*?)'?$", line)
        if m:
            job = m.groups()
            continue
        m = re.match(r"NOTIFICATION COMMAND LINE:\s*(.*)$", line, re.I)
        if m and job and m[1].strip().lower() not in ("", "none"):
            parts = re.findall(r"'([^']*)'", m[1])
            cmd = f'"{parts[0]}" {" ".join(parts[1:])}'.strip() if parts else m[1]
            out.append(from_command(CAT_BITS, f"BITS {job[0]}", job[1], cmd, forced=[(
                50, tr("задание BITS запускает команду после загрузки файла — закрепление, которое переживает перезагрузку",
                       "a BITS job runs a command after downloading a file: persistence that survives a restart"))]))
    return out


def _utf16z(data: bytes, off: int) -> str:
    end = off
    while end + 1 < len(data) and data[end:end + 2] != b"\0\0":
        end += 2
    return data[off:end].decode("utf-16-le", "replace")


def _idlist_path(data: bytes, pos: int, end: int) -> str:
    """Путь из списка элементов оболочки (Компьютер → том → папки → файл). Элемент другого рода (пространство
    имён приложения, сеть) — пути нет, ""."""
    parts, end = [], min(end, len(data))              # длина списка — из файла, файл бывает обрезан
    while pos + 3 <= end:
        size = struct.unpack_from("<H", data, pos)[0]
        if size < 3:
            break
        item, typ = data[pos + 2:pos + size], data[pos + 2]
        if typ == 0x1F:                                # корневая папка («Компьютер»)
            pass
        elif typ & 0x70 == 0x20:                       # том: «C:\»
            parts = [item[1:].split(b"\0")[0].decode("latin-1").rstrip("\\")]
        elif typ & 0x70 == 0x30 and parts:             # папка или файл: короткое имя, длинное — в блоке 0xBEEF0004
            name = _utf16z(item, 12) if typ & 0x04 else item[12:].split(b"\0")[0].decode("mbcs", "replace")
            ext = item.find(b"\x04\x00\xef\xbe")
            if ext >= 4:
                off = {3: 0x14, 7: 0x26, 8: 0x2A, 9: 0x2E}.get(struct.unpack_from("<H", item, ext - 2)[0])
                name = (_utf16z(item, ext - 4 + off) if off else "") or name
            parts.append(name)
        else:
            return ""
        pos += size
    return "\\".join(parts) if parts and re.fullmatch(r"[a-z]:", parts[0], re.I) and len(parts) > 1 else ""


def parse_lnk(data: bytes) -> tuple[str, str]:
    """(путь цели как записан, аргументы) ярлыка .lnk (формат MS-SHLLINK) — без COM, поэтому работает и в WinPE,
    и на файлах другой системы. Путь: блок переменных окружения («%windir%\\…»), иначе LinkInfo. У «объявленных»
    ярлыков MSI и ярлыков на объекты оболочки пути нет — "". Бросает ValueError/struct.error на битом файле."""
    if len(data) < 0x4C or data[:4] != b"\x4c\0\0\0":
        raise ValueError(tr("это не ярлык .lnk", "not a .lnk shortcut"))
    flags = struct.unpack_from("<I", data, 0x14)[0]
    unicode, pos, path, ids = flags & 0x80, 0x4C, "", ""
    if flags & 0x1:                                    # LinkTargetIDList
        size = struct.unpack_from("<H", data, pos)[0]
        ids = _idlist_path(data, pos + 2, pos + 2 + size)
        pos += 2 + size
    if flags & 0x2:                                    # LinkInfo
        size, hdr, li_flags, _, base, _, suffix = struct.unpack_from("<7I", data, pos)
        if li_flags & 1:                               # VolumeIDAndLocalBasePath
            def cstr(off, wide):
                if wide:
                    end = data.index(b"\0\0", off)
                    end += (end - off) % 2              # граница символа UTF-16
                    return data[off:end].decode("utf-16-le", "replace")
                return data[off:data.index(b"\0", off)].decode("mbcs", "replace")
            if hdr >= 0x24:
                base_w, suffix_w = struct.unpack_from("<II", data, pos + 28)
                path = cstr(pos + base_w, True) + cstr(pos + suffix_w, True)
            else:
                path = cstr(pos + base, False) + cstr(pos + suffix, False)
        pos += size
    strings = {}
    for bit, name in ((0x4, "name"), (0x8, "relative"), (0x10, "workdir"), (0x20, "args"), (0x40, "icon")):
        if flags & bit:
            n = struct.unpack_from("<H", data, pos)[0] * (2 if unicode else 1)
            raw = data[pos + 2:pos + 2 + n]
            strings[name] = raw.decode("utf-16-le", "replace") if unicode else raw.decode("mbcs", "replace")
            pos += 2 + n
    while pos + 8 <= len(data):                        # ExtraData: блок переменных окружения 0xA0000001
        size, sig = struct.unpack_from("<II", data, pos)
        if size < 8:
            break
        if sig == 0xA0000001 and size >= 788:
            env = data[pos + 268:pos + 788].decode("utf-16-le", "replace").split("\0")[0]
            path = env or path
        pos += size
    return path or ids, strings.get("args", "")


def read_lnk(path: str) -> tuple[str, str]:
    with open(path, "rb") as f:
        return parse_lnk(f.read(1 << 20))


class Collector:
    def __init__(self, reg, admin: bool):
        self.reg, self.admin = reg, admin
        self.entries: list[Entry] = []
        self.skipped: list[Skipped] = []
        self.users = reg.users()

    def roots(self) -> list[tuple[str, str, str]]:
        """(корень реестра, пользователь, папка профиля): HKLM и загруженные кусты пользователей."""
        return [("HKLM", "", "")] + [(f"HKU\\{sid}", name, prof) for sid, name, prof in self.users]

    def add(self, category, location, name, command, **kw) -> Entry | None:
        if isinstance(command, str) and command.strip():
            self.entries.append(from_command(category, location, name, command.strip(), **kw))
            return self.entries[-1]
        return None

    def add_file(self, category, location, name, path, dirs=(), profile="", **kw) -> None:
        """Запись, где вместо команды — путь или имя DLL (пакеты LSA, мониторы печати, AppInit_DLLs)."""
        path = cmdline.expand(str(path).strip().strip('"'), profile) if isinstance(path, str) else ""
        if path:
            target = cmdline.find_file(path if os.path.splitext(path)[1] else path + ".dll", tuple(dirs))
            self.entries.append(Entry(category, location, name, path, target, **kw))

    def clsid_server(self, clsid: str, user_classes: str = "") -> tuple[str, str]:
        """(InprocServer32 | LocalServer32, путь или команда) или ("", "") — путь в реестре не найден."""
        for base in ([user_classes] if user_classes else []) + [HKLM_CLASSES]:
            for kind in ("InprocServer32", "LocalServer32"):
                v = self.reg.value(f"{base}\\CLSID\\{clsid}\\{kind}")
                if isinstance(v, str) and v.strip():
                    return kind, v.strip()
            appid = self.reg.value(f"{base}\\CLSID\\{clsid}", "AppID")      # сервер — служба Windows
            svc = self.reg.value(f"{HKLM_CLASSES}\\AppID\\{appid}", "LocalService") if isinstance(appid, str) else None
            if isinstance(svc, str) and svc:
                dll = self.reg.value(f"{CCS}\\Services\\{svc}\\Parameters", "ServiceDll")
                if isinstance(dll, str) and dll.strip():
                    return "InprocServer32", dll.strip()
                img = self.reg.value(f"{CCS}\\Services\\{svc}", "ImagePath")
                if isinstance(img, str) and img.strip():
                    return "LocalServer32", img.strip()
        return "", ""

    def add_clsid(self, category, location, name, clsid, user_classes="", **kw) -> None:
        clsid = str(clsid or "").strip()
        if not GUID.fullmatch(clsid):
            return
        kind, server = self.clsid_server(clsid, user_classes)
        if kind == "InprocServer32":
            self.add_file(category, location, name, server, note=f"COM {clsid}", **kw)
        elif kind:
            self.add(category, location, name, server, note=f"COM {clsid}", **kw)
        else:
            self.entries.append(Entry(category, location, name, f"COM {clsid}", "",
                                      note=tr("путь к COM-объекту в реестре не найден: остаток удалённой программы "
                                              "или COM-объект приложения из Microsoft Store",
                                              "the COM object path is not in the registry: a leftover of an "
                                              "uninstalled program or a COM object of a Microsoft Store app"), **kw))

    def approved(self, root: str, sub: str, name: str) -> bool:
        """Не отключено ли в Диспетчере задач (вкладка «Автозагрузка»): StartupApproved, нечётный первый байт."""
        data = self.reg.value(f"{root}\\{CV}\\Explorer\\StartupApproved\\{sub}", name)
        return not (isinstance(data, bytes) and data[:1] and data[0] & 1)

    # --- места автозапуска ---

    def run_keys(self):
        """Ключи Run/RunOnce"""
        for root, user, prof in self.roots():
            for base in (CV, CV32):
                for sub in RUN_KEYS:
                    key = f"{root}\\{base}\\{sub}"
                    approved = ("Run32" if base == CV32 else "Run") if sub == "Run" else ""
                    for name, data in self.reg.values(key):
                        self.add(CAT_RUN, key, name, data, user=user, profile=prof,
                                 enabled=not approved or self.approved(root, approved, name))
                ex = f"{root}\\{base}\\RunOnceEx"
                for sub in self.reg.subkeys(ex):
                    for name, data in self.reg.values(f"{ex}\\{sub}"):
                        if isinstance(data, str):   # формат «DLL|функция» или команда
                            self.add(CAT_RUN, f"{ex}\\{sub}", name, data.split("|")[0], user=user, profile=prof)

    def logon(self):
        """Winlogon, BootExecute, AutoRun cmd.exe и другие значения входа в систему"""
        wl = f"HKLM\\{NT}\\Winlogon"
        for value, default in (("Shell", rf"{cmdline.WINDIR}\explorer.exe"), ("Userinit", rf"{cmdline.SYSTEM32}\userinit.exe")):
            for part in str(self.reg.value(wl, value) or "").split(","):
                e = self.add(CAT_LOGON, wl, value, part)
                if e and os.path.normcase(e.target) != os.path.normcase(default):
                    e.forced.append((60, tr(f"в Winlogon\\{value} программа помимо стандартной {os.path.basename(default)} "
                                            "— запускается при каждом входе любого пользователя",
                                            f"Winlogon\\{value} has a program besides the standard "
                                            f"{os.path.basename(default)}: it runs at every logon of any user")))
        self.add(CAT_LOGON, wl, "Taskman", self.reg.value(wl, "Taskman"),
                 forced=[(30, tr("Winlogon\\Taskman: программа запускается вместо Диспетчера задач",
                                 "Winlogon\\Taskman: a program runs instead of Task Manager"))])
        sm = f"{CCS}\\Control\\Session Manager"
        for item in self.reg.value(sm, "BootExecute") or []:
            words = item.split()
            if not words:
                continue
            prog = words[1] if words[0].lower() == "autocheck" and len(words) > 1 else words[0]
            extra = [] if prog.lower() == "autochk" else [(30, tr(
                "программа запускается при загрузке до входа в систему "
                "(BootExecute) — так работают chkdsk, но и буткиты",
                "a program runs at startup before logon (BootExecute): chkdsk works this way, but so do bootkits"))]
            self.entries.append(Entry(CAT_LOGON, sm, "BootExecute", item,
                                      cmdline.find_file(os.path.join(cmdline.SYSTEM32, prog)), extra=extra))
        self.add(CAT_LOGON, r"HKLM\SYSTEM\Setup", "CmdLine", self.reg.value(r"HKLM\SYSTEM\Setup", "CmdLine"),
                 extra=[(40, tr("команда запуска программы установки Windows (Setup\\CmdLine) — вне установки должна быть пустой",
                                "Windows Setup launch command (Setup\\CmdLine): it should be empty outside of setup"))])
        for root, user, prof in self.roots():
            kw = {"user": user, "profile": prof}
            k = f"{root}\\SOFTWARE\\Microsoft\\Command Processor"
            self.add(CAT_LOGON, k, "AutoRun", self.reg.value(k, "AutoRun"), **kw,
                     extra=[(20, tr("команда выполняется при каждом запуске cmd.exe (Command Processor\\AutoRun)",
                                    "the command runs every time cmd.exe starts (Command Processor\\AutoRun)"))])
            for base in ("Software\\Microsoft\\Office test\\Special\\Perf",):
                k = f"{root}\\{base}"
                # i18n: keep — имя значения по умолчанию: его ищет лечение (quarantine), монитор сравнивает записи
                self.add_file(CAT_INJECT, k, "(по умолчанию)", self.reg.value(k), **kw, forced=[(  # i18n: keep
                    70, tr("ключ «Office test»: DLL загружается в каждое приложение Office — известный приём APT, "
                           "легитимно не используется",
                           'the "Office test" key: a DLL is loaded into every Office application, a known APT '
                           "technique with no legitimate use"))])
            if root == "HKLM":
                continue
            self.add(CAT_LOGON, f"{root}\\Environment", "UserInitMprLogonScript",
                     self.reg.value(f"{root}\\Environment", "UserInitMprLogonScript"), **kw,
                     extra=[(30, tr("сценарий входа UserInitMprLogonScript — вне домена почти не используется",
                                    "UserInitMprLogonScript logon script: almost never used outside a domain"))])
            k = f"{root}\\{NT}\\Winlogon"
            self.add(CAT_LOGON, k, "Shell", self.reg.value(k, "Shell"), **kw,
                     forced=[(60, tr("у пользователя своя оболочка (Winlogon\\Shell) — запускается вместо Проводника",
                                     "the user has their own shell (Winlogon\\Shell): it runs instead of Explorer"))])
            k = f"{root}\\{NT}\\Windows"
            for value in ("Load", "Run"):
                self.add(CAT_LOGON, k, value, self.reg.value(k, value), **kw,
                         extra=[(20, tr(f"устаревший автозапуск Windows\\{value} — современные программы его не используют",
                                        f"legacy Windows\\{value} autorun: modern programs do not use it"))])
            k = f"{root}\\Control Panel\\Desktop"
            self.add(CAT_LOGON, k, "SCRNSAVE.EXE", self.reg.value(k, "SCRNSAVE.EXE"), **kw)
        for base in ("SOFTWARE\\Microsoft", "SOFTWARE\\WOW6432Node\\Microsoft"):
            setup = f"HKLM\\{base}\\Active Setup\\Installed Components"
            for comp in self.reg.subkeys(setup):
                k = f"{setup}\\{comp}"
                self.add(CAT_LOGON, k, str(self.reg.value(k) or comp), self.reg.value(k, "StubPath"),
                         enabled=self.reg.value(k, "IsInstalled") != 0,
                         note=tr("Active Setup: при первом входе пользователя", "Active Setup: at the user's first logon"))

    def startup(self):
        """Папки автозагрузки"""
        common = cmdline.expand(r"%ProgramData%\Microsoft\Windows\Start Menu\Programs\StartUp")
        self.folder(common, "HKLM", "")
        loaded = {sid: name for sid, name, _ in self.users}
        for sid, prof in self.reg.profiles():
            if prof:
                folder = os.path.join(prof, r"AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup")
                self.folder(folder, f"HKU\\{sid}" if sid in loaded else "", os.path.basename(prof))
        # Перенаправление папки автозагрузки (User Shell Folders): Windows запускает всё из новой папки
        redirects = [(f"HKLM\\{CV}\\Explorer\\User Shell Folders", "Common Startup", common, "", "")]
        redirects += [(f"HKU\\{sid}\\{CV}\\Explorer\\User Shell Folders", "Startup", os.path.join(
            prof, r"AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup"), name, prof)
            for sid, name, prof in self.users]
        for key, value, default, user, prof in redirects:
            path = self.reg.value(key, value)
            if isinstance(path, str) and path.strip() and _norm(cmdline.expand(path, prof)) != os.path.normcase(default):
                folder = cmdline.expand(path, prof)
                self.entries.append(Entry(CAT_STARTUP, key, value, folder, "", user, forced=[(
                    50, tr(f"папка автозагрузки перенаправлена в «{folder}» — всё, что там лежит, запускается при входе",
                           f'the startup folder is redirected to "{folder}": everything in it runs at logon'))]))
                self.folder(folder, "", user)

    def folder(self, folder: str, approved_root: str, user: str):
        try:
            names = os.listdir(folder)
        except FileNotFoundError:
            return
        except OSError as e:
            self.skipped.append(Skipped(folder, files.skip_reason(e)))
            return
        for n in names:
            path = os.path.join(folder, n)
            if n.lower() == "desktop.ini" or os.path.isdir(path):
                continue
            enabled = not approved_root or self.approved(approved_root, "StartupFolder", n)
            if n.lower().endswith(".lnk"):
                try:
                    target, args = read_lnk(path)
                except (OSError, ValueError, struct.error) as e:   # битый ярлык
                    self.skipped.append(Skipped(path, tr(f"ярлык не прочитан: {e}", f"shortcut could not be read: {e}")))
                    continue
                if target:
                    self.add(CAT_STARTUP, path, n, f'"{target}" {args}'.strip(), user=user, enabled=enabled)
                else:
                    self.entries.append(Entry(CAT_STARTUP, path, n, args, "", user, enabled,
                                              note=tr("ярлык без пути к файлу (объект оболочки или ярлык установщика MSI)",
                                                      "shortcut without a file path (a shell object or an MSI "
                                                      "installer shortcut)")))
            else:
                self.entries.append(Entry(CAT_STARTUP, path, n, path, path, user, enabled))

    def services(self):
        """Службы и драйверы"""
        base = f"{CCS}\\Services"
        how = {0: tr("при загрузке ядра (boot)", "at kernel load (boot)"),
               1: tr("при инициализации системы (system)", "at system initialization (system)"),
               2: tr("автоматически", "automatically"), 3: tr("по событию (триггер)", "on an event (trigger)")}
        svchost = f"HKLM\\{NT}\\Svchost"     # группы служб svchost (netsvcs, LocalService…)
        groups = {n.lower() for n, _ in self.reg.values(svchost)} | {n.lower() for n in self.reg.subkeys(svchost)}
        for svc in self.reg.subkeys(base):
            key = f"{base}\\{svc}"
            v = {n.lower(): d for n, d in self.reg.values(key)}
            typ, start = v.get("type"), v.get("start")
            if not isinstance(typ, int) or not isinstance(start, int) or start > 3:
                continue
            if start == 3 and not self.reg.exists(f"{key}\\TriggerInfo"):
                continue   # ручной запуск: стартует только по запросу программы (драйверы по требованию — этап 6)
            driver = typ < 0x10      # 1 — ядра, 2 — файловой системы, 4/8 — адаптер/распознаватель
            image = v.get("imagepath") or (rf"System32\drivers\{svc}.sys" if driver else "")
            if not isinstance(image, str) or not image.strip():
                continue
            note = tr("запуск: ", "start: ") + (tr("автоматически, отложенный", "automatically, delayed")
                                                if start == 2 and v.get("delayedautostart") == 1 else how[start])
            if v.get("displayname") and v["displayname"] != svc:
                note += tr(f"; отображаемое имя: {v['displayname']}", f"; display name: {v['displayname']}")
            if driver:
                path = cmdline.normalize(cmdline.expand(image))
                extra = [] if _norm(path).startswith(os.path.normcase(cmdline.WINDIR + "\\")) else \
                    [(25, tr("драйвер загружается не из папки Windows", "the driver is loaded from outside the Windows folder"))]
                e = Entry(CAT_DRIVER, key, svc, image, cmdline.find_file(path), extra=extra, note=note)
            else:
                e = from_command(CAT_SERVICE, key, svc, image, note=note)
                dll = self.reg.value(f"{key}\\Parameters", "ServiceDll") or v.get("servicedll")
                if isinstance(dll, str) and dll.strip():
                    e.target = cmdline.find_file(cmdline.expand(dll.strip()))
                    e.note += f"; ServiceDll: {dll}"
                elif (m := re.search(r"(?:^|\s)-k\s+(\S+)", cmdline.split(cmdline.expand(image))[1])) and \
                        m[1].lower() in groups and os.path.basename(e.target).lower() != "svchost.exe":
                    e.forced.append((30, tr("аргументы svchost.exe («-k группа») у программы, которая не svchost.exe, — "
                                            "маскировка под системную службу",
                                            'svchost.exe arguments ("-k group") on a program that is not svchost.exe: '
                                            "disguised as a system service")))
            if _norm(e.target).startswith(os.path.normcase(cmdline.USERS_DIR + "\\")):
                e.forced.append((40, tr("служба/драйвер запускается из папки пользователя: работает с правами системы, "
                                        "а файл может подменить любая программа без прав администратора",
                                        "the service/driver runs from a user folder: it works with system rights, "
                                        "but any program without administrator rights can replace the file")))
            self.entries.append(e)
            fa = v.get("failureactions")   # SERVICE_FAILURE_ACTIONS: 20 байт заголовка, затем пары (тип, задержка)
            if isinstance(fa, bytes) and len(fa) >= 20 and any(
                    int.from_bytes(fa[i:i + 4], "little") == 3      # SC_ACTION_RUN_COMMAND
                    for i in range(20, min(len(fa), 20 + 8 * int.from_bytes(fa[12:16], "little")), 8)):
                self.add(CAT_SERVICE, key, f"{svc} (FailureCommand)", v.get("failurecommand"), forced=[(
                    10, tr("команда запускается при сбое службы (FailureCommand)",
                           "the command runs when the service fails (FailureCommand)"))])

    def tasks(self):
        """Задачи планировщика"""
        import pythoncom
        import pywintypes
        import win32com.client
        pythoncom.CoInitialize()
        svc = win32com.client.Dispatch("Schedule.Service")
        svc.Connect()
        stack = [svc.GetFolder("\\")]
        while stack:
            folder = stack.pop()
            try:
                stack += list(folder.GetFolders(0))
                tasks = list(folder.GetTasks(1))      # 1 = TASK_ENUM_HIDDEN: вместе со скрытыми
            except pywintypes.com_error as e:
                self.skipped.append(Skipped(tr(f"Планировщик: {folder.Path}", f"Task Scheduler: {folder.Path}"),
                                            tr(f"папка задач не прочитана: {e.strerror}",
                                               f"task folder could not be read: {e.strerror}")))
                continue
            for t in tasks:
                try:
                    self.entries += task_entries(t.Path, t.Xml, bool(t.Enabled), self.clsid_server)
                except (pywintypes.com_error, ET.ParseError) as e:
                    self.skipped.append(Skipped(tr(f"Планировщик: {t.Path}", f"Task Scheduler: {t.Path}"),
                                                tr(f"задача не прочитана: {e}", f"task could not be read: {e}")))

    def wmi(self):
        """WMI-подписки на события"""
        import pythoncom
        import pywintypes
        import win32com.client
        pythoncom.CoInitialize()

        def rel(path) -> str:
            s = str(path)
            return (s.split(":", 1)[1] if s.startswith("\\\\") else s).lower()

        for ns in (r"root\subscription", r"root\default"):
            try:
                w = win32com.client.GetObject(rf"winmgmts:{{impersonationLevel=impersonate}}!\\.\{ns}")
                queries = {rel(f.Path_.RelPath): str(f.Query) for f in w.ExecQuery("SELECT * FROM __EventFilter")}
                bound: dict[str, list] = {}
                for b in w.ExecQuery("SELECT * FROM __FilterToConsumerBinding"):
                    bound.setdefault(rel(b.Consumer), []).append(queries.get(rel(b.Filter), str(b.Filter)))
                for c in w.ExecQuery("SELECT * FROM __EventConsumer"):
                    props = {p.Name: p.Value for p in c.Properties_}
                    self.entries.append(wmi_entry(ns, c.Path_.Class, props, bound.get(rel(c.Path_.RelPath))))
            except pywintypes.com_error as e:
                self.skipped.append(Skipped(f"WMI {ns}", tr(f"подписки не прочитаны: {e.strerror}",
                                                            f"subscriptions could not be read: {e.strerror}")))

    def ifeo(self):
        """Image File Execution Options и SilentProcessExit"""
        for base in (NT, NT32):
            ifeo = f"HKLM\\{base}\\Image File Execution Options"
            for exe in self.reg.subkeys(ifeo):
                key = f"{ifeo}\\{exe}"
                acc = exe.lower() in ACCESSIBILITY
                self.add(CAT_IFEO, key, f"{exe} → Debugger", self.reg.value(key, "Debugger"), forced=[(
                    80 if acc else 50,
                    tr(f"Debugger: при каждом запуске {exe} Windows запускает вместо него эту команду",
                       f"Debugger: every time {exe} starts, Windows runs this command instead")
                    + (tr(" — бэкдор «залипания клавиш»: доступен на экране входа без пароля, с правами SYSTEM",
                          ': the "sticky keys" backdoor, available on the logon screen without a password, with '
                          "SYSTEM rights") if acc else
                       tr(" (так работает замена Диспетчера задач в Process Explorer, но так же ВПО блокирует антивирусы)",
                          " (this is how Process Explorer replaces Task Manager, but malware also blocks antivirus "
                          "programs this way)")))])
                for dll in str(self.reg.value(key, "VerifierDlls") or "").split():
                    self.add_file(CAT_IFEO, key, f"{exe} → VerifierDlls", dll, forced=[(
                        50, tr(f"VerifierDlls: DLL загружается в {exe} при каждом запуске (механизм Application Verifier)",
                               f"VerifierDlls: a DLL is loaded into {exe} every time it starts (the Application "
                               "Verifier mechanism)"))])
                flag = self.reg.value(key, "GlobalFlag")
                try:
                    flag = int(flag, 0) if isinstance(flag, str) else int(flag or 0)
                except ValueError:
                    flag = 0
                if flag & 0x200:     # FLG_MONITOR_SILENT_PROCESS_EXIT
                    k = f"HKLM\\{NT}\\SilentProcessExit\\{exe}"
                    self.add(CAT_IFEO, k, f"{exe} → MonitorProcess", self.reg.value(k, "MonitorProcess"), forced=[(
                        50, tr(f"SilentProcessExit: команда запускается при каждом завершении {exe}",
                               f"SilentProcessExit: the command runs every time {exe} exits"))])

    def accessibility(self):
        """Специальные возможности на экране входа"""
        shells = {}
        s32 = cmdline.SYSTEM32
        for p in (rf"{s32}\cmd.exe", rf"{s32}\WindowsPowerShell\v1.0\powershell.exe", rf"{cmdline.WINDIR}\explorer.exe",
                  rf"{s32}\taskmgr.exe"):
            try:
                shells[files.hash_file(p)[0]] = os.path.basename(p)
            except OSError:
                pass
        for exe in ACCESSIBILITY:
            path = os.path.join(cmdline.SYSTEM32, exe)
            if not os.path.isfile(path):
                continue
            try:
                h = files.hash_file(path)[0]
            except OSError as e:
                self.skipped.append(Skipped(path, files.skip_reason(e)))
                continue
            forced = [(90, tr(f"{exe} — точная копия {shells[h]}: на экране входа (Win+U, 5×Shift) откроется "
                              f"{shells[h]} с правами SYSTEM без пароля",
                              f"{exe} is an exact copy of {shells[h]}: on the logon screen (Win+U, 5×Shift) "
                              f"{shells[h]} opens with SYSTEM rights and no password"))] if h in shells else []
            self.entries.append(Entry(CAT_ACCESS, path, exe, path, path, forced=forced, must_be_ms=True,
                                      note=tr("запускается с экрана входа, до ввода пароля",
                                              "runs from the logon screen, before the password is entered")))

    def injection(self):
        """AppInit_DLLs и AppCertDlls"""
        for base in (NT, NT32):
            k = f"HKLM\\{base}\\Windows"
            on = bool(self.reg.value(k, "LoadAppInit_DLLs"))
            for dll in re.split(r"[,\s]+", str(self.reg.value(k, "AppInit_DLLs") or "")):
                self.add_file(CAT_INJECT, k, "AppInit_DLLs", dll, enabled=on, forced=[(
                    40, tr("AppInit_DLLs: DLL загружается в каждый процесс с графическим интерфейсом",
                           "AppInit_DLLs: a DLL is loaded into every process with a graphical interface"))],
                    note="" if on else tr("LoadAppInit_DLLs = 0 — механизм выключен",
                                          "LoadAppInit_DLLs = 0: the mechanism is off"))
        k = f"{CCS}\\Control\\Session Manager\\AppCertDlls"
        for name, dll in self.reg.values(k):
            self.add_file(CAT_INJECT, k, name, dll, forced=[(
                50, tr("AppCertDlls: DLL загружается в каждый процесс, который запускает программы (CreateProcess)",
                       "AppCertDlls: a DLL is loaded into every process that starts programs (CreateProcess)"))])

    def providers(self):
        """LSA, мониторы печати, сетевые провайдеры, netsh, службы времени, провайдеры входа"""
        lsa = f"{CCS}\\Control\\Lsa"
        lsa_extra = [(60, tr("DLL загружается в процесс LSA (lsass.exe) — видит пароли при входе; "
                             "сторонние пакеты LSA встречаются редко",
                             "the DLL is loaded into the LSA process (lsass.exe) and sees passwords at logon; "
                             "third-party LSA packages are rare"))]
        for k, value in ((lsa, "Authentication Packages"), (lsa, "Notification Packages"),
                         (lsa, "Security Packages"), (f"{lsa}\\OSConfig", "Security Packages")):
            for name in self.reg.value(k, value) or []:
                self.add_file(CAT_LSA, k, value, name, extra=lsa_extra)
        k = f"{CCS}\\Control\\SecurityProviders"
        for name in str(self.reg.value(k, "SecurityProviders") or "").split(","):
            self.add_file(CAT_LSA, k, "SecurityProviders", name.strip(), extra=lsa_extra)

        extra20 = lambda what: [(20, tr(f"{what} — DLL загружается в системную службу; сторонние встречаются редко",
                                        f"{what}: the DLL is loaded into a system service; third-party ones are rare"))]
        mon = f"{CCS}\\Control\\Print\\Monitors"
        for name in self.reg.subkeys(mon):
            self.add_file(CAT_PROVIDERS, f"{mon}\\{name}", name, self.reg.value(f"{mon}\\{name}", "Driver"),
                          extra=extra20(tr("монитор печати (spoolsv.exe)", "print monitor (spoolsv.exe)")))
        pp = f"{CCS}\\Control\\Print\\Environments\\Windows x64\\Print Processors"
        for name in self.reg.subkeys(pp):
            self.add_file(CAT_PROVIDERS, f"{pp}\\{name}", name, self.reg.value(f"{pp}\\{name}", "Driver"),
                          dirs=(os.path.join(cmdline.SYSTEM32, r"spool\prtprocs\x64"),),
                          extra=extra20(tr("обработчик печати", "print processor")))
        order = str(self.reg.value(f"{CCS}\\Control\\NetworkProvider\\Order", "ProviderOrder") or "")
        for name in filter(None, (s.strip() for s in order.split(","))):
            k = f"{CCS}\\Services\\{name}\\NetworkProvider"
            self.add_file(CAT_PROVIDERS, k, name, self.reg.value(k, "ProviderPath"), extra=[(
                30, tr("сетевой провайдер получает пароль пользователя открытым текстом при входе (так работает NPPSpy)",
                       "a network provider receives the user's password in plain text at logon (this is how NPPSpy "
                       "works)"))])
        for name, dll in self.reg.values(r"HKLM\SOFTWARE\Microsoft\NetSh"):
            self.add_file(CAT_PROVIDERS, r"HKLM\SOFTWARE\Microsoft\NetSh", name, dll,
                          extra=extra20(tr("помощник netsh", "netsh helper")))
        tp = f"{CCS}\\Services\\W32Time\\TimeProviders"
        for name in self.reg.subkeys(tp):
            self.add_file(CAT_PROVIDERS, f"{tp}\\{name}", name, self.reg.value(f"{tp}\\{name}", "DllName"),
                          extra=extra20(tr("провайдер времени (svchost)", "time provider (svchost)")))
        for sub in ("Credential Providers", "Credential Provider Filters"):
            k = f"HKLM\\{CV}\\Authentication\\{sub}"
            for clsid in self.reg.subkeys(k):
                self.add_clsid(CAT_LSA, f"{k}\\{clsid}", str(self.reg.value(f"{k}\\{clsid}") or clsid), clsid,
                               extra=[(20, tr("провайдер входа: DLL загружается в LogonUI и видит вводимый пароль",
                                              "credential provider: the DLL is loaded into LogonUI and sees the "
                                              "password being typed"))])

    def explorer(self):
        """Расширения Проводника"""
        for root, user, _ in self.roots():
            uc = "" if root == "HKLM" else f"{root}_Classes"
            for base in ((CV, CV32) if root == "HKLM" else (CV,)):
                ex = f"{root}\\{base}\\Explorer"
                for clsid in self.reg.subkeys(f"{ex}\\Browser Helper Objects"):
                    self.add_clsid(CAT_EXPLORER, f"{ex}\\Browser Helper Objects", clsid, clsid, uc, user=user)
                for name in self.reg.subkeys(f"{ex}\\ShellIconOverlayIdentifiers"):
                    k = f"{ex}\\ShellIconOverlayIdentifiers\\{name}"
                    self.add_clsid(CAT_EXPLORER, k, name.strip(), self.reg.value(k), uc, user=user)
                for name, _ in self.reg.values(f"{ex}\\ShellExecuteHooks"):
                    self.add_clsid(CAT_EXPLORER, f"{ex}\\ShellExecuteHooks", name, name, uc, user=user)
                for name in self.reg.subkeys(f"{ex}\\ShellServiceObjects"):
                    self.add_clsid(CAT_EXPLORER, f"{ex}\\ShellServiceObjects", name, name, uc, user=user)
                k = f"{root}\\{base}\\ShellServiceObjectDelayLoad"
                for name, clsid in self.reg.values(k):
                    self.add_clsid(CAT_EXPLORER, k, name, clsid, uc, user=user)
            for t in SHELLEX_TYPES:
                for h in SHELLEX_HANDLERS:
                    k = f"{uc or HKLM_CLASSES}\\{t}\\ShellEx\\{h}"
                    for name in self.reg.subkeys(k):
                        clsid = name if GUID.fullmatch(name) else self.reg.value(f"{k}\\{name}")
                        self.add_clsid(CAT_EXPLORER, f"{k}\\{name}", name, clsid, uc, user=user)

    def com_hijack(self):
        """Перехват COM в профиле пользователя"""
        for sid, user, prof in self.users:
            uc = f"HKU\\{sid}_Classes\\CLSID"
            for clsid in self.reg.subkeys(uc):
                for kind in ("InprocServer32", "LocalServer32"):
                    mine = self.reg.value(f"{uc}\\{clsid}\\{kind}")
                    system = self.reg.value(f"{HKLM_CLASSES}\\CLSID\\{clsid}\\{kind}")
                    if not (isinstance(mine, str) and mine.strip() and isinstance(system, str) and system.strip()) \
                            or _norm(mine) == _norm(system):
                        continue   # нет системной регистрации — обычная установка программы для одного пользователя
                    extra = [(40, tr(f"регистрация COM-объекта в профиле пользователя подменяет системную ({system}): "
                                     "этот код загрузится в любую программу, которая использует объект, — перехват COM",
                                     f"a COM object registration in the user profile overrides the system one "
                                     f"({system}): this code loads into any program that uses the object (COM "
                                     "hijacking)"))]
                    k = f"{uc}\\{clsid}\\{kind}"
                    if kind == "InprocServer32":
                        self.add_file(CAT_COM, k, clsid, mine, profile=prof, user=user, extra=extra)
                    else:
                        self.add(CAT_COM, k, clsid, mine, profile=prof, user=user, extra=extra)

    def image_hijacks(self):
        """Перехват запуска .exe/.bat/.cmd"""
        for root, user, prof in self.roots():
            classes = HKLM_CLASSES if root == "HKLM" else f"{root}_Classes"
            for cls in EXE_CLASSES:
                k = f"{classes}\\{cls}\\shell\\open\\command"
                v = self.reg.value(k)
                if isinstance(v, str) and v.replace(" ", "") != '"%1"%*':
                    self.add(CAT_HIJACK, k, cls, v, user=user, profile=prof, forced=[(
                        70, tr(f"изменена команда запуска файлов {cls}: вместо самого файла («\"%1\" %*») Windows "
                               "при каждом запуске такого файла выполняет эту команду",
                               f"the launch command for {cls} files has been changed: instead of the file itself "
                               '("%1" %*), Windows runs this command every time such a file starts'))])
            assoc = self.reg.value(f"{classes}\\.exe")
            if isinstance(assoc, str) and assoc.strip() and assoc.strip().lower() != "exefile":
                k = f"{classes}\\{assoc.strip()}\\shell\\open\\command"
                cmd = self.reg.value(k) or self.reg.value(f"{HKLM_CLASSES}\\{assoc.strip()}\\shell\\open\\command")
                e = self.add(CAT_HIJACK, f"{classes}\\.exe", ".exe", cmd or assoc, user=user, profile=prof)
                if e:
                    e.forced.append((70, tr(f"файлы .exe связаны с классом «{assoc}» вместо exefile — каждый запуск "
                                            "программы проходит через чужую команду",
                                            f'.exe files are associated with the "{assoc}" class instead of exefile: '
                                            "every program launch goes through someone else's command")))

    def bits(self):
        """Задания BITS"""
        if not self.admin:
            self.skipped.append(Skipped(tr("Задания BITS", "BITS jobs"),
                                        tr("нужны права администратора (bitsadmin /allusers)",
                                           "administrator rights required (bitsadmin /allusers)")))
            return
        # Сломанная служба BITS не отвечает, и bitsadmin ждёт до таймаута — проверяем её заранее
        key = f"{CCS}\\Services\\BITS"
        if self.reg.value(key, "Start") == 4:
            self.skipped.append(Skipped(tr("Задания BITS", "BITS jobs"),
                                        tr("служба BITS отключена — её задания не выполняются",
                                           "the BITS service is disabled, its jobs do not run")))
            return
        if not self.reg.value(f"{key}\\Parameters", "ServiceDll"):
            self.skipped.append(Skipped(tr("Задания BITS", "BITS jobs"), tr(
                "служба BITS повреждена: нет параметра ServiceDll "
                f"({key}\\Parameters) — служба не запускается, задания не выполняются",
                f"the BITS service is damaged: no ServiceDll value ({key}\\Parameters), so the service does not start "
                "and jobs do not run")))
            return
        try:
            p = subprocess.run([winapi.system_exe("bitsadmin.exe"), "/list", "/allusers", "/verbose"],
                               capture_output=True, timeout=20, creationflags=subprocess.CREATE_NO_WINDOW)
        except (OSError, subprocess.TimeoutExpired) as e:
            self.skipped.append(Skipped(tr("Задания BITS", "BITS jobs"), tr(f"bitsadmin не выполнен: {e}",
                                                                            f"bitsadmin did not run: {e}")))
            return
        text = p.stdout.decode("oem", "replace")
        if p.returncode:
            last = next((s.strip() for s in reversed(text.splitlines()) if s.strip()), "")
            self.skipped.append(Skipped(tr("Задания BITS", "BITS jobs"),
                                        tr(f"bitsadmin: код 0x{p.returncode & 0xFFFFFFFF:08X} {last}",
                                           f"bitsadmin: code 0x{p.returncode & 0xFFFFFFFF:08X} {last}")))
            return
        self.entries += bits_entries(text)

    def ps_profiles(self):
        """Профили PowerShell"""
        names = ("profile.ps1", "Microsoft.PowerShell_profile.ps1")
        dirs = [(os.path.join(cmdline.SYSTEM32, r"WindowsPowerShell\v1.0"), ""),
                (cmdline.expand(r"%ProgramFiles%\PowerShell\7"), "")]
        for sid, user, prof in self.users:
            docs = self.reg.value(f"HKU\\{sid}\\{CV}\\Explorer\\User Shell Folders", "Personal") or r"%USERPROFILE%\Documents"
            docs = cmdline.expand(docs, prof)
            dirs += [(os.path.join(docs, "WindowsPowerShell"), user), (os.path.join(docs, "PowerShell"), user)]
        for d, user in dirs:
            for n in names:
                path = os.path.join(d, n)
                if os.path.isfile(path):
                    self.entries.append(Entry(CAT_PS, path, n, path, path, user,
                                              note=tr("выполняется при каждом запуске PowerShell",
                                                      "runs every time PowerShell starts")))

    def gpo_scripts(self):
        """Сценарии групповой политики"""
        for root, user, prof in self.roots():
            base = f"{root}\\{CV}\\Group Policy\\Scripts"
            for kind in self.reg.subkeys(base):
                for gpo in self.reg.subkeys(f"{base}\\{kind}"):
                    fsp = str(self.reg.value(f"{base}\\{kind}\\{gpo}", "FileSysPath") or "")
                    for idx in self.reg.subkeys(f"{base}\\{kind}\\{gpo}"):
                        k = f"{base}\\{kind}\\{gpo}\\{idx}"
                        script = str(self.reg.value(k, "Script") or "")
                        if script and not os.path.isabs(script) and fsp:
                            script = os.path.join(fsp, "Scripts", kind, script)
                        if script:
                            self.add(CAT_GPO, k, kind, f'"{script}" {self.reg.value(k, "Parameters") or ""}'.strip(),
                                     user=user, profile=prof)

    def run(self):
        for fn in (self.run_keys, self.logon, self.startup, self.services, self.tasks, self.wmi, self.ifeo,
                   self.accessibility, self.injection, self.providers, self.explorer, self.com_hijack,
                   self.image_hijacks, self.bits, self.ps_profiles, self.gpo_scripts):
            try:
                fn()
            except Exception as e:  # одно место не должно ронять весь сбор
                log.exception("Сбор автозапуска: %s", fn.__doc__)
                self.skipped.append(Skipped(tr(f"Автозапуск: {fn.__doc__}", f"Autorun: {fn.__name__}"),
                                            tr(f"внутренняя ошибка: {e!r}", f"internal error: {e!r}")))
        why = tr("нет доступа к ключу реестра", "no access to the registry key") + (
            "" if self.admin else tr(" (запуск без прав администратора)", " (running without administrator rights)"))
        self.skipped += [Skipped(p, why) for p in dict.fromkeys(self.reg.denied)]


def collect(reg=None, admin: bool | None = None, cls=None) -> tuple[list[Entry], list[Skipped]]:
    """cls — класс сборщика (офлайн-режим подставляет свой: задачи и WMI из файлов, без служб Windows)."""
    c = (cls or Collector)(reg or LiveRegistry(), winapi.is_admin() if admin is None else admin)
    c.run()
    return c.entries, c.skipped


OUTCOME_NOTE = Texts({"cloud": ("облачный файл OneDrive — не скачивался", "OneDrive cloud file, not downloaded"),
                      "link": ("псевдоним приложения (App Execution Alias)", "app alias (App Execution Alias)"),
                      "skipped": ("не проверен", "not scanned")})


def evaluate(entries: list[Entry], scanner: files.FileScanner, workers: int):
    """→ (находки, не удалось проверить, инвентарь, записи кэша)."""
    uniq = {}
    for e in entries:
        if e.target and os.path.isabs(e.target):
            uniq.setdefault(os.path.normcase(e.target), e.target)
    with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="autoruns") as pool:
        inspected = dict(zip(uniq, pool.map(lambda p: files.inspect_file(scanner, p), uniq.values())))
    findings, skipped, inventory = [], [], []
    cache = [out.cache for out, _ in inspected.values() if out and out.cache]
    skipped += [out.skipped for out, _ in inspected.values() if out and out.skipped]
    users_prefix = os.path.normcase(cmdline.USERS_DIR + "\\")

    for e in entries:
        out, script_trust = inspected.get(os.path.normcase(e.target), (None, None)) if e.target else (None, None)
        analysis = out.analysis if out else None
        pe = (analysis or {}).get("pe")
        t = (pe or {}).get("trust") or script_trust
        ms = bool(t and t["status"] == "valid" and t.get("ms"))
        extra, forced = list(e.extra), list(e.forced)
        if analysis is not None and not ms:
            if pe and t and t["status"] not in ("valid", "unchecked"):
                extra.append((30, tr("драйвер без действительной подписи: 64-битная Windows такие не загружает — либо "
                                     "включён тестовый режим/обход проверки подписи, либо драйвер не работает",
                                     "a driver without a valid signature: 64-bit Windows does not load such drivers, "
                                     "so either test mode or a signature check bypass is on, or the driver does not "
                                     "work"))
                             if e.category == CAT_DRIVER else (10, tr("исполняемый файл без действительной подписи "
                                                                       "запускается автоматически",
                                                                       "an executable file without a valid signature "
                                                                       "starts automatically")))
            elif not pe and os.path.splitext(e.target)[1].lower() in cmdline.SCRIPT_EXT:
                extra.append((10, tr("скрипт в автозапуске — частый способ закрепления ВПО",
                                     "a script in autorun, a common way for malware to persist")))
            if os.path.normcase(e.target).startswith(users_prefix):
                extra.append((10, tr("файл в папке пользователя — туда может записать любая программа без прав администратора",
                                     "the file is in a user folder, where any program can write without administrator "
                                     "rights")))
            if e.must_be_ms:
                forced.append((60, tr("системный файл должен быть подписан Microsoft, а подписи Microsoft нет — файл подменён",
                                      "a system file must be signed by Microsoft, but it has no Microsoft signature: "
                                      "the file has been replaced")))
        if not ms and cmdline.system_twin(e.target):
            forced.append((35, tr(f"имя системного файла Windows «{os.path.basename(e.target)}» вне папки Windows — "
                                  "маскировка под системный компонент",
                                  f'Windows system file name "{os.path.basename(e.target)}" outside the Windows folder: '
                                  "disguised as a system component")))
        if e.category in (CAT_SERVICE, CAT_DRIVER) and e.target and out is None:
            forced.append((10, tr("файла службы нет — она не запускается (остаток удалённой программы или вычищенного ВПО; "
                                  "если файл появится снова, служба запустится с правами системы)",
                                  "the service file is missing, so it does not start (a leftover of an uninstalled "
                                  "program or cleaned-up malware; if the file comes back, the service will start with "
                                  "system rights)")))
        if not e.enabled:
            extra, forced = [], []

        # карантин — только если опасен сам файл, а не настройка; файла нет — находка по самой настройке
        finding, allowed = files.context_verdict(scanner, e.target or e.location, out, extra, forced)

        exists = out is not None
        status = "" if analysis is not None else OUTCOME_NOTE.get(out.kind, out.kind) if out else \
            (tr("файл не найден", "file not found") if e.target else "")
        if finding:
            finding.module = "autoruns"
            finding.title = tr(f"Автозапуск — {e.category}: {e.name or '(по умолчанию)'}",
                               f"Autorun — {CATEGORY_NAME.get(e.category, e.category)}: {e.name or '(default)'}")
            finding.path = e.target or e.location
            head = [tr(f"Где: {e.location}", f"Where: {e.location}") +
                    (tr(f" (пользователь {e.user})", f" (user {e.user})") if e.user else ""),
                    tr(f"Что запускается: {e.command}", f"What runs: {e.command}")]
            head += [e.note] if e.note else []
            head += [tr(f"Файл не найден: {e.target}", f"File not found: {e.target}")] if e.target and not exists else []
            head += [tr("Запись отключена — сейчас не запускается; находка относится к самому файлу",
                        "The entry is disabled and does not run now; the finding is about the file itself")] \
                if not e.enabled else []
            finding.reasons[:0] = head
            finding.evidence.update(location=e.location, command=e.command, category=e.category, name=e.name)
            findings.append(finding)
        inventory.append({
            "category": CATEGORY_NAME.get(e.category, e.category), "location": e.location, "user": e.user,
            "name": e.name, "command": e.command,
            "target": e.target, "exists": exists, "enabled": e.enabled, "status": status,
            "sha256": out.sha256.hex() if out and out.sha256 else "", "signature": trust.signature_text(t), "ms": ms,
            "verdict": SEVERITY_NAME[finding.severity] if finding else (tr("разрешён", "allowed") if allowed else ""),
            "note": e.note,
        })
    return findings, skipped, inventory, cache


def scan(db, yara_engine, *, max_size: int, workers: int, use_cache: bool = True, locked=None,
         reg=None, cls=None) -> ScanResult:
    """Полная проверка автозапуска (результат можно объединить с результатом сканера файлов)."""
    result = ScanResult(profile="autoruns", started=datetime.now())
    entries, skipped = collect(reg, None if cls is None else True, cls)
    scanner = files.FileScanner(db, yara_engine, quick_filter=False, max_size=max_size, use_cache=use_cache,
                                locked=locked, dedup_links=False)
    result.findings, more, inventory, cache = evaluate(entries, scanner, workers)
    db.cache_put_many(cache)
    result.skipped = skipped + more
    result.inventory["autoruns"] = inventory
    result.finished = datetime.now()
    result.stats = {"autoruns": len(entries), "autoruns_files": len({i["target"].lower() for i in inventory if i["exists"]}),
                    "findings": len(result.findings), "skipped": len(result.skipped)}
    return result
