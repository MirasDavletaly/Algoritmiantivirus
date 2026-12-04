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
import msvcrt
import os
import re
import stat
import subprocess
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime

from . import cmdline, files, trust, winapi
from .models import SEVERITY_RU, ScanResult, Severity, Skipped
from .registry import LiveRegistry
from .verdict import file_verdict

log = logging.getLogger(__name__)

WINDIR, SYS32 = cmdline.WINDIR, cmdline.SYSTEM32
USERS_DIR = os.path.dirname(os.environ.get("PUBLIC", r"C:\Users\Public"))
CV = r"SOFTWARE\Microsoft\Windows\CurrentVersion"
CV32 = r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion"
NT = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion"
NT32 = r"SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion"
CCS = r"HKLM\SYSTEM\CurrentControlSet"
HKLM_CLASSES = r"HKLM\SOFTWARE\Classes"
TASK_NS = {"t": "http://schemas.microsoft.com/windows/2004/02/mit/task"}
GUID = re.compile(r"\{[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}\}", re.I)

ACCESSIBILITY = ("sethc.exe", "utilman.exe", "osk.exe", "magnify.exe", "narrator.exe", "displayswitch.exe", "atbroker.exe")
SHELL_LIKE = (rf"{SYS32}\cmd.exe", rf"{SYS32}\WindowsPowerShell\v1.0\powershell.exe", rf"{WINDIR}\explorer.exe",
              rf"{SYS32}\taskmgr.exe")
EXE_CLASSES = ("exefile", "comfile", "batfile", "cmdfile", "piffile")
SHELLEX_TYPES = ("*", "Directory", r"Directory\Background", "Folder", "Drive", "AllFilesystemObjects")
SHELLEX_HANDLERS = ("ContextMenuHandlers", "CopyHookHandlers", "DragDropHandlers", "PropertySheetHandlers")
RUN_KEYS = ("Run", "RunOnce", "RunServices", "RunServicesOnce", r"Policies\Explorer\Run")

CAT_RUN, CAT_LOGON, CAT_STARTUP = "Run/RunOnce", "Вход в систему", "Папка автозагрузки"
CAT_SERVICE, CAT_DRIVER, CAT_TASK = "Службы", "Драйверы", "Планировщик заданий"
CAT_WMI, CAT_BITS, CAT_IFEO = "WMI-подписки", "Задания BITS", "IFEO (подмена запуска программ)"
CAT_ACCESS, CAT_INJECT, CAT_LSA = "Экран входа: специальные возможности", "Внедрение DLL в процессы", "LSA (пароли и вход)"
CAT_PROVIDERS, CAT_EXPLORER, CAT_COM = "Системные провайдеры", "Расширения Проводника", "Перехват COM"
CAT_HIJACK, CAT_PS, CAT_GPO = "Перехват запуска файлов", "Профили PowerShell", "Сценарии групповой политики"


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
        note = (note + "; " if note else "") + f"раскодированная команда PowerShell: {p.decoded[:300]}"
    return Entry(category, location, name, command, p.target, user, enabled, list(extra), list(forced) + p.rules,
                 note=note)


def _norm(path: str) -> str:
    return os.path.normcase(cmdline.expand(str(path).strip().strip('"')))


def task_entries(path: str, xml: str, enabled: bool, clsid_server=lambda clsid: ("", "")) -> list[Entry]:
    """Записи из XML задачи планировщика: действия Exec (команда) и ComHandler (COM-объект)."""
    # XML отдаёт служба планировщика (она пересобирает документ, DTD не сохраняются); expat в Python 3.12
    # не загружает внешние сущности и ограничивает «billion laughs» — defusedxml не нужен.
    root = ET.fromstring(re.sub(r"^\s*<\?xml[^>]*\?>", "", xml))   # строка с encoding="UTF-16" не парсится как есть
    hidden = root.findtext("t:Settings/t:Hidden", "", TASK_NS).strip().lower() == "true"
    user = root.findtext("t:Principals/t:Principal/t:UserId", "", TASK_NS).strip()
    extra = [(10, "задача скрыта (Hidden): не видна в Планировщике заданий без особой настройки")] if hidden else []
    note = (f"от имени {user}" if user else "") + ("; скрытая" if hidden else "")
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
        out.append(Entry(CAT_TASK, path, os.path.basename(path), f"COM {clsid}: {server or 'путь не найден в реестре'}",
                         target, enabled=enabled, extra=list(extra), note=note))
    return out


def wmi_entry(ns: str, cls: str, props: dict, filters: list | None) -> Entry:
    """Потребитель WMI-событий. filters — запросы привязанных фильтров (None — не привязан, не срабатывает)."""
    name = str(props.get("Name") or "?")
    location = f'WMI {ns}: {cls}.Name="{name}"'
    enabled = filters is not None
    note = ("фильтр: " + "; ".join(filters)) if filters else "не привязан к фильтру — не срабатывает"
    if cls == "CommandLineEventConsumer":
        cmd = str(props.get("CommandLineTemplate") or props.get("ExecutablePath") or "")
        return from_command(CAT_WMI, location, name, cmd, enabled=enabled, note=note, forced=[(
            60, "WMI-подписка запускает команду по системному событию — бесфайловый способ закрепления, "
                "в обычных программах почти не встречается")])
    if cls == "ActiveScriptEventConsumer":
        script, text = str(props.get("ScriptFileName") or ""), str(props.get("ScriptText") or "")
        forced = [(70, "WMI-подписка выполняет скрипт (ActiveScriptEventConsumer) — приём бесфайловых бэкдоров")]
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
                50, "задание BITS запускает команду после загрузки файла — закрепление, которое переживает перезагрузку")]))
    return out


def read_lnk(path: str) -> tuple[str, str]:
    """(путь цели как записан, аргументы) ярлыка .lnk; у «объявленных» ярлыков MSI путь пустой."""
    import pythoncom
    from win32com.shell import shell
    pythoncom.CoInitialize()     # COM в этом потоке мог быть не инициализирован (pythoncom импортирован в другом)
    link = pythoncom.CoCreateInstance(shell.CLSID_ShellLink, None, pythoncom.CLSCTX_INPROC_SERVER, shell.IID_IShellLink)
    link.QueryInterface(pythoncom.IID_IPersistFile).Load(path, 0)
    return link.GetPath(shell.SLGP_RAWPATH)[0], link.GetArguments()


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
                                      note="путь к COM-объекту в реестре не найден: остаток удалённой программы "
                                           "или COM-объект приложения из Microsoft Store", **kw))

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
        for value, default in (("Shell", rf"{WINDIR}\explorer.exe"), ("Userinit", rf"{SYS32}\userinit.exe")):
            for part in str(self.reg.value(wl, value) or "").split(","):
                e = self.add(CAT_LOGON, wl, value, part)
                if e and os.path.normcase(e.target) != os.path.normcase(default):
                    e.forced.append((60, f"в Winlogon\\{value} программа помимо стандартной {os.path.basename(default)} "
                                         "— запускается при каждом входе любого пользователя"))
        self.add(CAT_LOGON, wl, "Taskman", self.reg.value(wl, "Taskman"),
                 forced=[(30, "Winlogon\\Taskman: программа запускается вместо Диспетчера задач")])
        sm = f"{CCS}\\Control\\Session Manager"
        for item in self.reg.value(sm, "BootExecute") or []:
            words = item.split()
            if not words:
                continue
            prog = words[1] if words[0].lower() == "autocheck" and len(words) > 1 else words[0]
            extra = [] if prog.lower() == "autochk" else [(30, "программа запускается при загрузке до входа в систему "
                                                               "(BootExecute) — так работают chkdsk, но и буткиты")]
            self.entries.append(Entry(CAT_LOGON, sm, "BootExecute", item,
                                      cmdline.find_file(os.path.join(SYS32, prog)), extra=extra))
        self.add(CAT_LOGON, r"HKLM\SYSTEM\Setup", "CmdLine", self.reg.value(r"HKLM\SYSTEM\Setup", "CmdLine"),
                 extra=[(40, "команда запуска программы установки Windows (Setup\\CmdLine) — вне установки должна быть пустой")])
        for root, user, prof in self.roots():
            kw = {"user": user, "profile": prof}
            k = f"{root}\\SOFTWARE\\Microsoft\\Command Processor"
            self.add(CAT_LOGON, k, "AutoRun", self.reg.value(k, "AutoRun"), **kw,
                     extra=[(20, "команда выполняется при каждом запуске cmd.exe (Command Processor\\AutoRun)")])
            for base in ("Software\\Microsoft\\Office test\\Special\\Perf",):
                k = f"{root}\\{base}"
                self.add_file(CAT_INJECT, k, "(по умолчанию)", self.reg.value(k), **kw, forced=[(
                    70, "ключ «Office test»: DLL загружается в каждое приложение Office — известный приём APT, "
                        "легитимно не используется")])
            if root == "HKLM":
                continue
            self.add(CAT_LOGON, f"{root}\\Environment", "UserInitMprLogonScript",
                     self.reg.value(f"{root}\\Environment", "UserInitMprLogonScript"), **kw,
                     extra=[(30, "сценарий входа UserInitMprLogonScript — вне домена почти не используется")])
            k = f"{root}\\{NT}\\Winlogon"
            self.add(CAT_LOGON, k, "Shell", self.reg.value(k, "Shell"), **kw,
                     forced=[(60, "у пользователя своя оболочка (Winlogon\\Shell) — запускается вместо Проводника")])
            k = f"{root}\\{NT}\\Windows"
            for value in ("Load", "Run"):
                self.add(CAT_LOGON, k, value, self.reg.value(k, value), **kw,
                         extra=[(20, f"устаревший автозапуск Windows\\{value} — современные программы его не используют")])
            k = f"{root}\\Control Panel\\Desktop"
            self.add(CAT_LOGON, k, "SCRNSAVE.EXE", self.reg.value(k, "SCRNSAVE.EXE"), **kw)
        for base in ("SOFTWARE\\Microsoft", "SOFTWARE\\WOW6432Node\\Microsoft"):
            setup = f"HKLM\\{base}\\Active Setup\\Installed Components"
            for comp in self.reg.subkeys(setup):
                k = f"{setup}\\{comp}"
                self.add(CAT_LOGON, k, str(self.reg.value(k) or comp), self.reg.value(k, "StubPath"),
                         enabled=self.reg.value(k, "IsInstalled") != 0, note="Active Setup: при первом входе пользователя")

    def startup(self):
        """Папки автозагрузки"""
        common = os.path.join(os.environ.get("ProgramData", r"C:\ProgramData"),
                              r"Microsoft\Windows\Start Menu\Programs\StartUp")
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
                    50, f"папка автозагрузки перенаправлена в «{folder}» — всё, что там лежит, запускается при входе")]))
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
                except Exception as e:   # pywintypes.com_error: битый ярлык
                    self.skipped.append(Skipped(path, f"ярлык не прочитан: {e}"))
                    continue
                if target:
                    self.add(CAT_STARTUP, path, n, f'"{target}" {args}'.strip(), user=user, enabled=enabled)
                else:
                    self.entries.append(Entry(CAT_STARTUP, path, n, args, "", user, enabled,
                                              note="ярлык без пути к файлу (объект оболочки или ярлык установщика MSI)"))
            else:
                self.entries.append(Entry(CAT_STARTUP, path, n, path, path, user, enabled))

    def services(self):
        """Службы и драйверы"""
        base = f"{CCS}\\Services"
        how = {0: "при загрузке ядра (boot)", 1: "при инициализации системы (system)", 2: "автоматически",
               3: "по событию (триггер)"}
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
            note = "запуск: " + ("автоматически, отложенный" if start == 2 and v.get("delayedautostart") == 1 else how[start])
            if v.get("displayname") and v["displayname"] != svc:
                note += f"; отображаемое имя: {v['displayname']}"
            if driver:
                path = cmdline.normalize(cmdline.expand(image))
                extra = [] if _norm(path).startswith(os.path.normcase(WINDIR + "\\")) else \
                    [(25, "драйвер загружается не из папки Windows")]
                e = Entry(CAT_DRIVER, key, svc, image, cmdline.find_file(path), extra=extra, note=note)
            else:
                e = from_command(CAT_SERVICE, key, svc, image, note=note)
                dll = self.reg.value(f"{key}\\Parameters", "ServiceDll") or v.get("servicedll")
                if isinstance(dll, str) and dll.strip():
                    e.target = cmdline.find_file(cmdline.expand(dll.strip()))
                    e.note += f"; ServiceDll: {dll}"
                elif (m := re.search(r"(?:^|\s)-k\s+(\S+)", cmdline.split(cmdline.expand(image))[1])) and \
                        m[1].lower() in groups and os.path.basename(e.target).lower() != "svchost.exe":
                    e.forced.append((30, "аргументы svchost.exe («-k группа») у программы, которая не svchost.exe, — "
                                         "маскировка под системную службу"))
            if _norm(e.target).startswith(os.path.normcase(USERS_DIR + "\\")):
                e.forced.append((40, "служба/драйвер запускается из папки пользователя: работает с правами системы, "
                                     "а файл может подменить любая программа без прав администратора"))
            self.entries.append(e)
            fa = v.get("failureactions")   # SERVICE_FAILURE_ACTIONS: 20 байт заголовка, затем пары (тип, задержка)
            if isinstance(fa, bytes) and len(fa) >= 20 and any(
                    int.from_bytes(fa[i:i + 4], "little") == 3      # SC_ACTION_RUN_COMMAND
                    for i in range(20, min(len(fa), 20 + 8 * int.from_bytes(fa[12:16], "little")), 8)):
                self.add(CAT_SERVICE, key, f"{svc} (FailureCommand)", v.get("failurecommand"), forced=[(
                    10, "команда запускается при сбое службы (FailureCommand)")])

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
                self.skipped.append(Skipped(f"Планировщик: {folder.Path}", f"папка задач не прочитана: {e.strerror}"))
                continue
            for t in tasks:
                try:
                    self.entries += task_entries(t.Path, t.Xml, bool(t.Enabled), self.clsid_server)
                except (pywintypes.com_error, ET.ParseError) as e:
                    self.skipped.append(Skipped(f"Планировщик: {t.Path}", f"задача не прочитана: {e}"))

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
                self.skipped.append(Skipped(f"WMI {ns}", f"подписки не прочитаны: {e.strerror}"))

    def ifeo(self):
        """Image File Execution Options и SilentProcessExit"""
        for base in (NT, NT32):
            ifeo = f"HKLM\\{base}\\Image File Execution Options"
            for exe in self.reg.subkeys(ifeo):
                key = f"{ifeo}\\{exe}"
                acc = exe.lower() in ACCESSIBILITY
                self.add(CAT_IFEO, key, f"{exe} → Debugger", self.reg.value(key, "Debugger"), forced=[(
                    80 if acc else 50,
                    f"Debugger: при каждом запуске {exe} Windows запускает вместо него эту команду"
                    + (" — бэкдор «залипания клавиш»: доступен на экране входа без пароля, с правами SYSTEM" if acc else
                       " (так работает замена Диспетчера задач в Process Explorer, но так же ВПО блокирует антивирусы)"))])
                for dll in str(self.reg.value(key, "VerifierDlls") or "").split():
                    self.add_file(CAT_IFEO, key, f"{exe} → VerifierDlls", dll, forced=[(
                        50, f"VerifierDlls: DLL загружается в {exe} при каждом запуске (механизм Application Verifier)")])
                flag = self.reg.value(key, "GlobalFlag")
                try:
                    flag = int(flag, 0) if isinstance(flag, str) else int(flag or 0)
                except ValueError:
                    flag = 0
                if flag & 0x200:     # FLG_MONITOR_SILENT_PROCESS_EXIT
                    k = f"HKLM\\{NT}\\SilentProcessExit\\{exe}"
                    self.add(CAT_IFEO, k, f"{exe} → MonitorProcess", self.reg.value(k, "MonitorProcess"), forced=[(
                        50, f"SilentProcessExit: команда запускается при каждом завершении {exe}")])

    def accessibility(self):
        """Специальные возможности на экране входа"""
        shells = {}
        for p in SHELL_LIKE:
            try:
                shells[files.hash_file(p)[0]] = os.path.basename(p)
            except OSError:
                pass
        for exe in ACCESSIBILITY:
            path = os.path.join(SYS32, exe)
            if not os.path.isfile(path):
                continue
            try:
                h = files.hash_file(path)[0]
            except OSError as e:
                self.skipped.append(Skipped(path, files.skip_reason(e)))
                continue
            forced = [(90, f"{exe} — точная копия {shells[h]}: на экране входа (Win+U, 5×Shift) откроется "
                           f"{shells[h]} с правами SYSTEM без пароля")] if h in shells else []
            self.entries.append(Entry(CAT_ACCESS, path, exe, path, path, forced=forced, must_be_ms=True,
                                      note="запускается с экрана входа, до ввода пароля"))

    def injection(self):
        """AppInit_DLLs и AppCertDlls"""
        for base in (NT, NT32):
            k = f"HKLM\\{base}\\Windows"
            on = bool(self.reg.value(k, "LoadAppInit_DLLs"))
            for dll in re.split(r"[,\s]+", str(self.reg.value(k, "AppInit_DLLs") or "")):
                self.add_file(CAT_INJECT, k, "AppInit_DLLs", dll, enabled=on, forced=[(
                    40, "AppInit_DLLs: DLL загружается в каждый процесс с графическим интерфейсом")],
                    note="" if on else "LoadAppInit_DLLs = 0 — механизм выключен")
        k = f"{CCS}\\Control\\Session Manager\\AppCertDlls"
        for name, dll in self.reg.values(k):
            self.add_file(CAT_INJECT, k, name, dll, forced=[(
                50, "AppCertDlls: DLL загружается в каждый процесс, который запускает программы (CreateProcess)")])

    def providers(self):
        """LSA, мониторы печати, сетевые провайдеры, netsh, службы времени, провайдеры входа"""
        lsa = f"{CCS}\\Control\\Lsa"
        lsa_extra = [(60, "DLL загружается в процесс LSA (lsass.exe) — видит пароли при входе; "
                          "сторонние пакеты LSA встречаются редко")]
        for k, value in ((lsa, "Authentication Packages"), (lsa, "Notification Packages"),
                         (lsa, "Security Packages"), (f"{lsa}\\OSConfig", "Security Packages")):
            for name in self.reg.value(k, value) or []:
                self.add_file(CAT_LSA, k, value, name, extra=lsa_extra)
        k = f"{CCS}\\Control\\SecurityProviders"
        for name in str(self.reg.value(k, "SecurityProviders") or "").split(","):
            self.add_file(CAT_LSA, k, "SecurityProviders", name.strip(), extra=lsa_extra)

        extra20 = lambda what: [(20, f"{what} — DLL загружается в системную службу; сторонние встречаются редко")]
        mon = f"{CCS}\\Control\\Print\\Monitors"
        for name in self.reg.subkeys(mon):
            self.add_file(CAT_PROVIDERS, f"{mon}\\{name}", name, self.reg.value(f"{mon}\\{name}", "Driver"),
                          extra=extra20("монитор печати (spoolsv.exe)"))
        pp = f"{CCS}\\Control\\Print\\Environments\\Windows x64\\Print Processors"
        for name in self.reg.subkeys(pp):
            self.add_file(CAT_PROVIDERS, f"{pp}\\{name}", name, self.reg.value(f"{pp}\\{name}", "Driver"),
                          dirs=(os.path.join(SYS32, r"spool\prtprocs\x64"),), extra=extra20("обработчик печати"))
        order = str(self.reg.value(f"{CCS}\\Control\\NetworkProvider\\Order", "ProviderOrder") or "")
        for name in filter(None, (s.strip() for s in order.split(","))):
            k = f"{CCS}\\Services\\{name}\\NetworkProvider"
            self.add_file(CAT_PROVIDERS, k, name, self.reg.value(k, "ProviderPath"), extra=[(
                30, "сетевой провайдер получает пароль пользователя открытым текстом при входе (так работает NPPSpy)")])
        for name, dll in self.reg.values(r"HKLM\SOFTWARE\Microsoft\NetSh"):
            self.add_file(CAT_PROVIDERS, r"HKLM\SOFTWARE\Microsoft\NetSh", name, dll, extra=extra20("помощник netsh"))
        tp = f"{CCS}\\Services\\W32Time\\TimeProviders"
        for name in self.reg.subkeys(tp):
            self.add_file(CAT_PROVIDERS, f"{tp}\\{name}", name, self.reg.value(f"{tp}\\{name}", "DllName"),
                          extra=extra20("провайдер времени (svchost)"))
        for sub in ("Credential Providers", "Credential Provider Filters"):
            k = f"HKLM\\{CV}\\Authentication\\{sub}"
            for clsid in self.reg.subkeys(k):
                self.add_clsid(CAT_LSA, f"{k}\\{clsid}", str(self.reg.value(f"{k}\\{clsid}") or clsid), clsid,
                               extra=[(20, "провайдер входа: DLL загружается в LogonUI и видит вводимый пароль")])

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
                    extra = [(40, f"регистрация COM-объекта в профиле пользователя подменяет системную ({system}): "
                                  "этот код загрузится в любую программу, которая использует объект, — перехват COM")]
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
                        70, f"изменена команда запуска файлов {cls}: вместо самого файла («\"%1\" %*») Windows "
                            "при каждом запуске такого файла выполняет эту команду")])
            assoc = self.reg.value(f"{classes}\\.exe")
            if isinstance(assoc, str) and assoc.strip() and assoc.strip().lower() != "exefile":
                k = f"{classes}\\{assoc.strip()}\\shell\\open\\command"
                cmd = self.reg.value(k) or self.reg.value(f"{HKLM_CLASSES}\\{assoc.strip()}\\shell\\open\\command")
                e = self.add(CAT_HIJACK, f"{classes}\\.exe", ".exe", cmd or assoc, user=user, profile=prof)
                if e:
                    e.forced.append((70, f"файлы .exe связаны с классом «{assoc}» вместо exefile — каждый запуск "
                                         "программы проходит через чужую команду"))

    def bits(self):
        """Задания BITS"""
        if not self.admin:
            self.skipped.append(Skipped("Задания BITS", "нужны права администратора (bitsadmin /allusers)"))
            return
        # Сломанная служба BITS не отвечает, и bitsadmin ждёт до таймаута — проверяем её заранее
        key = f"{CCS}\\Services\\BITS"
        if self.reg.value(key, "Start") == 4:
            self.skipped.append(Skipped("Задания BITS", "служба BITS отключена — её задания не выполняются"))
            return
        if not self.reg.value(f"{key}\\Parameters", "ServiceDll"):
            self.skipped.append(Skipped("Задания BITS", "служба BITS повреждена: нет параметра ServiceDll "
                                                        f"({key}\\Parameters) — служба не запускается, задания не выполняются"))
            return
        try:
            p = subprocess.run(["bitsadmin", "/list", "/allusers", "/verbose"], capture_output=True, timeout=20,
                               creationflags=subprocess.CREATE_NO_WINDOW)
        except (OSError, subprocess.TimeoutExpired) as e:
            self.skipped.append(Skipped("Задания BITS", f"bitsadmin не выполнен: {e}"))
            return
        text = p.stdout.decode("oem", "replace")
        if p.returncode:
            last = next((s.strip() for s in reversed(text.splitlines()) if s.strip()), "")
            self.skipped.append(Skipped("Задания BITS", f"bitsadmin: код 0x{p.returncode & 0xFFFFFFFF:08X} {last}"))
            return
        self.entries += bits_entries(text)

    def ps_profiles(self):
        """Профили PowerShell"""
        names = ("profile.ps1", "Microsoft.PowerShell_profile.ps1")
        dirs = [(os.path.join(SYS32, r"WindowsPowerShell\v1.0"), ""),
                (os.path.join(os.environ.get("ProgramFiles", r"C:\Program Files"), r"PowerShell\7"), "")]
        for sid, user, prof in self.users:
            docs = self.reg.value(f"HKU\\{sid}\\{CV}\\Explorer\\User Shell Folders", "Personal") or r"%USERPROFILE%\Documents"
            docs = cmdline.expand(docs, prof)
            dirs += [(os.path.join(docs, "WindowsPowerShell"), user), (os.path.join(docs, "PowerShell"), user)]
        for d, user in dirs:
            for n in names:
                path = os.path.join(d, n)
                if os.path.isfile(path):
                    self.entries.append(Entry(CAT_PS, path, n, path, path, user,
                                              note="выполняется при каждом запуске PowerShell"))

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
                self.skipped.append(Skipped(f"Автозапуск: {fn.__doc__}", f"внутренняя ошибка: {e!r}"))
        why = "нет доступа к ключу реестра" + ("" if self.admin else " (запуск без прав администратора)")
        self.skipped += [Skipped(p, why) for p in dict.fromkeys(self.reg.denied)]


def collect(reg=None, admin: bool | None = None) -> tuple[list[Entry], list[Skipped]]:
    c = Collector(reg or LiveRegistry(), winapi.is_admin() if admin is None else admin)
    c.run()
    return c.entries, c.skipped


def _inspect(scanner: files.FileScanner, path: str):
    """(Outcome, подпись скрипта | None) или (None, None), если файла нет."""
    long = files.to_long(path)
    try:
        st = os.lstat(long)
    except FileNotFoundError:
        return None, None
    except OSError as e:
        return files.Outcome("skipped", skipped=Skipped(path, files.skip_reason(e))), None
    if stat.S_ISDIR(st.st_mode):
        return None, None
    out = scanner(long, st)[0]          # потоки ADS здесь не нужны — их проверяет сканер файлов
    script_trust = None
    if out.analysis is not None and not out.analysis.get("pe") and \
            os.path.splitext(path)[1].lower() in cmdline.SCRIPT_EXT:
        try:   # скрипты тоже подписывают (и Microsoft — каталогами): нужно, чтобы не помечать системные
            with winapi.open_shared(long) as f:
                script_trust = trust.verify(long, msvcrt.get_osfhandle(f.fileno()))
        except OSError:
            pass
    return out, script_trust


def signature_text(t: dict | None) -> str:
    if not t:
        return ""
    if t["status"] == "valid":
        return (t.get("signer") or "?") + (" (каталог)" if t.get("catalog") else "")
    return {"unsigned": "нет подписи", "unchecked": "не проверена (MFT)", "unsupported": "—"}.get(t["status"],
                                                                                              "недействительна: " + t["status"])


OUTCOME_NOTE = {"cloud": "облачный файл OneDrive — не скачивался", "link": "псевдоним приложения (App Execution Alias)",
                "skipped": "не проверен"}


def evaluate(entries: list[Entry], scanner: files.FileScanner, workers: int):
    """→ (находки, не удалось проверить, инвентарь, записи кэша)."""
    uniq = {}
    for e in entries:
        if e.target and os.path.isabs(e.target):
            uniq.setdefault(os.path.normcase(e.target), e.target)
    with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="autoruns") as pool:
        inspected = dict(zip(uniq, pool.map(lambda p: _inspect(scanner, p), uniq.values())))
    findings, skipped, inventory = [], [], []
    cache = [out.cache for out, _ in inspected.values() if out and out.cache]
    skipped += [out.skipped for out, _ in inspected.values() if out and out.skipped]
    users_prefix = os.path.normcase(USERS_DIR + "\\")
    windir_prefix = os.path.normcase(WINDIR + "\\")

    for e in entries:
        out, script_trust = inspected.get(os.path.normcase(e.target), (None, None)) if e.target else (None, None)
        analysis = out.analysis if out else None
        pe = (analysis or {}).get("pe")
        t = (pe or {}).get("trust") or script_trust
        ms = bool(t and t["status"] == "valid" and t.get("ms"))
        extra, forced = list(e.extra), list(e.forced)
        if analysis is not None and not ms:
            if pe and t and t["status"] not in ("valid", "unchecked"):
                extra.append((30, "драйвер без действительной подписи: 64-битная Windows такие не загружает — либо "
                                  "включён тестовый режим/обход проверки подписи, либо драйвер не работает")
                             if e.category == CAT_DRIVER else (10, "исполняемый файл без действительной подписи "
                                                                    "запускается автоматически"))
            elif not pe and os.path.splitext(e.target)[1].lower() in cmdline.SCRIPT_EXT:
                extra.append((10, "скрипт в автозапуске — частый способ закрепления ВПО"))
            if os.path.normcase(e.target).startswith(users_prefix):
                extra.append((10, "файл в папке пользователя — туда может записать любая программа без прав администратора"))
            if e.must_be_ms:
                forced.append((60, "системный файл должен быть подписан Microsoft, а подписи Microsoft нет — файл подменён"))
        base = os.path.basename(e.target)
        if base and os.path.isabs(e.target) and not ms and not os.path.normcase(e.target).startswith(windir_prefix) \
                and any(os.path.isfile(os.path.join(d, base)) for d in (SYS32, os.path.join(WINDIR, "SysWOW64"))):
            forced.append((35, f"имя системного файла Windows «{base}» вне папки Windows — маскировка под системный "
                               "компонент"))
        if e.category in (CAT_SERVICE, CAT_DRIVER) and e.target and out is None:
            forced.append((10, "файла службы нет — она не запускается (остаток удалённой программы или вычищенного ВПО; "
                               "если файл появится снова, служба запустится с правами системы)"))
        if not e.enabled:
            extra, forced = [], []

        finding, allowed = None, False
        if analysis is not None:
            v = scanner.verdict(e.target, out.sha256, out.md5, analysis, extra, forced)
            finding, allowed = v.finding, v.kind == "allowed"
            if finding and finding.action == "quarantine":   # карантин — только если опасен сам файл, а не настройка
                alone = scanner.verdict(e.target, out.sha256, out.md5, analysis).finding
                if not (alone and alone.severity >= Severity.HIGH):
                    finding.action = "review"
        elif forced:     # файла нет или он не прочитан, но сама настройка подозрительна
            finding = file_verdict(e.target or e.location, b"", b"", None, {"yara": [], "pe": None}, forced=forced)
            if finding:
                finding.action = "review"

        exists = out is not None
        status = "" if analysis is not None else OUTCOME_NOTE.get(out.kind, out.kind) if out else \
            ("файл не найден" if e.target else "")
        if finding:
            finding.module = "autoruns"
            finding.title = f"Автозапуск — {e.category}: {e.name or '(по умолчанию)'}"
            finding.path = e.target or e.location
            head = [f"Где: {e.location}" + (f" (пользователь {e.user})" if e.user else ""), f"Что запускается: {e.command}"]
            head += [e.note] if e.note else []
            head += [f"Файл не найден: {e.target}"] if e.target and not exists else []
            head += ["Запись отключена — сейчас не запускается; находка относится к самому файлу"] if not e.enabled else []
            finding.reasons[:0] = head
            finding.evidence.update(location=e.location, command=e.command)
            findings.append(finding)
        inventory.append({
            "category": e.category, "location": e.location, "user": e.user, "name": e.name, "command": e.command,
            "target": e.target, "exists": exists, "enabled": e.enabled, "status": status,
            "sha256": out.sha256.hex() if out and out.sha256 else "", "signature": signature_text(t), "ms": ms,
            "verdict": SEVERITY_RU[finding.severity] if finding else ("разрешён" if allowed else ""), "note": e.note,
        })
    return findings, skipped, inventory, cache


def scan(db, yara_engine, *, max_size: int, workers: int, use_cache: bool = True, locked=None,
         reg=None) -> ScanResult:
    """Полная проверка автозапуска (результат можно объединить с результатом сканера файлов)."""
    result = ScanResult(profile="autoruns", started=datetime.now())
    entries, skipped = collect(reg)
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
