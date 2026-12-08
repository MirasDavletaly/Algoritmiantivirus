"""Офлайн-проверка (этап 9): Windows, которая сейчас НЕ запущена.

Компьютер загружен с флешки WinPE (или диск другого компьютера подключён к этому), проверяемая система
лежит на диске файлами: её руткит не работает и ничего не прячет и не подменяет. Тот же движок, что и у
обычной проверки, но источники данных — файлы целевой системы:
  * пути: всё, что в её реестре записано от её диска C:, переводится в папку, где диск виден здесь
    (cmdline.use_target): «C:\\Windows\\…» → «E:\\Windows\\…»; переменные окружения — её собственные;
  * реестр: файлы кустов SOFTWARE, SYSTEM, NTUSER.DAT и UsrClass.dat всех профилей (с журналами .LOG1/.LOG2);
  * подписи: каталоги её CatRoot (иначе файлы Windows, подписанные каталогами, были бы «без подписи»);
  * задачи: XML-файлы System32\\Tasks и реестр планировщика; WMI-подписки: файлы репозитория WMI;
  * драйверы: все службы-драйверы (не только загружаемые при старте) — файл, подпись, LOLDrivers.
Процессы, память, перехваты и сеть офлайн не проверяются: система не запущена. Модуль только читает.
"""
import contextlib
import ctypes
import logging
import os
import re
import xml.etree.ElementTree as ET
from datetime import datetime

from . import cmdline, crossview, drivers, files, hive, persistence, trust
from .i18n import tr
from .models import ScanResult, Skipped
from .registry import PROFILE_LIST, USER_SID, LiveRegistry

log = logging.getLogger(__name__)

NT = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion"
CV = r"SOFTWARE\Microsoft\Windows\CurrentVersion"
CATROOT = r"System32\CatRoot\{F750E6C3-38EE-11D1-85E5-00C04FC295EE}"
WMI_CONSUMERS = ("CommandLineEventConsumer", "ActiveScriptEventConsumer", "NTEventLogEventConsumer",
                 "LogFileEventConsumer", "SMTPEventConsumer")
FVE_E_LOCKED_VOLUME = 0x80310000
DRIVE_REMOVABLE, DRIVE_FIXED = 2, 3
k32 = ctypes.WinDLL("kernel32", use_last_error=True)
k32.GetDriveTypeW.argtypes = [ctypes.c_wchar_p]


def load_hive(path: str) -> tuple[hive.Hive, int]:
    """Файл куста + его журналы .LOG1/.LOG2 (у выключенной «на ходу» системы свежие изменения — только там)."""
    with open(files.to_long(path), "rb") as f:
        data = f.read()
    logs = []
    for ext in (".LOG1", ".LOG2"):
        try:
            with open(files.to_long(path + ext), "rb") as f:
                logs.append(f.read())
        except OSError:
            pass
    data, applied = hive.replay(data, logs)
    return hive.Hive(data), applied


class OfflineRegistry:
    """Реестр выключенной системы из файлов её кустов; интерфейс как у registry.LiveRegistry.
    HKLM\\SOFTWARE, HKLM\\SYSTEM (CurrentControlSet → ControlSet00N из Select\\Current), HKU\\<SID> и
    HKU\\<SID>_Classes — для всех профилей с NTUSER.DAT, а не только вошедших пользователей."""

    def __init__(self, windir: str):
        self.denied: list[str] = []          # у файлов кустов прав доступа к разделам нет — всегда пусто
        self.problems: list[Skipped] = []    # кусты и разделы, которые не прочитались
        self.applied = 0                     # записей журналов применено
        cfg = os.path.join(windir, "System32", "config")
        self.hives = {name: self._load(os.path.join(cfg, name), required=True) for name in ("SOFTWARE", "SYSTEM")}
        current = dict(self.hives["SYSTEM"].items("Select") or []).get("Current", 1)
        self.ccs = f"ControlSet{current if isinstance(current, int) else 1:03d}"
        self.user_hives: dict[str, hive.Hive] = {}
        self._users = None

    def _load(self, path: str, required: bool = False) -> hive.Hive | None:
        try:
            h, applied = load_hive(path)
        except (OSError, hive.HiveError, ValueError) as e:
            if required:
                raise
            why = getattr(e, 'strerror', None) or e
            self.problems.append(Skipped(path, tr(f"куст реестра не прочитан: {why}", f"registry hive not read: {why}")))
            return None
        self.applied += applied
        return h

    def _resolve(self, path: str) -> tuple[hive.Hive | None, str]:
        root, _, rest = path.partition("\\")
        if root.upper() == "HKLM":
            name, _, sub = rest.partition("\\")
            if name.upper() == "SYSTEM":
                first, _, tail = sub.partition("\\")
                if first.lower() == "currentcontrolset":
                    sub = self.ccs + ("\\" + tail if tail else "")
            return self.hives.get(name.upper()), sub
        if root.upper() == "HKU":
            sid, _, sub = rest.partition("\\")
            self.users()
            return self.user_hives.get(sid.lower()), sub
        return None, ""

    def _read(self, path: str, fn, default):
        h, sub = self._resolve(path)
        if h is None:
            return default
        try:
            got = fn(h, sub)
        except (hive.HiveError, ValueError, IndexError) as e:     # повреждённые ячейки куста
            self.problems.append(Skipped(path, tr(f"раздел куста повреждён: {e}", f"hive key is damaged: {e}")))
            return default
        return default if got is None else got

    def subkeys(self, path: str) -> list[str]:
        return self._read(path, lambda h, s: h.subkeys(s), [])

    def values(self, path: str) -> list[tuple[str, object]]:
        return self._read(path, lambda h, s: h.items(s), [])

    def value(self, path: str, name: str = ""):
        low = name.lower()
        return next((d for n, d in self.values(path) if n.lower() == low), None)

    def exists(self, path: str) -> bool:
        return self._read(path, lambda h, s: h.key(s) is not None, False)

    def profiles(self) -> list[tuple[str, str]]:
        """[(SID, папка профиля на этом компьютере)] — нужен cmdline.use_target (пути от диска цели)."""
        return [(sid, cmdline.host(str(self.value(f"{PROFILE_LIST}\\{sid}", "ProfileImagePath") or "")))
                for sid in self.subkeys(PROFILE_LIST) if USER_SID.fullmatch(sid)]

    def users(self) -> list[tuple[str, str, str]]:
        if self._users is None:
            self._users = []
            for sid, prof in self.profiles():
                if not prof or not os.path.isfile(files.to_long(os.path.join(prof, "NTUSER.DAT"))):
                    continue
                h = self._load(os.path.join(prof, "NTUSER.DAT"))
                if h is None:
                    continue
                self.user_hives[sid.lower()] = h
                classes = os.path.join(prof, r"AppData\Local\Microsoft\Windows\UsrClass.dat")
                if os.path.isfile(files.to_long(classes)) and (uc := self._load(classes)):
                    self.user_hives[sid.lower() + "_classes"] = uc
                self._users.append((sid, os.path.basename(prof.rstrip("\\")) or sid, prof))
        return self._users


def environment(reg: OfflineRegistry) -> tuple[str, dict[str, str]]:
    """→ (системный диск цели «C:», её переменные окружения — пути от её дисков, как в её реестре)."""
    sysroot = str(reg.value(f"HKLM\\{NT}", "SystemRoot") or r"C:\Windows")
    drive = sysroot[:2].upper()
    env = {"SYSTEMDRIVE": drive, "SYSTEMROOT": sysroot, "WINDIR": sysroot,
           "PROGRAMFILES": drive + r"\Program Files", "PROGRAMFILES(X86)": drive + r"\Program Files (x86)",
           "PROGRAMDATA": drive + r"\ProgramData", "PROFILESDIRECTORY": drive + r"\Users",
           "PUBLIC": drive + r"\Users\Public"}
    for key, pairs in ((f"HKLM\\{CV}", (("ProgramFilesDir", "PROGRAMFILES"), ("ProgramFilesDir (x86)", "PROGRAMFILES(X86)"),
                                        ("CommonFilesDir", "COMMONPROGRAMFILES"),
                                        ("CommonFilesDir (x86)", "COMMONPROGRAMFILES(X86)"),
                                        ("ProgramW6432Dir", "PROGRAMW6432"))),
                       (PROFILE_LIST, (("ProgramData", "PROGRAMDATA"), ("ProfilesDirectory", "PROFILESDIRECTORY"),
                                       ("Public", "PUBLIC")))):
        for name, var in pairs:
            v = reg.value(key, name)
            if isinstance(v, str) and v.strip():
                env[var] = v.strip()
    env["ALLUSERSPROFILE"] = env["PROGRAMDATA"]
    for name, v in reg.values(r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment"):
        if isinstance(v, str):
            env.setdefault(name.upper(), v)
    for _ in range(3):        # значения ссылаются друг на друга: Path → %SystemRoot%, ProgramData → %SystemDrive%
        env = {k: re.sub(r"%([^%\s]+)%", lambda m: env.get(m[1].upper(), m[0]), v) for k, v in env.items()}
    return drive, env


def describe(reg: OfflineRegistry) -> dict[str, str]:
    nt = dict(reg.values(f"HKLM\\{NT}"))
    build = str(nt.get("CurrentBuild") or "")
    product = str(nt.get("ProductName") or "Windows")
    if build.isdigit() and int(build) >= 22000:      # Windows 11 по-прежнему пишет в ProductName «Windows 10»
        product = product.replace("Windows 10", "Windows 11")
    name = reg.value(r"HKLM\SYSTEM\CurrentControlSet\Control\ComputerName\ComputerName", "ComputerName")
    ver, ubr = nt.get('DisplayVersion') or '', nt.get('UBR', '')
    return {tr("Система", "System"): tr(f"{product} {ver} (сборка {build}.{ubr})",
                                        f"{product} {ver} (build {build}.{ubr})").replace("  ", " "),
            tr("Имя компьютера", "Computer name"): str(name or "?")}


def is_winpe() -> bool:
    return LiveRegistry().exists(r"HKLM\SYSTEM\CurrentControlSet\Control\MiniNT")


def running_windir() -> str:
    return os.path.normcase(os.environ.get("SystemRoot", r"C:\Windows"))


def find_targets() -> tuple[list[str], list[Skipped]]:
    """Корни дисков с установленной Windows, кроме работающей (и самой WinPE). → (корни, недоступные диски)."""
    roots, problems = [], []
    for root in os.listdrives():
        if k32.GetDriveTypeW(root) not in (DRIVE_FIXED, DRIVE_REMOVABLE):
            continue
        try:
            os.listdir(root)
        except OSError as e:
            code = (getattr(e, "winerror", 0) or 0) & 0xFFFFFFFF
            problems.append(Skipped(root, tr("диск зашифрован BitLocker и заблокирован — разблокируйте: manage-bde -unlock "
                                             f"{root[:2]} -RecoveryPassword <ключ восстановления>",
                                             "the drive is encrypted with BitLocker and locked — unlock it: manage-bde -unlock "
                                             f"{root[:2]} -RecoveryPassword <recovery key>") if code == FVE_E_LOCKED_VOLUME
                                    else tr(f"диск не читается: {e.strerror or e}", f"the drive cannot be read: {e.strerror or e}")))
            continue
        windir = os.path.join(root, "Windows")
        if os.path.normcase(windir) != running_windir() and \
                os.path.isfile(os.path.join(windir, "System32", "config", "SYSTEM")):
            roots.append(root)
    return roots, problems


class Target:
    """Открытая цель офлайн-проверки: реестр, описание, что не удалось прочитать."""

    def __init__(self, root: str, reg: OfflineRegistry, info: dict, skipped: list[Skipped]):
        self.root, self.reg, self.info, self.skipped = root, reg, info, skipped


@contextlib.contextmanager
def open_target(root: str, workers: int = 8):
    """Переключить движок на целевую систему (пути, переменные, каталоги подписей) на время проверки."""
    root = os.path.abspath(root + "\\" if re.fullmatch(r"[a-zA-Z]:", root) else root).rstrip("\\") + "\\"   # «E:» → «E:\»
    windir = os.path.join(root, "Windows")
    if os.path.normcase(windir) == running_windir():
        raise ValueError(tr(f"{root} — диск работающей Windows: её проверяют обычные quick/full, офлайн-режим — для "
                            "системы, которая не запущена",
                            f"{root} is the drive of the running Windows: scan it with the usual quick/full scan; "
                            "offline mode is for a system that is not running"))
    reg = OfflineRegistry(windir)
    drive, env = environment(reg)
    skipped = []
    cmdline.use_target(drive, root, env)
    try:
        try:
            trust.CATALOGS = trust.load_catalogs(os.path.join(cmdline.WINDIR, CATROOT), workers)
        except OSError as e:
            trust.CATALOGS = {}
            why = e.strerror or e
            skipped.append(Skipped(os.path.join(cmdline.WINDIR, CATROOT), tr(
                f"каталоги подписей целевой системы не прочитаны ({why}): файлы Windows, подписанные каталогами, будут "
                "«без подписи»",
                f"signature catalogs of the target system not read ({why}): Windows files signed by catalogs will show "
                "as \"unsigned\"")))
        info = {tr("Офлайн-цель", "Offline target"): root, **describe(reg),
                tr("Пути", "Paths"): tr(f"диск {drive} проверяемой системы = {root} на этом компьютере",
                                        f"drive {drive} of the scanned system = {root} on this computer"),
                tr("Каталогов подписей цели (файлов в них)", "Target signature catalogs (files in them)"):
                    str(len(trust.CATALOGS))}
        if reg.applied:
            info[tr("Журналы реестра", "Registry logs")] = tr(
                f"применено записей .LOG1/.LOG2: {reg.applied} (система выключена не начисто)",
                f".LOG1/.LOG2 records applied: {reg.applied} (the system was not shut down cleanly)")
        yield Target(root, reg, info, skipped)
    finally:
        cmdline.use_live()
        trust.CATALOGS = None


class OfflineCollector(persistence.Collector):
    """Сборщик автозапуска для выключенной системы: задачи и WMI — из файлов, без служб Windows."""

    def tasks(self):
        """Задачи планировщика"""
        folder = os.path.join(cmdline.SYSTEM32, "Tasks")
        seen = set()
        for dirpath, _, names in os.walk(files.to_long(folder), onerror=lambda e: self.skipped.append(
                Skipped(e.filename or folder, files.skip_reason(e)))):
            for n in names:
                path = os.path.join(dirpath, n)
                rel = "\\" + os.path.relpath(path, files.to_long(folder))
                seen.add(rel.lower())
                try:
                    with open(path, "rb") as f:
                        raw = f.read(1 << 20)
                    xml = raw.decode("utf-16") if raw[:2] in (b"\xff\xfe", b"\xfe\xff") else raw.decode("utf-8-sig")
                    self.entries += persistence.task_entries(rel, xml, None, self.clsid_server)
                except (OSError, UnicodeDecodeError, ET.ParseError) as e:
                    self.skipped.append(Skipped(files.to_display(path), tr(f"задача не прочитана: {e}",
                                                                           f"task not read: {e}")))
        # задачи, которые есть только в реестре планировщика (файл удалён) или без дескриптора (Tarrask)
        tree = crossview.tree_tasks(self.reg)
        for path, signs in crossview.compare_tasks(tree, {p.lower() for p in tree}, [],
                                                   lambda p: p.lower() in seen).items():
            self.entries.append(persistence.Entry(
                persistence.CAT_TASK, crossview.TREE + path, path.rsplit("\\", 1)[-1],
                tr(rf"действие записано в реестре: TaskCache\Tasks\{tree[path][1]}",
                   rf"action stored in the registry: TaskCache\Tasks\{tree[path][1]}"), forced=signs,
                note=tr("действие задачи из реестра не разбирается — посмотрите его в разделе Tasks",
                        "the task action from the registry is not parsed — look at it in the Tasks key")))

    def wmi(self):
        """WMI-подписки на события"""
        from dissect.cim import CIM
        repo = os.path.join(cmdline.SYSTEM32, "wbem", "Repository")

        def val(inst, name):
            p = inst.properties.get(name)
            try:
                return p.value if p is not None else None
            except ValueError:            # свойство не задано
                return None

        try:
            with contextlib.ExitStack() as stack:
                op = lambda n: stack.enter_context(open(files.to_long(os.path.join(repo, n)), "rb"))
                cim = CIM(op("INDEX.BTR"), op("OBJECTS.DATA"), [op(f"MAPPING{i}.MAP") for i in (1, 2, 3)])
                for ns_name in ("subscription", "default"):
                    try:
                        ns = cim.root.namespace(ns_name)
                    except Exception:     # dissect.cim: пространства имён нет
                        continue
                    queries, bound = {}, {}
                    for f in ns.class_("__EventFilter").instances:
                        queries[f'__eventfilter.name="{val(f, "Name")}"'] = str(val(f, "Query") or "")
                    for b in ns.class_("__FilterToConsumerBinding").instances:
                        flt = str(val(b, "Filter") or "")
                        bound.setdefault(str(val(b, "Consumer") or "").lower(), []).append(
                            queries.get(flt.lower(), flt))
                    for cls in WMI_CONSUMERS:
                        try:
                            instances = list(ns.class_(cls).instances)
                        except Exception:  # класса нет в этом репозитории
                            continue
                        for c in instances:
                            props = {n: val(c, n) for n in c.properties}
                            key = f'{cls}.Name="{props.get("Name")}"'.lower()
                            self.entries.append(persistence.wmi_entry(rf"root\{ns_name}", cls, props, bound.get(key)))
        except OSError as e:
            why = files.skip_reason(e)
            self.skipped.append(Skipped(repo, tr(f"репозиторий WMI не прочитан: {why}", f"WMI repository not read: {why}")))
        except Exception as e:            # формат репозитория — сторонний разбор, ошибка не должна ронять сбор
            log.exception("Офлайн WMI")
            why = f"{type(e).__name__}: {e}"
            self.skipped.append(Skipped(repo, tr(f"репозиторий WMI не прочитан: {why}", f"WMI repository not read: {why}")))

    def bits(self):
        """Задания BITS"""
        self.skipped.append(Skipped(tr("Задания BITS", "BITS jobs"), tr(
            "офлайн не проверяются: база заданий (qmgr.db, формат ESE) не разбирается",
            "not checked offline: the job database (qmgr.db, ESE format) is not parsed")))


def drivers_scan(db, yara_engine, reg: OfflineRegistry, *, max_size: int, workers: int) -> ScanResult:
    """Все службы-драйверы целевой системы (кроме отключённых): файл, подпись, LOLDrivers (в т.ч. по Authentihash)."""
    result = ScanResult(profile="drivers", started=datetime.now())
    services = drivers.driver_services(reg)
    paths = [p for svc, start, p in services.values() if start is not None and start <= 3]
    scanner = files.FileScanner(db, yara_engine, quick_filter=False, max_size=max_size, use_cache=False,
                                dedup_links=False)
    result.findings, result.skipped, inventory, cache = drivers.evaluate(paths, services, scanner, workers,
                                                                         loaded=False)
    db.cache_put_many(cache)
    blocklist = reg.value(drivers.CI_CONFIG, "VulnerableDriverBlocklistEnable")
    result.findings += drivers.ci_findings(None, blocklist)
    result.info = {tr("Список блокировки уязвимых драйверов Microsoft", "Microsoft vulnerable driver blocklist"):
                   {0: tr("выключен", "off"), 1: tr("включён", "on")}.get(
                       blocklist, tr("по умолчанию (в Windows 11 включён)", "default (on in Windows 11)"))}
    result.inventory["drivers"] = inventory
    result.finished = datetime.now()
    result.stats = {"drivers": len(inventory), "drivers_lol": sum(1 for i in inventory if i["lol"]),
                    "findings": len(result.findings), "skipped": len(result.skipped)}
    return result
