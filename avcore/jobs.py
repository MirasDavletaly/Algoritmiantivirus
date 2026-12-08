"""Запуск проверок — общий для CLI и GUI: базы и права, цели и лимиты, чтение занятых файлов, объединение
результатов модулей, предупреждения и сводки. Отмена: cancelled() проверяется во время обхода файлов (каждые
~0,25 с) и между модулями; модуль, который уже идёт, доделывается."""
import logging
import os
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path

from . import bases, boot, config, crossview, drivers, files, network, persistence, processes, rawdisk, updater, vss
from .db import Database
from .i18n import Texts, tr
from .models import SEVERITY_NAME, ScanResult, Severity
from .signatures import YaraEngine
from .winapi import enable_privilege, is_admin

log = logging.getLogger(__name__)
AUTO_EVERY = timedelta(hours=3, minutes=30)  # задача — каждые 4 часа, с запасом на опоздание
QUICK_MAX_MB = 32     # быстрая проверка не читает большие установщики/архивы — они в «не удалось проверить»

KINDS = Texts({
    "quick": ("Быстрая проверка", "Quick scan"), "full": ("Полная проверка", "Full scan"),
    "scan": ("Проверка файлов и папок", "File and folder scan"),
    "autoruns": ("Автозапуск", "Autorun"), "memory": ("Процессы и память", "Processes and memory"),
    "drivers": ("Драйверы ядра", "Kernel drivers"),
    "rootkit": ("Поиск скрытого (cross-view)", "Hidden object search (cross-view)"),
    "boot": ("Загрузочные области", "Boot areas"), "network": ("Сеть", "Network"),
})
SOURCE = Texts({"hashes": ("MalwareBazaar", "MalwareBazaar"), "yara": ("YARA Forge", "YARA Forge"),
                "loldrivers": ("LOLDrivers", "LOLDrivers"), "network": ("Сетевые блок-листы", "Network blocklists")})
NOT_ADMIN = Texts({
    "memory": ("Без прав администратора память процессов служб, других пользователей и программ, запущенных от "
               "администратора, не читается.",
               "Without administrator rights, the memory of service processes, other users' processes and programs "
               "run as administrator is not read."),
    "rootkit": ("Без прав администратора не сравниваются файлы и реестр с диском, задачи планировщика, перехваты в "
                "процессах служб и других пользователей.",
                "Without administrator rights, these are not compared: files and the registry against the disk, "
                "scheduled tasks, hooks in processes of services and other users."),
    "boot": ("Без прав администратора проверяются только тип прошивки, Secure Boot и разметка дисков по данным Windows: "
             "MBR, GPT, VBR, раздел EFI и записи загрузки UEFI не читаются.",
             "Without administrator rights, only the firmware type, Secure Boot and disk layout reported by Windows "
             "are checked: MBR, GPT, VBR, the EFI partition and UEFI boot entries are not read."),
    "network": ("Без прав администратора не читается кэш DNS: домены, к которым обращался компьютер, не сверяются с "
                "блок-листами (адреса соединений сверяются).",
                "Without administrator rights, the DNS cache is not read: domains this computer contacted are not "
                "checked against blocklists (connection addresses are checked)."),
})


@dataclass
class Options:
    workers: int = 0           # 0 — из настроек
    max_size_mb: int = 0       # 0 — из настроек (у быстрой проверки — не больше QUICK_MAX_MB)
    use_cache: bool = True
    no_vss: bool = False       # занятые файлы — только через MFT
    deep: bool = False         # память: ещё и YARA по данным процессов
    pids: list[int] | None = None
    paths: list[str] = field(default_factory=list)


class Cancelled(KeyboardInterrupt):
    """Отмена из интерфейса — тот же путь, что Ctrl+C в консоли: обход файлов завершается с пометкой «прервано»."""


def prepare(data: Path, db: Database) -> tuple[YaraEngine, list[str], bool]:
    """Движок YARA, предупреждения о неполной проверке, признак администратора."""
    engine = YaraEngine([config.BUNDLED_RULES, data / "rules"], data / "rules.compiled")
    warnings = []
    admin = is_admin()
    if not admin:
        warnings.append(tr("Запуск без прав администратора: системные папки, чужие профили, занятые файлы, "
                           "кусты реестра других пользователей и задания BITS будут в «не удалось проверить».",
                           "Running without administrator rights: system folders, other users' profiles, files in "
                           "use, other users' registry hives and BITS jobs will be under \"could not be scanned\"."))
    elif not enable_privilege("SeBackupPrivilege"):
        warnings.append(tr("Не удалось включить SeBackupPrivilege: папки с запрещающими правами не будут прочитаны.",
                           "Could not enable SeBackupPrivilege: folders with deny permissions will not be read."))
    if not db.get_meta("mb_full_at"):
        warnings.append(tr("База хешей MalwareBazaar не загружена — обновите базы (в окне: «Обновить базы», "
                           "в консоли: avscan update)",
                           "MalwareBazaar hash database is not loaded: update databases (in the window: \"Update "
                           "databases\", in the console: avscan update)"))
    if not db.driver_count():
        warnings.append(tr("Список уязвимых и вредоносных драйверов LOLDrivers не загружен — обновите базы "
                           "(avscan update)",
                           "LOLDrivers list of vulnerable and malicious drivers is not loaded: update databases "
                           "(avscan update)"))
    if not db.net_count():
        warnings.append(tr("Сетевые блок-листы (ThreatFox, Spamhaus DROP) не загружены — обновите базы (avscan update)",
                           "Network blocklists (ThreatFox, Spamhaus DROP) are not loaded: update databases "
                           "(avscan update)"))
    if not any(f.startswith("yara-forge") for f in engine.files):
        warnings.append(tr("Правила YARA Forge не загружены — обновите базы (avscan update)",
                           "YARA Forge rules are not loaded: update databases (avscan update)"))
    for ns, err in engine.broken:
        warnings.append(tr(f"Файл правил {ns} пропущен из-за ошибки: {err}",
                           f"Rules file {ns} skipped due to an error: {err}"))
    return engine, warnings, admin


def db_info(db: Database, engine: YaraEngine | None) -> dict:
    """Состав и даты обновления баз; без engine — без версии правил YARA. Дата, которой нет, — tr("никогда", "never")
    (окно сравнивает с этим значением)."""
    never = tr("никогда", "never")
    rules = {tr("Версия правил YARA", "YARA rules version"): engine.version,
             tr("Файлы правил", "Rules files"): ", ".join(engine.files) or tr("нет", "none")} if engine else {}
    return {tr("Хешей в базе", "Hashes in database"): db.hash_count(),
            tr("Сертификатов в блок-листе", "Certificates in blocklist"): db.cert_count(),
            tr("Хешей драйверов LOLDrivers", "LOLDrivers driver hashes"): db.driver_count(),
            tr("Записей в сетевых блок-листах", "Network blocklist entries"): db.net_count(),
            **rules,
            **({tr("Базы собраны (подписанный канал)", "Databases built (signed channel)"): db.get_meta("bases_built")}
               if db.get_meta("bases_built") else {}),
            tr("Обновление MalwareBazaar (полное)", "MalwareBazaar update (full)"): db.get_meta("mb_full_at", never),
            tr("Обновление MalwareBazaar (свежее)", "MalwareBazaar update (recent)"): db.get_meta("mb_recent_at",
                                                                                                 never),
            tr("Обновление YARA Forge", "YARA Forge update"): db.get_meta("yara_at", never),
            tr("Обновление LOLDrivers", "LOLDrivers update"): db.get_meta("loldrivers_at", never),
            tr("Обновление ThreatFox", "ThreatFox update"): db.get_meta("threatfox_at", never),
            tr("Обновление Spamhaus DROP", "Spamhaus DROP update"): db.get_meta("drop_at", never)}


def merge(result: ScanResult, extra: ScanResult) -> None:
    """Добавить результат модуля (автозапуск, процессы, драйверы…) к общему результату."""
    result.findings += extra.findings
    result.info.update(extra.info)
    result.skipped += extra.skipped
    result.inventory.update(extra.inventory)
    result.stats.update({k: v for k, v in extra.stats.items() if k not in ("findings", "skipped")})
    result.stats["findings"], result.stats["skipped"] = len(result.findings), len(result.skipped)
    result.finished = extra.finished
    result.interrupted = result.interrupted or extra.interrupted


def run(kind: str, data: Path, settings: config.Settings, db: Database, opts: Options | None = None, *,
        progress: Callable[[Counter, str], None] | None = None, stage: Callable[[str], None] = lambda text: None,
        warn: Callable[[str], None] = lambda text: None, cancelled: Callable[[], bool] = lambda: False) -> ScanResult:
    """Проверка вида kind (см. KINDS) → результат с заполненными сведениями о базах и предупреждениями."""
    opts = opts or Options()
    engine, warnings, admin = prepare(data, db)
    if not admin and kind in NOT_ADMIN:
        warnings.append(NOT_ADMIN[kind])
    for w in warnings:
        warn(w)
    workers = opts.workers or settings.worker_count()
    quick = kind == "quick"
    max_mb = opts.max_size_mb or (min(QUICK_MAX_MB, settings.max_file_size_mb) if quick else settings.max_file_size_mb)
    common = {"max_size": max_mb * 2**20, "workers": workers, "use_cache": opts.use_cache}
    access = tr("администратор", "administrator") if admin else tr("обычный пользователь", "standard user")
    snapshots = raw = locked = None
    stopping = False

    def tick(stats: Counter, current: str) -> None:
        nonlocal stopping
        if cancelled() and not stopping:    # один раз: итоговый вызов прогресса после прерывания — уже вне try
            stopping = True
            raise Cancelled
        if progress:
            progress(shown_progress(stats, settings), current)

    steps = {
        "autoruns": (tr("Проверка автозапуска…", "Scanning autorun…"),
                     lambda: persistence.scan(db, engine, **common, locked=locked)),
        "memory": (tr("Проверка процессов и памяти…", "Scanning processes and memory…"),
                   lambda: processes.scan(db, engine, **common, deep=opts.deep, pids=opts.pids)),
        "drivers": (tr("Проверка драйверов ядра…", "Scanning kernel drivers…"),
                    lambda: drivers.scan(db, engine, **common)),
        "boot": (tr("Проверка загрузочных областей (MBR, GPT, VBR, раздел EFI, записи загрузки UEFI)…",
                    "Scanning boot areas (MBR, GPT, VBR, EFI partition, UEFI boot entries)…"),
                 lambda: boot.scan(db, engine, max_size=common["max_size"], use_cache=opts.use_cache)),
        "network": (tr("Проверка сети: соединения, открытые порты, hosts, DNS, прокси…",
                       "Scanning the network: connections, open ports, hosts, DNS, proxy…"),
                    lambda: network.scan(db, engine, **common)),
        "rootkit": (tr("Поиск скрытого (cross-view: процессы, перехваты, службы, задачи, файлы, реестр)…",
                       "Searching for hidden objects (cross-view: processes, hooks, services, tasks, files, "
                       "registry)…"),
                    lambda: crossview.scan(db, engine, **common)),
    }
    try:
        if kind in ("quick", "full", "scan"):
            if kind == "scan":
                targets = [files.Target(p) for p in opts.paths]
            else:
                targets = files.quick_targets() if quick else files.full_targets()
            # занятые файлы: только от администратора и не в быстрой проверке (теневая копия — секунды и место на диске)
            if admin and not quick:
                snapshots = None if opts.no_vss else vss.Snapshots()
                raw = rawdisk.RawReader()
                locked = files.LockedReader(snapshots, raw)
            access = (tr("администратор, SeBackupPrivilege", "administrator, SeBackupPrivilege") if admin
                      else tr("обычный пользователь", "standard user")) + \
                     (tr("; занятые файлы — ", "; files in use: ") +
                      ("MFT" if opts.no_vss else tr("теневая копия, при отказе MFT", "shadow copy, MFT if it fails"))
                      if locked else "")
            log.info("Скан %s: %d целей, потоков %d, кэш %s, доступ: %s", kind, len(targets), workers, opts.use_cache,
                     access)
            stage(KINDS[kind] + "…")
            result = files.scan(targets, db=db, yara_engine=engine, profile=kind, quick_filter=quick,
                                exclude=[str(data)], progress=tick, locked=locked, **common)
            if kind != "scan":
                for name in ("autoruns", "memory", "drivers", "boot", "network") + (("rootkit",) if kind == "full" else ()):
                    if result.interrupted or cancelled():
                        result.interrupted = True
                        break
                    stage(steps[name][0])
                    merge(result, steps[name][1]())
        else:
            stage(steps[kind][0])
            result = steps[kind][1]()
            if kind == "memory" and admin:
                access = tr("администратор, SeDebugPrivilege", "administrator, SeDebugPrivilege")
    finally:
        if snapshots:
            snapshots.close()
        if raw:
            raw.close()
    for e in snapshots.errors if snapshots else []:
        warnings.append(tr(f"Теневая копия не создана ({e}) — занятые файлы прочитаны напрямую через MFT.",
                           f"Shadow copy not created ({e}): files in use were read directly via MFT."))
        warn(warnings[-1])
    result.info = {tr("Доступ", "Access"): access, **db_info(db, engine), **result.info, "warnings": warnings}
    return hide_weak(result, settings)


def offline_targets() -> tuple[list[str], list[str]]:
    """Установки Windows, кроме работающей → (корни вида D:\\, строки о том, что не удалось осмотреть)."""
    from . import offline           # dissect.* — только для офлайн-проверки, монитору и окну при запуске не нужен
    roots, problems = offline.find_targets()
    return roots, [f"{p.path}: {p.reason}" for p in problems]


def offline_label(root: str) -> str:
    from . import offline
    try:
        info = offline.describe(offline.OfflineRegistry(os.path.join(root, "Windows")))
        system, pc = info[tr("Система", "System")], info[tr("Имя компьютера", "Computer name")]  # offline.describe
        return tr(f"{root}  {system}, компьютер {pc}", f"{root}  {system}, computer {pc}")
    except (OSError, ValueError) as e:
        err = getattr(e, "strerror", None) or e
        return tr(f"{root}  реестр не прочитан: {err}", f"{root}  registry not read: {err}")


def run_offline(root: str, data: Path, settings: config.Settings, db: Database, *, quick: bool = False,
                max_size_mb: int = 0, workers: int = 0, progress: Callable[[Counter, str], None] | None = None,
                stage: Callable[[str], None] = lambda text: None, warn: Callable[[str], None] = lambda text: None,
                cancelled: Callable[[], bool] = lambda: False) -> ScanResult:
    """Офлайн-проверка Windows, которая не запущена (с флешки WinPE или диск, подключённый к этому компьютеру).
    Цель не открылась → OSError/ValueError."""
    from . import offline
    engine, warnings, admin = prepare(data, db)
    for w in warnings:
        warn(w)
    warnings.append(tr("Офлайн-проверка: процессы, память, перехваты функций и сетевые соединения не проверяются — "
                       "система не запущена. Кэш проверенных файлов не используется: его могли заполнить, пока в "
                       "системе работал руткит.",
                       "Offline scan: processes, memory, function hooks and network connections are not scanned "
                       "because the system is not running. The cache of scanned files is not used: it could have "
                       "been filled while a rootkit was running in the system."))
    max_size = (max_size_mb or settings.max_file_size_mb) * 2**20
    workers = workers or settings.worker_count()
    stopping = False

    def tick(stats: Counter, current: str) -> None:
        nonlocal stopping
        if cancelled() and not stopping:
            stopping = True
            raise Cancelled
        if progress:
            progress(shown_progress(stats, settings), current)

    with offline.open_target(root, workers) as t:
        system, pc = t.info[tr("Система", "System")], t.info[tr("Имя компьютера", "Computer name")]
        stage(tr(f"Цель: {t.root} — {system}, компьютер {pc}", f"Target: {t.root} — {system}, computer {pc}"))
        targets = files.quick_targets() if quick else [files.Target(t.root)]
        result = files.scan(targets, db=db, yara_engine=engine, profile="offline", quick_filter=quick,
                            max_size=max_size, workers=workers, use_cache=False, exclude=[str(data)], progress=tick)
        steps = [(tr("Автозапуск целевой системы (реестр из файлов кустов, задачи, WMI)…",
                     "Target system autorun (registry from hive files, tasks, WMI)…"),
                  lambda: persistence.scan(db, engine, max_size=max_size, workers=workers, use_cache=False,
                                           reg=t.reg, cls=offline.OfflineCollector)),
                 (tr("Драйверы целевой системы…", "Target system drivers…"),
                  lambda: offline.drivers_scan(db, engine, t.reg, max_size=max_size, workers=workers)),
                 (tr("Сетевые настройки целевой системы (hosts, DNS, прокси, NRPT)…",
                     "Target system network settings (hosts, DNS, proxy, NRPT)…"),
                  lambda: network.scan(db, engine, max_size=max_size, workers=workers, use_cache=False, reg=t.reg,
                                       live=False))]
        if offline.is_winpe():      # загружены с флешки: диски компьютера — это диски проверяемой системы
            steps.append((tr("Загрузочные области…", "Boot areas…"),
                          lambda: boot.scan(db, engine, max_size=max_size, use_cache=False)))
        for text, fn in steps:
            if result.interrupted or cancelled():
                result.interrupted = True
                break
            stage(text)
            merge(result, fn())
        result.skipped += t.skipped + t.reg.problems
        info = t.info
    result.info = {tr("Доступ", "Access"): tr("администратор", "administrator") if admin
                   else tr("обычный пользователь", "standard user"),
                   tr("Загрузка", "Boot"): tr("WinPE (флешка)", "WinPE (USB drive)") if offline.is_winpe()
                   else tr("работающая Windows, целевой диск подключён", "running Windows, target disk attached"),
                   **info, **db_info(db, engine), **result.info, "warnings": warnings}
    return hide_weak(result, settings)


# Вердикт слабого признака в инвентаре — на любом из языков: перечни строят модули проверки (SEVERITY_NAME[sev])
WEAK_VERDICTS = {t for sev in (Severity.INFO, Severity.LOW) for t in SEVERITY_NAME.pairs()[sev]}


def shown_progress(stats: Counter, settings: config.Settings) -> Counter:
    """Прогресс для показа: «находок» — только то, что попадёт в результат. Иначе во время проверки счётчик
    включает слабые признаки, которые hide_weak в конце уберёт, и находок «нет» там, где их обещали."""
    if settings.show_weak:
        return stats
    out = Counter(stats)
    out["findings"] -= out.pop("weak", 0)
    return out


def hide_weak(result: ScanResult, settings: config.Settings) -> ScanResult:
    """Слабые признаки (уровни «Низкий» и «Инфо») — не тревога: среди них бывают ложные срабатывания на обычных
    программах. Они уходят только в журнал, а в результате (окно, консоль, отчёт, лечение) — угрозы от «Среднего».
    Показать их: настройка show_weak («Показывать слабые признаки»)."""
    result.stats.pop("weak", None)              # счётчик для прогресса (shown_progress), в отчёте не нужен
    if settings.show_weak:
        return result
    weak = [f for f in result.findings if f.severity < Severity.MEDIUM]
    for f in weak:
        log.info("Слабый признак не показан: %s — %s (%s)", f.title, f.path, "; ".join(f.reasons[:4]))
    result.findings = [f for f in result.findings if f.severity >= Severity.MEDIUM]
    result.stats["findings"], result.stats["weak_hidden"] = len(result.findings), len(weak)
    for rows in result.inventory.values():
        for row in rows if isinstance(rows, list) else []:
            if isinstance(row, dict) and row.get("verdict") in WEAK_VERDICTS:
                row["verdict"] = ""
    return result


def update(db: Database, data: Path, settings: config.Settings, only: str | None = None, full: bool = False,
           say: Callable[[str, bool], None] = lambda text, ok: None, direct: bool = False) -> bool:
    """Обновить базы (only — один источник: hashes, yara, loldrivers, network). Из подписанного канала (этап 16),
    если он используется (bases.in_use) и не direct; иначе напрямую из источников. say(строка, успех) — о каждом
    источнике или файле. → все ли обновились."""
    if not direct and bases.in_use(settings):
        try:
            return bases.update(db, data, settings.yara_package, only, say)
        except updater.UpdateError as e:
            say(tr(f"Канал баз: {e}", f"Databases channel: {e}"), False)
            return False
    key = config.abusech_key(settings)
    ok = True

    def step(name: str, fn: Callable[[], str]) -> None:
        nonlocal ok
        if only not in (None, name):
            return
        try:
            say(fn(), True)
        except updater.UpdateError as e:
            say(f"{SOURCE[name]}: {e}", False)
            ok = False

    def yara() -> str:
        path = updater.update_yara(data / "rules", settings.yara_package)
        db.set_meta("yara_at", datetime.now(timezone.utc).isoformat(timespec="seconds"))
        return f"YARA Forge ({settings.yara_package}): {path}"

    def hashes() -> str:
        r = updater.update_hashes(db, key, data, force_full=full)
        certs = updater.update_certs(db, key, data)
        return tr(f"MalwareBazaar {r['file']}: записей {r['records']}, новых хешей {r['added']}, всего {r['total']}\n"
                  f"Блок-лист сертификатов abuse.ch: {certs} отпечатков",
                  f"MalwareBazaar {r['file']}: records {r['records']}, new hashes {r['added']}, total {r['total']}\n"
                  f"abuse.ch certificate blocklist: {certs} thumbprints")

    def loldrivers() -> str:
        n = updater.update_loldrivers(db, data)
        return tr(f"LOLDrivers: {n} хешей уязвимых и вредоносных драйверов",
                  f"LOLDrivers: {n} hashes of vulnerable and malicious drivers")

    step("yara", yara)
    step("hashes", hashes)
    step("network", lambda: tr("Сетевые блок-листы: ", "Network blocklists: ") + "; ".join(
        f"{k} — {v}" for k, v in updater.update_network(db, key, data).items()))
    step("loldrivers", loldrivers)
    return ok


def auto_update(db: Database, data: Path, settings: config.Settings) -> bool | None:
    """Базы по расписанию — задача «Antivirus Update» (каждые 4 часа): только из канала (напрямую из каждой
    установки — нет: общий ключ и лимиты источников), не чаще AUTO_EVERY. → None — не время или канала нет."""
    if not bases.in_use(settings):
        return None
    now = datetime.now(timezone.utc)
    last = db.get_meta("bases_auto_at")
    if last and now - datetime.fromisoformat(last) < AUTO_EVERY:
        return None

    def note(text: str, good: bool) -> None:
        if good:
            log.info("Базы: %s", text)
        else:
            log.warning("Базы: %s", text)

    ok = update(db, data, settings, say=note)
    if ok:
        db.set_meta("bases_auto_at", now.isoformat(timespec="seconds"))
    return ok


def headline(result: ScanResult) -> str:
    s = result.stats
    dur = (result.finished - result.started).total_seconds() if result.finished else 0
    n, scanned, cached = s.get("files", 0), s.get("scanned", 0), s.get("cached", 0)
    files_part = (tr(f": файлов {n}, проверено {scanned}, из кэша {cached}",
                     f": {n} {'file' if n == 1 else 'files'}, {scanned} scanned, {cached} from cache")
                  if "files" in s else "")
    return (tr(f"Готово за {dur:.0f} с{files_part}, не удалось проверить {len(result.skipped)}",
               f"Done in {dur:.0f} s{files_part}, could not be scanned: {len(result.skipped)}")
            + (tr(" — ПРЕРВАНО", " — INTERRUPTED") if result.interrupted else ""))


def summaries(result: ScanResult) -> list[str]:
    """Сводка по каждому модулю, который был в проверке."""
    inv, s, out = result.inventory, result.stats, []
    if "autoruns" in inv:
        a, other, n = len(inv["autoruns"]), sum(1 for i in inv["autoruns"] if not i["ms"]), s.get("autoruns_files", 0)
        out.append(tr(f"Автозапуск: записей {a} (не Microsoft: {other}), файлов проверено {n}",
                      f"Autorun: {a} {'entry' if a == 1 else 'entries'} (non-Microsoft: {other}), files scanned: {n}"))
    if "processes" in inv:
        p = inv["processes"]
        other, mem, mods = sum(1 for i in p if not i["ms"]), s.get("processes_memory", 0), s.get("modules", 0)
        mod_files, mb = s.get("modules_files", 0), s.get("memory_bytes", 0) // 2**20
        out.append(tr(f"Процессы: {len(p)} (не Microsoft: {other}), память прочитана у {mem}, модулей {mods} "
                      f"(файлов проверено {mod_files}), памяти через YARA {mb} МБ",
                      f"Processes: {len(p)} (non-Microsoft: {other}), memory read: {mem}, modules: {mods} "
                      f"(files scanned: {mod_files}), memory scanned by YARA: {mb} MB"))
    if "drivers" in inv:
        d = inv["drivers"]
        which = (tr("зарегистрировано", "registered") if result.profile == "offline"
                 else tr("загружено", "loaded"))
        other, lol = sum(1 for i in d if not i["ms"]), s.get("drivers_lol", 0)
        out.append(tr(f"Драйверы: {which} {len(d)} (не Microsoft: {other}), из списка LOLDrivers: {lol}",
                      f"Drivers: {which} {len(d)} (non-Microsoft: {other}), on the LOLDrivers list: {lol}"))
    if "boot" in inv:
        fw = result.info.get(tr("Тип прошивки", "Firmware type"), "?")      # ключ из boot.scan
        sb, areas, esp = result.info.get("Secure Boot", "?"), s.get("boot_areas", 0), s.get("esp_files", 0)
        out.append(tr(f"Загрузка: прошивка {fw}, Secure Boot {sb}, областей проверено {areas}, файлов в "
                      f"разделе EFI {esp}",
                      f"Boot: firmware {fw}, Secure Boot {sb}, areas scanned: {areas}, files in the EFI partition: "
                      f"{esp}"))
    if "net_conns" in inv:                    # только живая система: офлайн соединений нет
        listed = sum(1 for c in inv.get("net_conns", []) if c["listed"])
        conns, listen, dns, ioc = (s.get("net_conns", 0), s.get("net_listen", 0), s.get("dns_names", 0),
                                   s.get("net_ioc", 0))
        out.append(tr(f"Сеть: соединений и портов {conns} (с адресами из блок-листов {listed}), открытых "
                      f"в сеть портов {listen}, имён в кэше DNS {dns}, записей в блок-листах {ioc}",
                      f"Network: connections and ports: {conns} (with blocklisted addresses: {listed}), ports open "
                      f"to the network: {listen}, names in the DNS cache: {dns}, blocklist entries: {ioc}"))
    if "crossview" in inv:
        rows = inv["crossview"]
        # Невыполненное сравнение («не проверено: …», «ошибка: …») — строка без счёта объектов («—»): так не зависит
        # от языка, на котором crossview написал состояние
        failed = [r["check"] for r in rows if r["count"] == "—"]
        done, hidden = len(rows) - len(failed), sum(r["hidden"] for r in rows)
        out.append(tr(f"Cross-view: сравнений {done}, скрытых объектов {hidden}",
                      f"Cross-view: comparisons: {done}, hidden objects: {hidden}")
                   + (tr(f"; не выполнено: {', '.join(failed)}", f"; not done: {', '.join(failed)}") if failed else ""))
    return out
