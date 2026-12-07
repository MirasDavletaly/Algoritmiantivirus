"""Запуск проверок — общий для CLI и GUI: базы и права, цели и лимиты, чтение занятых файлов, объединение
результатов модулей, предупреждения и сводки. Отмена: cancelled() проверяется во время обхода файлов (каждые
~0,25 с) и между модулями; модуль, который уже идёт, доделывается."""
import logging
import os
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from . import boot, config, crossview, drivers, files, network, persistence, processes, rawdisk, updater, vss
from .db import Database
from .models import SEVERITY_RU, ScanResult, Severity
from .signatures import YaraEngine
from .winapi import enable_privilege, is_admin

log = logging.getLogger(__name__)
QUICK_MAX_MB = 32     # быстрая проверка не читает большие установщики/архивы — они в «не удалось проверить»

KINDS = {
    "quick": "Быстрая проверка", "full": "Полная проверка", "scan": "Проверка файлов и папок",
    "autoruns": "Автозапуск", "memory": "Процессы и память", "drivers": "Драйверы ядра",
    "rootkit": "Поиск скрытого (cross-view)", "boot": "Загрузочные области", "network": "Сеть",
}
SOURCE = {"hashes": "MalwareBazaar", "yara": "YARA Forge", "loldrivers": "LOLDrivers", "network": "Сетевые блок-листы"}
NOT_ADMIN = {
    "memory": "Без прав администратора память процессов служб, других пользователей и программ, запущенных от "
              "администратора, не читается.",
    "rootkit": "Без прав администратора не сравниваются файлы и реестр с диском, задачи планировщика, перехваты в "
               "процессах служб и других пользователей.",
    "boot": "Без прав администратора проверяются только тип прошивки, Secure Boot и разметка дисков по данным Windows: "
            "MBR, GPT, VBR, раздел EFI и записи загрузки UEFI не читаются.",
    "network": "Без прав администратора не читается кэш DNS: домены, к которым обращался компьютер, не сверяются с "
               "блок-листами (адреса соединений сверяются).",
}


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
        warnings.append("Запуск без прав администратора: системные папки, чужие профили, занятые файлы, "
                        "кусты реестра других пользователей и задания BITS будут в «не удалось проверить».")
    elif not enable_privilege("SeBackupPrivilege"):
        warnings.append("Не удалось включить SeBackupPrivilege: папки с запрещающими правами не будут прочитаны.")
    if not db.get_meta("mb_full_at"):
        warnings.append("База хешей MalwareBazaar не загружена — обновите базы с ключом abuse.ch (в окне: «Настройки», "
                        "в консоли: avscan update --key КЛЮЧ)")
    if not db.driver_count():
        warnings.append("Список уязвимых и вредоносных драйверов LOLDrivers не загружен — обновите базы (avscan update)")
    if not db.net_count():
        warnings.append("Сетевые блок-листы (ThreatFox, Spamhaus DROP) не загружены — обновите базы (avscan update)")
    if not any(f.startswith("yara-forge") for f in engine.files):
        warnings.append("Правила YARA Forge не загружены — обновите базы (avscan update)")
    for ns, err in engine.broken:
        warnings.append(f"Файл правил {ns} пропущен из-за ошибки: {err}")
    return engine, warnings, admin


def db_info(db: Database, engine: YaraEngine | None) -> dict:
    """Состав и даты обновления баз; без engine — без версии правил YARA."""
    rules = {"Версия правил YARA": engine.version, "Файлы правил": ", ".join(engine.files) or "нет"} if engine else {}
    return {"Хешей в базе": db.hash_count(), "Сертификатов в блок-листе": db.cert_count(),
            "Хешей драйверов LOLDrivers": db.driver_count(), "Записей в сетевых блок-листах": db.net_count(),
            **rules,
            "Обновление MalwareBazaar (полное)": db.get_meta("mb_full_at", "никогда"),
            "Обновление MalwareBazaar (свежее)": db.get_meta("mb_recent_at", "никогда"),
            "Обновление YARA Forge": db.get_meta("yara_at", "никогда"),
            "Обновление LOLDrivers": db.get_meta("loldrivers_at", "никогда"),
            "Обновление ThreatFox": db.get_meta("threatfox_at", "никогда"),
            "Обновление Spamhaus DROP": db.get_meta("drop_at", "никогда")}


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
    access = "администратор" if admin else "обычный пользователь"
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
        "autoruns": ("Проверка автозапуска…", lambda: persistence.scan(db, engine, **common, locked=locked)),
        "memory": ("Проверка процессов и памяти…", lambda: processes.scan(db, engine, **common, deep=opts.deep,
                                                                          pids=opts.pids)),
        "drivers": ("Проверка драйверов ядра…", lambda: drivers.scan(db, engine, **common)),
        "boot": ("Проверка загрузочных областей (MBR, GPT, VBR, раздел EFI, записи загрузки UEFI)…",
                 lambda: boot.scan(db, engine, max_size=common["max_size"], use_cache=opts.use_cache)),
        "network": ("Проверка сети: соединения, открытые порты, hosts, DNS, прокси…",
                    lambda: network.scan(db, engine, **common)),
        "rootkit": ("Поиск скрытого (cross-view: процессы, перехваты, службы, задачи, файлы, реестр)…",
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
            access = ("администратор, SeBackupPrivilege" if admin else "обычный пользователь") + \
                     ("; занятые файлы — " + ("MFT" if opts.no_vss else "теневая копия, при отказе MFT") if locked else "")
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
                access = "администратор, SeDebugPrivilege"
    finally:
        if snapshots:
            snapshots.close()
        if raw:
            raw.close()
    for e in snapshots.errors if snapshots else []:
        warnings.append(f"Теневая копия не создана ({e}) — занятые файлы прочитаны напрямую через MFT.")
        warn(warnings[-1])
    result.info = {"Доступ": access, **db_info(db, engine), **result.info, "warnings": warnings}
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
        return f"{root}  {info['Система']}, компьютер {info['Имя компьютера']}"
    except (OSError, ValueError) as e:
        return f"{root}  реестр не прочитан: {getattr(e, 'strerror', None) or e}"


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
    warnings.append("Офлайн-проверка: процессы, память, перехваты функций и сетевые соединения не проверяются — "
                    "система не запущена. Кэш проверенных файлов не используется: его могли заполнить, пока в "
                    "системе работал руткит.")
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
        stage(f"Цель: {t.root} — {t.info['Система']}, компьютер {t.info['Имя компьютера']}")
        targets = files.quick_targets() if quick else [files.Target(t.root)]
        result = files.scan(targets, db=db, yara_engine=engine, profile="offline", quick_filter=quick,
                            max_size=max_size, workers=workers, use_cache=False, exclude=[str(data)], progress=tick)
        steps = [("Автозапуск целевой системы (реестр из файлов кустов, задачи, WMI)…",
                  lambda: persistence.scan(db, engine, max_size=max_size, workers=workers, use_cache=False,
                                           reg=t.reg, cls=offline.OfflineCollector)),
                 ("Драйверы целевой системы…", lambda: offline.drivers_scan(db, engine, t.reg, max_size=max_size,
                                                                            workers=workers)),
                 ("Сетевые настройки целевой системы (hosts, DNS, прокси, NRPT)…",
                  lambda: network.scan(db, engine, max_size=max_size, workers=workers, use_cache=False, reg=t.reg,
                                       live=False))]
        if offline.is_winpe():      # загружены с флешки: диски компьютера — это диски проверяемой системы
            steps.append(("Загрузочные области…", lambda: boot.scan(db, engine, max_size=max_size, use_cache=False)))
        for text, fn in steps:
            if result.interrupted or cancelled():
                result.interrupted = True
                break
            stage(text)
            merge(result, fn())
        result.skipped += t.skipped + t.reg.problems
        info = t.info
    result.info = {"Доступ": "администратор" if admin else "обычный пользователь",
                   "Загрузка": "WinPE (флешка)" if offline.is_winpe() else "работающая Windows, целевой диск подключён",
                   **info, **db_info(db, engine), **result.info, "warnings": warnings}
    return hide_weak(result, settings)


WEAK_VERDICTS = {SEVERITY_RU[Severity.INFO], SEVERITY_RU[Severity.LOW]}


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
           say: Callable[[str, bool], None] = lambda text, ok: None) -> bool:
    """Обновить базы (only — один источник: hashes, yara, loldrivers, network). say(строка, успех) — о каждом
    источнике. → все ли обновились."""
    key = settings.abusech_key or os.environ.get("ABUSECH_AUTH_KEY", "")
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
        return (f"MalwareBazaar {r['file']}: записей {r['records']}, новых хешей {r['added']}, всего {r['total']}\n"
                f"Блок-лист сертификатов abuse.ch: {updater.update_certs(db, key, data)} отпечатков")

    step("yara", yara)
    step("hashes", hashes)
    step("network", lambda: "Сетевые блок-листы: " + "; ".join(
        f"{k} — {v}" for k, v in updater.update_network(db, key, data).items()))
    step("loldrivers", lambda: f"LOLDrivers: {updater.update_loldrivers(db, data)} хешей уязвимых и вредоносных "
                               f"драйверов")
    return ok


def headline(result: ScanResult) -> str:
    s = result.stats
    dur = (result.finished - result.started).total_seconds() if result.finished else 0
    files_part = (f": файлов {s.get('files', 0)}, проверено {s.get('scanned', 0)}, из кэша {s.get('cached', 0)}"
                  if "files" in s else "")
    return (f"Готово за {dur:.0f} с{files_part}, не удалось проверить {len(result.skipped)}"
            + (" — ПРЕРВАНО" if result.interrupted else ""))


def summaries(result: ScanResult) -> list[str]:
    """Сводка по каждому модулю, который был в проверке."""
    inv, s, out = result.inventory, result.stats, []
    if "autoruns" in inv:
        out.append(f"Автозапуск: записей {len(inv['autoruns'])} (не Microsoft: {sum(1 for i in inv['autoruns'] if not i['ms'])}), "
                   f"файлов проверено {s.get('autoruns_files', 0)}")
    if "processes" in inv:
        p = inv["processes"]
        out.append(f"Процессы: {len(p)} (не Microsoft: {sum(1 for i in p if not i['ms'])}), память прочитана у "
                   f"{s.get('processes_memory', 0)}, модулей {s.get('modules', 0)} (файлов проверено "
                   f"{s.get('modules_files', 0)}), памяти через YARA {s.get('memory_bytes', 0) // 2**20} МБ")
    if "drivers" in inv:
        d = inv["drivers"]
        which = "зарегистрировано" if result.profile == "offline" else "загружено"
        out.append(f"Драйверы: {which} {len(d)} (не Microsoft: {sum(1 for i in d if not i['ms'])}), из списка "
                   f"LOLDrivers: {s.get('drivers_lol', 0)}")
    if "boot" in inv:
        out.append(f"Загрузка: прошивка {result.info.get('Тип прошивки', '?')}, Secure Boot "
                   f"{result.info.get('Secure Boot', '?')}, областей проверено {s.get('boot_areas', 0)}, файлов в "
                   f"разделе EFI {s.get('esp_files', 0)}")
    if "net_conns" in inv:                    # только живая система: офлайн соединений нет
        listed = sum(1 for c in inv.get("net_conns", []) if c["listed"])
        out.append(f"Сеть: соединений и портов {s.get('net_conns', 0)} (с адресами из блок-листов {listed}), открытых "
                   f"в сеть портов {s.get('net_listen', 0)}, имён в кэше DNS {s.get('dns_names', 0)}, записей в "
                   f"блок-листах {s.get('net_ioc', 0)}")
    if "crossview" in inv:
        rows = inv["crossview"]
        failed = [r["check"] for r in rows if r["status"].startswith(("не проверено", "ошибка"))]
        out.append(f"Cross-view: сравнений {len(rows) - len(failed)}, скрытых объектов {sum(r['hidden'] for r in rows)}"
                   + (f"; не выполнено: {', '.join(failed)}" if failed else ""))
    return out
