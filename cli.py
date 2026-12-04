"""avscan — консольный интерфейс антивируса.

Коды выхода (как у ClamAV): 0 — угроз нет, 1 — есть находки, 2 — ошибка.
"""
import argparse
import logging
import logging.handlers
import os
import sys
from collections import Counter
from pathlib import Path

from avcore import (boot, config, crossview, drivers, files, network, offline, persistence, processes, quarantine,
                    rawdisk, report, restorepoint, updater, vss)
from avcore.db import Database
from avcore.models import SEVERITY_RU, Severity
from avcore.signatures import YaraEngine
from avcore.winapi import enable_privilege, is_admin

log = logging.getLogger("avscan")
CONSOLE_FINDINGS = 50
QUICK_MAX_MB = 32     # быстрая проверка не читает большие установщики/архивы — они в «не удалось проверить»


def setup_logging(data: Path, verbose: bool) -> None:
    (data / "logs").mkdir(exist_ok=True)
    fh = logging.handlers.RotatingFileHandler(data / "logs" / "avscan.log", maxBytes=5 * 2**20,
                                              backupCount=3, encoding="utf-8")
    fh.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
    sh = logging.StreamHandler(sys.stderr)
    sh.setLevel(logging.DEBUG if verbose else logging.WARNING)
    sh.setFormatter(logging.Formatter("%(levelname)s: %(message)s"))
    logging.basicConfig(level=logging.DEBUG if verbose else logging.INFO, handlers=[fh, sh])


def print_progress(stats: Counter, current: str) -> None:
    line = (f"\rфайлов {stats['files']:>8} | проверено {stats['scanned']:>8} | из кэша {stats['cached']:>7}"
            f" | находок {stats['findings']:>3} | {current[-60:]}")
    sys.stderr.write(line[:160].ljust(160))
    sys.stderr.flush()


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
        warnings.append("База хешей MalwareBazaar не загружена — выполните: avscan update --key КЛЮЧ")
    if not db.driver_count():
        warnings.append("Список уязвимых и вредоносных драйверов LOLDrivers не загружен — выполните: avscan update")
    if not db.net_count():
        warnings.append("Сетевые блок-листы (ThreatFox, Spamhaus DROP) не загружены — выполните: avscan update")
    if not any(f.startswith("yara-forge") for f in engine.files):
        warnings.append("Правила YARA Forge не загружены — выполните: avscan update")
    for ns, err in engine.broken:
        warnings.append(f"Файл правил {ns} пропущен из-за ошибки: {err}")
    for w in warnings:
        print("! " + w, file=sys.stderr)
    return engine, warnings, admin


def db_info(db: Database, engine: YaraEngine) -> dict:
    return {"Хешей в базе": db.hash_count(), "Сертификатов в блок-листе": db.cert_count(),
            "Хешей драйверов LOLDrivers": db.driver_count(), "Записей в сетевых блок-листах": db.net_count(),
            "Версия правил YARA": engine.version, "Файлы правил": ", ".join(engine.files) or "нет",
            "Обновление MalwareBazaar (полное)": db.get_meta("mb_full_at", "никогда"),
            "Обновление MalwareBazaar (свежее)": db.get_meta("mb_recent_at", "никогда"),
            "Обновление YARA Forge": db.get_meta("yara_at", "никогда"),
            "Обновление LOLDrivers": db.get_meta("loldrivers_at", "никогда"),
            "Обновление ThreatFox": db.get_meta("threatfox_at", "никогда"),
            "Обновление Spamhaus DROP": db.get_meta("drop_at", "никогда")}


def run_autoruns(db: Database, engine: YaraEngine, args, settings: config.Settings, locked=None):
    sys.stderr.write("Проверка автозапуска…\n")
    return persistence.scan(db, engine, max_size=(args.max_size or settings.max_file_size_mb) * 2**20,
                            workers=args.workers or settings.worker_count(), use_cache=not args.no_cache, locked=locked)


def run_processes(db: Database, engine: YaraEngine, args, settings: config.Settings):
    sys.stderr.write("Проверка процессов и памяти…\n")
    return processes.scan(db, engine, max_size=(args.max_size or settings.max_file_size_mb) * 2**20,
                          workers=args.workers or settings.worker_count(), use_cache=not args.no_cache,
                          deep=getattr(args, "deep", False), pids=getattr(args, "pid", None))


def run_drivers(db: Database, engine: YaraEngine, args, settings: config.Settings):
    sys.stderr.write("Проверка драйверов ядра…\n")
    return drivers.scan(db, engine, max_size=(args.max_size or settings.max_file_size_mb) * 2**20,
                        workers=args.workers or settings.worker_count(), use_cache=not args.no_cache)


def run_network(db: Database, engine: YaraEngine, args, settings: config.Settings):
    sys.stderr.write("Проверка сети: соединения, открытые порты, hosts, DNS, прокси…\n")
    return network.scan(db, engine, max_size=(args.max_size or settings.max_file_size_mb) * 2**20,
                        workers=args.workers or settings.worker_count(), use_cache=not args.no_cache)


def run_rootkit(db: Database, engine: YaraEngine, args, settings: config.Settings):
    sys.stderr.write("Поиск скрытого (cross-view: процессы, перехваты, службы, задачи, файлы, реестр)…\n")
    return crossview.scan(db, engine, max_size=(args.max_size or settings.max_file_size_mb) * 2**20,
                          workers=args.workers or settings.worker_count(), use_cache=not args.no_cache)


def run_boot(db: Database, engine: YaraEngine, args, settings: config.Settings):
    sys.stderr.write("Проверка загрузочных областей (MBR, GPT, VBR, раздел EFI, записи загрузки UEFI)…\n")
    return boot.scan(db, engine, max_size=(args.max_size or settings.max_file_size_mb) * 2**20,
                     use_cache=not args.no_cache)


def output(result, data: Path) -> int:
    """Итоги в консоль + отчёты HTML/JSON. Код выхода: 1 — есть находки."""
    ordered = sorted(result.findings, key=lambda f: (-f.severity, -f.confidence, f.path))
    for f in ordered[:CONSOLE_FINDINGS]:
        print(f"\n[{SEVERITY_RU[f.severity]} {f.confidence}%] {f.title}\n  {f.path}")
        for r in f.reasons:
            print(f"  - {r}")
    if len(ordered) > CONSOLE_FINDINGS:
        print(f"\n… и ещё {len(ordered) - CONSOLE_FINDINGS} находок — см. отчёт")
    if not ordered:
        print("Угроз не найдено.")
    else:
        print("\nЛечение: avscan quarantine report — спросит про каждую находку; всё можно вернуть (restore).")
    html_path, json_path = report.write_reports(result, data / "reports")
    print(f"\nОтчёт: {html_path}\nJSON:  {json_path}")
    return 1 if result.findings else 0


def merge(result, extra) -> None:
    """Добавить результат проверки автозапуска/процессов/драйверов к результату сканера файлов."""
    result.findings += extra.findings
    result.info.update(extra.info)
    result.skipped += extra.skipped
    result.inventory.update(extra.inventory)
    result.stats.update({k: v for k, v in extra.stats.items() if k not in ("findings", "skipped")})
    result.stats["findings"], result.stats["skipped"] = len(result.findings), len(result.skipped)
    result.finished = extra.finished


def autoruns_summary(result) -> str:
    inv = result.inventory.get("autoruns", [])
    other = sum(1 for i in inv if not i["ms"])
    return (f"Автозапуск: записей {len(inv)} (не Microsoft: {other}), файлов проверено "
            f"{result.stats.get('autoruns_files', 0)}")


def processes_summary(result) -> str:
    inv = result.inventory.get("processes", [])
    s = result.stats
    return (f"Процессы: {len(inv)} (не Microsoft: {sum(1 for i in inv if not i['ms'])}), память прочитана у "
            f"{s.get('processes_memory', 0)}, модулей {s.get('modules', 0)} (файлов проверено "
            f"{s.get('modules_files', 0)}), памяти через YARA {s.get('memory_bytes', 0) // 2**20} МБ")


def drivers_summary(result) -> str:
    inv = result.inventory.get("drivers", [])
    return (f"Драйверы: загружено {len(inv)} (не Microsoft: {sum(1 for i in inv if not i['ms'])}), "
            f"из списка LOLDrivers: {result.stats.get('drivers_lol', 0)}")


def network_summary(result) -> str:
    s = result.stats
    listed = sum(1 for c in result.inventory.get("net_conns", []) if c["listed"])
    return (f"Сеть: соединений и портов {s.get('net_conns', 0)} (с адресами из блок-листов {listed}), открытых в сеть "
            f"портов {s.get('net_listen', 0)}, имён в кэше DNS {s.get('dns_names', 0)}, записей в блок-листах "
            f"{s.get('net_ioc', 0)}")


def rootkit_summary(result) -> str:
    rows = result.inventory.get("crossview", [])
    hidden = sum(r["hidden"] for r in rows)
    skipped = [r["check"] for r in rows if r["status"].startswith(("не проверено", "ошибка"))]
    return (f"Cross-view: сравнений {len(rows) - len(skipped)}, скрытых объектов {hidden}"
            + (f"; не выполнено: {', '.join(skipped)}" if skipped else ""))


def boot_summary(result) -> str:
    s, info = result.stats, result.info
    return (f"Загрузка: прошивка {info.get('Тип прошивки', '?')}, Secure Boot {info.get('Secure Boot', '?')}, "
            f"областей проверено {s.get('boot_areas', 0)}, файлов в разделе EFI {s.get('esp_files', 0)}")


def cmd_boot(args, data: Path, settings: config.Settings, db: Database) -> int:
    engine, warnings, admin = prepare(data, db)
    if not admin:
        warnings.append("Без прав администратора проверяются только тип прошивки, Secure Boot и разметка дисков "
                        "по данным Windows: MBR, GPT, VBR, раздел EFI и записи загрузки UEFI не читаются.")
        print("! " + warnings[-1], file=sys.stderr)
    result = run_boot(db, engine, args, settings)
    result.info = {"Доступ": "администратор" if admin else "обычный пользователь", **db_info(db, engine),
                   **result.info, "warnings": warnings}
    print(f"{boot_summary(result)}, не удалось проверить {len(result.skipped)}")
    return output(result, data)


def cmd_offline(args, data: Path, settings: config.Settings, db: Database) -> int:
    """Офлайн-проверка Windows, которая не запущена: с флешки WinPE или диск, подключённый к этому компьютеру."""
    roots, problems = offline.find_targets()
    for p in problems:
        print(f"! {p.path}: {p.reason}", file=sys.stderr)
    if args.list:
        for root in roots:
            try:
                info = offline.describe(offline.OfflineRegistry(os.path.join(root, "Windows")))
                print(f"{root}  {info['Система']}, компьютер {info['Имя компьютера']}")
            except (OSError, ValueError) as e:
                print(f"{root}  реестр не прочитан: {getattr(e, 'strerror', None) or e}")
        if not roots:
            print("Установок Windows (кроме работающей) не найдено.")
        return 0
    root = args.target or (roots[0] if len(roots) == 1 else "")
    if not root:
        print("Установок Windows (кроме работающей) не найдено — подключите диск или укажите --target."
              if not roots else f"Найдено несколько установок Windows: {', '.join(roots)} — укажите --target.",
              file=sys.stderr)
        return 2
    engine, warnings, admin = prepare(data, db)
    warnings.append("Офлайн-проверка: процессы, память, перехваты функций и сетевые соединения не проверяются — "
                    "система не запущена. Кэш проверенных файлов не используется: его могли заполнить, пока в "
                    "системе работал руткит.")
    max_size = (args.max_size or settings.max_file_size_mb) * 2**20
    workers = args.workers or settings.worker_count()
    try:
        with offline.open_target(root, workers) as t:
            print(f"Цель: {t.root} — {t.info['Система']}, компьютер {t.info['Имя компьютера']}", file=sys.stderr)
            targets = files.quick_targets() if args.quick else [files.Target(t.root)]
            result = files.scan(targets, db=db, yara_engine=engine, profile="offline", quick_filter=args.quick,
                                max_size=max_size, workers=workers, use_cache=False, exclude=[str(data)],
                                progress=print_progress)
            sys.stderr.write("\n")
            if not result.interrupted:
                sys.stderr.write("Автозапуск целевой системы (реестр из файлов кустов, задачи, WMI)…\n")
                merge(result, persistence.scan(db, engine, max_size=max_size, workers=workers, use_cache=False,
                                               reg=t.reg, cls=offline.OfflineCollector))
                sys.stderr.write("Драйверы целевой системы…\n")
                merge(result, offline.drivers_scan(db, engine, t.reg, max_size=max_size, workers=workers))
                sys.stderr.write("Сетевые настройки целевой системы (hosts, DNS, прокси, NRPT)…\n")
                merge(result, network.scan(db, engine, max_size=max_size, workers=workers, use_cache=False,
                                           reg=t.reg, live=False))
                if offline.is_winpe():      # загружены с флешки: диски компьютера — это диски проверяемой системы
                    merge(result, run_boot(db, engine, args, settings))
            result.skipped += t.skipped + t.reg.problems
            info = t.info
    except (OSError, ValueError) as e:
        print(f"Цель {root} не открыта: {getattr(e, 'strerror', None) or e}"
              + ("" if admin else " (запустите от имени администратора)"), file=sys.stderr)
        return 2
    result.info = {"Доступ": "администратор" if admin else "обычный пользователь",
                   "Загрузка": "WinPE (флешка)" if offline.is_winpe() else "работающая Windows, целевой диск подключён",
                   **info, **db_info(db, engine), **result.info, "warnings": warnings}
    s = result.stats
    dur = (result.finished - result.started).total_seconds()
    print(f"Готово за {dur:.0f} с: файлов {s.get('files', 0)}, проверено {s.get('scanned', 0)}, "
          f"не удалось проверить {s.get('skipped', 0)}" + (" — ПРЕРВАНО" if result.interrupted else ""))
    if "autoruns" in result.inventory:
        print(autoruns_summary(result))
    if "drivers" in result.inventory:
        print(f"Драйверы целевой системы: {len(result.inventory['drivers'])}, из списка LOLDrivers: "
              f"{s.get('drivers_lol', 0)}")
    if "boot" in result.inventory:
        print(boot_summary(result))
    return output(result, data)


def cmd_rootkit(args, data: Path, settings: config.Settings, db: Database) -> int:
    engine, warnings, admin = prepare(data, db)
    if not admin:
        warnings.append("Без прав администратора не сравниваются файлы и реестр с диском, задачи планировщика, "
                        "перехваты в процессах служб и других пользователей.")
        print("! " + warnings[-1], file=sys.stderr)
    result = run_rootkit(db, engine, args, settings)
    result.info = {"Доступ": "администратор" if admin else "обычный пользователь", **db_info(db, engine),
                   "warnings": warnings}
    dur = (result.finished - result.started).total_seconds()
    print(f"Готово за {dur:.0f} с. {rootkit_summary(result)}, не удалось проверить {len(result.skipped)}")
    return output(result, data)


def cmd_drivers(args, data: Path, settings: config.Settings, db: Database) -> int:
    engine, warnings, admin = prepare(data, db)
    result = run_drivers(db, engine, args, settings)
    result.info = {"Доступ": "администратор" if admin else "обычный пользователь", **db_info(db, engine),
                   **result.info, "warnings": warnings}
    dur = (result.finished - result.started).total_seconds()
    print(f"Готово за {dur:.0f} с. {drivers_summary(result)}, не удалось проверить {len(result.skipped)}")
    return output(result, data)


def cmd_network(args, data: Path, settings: config.Settings, db: Database) -> int:
    engine, warnings, admin = prepare(data, db)
    if not admin:
        warnings.append("Без прав администратора не читается кэш DNS: домены, к которым обращался компьютер, не "
                        "сверяются с блок-листами (адреса соединений сверяются).")
        print("! " + warnings[-1], file=sys.stderr)
    result = run_network(db, engine, args, settings)
    result.info = {"Доступ": "администратор" if admin else "обычный пользователь", **db_info(db, engine),
                   **result.info, "warnings": warnings}
    print(f"{network_summary(result)}, не удалось проверить {len(result.skipped)}")
    return output(result, data)


def cmd_memory(args, data: Path, settings: config.Settings, db: Database) -> int:
    engine, warnings, admin = prepare(data, db)
    if not admin:
        warnings.append("Без прав администратора память процессов служб, других пользователей и программ, "
                        "запущенных от администратора, не читается.")
        print("! " + warnings[-1], file=sys.stderr)
    result = run_processes(db, engine, args, settings)
    result.info = {"Доступ": "администратор, SeDebugPrivilege" if admin else "обычный пользователь",
                   **db_info(db, engine), "warnings": warnings}
    dur = (result.finished - result.started).total_seconds()
    print(f"Готово за {dur:.0f} с. {processes_summary(result)}, не удалось проверить {len(result.skipped)}")
    return output(result, data)


def cmd_autoruns(args, data: Path, settings: config.Settings, db: Database) -> int:
    engine, warnings, admin = prepare(data, db)
    result = run_autoruns(db, engine, args, settings)
    result.info = {"Доступ": "администратор" if admin else "обычный пользователь", **db_info(db, engine),
                   "warnings": warnings}
    dur = (result.finished - result.started).total_seconds()
    print(f"Готово за {dur:.0f} с. {autoruns_summary(result)}, не удалось проверить {len(result.skipped)}")
    return output(result, data)


def cmd_scan(args, data: Path, settings: config.Settings, db: Database) -> int:
    engine, warnings, admin = prepare(data, db)

    if args.cmd == "quick":
        targets, quick = files.quick_targets(), True
    elif args.cmd == "full":
        targets, quick = files.full_targets(), False
    else:
        missing = [p for p in args.paths if not os.path.exists(p)]
        if missing:
            print(f"Путь не найден: {', '.join(missing)}", file=sys.stderr)
            return 2
        targets, quick = [files.Target(p) for p in args.paths], False

    max_mb = args.max_size or (min(QUICK_MAX_MB, settings.max_file_size_mb) if quick else settings.max_file_size_mb)
    max_size = max_mb * 2**20
    workers = args.workers or settings.worker_count()
    # Занятые файлы: только от администратора и не в быстрой проверке (теневая копия — секунды и место на диске)
    snapshots = raw = locked = None
    if admin and not quick:
        snapshots = None if args.no_vss else vss.Snapshots()
        raw = rawdisk.RawReader()
        locked = files.LockedReader(snapshots, raw)
    access = ("администратор, SeBackupPrivilege" if admin else "обычный пользователь") + \
             ("; занятые файлы — " + ("MFT" if args.no_vss else "теневая копия, при отказе MFT") if locked else "")
    log.info("Скан %s: %d целей, потоков %d, кэш %s, доступ: %s", args.cmd, len(targets), workers,
             not args.no_cache, access)
    try:
        result = files.scan(targets, db=db, yara_engine=engine, profile=args.cmd, quick_filter=quick,
                            max_size=max_size, workers=workers, use_cache=not args.no_cache,
                            exclude=[str(data)], progress=print_progress, locked=locked)
        sys.stderr.write("\n")
        if args.cmd != "scan" and not result.interrupted:   # быстрая и полная: + автозапуск, процессы, драйверы, загрузка
            merge(result, run_autoruns(db, engine, args, settings, locked))
            merge(result, run_processes(db, engine, args, settings))
            merge(result, run_drivers(db, engine, args, settings))
            merge(result, run_boot(db, engine, args, settings))
            merge(result, run_network(db, engine, args, settings))
            if args.cmd == "full":
                merge(result, run_rootkit(db, engine, args, settings))
    finally:
        if snapshots:
            snapshots.close()
        if raw:
            raw.close()
    for e in snapshots.errors if snapshots else []:
        warnings.append(f"Теневая копия не создана ({e}) — занятые файлы прочитаны напрямую через MFT.")
        print("! " + warnings[-1], file=sys.stderr)
    result.info = {"Доступ": access, **db_info(db, engine), **result.info, "warnings": warnings}

    s = result.stats
    dur = (result.finished - result.started).total_seconds()
    print(f"Готово за {dur:.0f} с: файлов {s.get('files', 0)}, проверено {s.get('scanned', 0)}, "
          f"из кэша {s.get('cached', 0)}, не удалось проверить {s.get('skipped', 0)}"
          + (" — ПРЕРВАНО" if result.interrupted else ""))
    if "autoruns" in result.inventory:
        print(autoruns_summary(result))
    if "processes" in result.inventory:
        print(processes_summary(result))
    if "drivers" in result.inventory:
        print(drivers_summary(result))
    if "boot" in result.inventory:
        print(boot_summary(result))
    if "net_conns" in result.inventory:
        print(network_summary(result))
    if "crossview" in result.inventory:
        print(rootkit_summary(result))
    return output(result, data)


def cmd_update(args, data: Path, settings: config.Settings, db: Database) -> int:
    from datetime import datetime, timezone
    if args.key:
        settings.abusech_key = args.key.strip()
        config.save_settings(data, settings)
        print(f"Ключ abuse.ch сохранён в {data / 'settings.json'}")
    if args.yara_package:
        settings.yara_package = args.yara_package
        config.save_settings(data, settings)
    key = settings.abusech_key or os.environ.get("ABUSECH_AUTH_KEY", "")
    failed = False
    if args.only in (None, "yara"):
        try:
            path = updater.update_yara(data / "rules", settings.yara_package)
            db.set_meta("yara_at", datetime.now(timezone.utc).isoformat(timespec="seconds"))
            print(f"YARA Forge ({settings.yara_package}): {path}")
        except updater.UpdateError as e:
            print(f"YARA Forge: {e}", file=sys.stderr)
            failed = True
    if args.only in (None, "hashes"):
        try:
            r = updater.update_hashes(db, key, data, force_full=args.full)
            print(f"MalwareBazaar {r['file']}: записей {r['records']}, новых хешей {r['added']}, всего {r['total']}")
            print(f"Блок-лист сертификатов abuse.ch: {updater.update_certs(db, key, data)} отпечатков")
        except updater.UpdateError as e:
            print(f"MalwareBazaar: {e}", file=sys.stderr)
            failed = True
    if args.only in (None, "network"):
        try:
            got = updater.update_network(db, key, data)
            print("Сетевые блок-листы: " + "; ".join(f"{k} — {v}" for k, v in got.items()))
        except updater.UpdateError as e:
            print(f"Сетевые блок-листы: {e}", file=sys.stderr)
            failed = True
    if args.only in (None, "loldrivers"):
        try:
            print(f"LOLDrivers: {updater.update_loldrivers(db, data)} хешей уязвимых и вредоносных драйверов")
        except updater.UpdateError as e:
            print(f"LOLDrivers: {e}", file=sys.stderr)
            failed = True
    return 2 if failed else 0


def cmd_allow(args, data: Path, settings: config.Settings, db: Database) -> int:
    """Список разрешённых файлов (ложные срабатывания) — по SHA-256 содержимого, не по пути."""
    if args.action == "list":
        rows = db.allow_list()
        for sha256, note, added in rows:
            print(f"{sha256.hex()}  {added}  {note}")
        if not rows:
            print("Список разрешённых пуст.")
        return 0
    if not args.target:
        print("Укажите файл или SHA-256.", file=sys.stderr)
        return 2
    if os.path.isfile(args.target):
        sha256, md5 = files.hash_file(args.target)
    else:
        try:
            sha256, md5 = bytes.fromhex(args.target), b""
        except ValueError:
            sha256 = b""
        if len(sha256) != 32:
            print("Это не файл и не SHA-256.", file=sys.stderr)
            return 2
    if args.action == "remove":
        print("Удалено из разрешённых." if db.allow_remove(sha256) else "Такого хеша в списке нет.")
        return 0
    known = db.lookup_hash(sha256, md5)
    if known and not args.force:
        print(f"Отказ: файл совпадает с известным ВПО ({known[1]}: {known[0] or 'без имени'}). "
              f"Если уверены — повторите с --force.", file=sys.stderr)
        return 2
    db.allow_add(sha256, args.note or os.path.basename(args.target))
    print(f"Разрешён: {sha256.hex()} (при изменении файла он будет проверен заново)")
    return 0


QSTATE = {"quarantined": "в карантине", "pending_reboot": "удалится при перезагрузке",
          "copied": "копия есть, оригинал на месте", "restored": "восстановлен", "deleted": "удалён навсегда",
          "copying": "не завершено"}
QKIND = {"file": "файл", "regvalue": "значение реестра", "service": "служба", "task": "задача"}


def ask(question: str, yes: bool) -> bool:
    """Подтверждение пользователя; --yes — согласие, данное заранее."""
    if yes:
        print(f"{question} — да (--yes)")
        return True
    try:
        return input(f"{question} [д/н]: ").strip().lower() in ("д", "да", "y", "yes")
    except EOFError:
        return False


def cure_plan(findings: list[dict]) -> tuple[list[tuple[dict, str]], list[tuple[dict, str]]]:
    """Находки отчёта → ([(находка, «entry» | «file»)] — что можно сделать, [(находка, почему только вручную)]).
    Сначала отключаются записи автозапуска, потом файлы — чтобы запись не запустила файл снова."""
    rank = {s.name: s for s in Severity}
    entries, filelist, manual = [], [], []
    for f in sorted(findings, key=lambda f: -rank.get(f["severity"], 0)):
        plan = quarantine.entry_plan(f["evidence"]) if f["module"] == "autoruns" else None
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


def restore_point(args) -> bool:
    """Точка восстановления перед первым изменением → продолжать ли."""
    if args.no_restore_point:
        print("Точка восстановления не создаётся (--no-restore-point).")
        return True
    print("Создание точки восстановления Windows…")
    ok, msg = restorepoint.create("Антивирус: перед лечением")
    print(("Точка восстановления: " if ok else "! Точка восстановления не создана: ") + msg)
    return ok or ask("Продолжить без точки восстановления? Всё, что попадёт в карантин, можно вернуть командой "
                     "avscan quarantine restore.", args.yes)


def cmd_quarantine(args, data: Path, settings: config.Settings, db: Database) -> int:
    import json
    q = quarantine.Quarantine(data, db)
    if args.action == "list":
        rows = q.items()
        for r in rows:
            name = f" → {r['name']}" if r["name"] else ""
            print(f"№{r['id']:<4} {QSTATE.get(r['state'], r['state']):<30} {r['added'].replace('T', ' ')}  "
                  f"{QKIND.get(r['kind'], r['kind'])}: {r['original']}{name}\n       {r['reason'].splitlines()[0][:150]}")
        if not rows:
            print("Карантин пуст.")
        return 0
    if args.action in ("restore", "delete"):
        try:
            ids = [int(x.lstrip("№#")) for x in args.targets]
        except ValueError:
            print("Укажите номера из avscan quarantine list.", file=sys.stderr)
            return 2
        failed = not ids
        for qid in ids:
            try:
                if args.action == "restore":
                    print(f"№{qid}: {q.restore(qid, args.to, args.overwrite, args.allow)}")
                elif ask(f"Удалить №{qid} из карантина навсегда? Вернуть будет нельзя.", args.yes):
                    print(q.forget(qid))
            except quarantine.QuarantineError as e:
                print(f"№{qid}: {e}", file=sys.stderr)
                failed = True
        return 2 if failed else 0

    if args.action == "add":
        if not args.targets:
            print("Укажите файлы.", file=sys.stderr)
            return 2
        todo = [({"title": "Помещён в карантин вручную", "path": os.path.abspath(p), "severity": "INFO",
                  "reasons": ["файл выбрал пользователь"], "evidence": {}}, "file") for p in args.targets]
        manual = []
    else:
        reports = sorted((data / "reports").glob("scan-*.json"), key=lambda p: p.stat().st_mtime)
        path = Path(args.targets[0]) if args.targets else (reports[-1] if reports else None)
        if path is None:
            print("Отчётов нет — сначала проверка (avscan quick).", file=sys.stderr)
            return 2
        findings = json.loads(path.read_text(encoding="utf-8"))["findings"]
        todo, manual = cure_plan(findings)
        print(f"Отчёт: {path}\nНаходок: {len(findings)}; можно отключить или поместить в карантин: {len(todo)}; "
              f"только вручную: {len(manual)}")

    def kill(procs) -> bool:
        if args.kill or args.yes:
            return args.kill
        return ask("Файл занят процессом: " + ", ".join(f"{n} (PID {p})" for p, n in procs) + ". Завершить его?", False)

    point, done, failed = None, 0, 0
    for f, how in todo:
        sev = SEVERITY_RU[Severity[f["severity"]]]
        print(f"\n[{sev}] {f['title']}\n  {f['path']}")
        for r in f["reasons"][:5]:
            print(f"  - {r}")
        if not ask("Отключить запись автозапуска?" if how == "entry" else "Поместить файл в карантин?", args.yes):
            continue
        if point is None:
            point = restore_point(args)
        if not point:
            print("Отменено: без точки восстановления ничего не меняется.")
            return 2
        reason = "\n".join([f["title"], *f["reasons"]])
        try:
            r = q.add_entry(f["evidence"], f["path"], reason, kill) if how == "entry" else q.add_file(f["path"], reason, kill)
            print(f"  → №{r.id}: {r.message}")
            done += 1
        except quarantine.QuarantineError as e:
            print(f"  ! не выполнено: {e}", file=sys.stderr)
            failed += 1
    if manual:
        print("\nТолько вручную:")
        for f, why in manual:
            print(f"  [{SEVERITY_RU[Severity[f['severity']]]}] {f['title']} — {why}")
    print(f"\nВыполнено: {done}, не выполнено: {failed}. Список: avscan quarantine list; вернуть: avscan quarantine "
          f"restore №")
    return 2 if failed else 0


def cmd_info(args, data: Path, settings: config.Settings, db: Database) -> int:
    engine = YaraEngine([config.BUNDLED_RULES, data / "rules"], data / "rules.compiled")
    print(f"Папка данных:        {data}")
    print(f"Права администратора: {'да' if is_admin() else 'нет'}")
    print(f"Хешей в базе:        {db.hash_count()}")
    print(f"Блок-лист сертиф.:   {db.cert_count()} (обновлён {db.get_meta('cscb_at', 'никогда')})")
    print(f"MalwareBazaar:       полное {db.get_meta('mb_full_at', 'никогда')}, свежее {db.get_meta('mb_recent_at', 'никогда')}")
    print(f"LOLDrivers:          {db.driver_count()} хешей (обновлён {db.get_meta('loldrivers_at', 'никогда')})")
    print(f"YARA:                версия {engine.version}, файлы: {', '.join(engine.files) or 'нет'}")
    for ns, err in engine.broken:
        print(f"  пропущен {ns}: {err}")
    print(f"Ключ abuse.ch:       {'задан' if settings.abusech_key or os.environ.get('ABUSECH_AUTH_KEY') else 'не задан'}")
    return 0


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        stream.reconfigure(errors="replace")
    ap = argparse.ArgumentParser(prog="avscan", description="Антивирусный сканер: хеши, YARA, подписи, PE-эвристика, "
                                                         "автозапуск, процессы и память, драйверы, руткиты")
    ap.add_argument("--data-dir", help="папка данных (по умолчанию %%ProgramData%%\\Antivirus)")
    ap.add_argument("-v", "--verbose", action="store_true")
    sub = ap.add_subparsers(dest="cmd", required=True)

    def scan_opts(p):
        p.add_argument("--workers", type=int, help="число потоков (по умолчанию 2×CPU, максимум 32)")
        p.add_argument("--max-size", type=int, help="лимит размера файла, МБ")
        p.add_argument("--no-cache", action="store_true", help="перепроверить всё, игнорируя кэш")
        p.add_argument("--no-vss", action="store_true",
                       help="не создавать теневую копию: занятые файлы читать только через MFT")

    scan_opts(sub.add_parser("quick", help="быстрая проверка типичных мест заражения"))
    scan_opts(sub.add_parser("full", help="полная проверка всех локальных дисков + поиск скрытого (rootkit)"))
    p = sub.add_parser("scan", help="проверить указанные файлы/папки (все типы файлов)")
    p.add_argument("paths", nargs="+")
    scan_opts(p)
    p = sub.add_parser("autoruns", help="проверить автозапуск: Run, службы, драйверы, задачи, WMI, IFEO, LSA…")
    p.add_argument("--workers", type=int, help="число потоков")
    p.add_argument("--max-size", type=int, help="лимит размера файла, МБ")
    p.add_argument("--no-cache", action="store_true", help="перепроверить файлы, игнорируя кэш")
    p = sub.add_parser("memory", help="проверить процессы и их память: внедрённый код, подмена образа, модули")
    p.add_argument("--deep", action="store_true",
                   help="ещё и YARA по данным процессов (не только по исполняемой памяти) — дольше")
    p.add_argument("--pid", type=int, nargs="+", help="проверить только эти процессы")
    p.add_argument("--workers", type=int, help="число потоков")
    p.add_argument("--max-size", type=int, help="лимит размера файла, МБ")
    p.add_argument("--no-cache", action="store_true", help="перепроверить файлы, игнорируя кэш")
    p = sub.add_parser("drivers", help="проверить драйверы ядра: подпись, файл на диске, список LOLDrivers, Code Integrity")
    p.add_argument("--workers", type=int, help="число потоков")
    p.add_argument("--max-size", type=int, help="лимит размера файла, МБ")
    p.add_argument("--no-cache", action="store_true", help="перепроверить файлы, игнорируя кэш")
    p = sub.add_parser("rootkit", help="поиск скрытого (руткитов): процессы, перехваты функций, скрытые DLL, службы, "
                                       "задачи, файлы и реестр — сравнением двух способов чтения")
    p.add_argument("--workers", type=int, help="число потоков")
    p.add_argument("--max-size", type=int, help="лимит размера файла, МБ")
    p.add_argument("--no-cache", action="store_true", help="перепроверить файлы, игнорируя кэш")
    p = sub.add_parser("boot", help="проверить загрузочные области: MBR, GPT, VBR, раздел EFI, записи загрузки UEFI, "
                                    "Secure Boot (буткиты)")
    p.add_argument("--max-size", type=int, help="лимит размера файла, МБ")
    p.add_argument("--no-cache", action="store_true", help="перепроверить файлы, игнорируя кэш")
    p = sub.add_parser("network", help="проверить сеть: соединения и открытые порты (с процессами), адреса и домены "
                                       "по блок-листам, файл hosts, DNS-серверы, прокси, правила NRPT")
    p.add_argument("--workers", type=int, help="число потоков")
    p.add_argument("--max-size", type=int, help="лимит размера файла, МБ")
    p.add_argument("--no-cache", action="store_true", help="перепроверить файлы, игнорируя кэш")
    p = sub.add_parser("offline", help="офлайн-проверка Windows, которая не запущена (с флешки WinPE или диск, "
                                       "подключённый к этому компьютеру): файлы, автозапуск, драйверы, загрузка")
    p.add_argument("--target", help="корень диска проверяемой Windows, например E:\\ (по умолчанию — найти самому)")
    p.add_argument("--list", action="store_true", help="только показать найденные установки Windows")
    p.add_argument("--quick", action="store_true", help="только типичные места заражения, а не весь диск")
    p.add_argument("--workers", type=int, help="число потоков")
    p.add_argument("--max-size", type=int, help="лимит размера файла, МБ")
    p.add_argument("--no-cache", action="store_true", help=argparse.SUPPRESS)   # офлайн кэш не используется всегда
    u = sub.add_parser("update", help="обновить базы")
    u.add_argument("--key", help="Auth-Key abuse.ch (сохраняется в настройках)")
    u.add_argument("--full", action="store_true", help="принудительно скачать полный дамп MalwareBazaar")
    u.add_argument("--yara-package", choices=updater.YARA_PACKAGES, help="пакет YARA Forge")
    u.add_argument("--only", choices=("hashes", "yara", "loldrivers", "network"))
    a = sub.add_parser("allow", help="разрешённые файлы (ложные срабатывания)")
    a.add_argument("action", choices=("add", "remove", "list"))
    a.add_argument("target", nargs="?", help="путь к файлу или SHA-256")
    a.add_argument("--note", help="комментарий")
    a.add_argument("--force", action="store_true", help="разрешить даже известное ВПО")
    q = sub.add_parser("quarantine", help="карантин: поместить, вернуть, удалить; лечение по отчёту проверки")
    q.add_argument("action", choices=("report", "add", "list", "restore", "delete"),
                   help="report [ОТЧЁТ.json] — пройти находки отчёта (по умолчанию последнего); add ФАЙЛ… — файлы; "
                        "list — содержимое; restore №… — вернуть; delete №… — удалить копию навсегда")
    q.add_argument("targets", nargs="*", help="файлы, отчёт или номера")
    q.add_argument("--yes", action="store_true", help="не спрашивать: согласие на всё предложенное")
    q.add_argument("--kill", action="store_true", help="завершать процессы, запущенные из помещаемого файла")
    q.add_argument("--no-restore-point", action="store_true", help="не создавать точку восстановления Windows")
    q.add_argument("--to", help="restore: в эту папку, а не на прежнее место")
    q.add_argument("--overwrite", action="store_true", help="restore: заменить существующий файл или значение")
    q.add_argument("--allow", action="store_true", help="restore: добавить файл в разрешённые (ложное срабатывание)")
    sub.add_parser("info", help="состояние баз и настроек")
    args = ap.parse_args(argv)

    if args.data_dir:
        os.environ["AV_DATA_DIR"] = args.data_dir
    data = config.data_dir()
    setup_logging(data, args.verbose)
    settings = config.load_settings(data)
    db = Database(data / "av.db")
    handler = {"quick": cmd_scan, "full": cmd_scan, "scan": cmd_scan, "autoruns": cmd_autoruns, "memory": cmd_memory,
               "drivers": cmd_drivers, "rootkit": cmd_rootkit, "boot": cmd_boot, "network": cmd_network, "offline": cmd_offline, "update": cmd_update, "allow": cmd_allow, "quarantine": cmd_quarantine, "info": cmd_info}[args.cmd]
    try:
        return handler(args, data, settings, db)
    except Exception:
        log.exception("Необработанная ошибка")
        return 2
    finally:
        db.close()


if __name__ == "__main__":
    sys.exit(main())
