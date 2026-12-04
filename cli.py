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

from avcore import boot, config, files, jobs, network, offline, persistence, quarantine, report, restorepoint, updater
from avcore.db import Database
from avcore.models import SEVERITY_RU, Severity
from avcore.signatures import YaraEngine
from avcore.winapi import is_admin

log = logging.getLogger("avscan")
CONSOLE_FINDINGS = 50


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
    engine, warnings, admin = jobs.prepare(data, db)
    for w in warnings:
        print("! " + w, file=sys.stderr)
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
                jobs.merge(result, persistence.scan(db, engine, max_size=max_size, workers=workers, use_cache=False,
                                               reg=t.reg, cls=offline.OfflineCollector))
                sys.stderr.write("Драйверы целевой системы…\n")
                jobs.merge(result, offline.drivers_scan(db, engine, t.reg, max_size=max_size, workers=workers))
                sys.stderr.write("Сетевые настройки целевой системы (hosts, DNS, прокси, NRPT)…\n")
                jobs.merge(result, network.scan(db, engine, max_size=max_size, workers=workers, use_cache=False,
                                           reg=t.reg, live=False))
                if offline.is_winpe():      # загружены с флешки: диски компьютера — это диски проверяемой системы
                    sys.stderr.write("Загрузочные области…\n")
                    jobs.merge(result, boot.scan(db, engine, max_size=max_size, use_cache=False))
            result.skipped += t.skipped + t.reg.problems
            info = t.info
    except (OSError, ValueError) as e:
        print(f"Цель {root} не открыта: {getattr(e, 'strerror', None) or e}"
              + ("" if admin else " (запустите от имени администратора)"), file=sys.stderr)
        return 2
    result.info = {"Доступ": "администратор" if admin else "обычный пользователь",
                   "Загрузка": "WinPE (флешка)" if offline.is_winpe() else "работающая Windows, целевой диск подключён",
                   **info, **jobs.db_info(db, engine), **result.info, "warnings": warnings}
    print(jobs.headline(result))
    for line in jobs.summaries(result):
        print(line)
    return output(result, data)


def cmd_job(args, data: Path, settings: config.Settings, db: Database) -> int:
    """quick, full, scan и проверки одного модуля — через avcore.jobs (так же их запускает GUI)."""
    paths = getattr(args, "paths", None) or []
    missing = [p for p in paths if not os.path.exists(p)]
    if missing:
        print(f"Путь не найден: {', '.join(missing)}", file=sys.stderr)
        return 2
    opts = jobs.Options(workers=getattr(args, "workers", None) or 0, max_size_mb=args.max_size or 0, use_cache=not args.no_cache,
                        no_vss=getattr(args, "no_vss", False), deep=getattr(args, "deep", False),
                        pids=getattr(args, "pid", None), paths=paths)
    line_open = False                          # строка прогресса обхода файлов ещё не закрыта переводом строки

    def progress(stats: Counter, current: str) -> None:
        nonlocal line_open
        line_open = True
        print_progress(stats, current)

    def newline() -> None:
        nonlocal line_open
        if line_open:
            sys.stderr.write("\n")
            line_open = False

    def stage(text: str) -> None:
        newline()
        sys.stderr.write(text + "\n")

    result = jobs.run(args.cmd, data, settings, db, opts, progress=progress, stage=stage,
                      warn=lambda w: (newline(), print("! " + w, file=sys.stderr)))
    newline()
    print(jobs.headline(result))
    for line in jobs.summaries(result):
        print(line)
    return output(result, data)


def cmd_update(args, data: Path, settings: config.Settings, db: Database) -> int:
    if args.key:
        settings.abusech_key = args.key.strip()
        config.save_settings(data, settings)
        print(f"Ключ abuse.ch сохранён в {data / 'settings.json'}")
    if args.yara_package:
        settings.yara_package = args.yara_package
        config.save_settings(data, settings)
    ok = jobs.update(db, data, settings, args.only, args.full,
                     say=lambda text, good: print(text, file=sys.stdout if good else sys.stderr))
    return 0 if ok else 2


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


def ask(question: str, yes: bool) -> bool:
    """Подтверждение пользователя; --yes — согласие, данное заранее."""
    if yes:
        print(f"{question} — да (--yes)")
        return True
    try:
        return input(f"{question} [д/н]: ").strip().lower() in ("д", "да", "y", "yes")
    except EOFError:
        return False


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
            print(f"№{r['id']:<4} {quarantine.QSTATE.get(r['state'], r['state']):<30} {r['added'].replace('T', ' ')}  "
                  f"{quarantine.QKIND.get(r['kind'], r['kind'])}: {r['original']}{name}\n       {r['reason'].splitlines()[0][:150]}")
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
        todo, manual = quarantine.cure_plan(findings)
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
    handler = {**dict.fromkeys(jobs.KINDS, cmd_job), "offline": cmd_offline, "update": cmd_update, "allow": cmd_allow, "quarantine": cmd_quarantine, "info": cmd_info}[args.cmd]
    try:
        return handler(args, data, settings, db)
    except Exception:
        log.exception("Необработанная ошибка")
        return 2
    finally:
        db.close()


if __name__ == "__main__":
    sys.exit(main())
