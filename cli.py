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

from avcore import config, files, jobs, quarantine, report, restorepoint, updater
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
    roots, problems = jobs.offline_targets()
    for p in problems:
        print(f"! {p}", file=sys.stderr)
    if args.list:
        for root in roots:
            print(jobs.offline_label(root))
        if not roots:
            print("Установок Windows (кроме работающей) не найдено.")
        return 0
    root = args.target or (roots[0] if len(roots) == 1 else "")
    if not root:
        print("Установок Windows (кроме работающей) не найдено — подключите диск или укажите --target."
              if not roots else f"Найдено несколько установок Windows: {', '.join(roots)} — укажите --target.",
              file=sys.stderr)
        return 2
    line_open = False

    def progress(stats: Counter, current: str) -> None:
        nonlocal line_open
        line_open = True
        print_progress(stats, current)

    def stage(text: str) -> None:
        nonlocal line_open
        sys.stderr.write(("\n" if line_open else "") + text + "\n")
        line_open = False

    try:
        result = jobs.run_offline(root, data, settings, db, quick=args.quick, max_size_mb=args.max_size or 0,
                                  workers=args.workers or 0, progress=progress, stage=stage,
                                  warn=lambda w: print("! " + w, file=sys.stderr))
    except (OSError, ValueError) as e:
        print(f"Цель {root} не открыта: {getattr(e, 'strerror', None) or e}"
              + ("" if is_admin() else " (запустите от имени администратора)"), file=sys.stderr)
        return 2
    if line_open:
        sys.stderr.write("\n")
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
    for line in q.finish_pending():
        print(line)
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


def print_alert(a) -> None:
    print(f"\n#{a.id} {a.at.replace('T', ' ')} [{SEVERITY_RU[Severity(a.severity)]}] {a.title}"
          + (f" — {a.state}" if a.state != "новое" else ""))
    if a.path:
        print(f"  {a.path}")
    for r in a.reasons[:14]:
        print(f"  - {r}")


def cmd_monitor(args, data: Path, settings: config.Settings, db: Database) -> int:
    """Монитор в реальном времени: в этой консоли (run), состояние, события, автозапуск при входе (со значком в трее)."""
    import queue
    from avcore import realtime
    if args.action == "status":
        st = realtime.state(db)
        print(f"Монитор: работает, PID {st['pid']} — {st['mode']}" if st else "Монитор: не запущен")
        for p in (st or {}).get("problems", []):
            print(f"! {p}")
        info = realtime.autostart_info()
        print("Автозапуск: " + (f"при входе в Windows{', с наивысшими правами' if info['highest'] else ''}"
                                f"{'' if info['enabled'] else ' (задача отключена)'} — {info['command']}" if info else "нет"))
        return 0
    if args.action == "events":
        for r in reversed(db.ev_list(args.limit)):
            print_alert(realtime.Alert.from_row(r))
        return 0
    if args.action in ("install", "uninstall"):
        try:
            if args.action == "uninstall":
                print("Автозапуск монитора отключён." if realtime.remove_autostart() else "Автозапуска монитора и не было.")
            else:
                exe, a = config.gui_command("--tray", "--data-dir", str(data))
                realtime.install_autostart(exe, a)
                print(f"Монитор будет запускаться при входе в Windows с наивысшими правами (значок в трее): задача "
                      f"«{realtime.TASK_NAME}». Запустить сейчас: schtasks /run /tn \"{realtime.TASK_NAME}\"")
        except OSError as e:
            print(f"Не выполнено: {e}" + ("" if is_admin() else " — запустите консоль от имени администратора"),
                  file=sys.stderr)
            return 2
        return 0
    if st := realtime.state(db):
        print(f"Монитор уже работает (PID {st['pid']}) — второй не запускается.", file=sys.stderr)
        return 2
    alerts: queue.Queue = queue.Queue()
    m = realtime.Monitor(data, settings, db, alerts.put)
    print("Запуск монитора…", file=sys.stderr)
    m.start()
    print("Ctrl+C — остановить.", file=sys.stderr)
    try:
        while True:
            try:
                a = alerts.get(timeout=1)
            except queue.Empty:
                continue
            print_alert(a)
            urgent = a.kind == "ransomware" or "resume" in a.actions       # процесс приостановлен — ждёт решения
            choices = [x for x in ("kill", "resume") if x in a.actions] if urgent else []
            if not choices:
                continue
            names = {"kill": "[з]авершить процесс", "resume": "[в]озобновить — это я"}
            try:
                answer = input("Решение: " + ", ".join(names[c] for c in choices) + "; Enter — позже: ").strip().lower()
            except EOFError:
                answer = ""
            action = {"з": "kill", "в": "resume"}.get(answer[:1])
            if action not in choices:
                continue
            try:
                print(realtime.act(db, a, action))
            except (OSError, ValueError) as e:
                print(f"Не выполнено: {e}", file=sys.stderr)
                continue
            if action == "kill" and a.finding and a.finding.get("path"):
                print(f"Файл процесса — в карантин: avscan quarantine add \"{a.finding['path']}\"")
    except KeyboardInterrupt:
        pass
    finally:
        m.stop()
    return 0


def cmd_install(args, data: Path, settings: config.Settings, db: Database) -> int:
    """Установка собранной программы (Program Files, права папок, ярлык, монитор при входе) или удаление."""
    from avcore import install
    target = Path(args.target) if args.target else None
    try:
        lines = (install.uninstall(target, data) if args.cmd == "uninstall" else
                 install.install(None, target, data, autostart=not args.no_autostart, shortcut=not args.no_shortcut))
    except (OSError, RuntimeError) as e:
        print(f"Не выполнено: {e}", file=sys.stderr)
        return 2
    for line in lines:
        print(line)
    return 0


def cmd_driver(args, data: Path, settings: config.Settings, db: Database) -> int:
    """Свой драйвер ядра (этап 15): загрузка — только в ВМ в тестовом режиме подписи, от администратора."""
    from avcore import kernel
    try:
        lines = (kernel.load(args.path) if args.action == "load" else
                 kernel.unload() if args.action == "unload" else kernel.status())
    except (OSError, RuntimeError) as e:
        print(f"Не выполнено: {e}", file=sys.stderr)
        return 2
    for line in lines:
        print(line)
    return 0


def cmd_update_program(args, data: Path, settings: config.Settings, db: Database) -> int:
    from avcore import progupdate
    if getattr(sys, "frozen", False):
        # задача запускает appvscan.exe; после переключения app ленивые импорты этого процесса брали бы файлы новой
        # версии — работаем из настоящей папки текущей версии
        real = os.path.realpath(sys.executable)
        if os.path.normcase(real) != os.path.normcase(sys.executable):
            import subprocess
            return subprocess.run([real, *sys.argv[1:]]).returncode
    action = args.action or progupdate.take_request(data) or "auto"
    try:
        st = progupdate.run(data, settings, action)
    except updater.UpdateError as e:
        print(e, file=sys.stderr)
        return 2
    if st.get("result"):
        print(st["result"])
    if st.get("error"):
        print(f"Ошибка: {st['error']}", file=sys.stderr)
        return 2
    return 0


def cmd_selftest(args, data: Path, settings: config.Settings, db: Database) -> int:
    """Новая версия перед переключением: загружаются все модули (и окно с Qt), база, правила."""
    import pkgutil
    import importlib
    import avcore
    import gui  # noqa: F401 — PySide6, design и всё, что импортирует окно
    for m in pkgutil.iter_modules(avcore.__path__, "avcore."):
        importlib.import_module(m.name)
    from tuf.api.metadata import Metadata, Root     # проверка подписей обновлений работает в этой сборке
    from avcore import updclient
    if updclient.ROOT_FILE.is_file():
        md = Metadata[Root].from_bytes(updclient.ROOT_FILE.read_bytes())
        md.signed.verify_delegate(Root.type, md.signed_bytes, md.signatures)
    db.hash_count()
    engine = YaraEngine([config.BUNDLED_RULES, data / "rules"], data / "rules.compiled")
    print(f"Антивирус {avcore.__version__}: самопроверка пройдена (YARA {engine.version}, "
          f"правил: {len(engine.files)})")
    return 0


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
    own = settings.abusech_key or os.environ.get("ABUSECH_AUTH_KEY")
    print(f"Ключ abuse.ch:       {'свой' if own else 'стандартный (abusech.key)' if config.builtin_key() else 'не задан'}")
    return 0


def main(argv: list[str] | None = None) -> int:
    utf8 = "utf-8" if os.environ.get("AV_UTF8_OUTPUT") else None     # setup.exe читает вывод как UTF-8
    for stream in (sys.stdout, sys.stderr):
        stream.reconfigure(encoding=utf8, errors="replace")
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
    m = sub.add_parser("monitor", help="монитор в реальном времени: новые файлы, шифровальщики, процессы, автозапуск")
    m.add_argument("action", nargs="?", default="run", choices=("run", "status", "events", "install", "uninstall"),
                   help="run — работать в этой консоли (по умолчанию); status — работает ли; events — последние события; "
                        "install/uninstall — запуск при входе в Windows со значком в трее (нужны права администратора)")
    m.add_argument("--limit", type=int, default=30, help="events: сколько событий показать")
    i = sub.add_parser("install", help="установить собранную программу: Program Files, папка данных только для "
                                       "администраторов, ярлык в «Пуск», монитор при входе (от администратора)")
    i.add_argument("--target", help="куда установить (по умолчанию Program Files\\Antivirus)")
    i.add_argument("--no-autostart", action="store_true", help="не запускать монитор при входе в Windows")
    i.add_argument("--no-shortcut", action="store_true", help="без ярлыка в меню «Пуск»")
    u = sub.add_parser("uninstall", help="удалить программу (данные, отчёты и карантин остаются; от администратора)")
    u.add_argument("--target", help="папка программы (по умолчанию — из записи об установке)")
    d = sub.add_parser("driver", help="свой драйвер ядра (этап 15, только виртуальная машина): load ФАЙЛ.sys | "
                                      "unload | status; загруженный драйвер сверяет и avscan rootkit")
    d.add_argument("action", choices=("load", "unload", "status"))
    d.add_argument("path", nargs="?", help="load: путь к avkm.sys (driver\build.ps1)")
    sub.add_parser("info", help="состояние баз и настроек")
    pu = sub.add_parser("update-program", help="обновить программу (подписанные выпуски); так её запускает задача "
                                               "«Antivirus Update» от SYSTEM")
    pu.add_argument("--action", choices=("auto", "check", "install"),
                    help="auto — по режиму из настроек (по умолчанию); check — только проверить; install — установить")
    sub.add_parser("selftest", help="самопроверка программы (её запускает обновление перед переключением версии)")
    args = ap.parse_args(argv)
    if args.cmd == "driver" and args.action == "load" and not args.path:
        ap.error("driver load: укажите путь к avkm.sys")

    if args.data_dir:
        os.environ["AV_DATA_DIR"] = args.data_dir
    data = config.data_dir()
    if not config.writable(data):
        print(f"Папка данных {data} доступна на запись только администраторам (так её закрывает установка) — "
              f"запустите консоль от имени администратора.", file=sys.stderr)
        return 2
    setup_logging(data, args.verbose)
    settings = config.load_settings(data)
    db = Database(data / "av.db")
    handler = {**dict.fromkeys(jobs.KINDS, cmd_job), "offline": cmd_offline, "update": cmd_update, "allow": cmd_allow, "quarantine": cmd_quarantine, "monitor": cmd_monitor, "install": cmd_install, "uninstall": cmd_install,
               "driver": cmd_driver, "info": cmd_info, "update-program": cmd_update_program,
               "selftest": cmd_selftest}[args.cmd]
    try:
        return handler(args, data, settings, db)
    except Exception:
        log.exception("Необработанная ошибка")
        return 2
    finally:
        db.close()


if __name__ == "__main__":
    sys.exit(main())
