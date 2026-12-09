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

from avcore import APP_NAME, config, files, i18n, jobs, quarantine, report, restorepoint, updater
from avcore.db import Database
from avcore.i18n import tr
from avcore.models import SEVERITY_NAME, Severity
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
    line = tr(f"\rфайлов {stats['files']:>8} | проверено {stats['scanned']:>8} | из кэша {stats['cached']:>7}"
              f" | находок {stats['findings']:>3} | {current[-60:]}",
              f"\rfiles {stats['files']:>8} | scanned {stats['scanned']:>8} | cached {stats['cached']:>7}"
              f" | findings {stats['findings']:>3} | {current[-60:]}")
    sys.stderr.write(line[:160].ljust(160))
    sys.stderr.flush()


def output(result, data: Path) -> int:
    """Итоги в консоль + отчёты HTML/JSON. Код выхода: 1 — есть находки."""
    ordered = sorted(result.findings, key=lambda f: (-f.severity, -f.confidence, f.path))
    for f in ordered[:CONSOLE_FINDINGS]:
        print(f"\n[{SEVERITY_NAME[f.severity]} {f.confidence}%] {f.title}\n  {f.path}")
        for r in f.reasons:
            print(f"  - {r}")
    if len(ordered) > CONSOLE_FINDINGS:
        more = len(ordered) - CONSOLE_FINDINGS
        print(tr(f"\n… и ещё {more} находок — см. отчёт", f"\n… and {more} more findings — see the report"))
    if not ordered:
        print(tr("Угроз не найдено.", "No threats found."))
    else:
        print(tr("\nЛечение: avscan quarantine report — спросит про каждую находку; всё можно вернуть (restore).",
                 "\nTo clean up: avscan quarantine report — it asks about each finding; everything can be restored "
                 "(restore)."))
    html_path, json_path = report.write_reports(result, data / "reports")
    print(tr(f"\nОтчёт: {html_path}\nJSON:  {json_path}", f"\nReport: {html_path}\nJSON:   {json_path}"))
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
            print(tr("Установок Windows (кроме работающей) не найдено.",
                     "No Windows installations found (other than the running one)."))
        return 0
    root = args.target or (roots[0] if len(roots) == 1 else "")
    if not root:
        print(tr("Установок Windows (кроме работающей) не найдено — подключите диск или укажите --target.",
                 "No Windows installations found (other than the running one) — connect the disk or use --target.")
              if not roots else tr(f"Найдено несколько установок Windows: {', '.join(roots)} — укажите --target.",
                                   f"Found several Windows installations: {', '.join(roots)} — use --target."),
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
        why = getattr(e, 'strerror', None) or e
        print(tr(f"Цель {root} не открыта: {why}", f"Could not open {root}: {why}")
              + ("" if is_admin() else tr(" (запустите от имени администратора)", " (run as administrator)")),
              file=sys.stderr)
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
        print(tr(f"Путь не найден: {', '.join(missing)}", f"Path not found: {', '.join(missing)}"), file=sys.stderr)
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
        print(tr(f"Ключ abuse.ch сохранён в {data / 'settings.json'}", f"abuse.ch key saved to {data / 'settings.json'}"))
    if args.yara_package:
        settings.yara_package = args.yara_package
        config.save_settings(data, settings)
    ok = jobs.update(db, data, settings, args.only, args.full,
                     say=lambda text, good: print(text, file=sys.stdout if good else sys.stderr), direct=args.direct)
    return 0 if ok else 2


def cmd_allow(args, data: Path, settings: config.Settings, db: Database) -> int:
    """Список разрешённых файлов (ложные срабатывания) — по SHA-256 содержимого, не по пути."""
    if args.action == "list":
        rows = db.allow_list()
        for sha256, note, added in rows:
            print(f"{sha256.hex()}  {added}  {note}")
        if not rows:
            print(tr("Список разрешённых пуст.", "The allowed list is empty."))
        return 0
    if not args.target:
        print(tr("Укажите файл или SHA-256.", "Specify a file or SHA-256."), file=sys.stderr)
        return 2
    if os.path.isfile(args.target):
        sha256, md5 = files.hash_file(args.target)
    else:
        try:
            sha256, md5 = bytes.fromhex(args.target), b""
        except ValueError:
            sha256 = b""
        if len(sha256) != 32:
            print(tr("Это не файл и не SHA-256.", "This is neither a file nor a SHA-256."), file=sys.stderr)
            return 2
    if args.action == "remove":
        print(tr("Удалено из разрешённых.", "Removed from allowed.") if db.allow_remove(sha256)
              else tr("Такого хеша в списке нет.", "This hash is not in the list."))
        return 0
    known = db.lookup_hash(sha256, md5)
    if known and not args.force:
        name = known[0] or tr("без имени", "no name")
        print(tr(f"Отказ: файл совпадает с известным ВПО ({known[1]}: {name}). Если уверены — повторите с --force.",
                 f"Refused: the file matches known malware ({known[1]}: {name}). If you are sure, repeat with --force."),
              file=sys.stderr)
        return 2
    db.allow_add(sha256, args.note or os.path.basename(args.target))
    print(tr(f"Разрешён: {sha256.hex()} (при изменении файла он будет проверен заново)",
             f"Allowed: {sha256.hex()} (if the file changes, it will be scanned again)"))
    return 0


def ask(question: str, yes: bool) -> bool:
    """Подтверждение пользователя; --yes — согласие, данное заранее."""
    if yes:
        print(tr(f"{question} — да (--yes)", f"{question} — yes (--yes)"))
        return True
    try:
        answer = input(tr(f"{question} [д/н]: ", f"{question} [y/n]: ")).strip().lower()
    except EOFError:
        return False
    return answer in ("д", "да", "y", "yes")      # i18n: keep — ответ «да» на любом из языков


def restore_point(args) -> bool:
    """Точка восстановления перед первым изменением → продолжать ли."""
    if args.no_restore_point:
        print(tr("Точка восстановления не создаётся (--no-restore-point).",
                 "No restore point is created (--no-restore-point)."))
        return True
    print(tr("Создание точки восстановления Windows…", "Creating a Windows restore point…"))
    ok, msg = restorepoint.create(APP_NAME + tr(": перед лечением", ": before neutralizing"))
    print((tr("Точка восстановления: ", "Restore point: ") if ok
           else tr("! Точка восстановления не создана: ", "! Restore point not created: ")) + msg)
    return ok or ask(tr("Продолжить без точки восстановления? Всё, что попадёт в карантин, можно вернуть командой "
                        "avscan quarantine restore.",
                        "Continue without a restore point? Anything put in quarantine can be restored with "
                        "avscan quarantine restore."), args.yes)


def cmd_quarantine(args, data: Path, settings: config.Settings, db: Database) -> int:
    import json
    q = quarantine.Quarantine(data, db)
    for line in q.finish_pending():
        print(line)
    no = tr("№", "#")                             # номер в карантине
    if args.action == "list":
        rows = q.items()
        for r in rows:
            name = f" → {r['name']}" if r["name"] else ""
            print(f"{no}{r['id']:<4} {quarantine.QSTATE.get(r['state'], r['state']):<30} {r['added'].replace('T', ' ')}  "
                  f"{quarantine.QKIND.get(r['kind'], r['kind'])}: {r['original']}{name}\n       {r['reason'].splitlines()[0][:150]}")
        if not rows:
            print(tr("Карантин пуст.", "Quarantine is empty."))
        return 0
    if args.action in ("restore", "delete"):
        try:
            ids = [int(x.lstrip("№#")) for x in args.targets]
        except ValueError:
            print(tr("Укажите номера из avscan quarantine list.", "Specify numbers from avscan quarantine list."),
                  file=sys.stderr)
            return 2
        failed = not ids
        for qid in ids:
            try:
                if args.action == "restore":
                    print(f"{no}{qid}: {q.restore(qid, args.to, args.overwrite, args.allow)}")
                elif ask(tr(f"Удалить №{qid} из карантина навсегда? Вернуть будет нельзя.",
                            f"Delete #{qid} from quarantine permanently? It cannot be restored."), args.yes):
                    print(q.forget(qid))
            except quarantine.QuarantineError as e:
                print(f"{no}{qid}: {e}", file=sys.stderr)
                failed = True
        return 2 if failed else 0

    if args.action == "add":
        if not args.targets:
            print(tr("Укажите файлы.", "Specify files."), file=sys.stderr)
            return 2
        todo = [({"title": tr("Помещён в карантин вручную", "Quarantined manually"), "path": os.path.abspath(p),
                  "severity": "INFO", "reasons": [tr("файл выбрал пользователь", "the user chose the file")],
                  "evidence": {}}, "file") for p in args.targets]
        manual = []
    else:
        reports = sorted((data / "reports").glob("scan-*.json"), key=lambda p: p.stat().st_mtime)
        path = Path(args.targets[0]) if args.targets else (reports[-1] if reports else None)
        if path is None:
            print(tr("Отчётов нет — сначала проверка (avscan quick).", "No reports yet — run a scan first (avscan quick)."),
                  file=sys.stderr)
            return 2
        findings = json.loads(path.read_text(encoding="utf-8"))["findings"]
        todo, manual = quarantine.cure_plan(findings)
        print(tr(f"Отчёт: {path}\nНаходок: {len(findings)}; можно отключить или поместить в карантин: {len(todo)}; "
                 f"только вручную: {len(manual)}",
                 f"Report: {path}\nFindings: {len(findings)}; can be disabled or quarantined: {len(todo)}; "
                 f"manual only: {len(manual)}"))

    def kill(procs) -> bool:
        if args.kill or args.yes:
            return args.kill
        who = ", ".join(f"{n} (PID {p})" for p, n in procs)
        return ask(tr(f"Файл занят процессом: {who}. Завершить его?", f"The file is in use by a process: {who}. End it?"),
                   False)

    point, done, failed = None, 0, 0
    for f, how in todo:
        sev = SEVERITY_NAME[Severity[f["severity"]]]
        print(f"\n[{sev}] {f['title']}\n  {f['path']}")
        for r in f["reasons"][:5]:
            print(f"  - {r}")
        if not ask(tr("Отключить запись автозапуска?", "Disable the autorun entry?") if how == "entry"
                   else tr("Поместить файл в карантин?", "Put the file in quarantine?"), args.yes):
            continue
        if point is None:
            point = restore_point(args)
        if not point:
            print(tr("Отменено: без точки восстановления ничего не меняется.",
                     "Cancelled: nothing is changed without a restore point."))
            return 2
        reason = "\n".join([f["title"], *f["reasons"]])
        try:
            r = q.add_entry(f["evidence"], f["path"], reason, kill) if how == "entry" else q.add_file(f["path"], reason, kill)
            print(f"  → {no}{r.id}: {r.message}")
            done += 1
        except quarantine.QuarantineError as e:
            print(tr(f"  ! не выполнено: {e}", f"  ! failed: {e}"), file=sys.stderr)
            failed += 1
    if manual:
        print(tr("\nТолько вручную:", "\nManual only:"))
        for f, why in manual:
            print(f"  [{SEVERITY_NAME[Severity[f['severity']]]}] {f['title']} — {why}")
    print(tr(f"\nВыполнено: {done}, не выполнено: {failed}. Список: avscan quarantine list; вернуть: avscan quarantine "
             f"restore №",
             f"\nDone: {done}, failed: {failed}. List: avscan quarantine list; restore: avscan quarantine restore #"))
    return 2 if failed else 0


def print_alert(a) -> None:
    from avcore import realtime
    print(f"\n#{a.id} {a.at.replace('T', ' ')} [{SEVERITY_NAME[Severity(a.severity)]}] {a.title}"
          + (f" — {realtime.STATE_NAME.get(a.state, a.state)}" if a.state != "новое" else ""))   # i18n: keep — состояние в базе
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
        print(tr(f"Монитор: работает, PID {st['pid']} — {st['mode']}", f"Monitor: running, PID {st['pid']} — {st['mode']}")
              if st else tr("Монитор: не запущен", "Monitor: not running"))
        for p in (st or {}).get("problems", []):
            print(f"! {p}")
        info = realtime.autostart_info()
        when = (tr("при входе в Windows", "at Windows sign-in")
                + (tr(", с наивысшими правами", ", with highest privileges") if info["highest"] else "")
                + ("" if info["enabled"] else tr(" (задача отключена)", " (task disabled)"))
                + f" — {info['command']}") if info else tr("нет", "no")
        print(tr("Автозапуск: ", "Autorun: ") + when)
        return 0
    if args.action == "events":
        for r in reversed(db.ev_list(args.limit)):
            print_alert(realtime.Alert.from_row(r))
        return 0
    if args.action in ("install", "uninstall"):
        try:
            if args.action == "uninstall":
                print(tr("Автозапуск монитора отключён.", "Monitor autorun turned off.") if realtime.remove_autostart()
                      else tr("Автозапуска монитора и не было.", "Monitor autorun was not set up."))
            else:
                exe, a = config.gui_command("--tray", "--data-dir", str(data))
                realtime.install_autostart(exe, a)
                task = realtime.TASK_NAME
                print(tr(f"Монитор будет запускаться при входе в Windows с наивысшими правами (значок в трее): задача "
                         f"«{task}». Запустить сейчас: schtasks /run /tn \"{task}\"",
                         f"The monitor will start at Windows sign-in with highest privileges (icon in the tray): task "
                         f"\"{task}\". Start it now: schtasks /run /tn \"{task}\""))
        except OSError as e:
            print(tr(f"Не выполнено: {e}", f"Failed: {e}")
                  + ("" if is_admin() else tr(" — запустите консоль от имени администратора",
                                              " — run the console as administrator")), file=sys.stderr)
            return 2
        return 0
    if st := realtime.state(db):
        print(tr(f"Монитор уже работает (PID {st['pid']}) — второй не запускается.",
                 f"The monitor is already running (PID {st['pid']}) — a second one is not started."), file=sys.stderr)
        return 2
    alerts: queue.Queue = queue.Queue()
    m = realtime.Monitor(data, settings, db, alerts.put)
    print(tr("Запуск монитора…", "Starting the monitor…"), file=sys.stderr)
    m.start()
    print(tr("Ctrl+C — остановить.", "Ctrl+C to stop."), file=sys.stderr)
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
            names = {"kill": tr("[з]авершить процесс", "[e]nd the process"),
                     "resume": tr("[в]озобновить — это я", "[r]esume — it was me")}
            offer = ", ".join(names[c] for c in choices)
            try:
                answer = input(tr(f"Решение: {offer}; Enter — позже: ", f"Decision: {offer}; Enter — later: ")).strip().lower()
            except EOFError:
                answer = ""
            action = {"з": "kill", "в": "resume", "e": "kill", "r": "resume"}.get(answer[:1])   # i18n: keep — буквы ответа
            if action not in choices:
                continue
            try:
                print(realtime.act(db, a, action))
            except (OSError, ValueError) as e:
                print(tr(f"Не выполнено: {e}", f"Failed: {e}"), file=sys.stderr)
                continue
            if action == "kill" and a.finding and a.finding.get("path"):
                print(tr(f"Файл процесса — в карантин: avscan quarantine add \"{a.finding['path']}\"",
                         f"To quarantine the process file: avscan quarantine add \"{a.finding['path']}\""))
    except KeyboardInterrupt:
        pass
    finally:
        m.stop()
    return 0


def cmd_install(args, data: Path) -> int:
    """Установка собранной программы (Program Files, права папок, ярлык, монитор при входе) или удаление."""
    from avcore import install
    target = Path(args.target) if args.target else None
    lang = getattr(args, "lang", None)              # язык, выбранный в установщике (setup.exe)
    if lang:
        i18n.choose(lang)
    try:
        lines = (install.uninstall(target, data) if args.cmd == "uninstall" else
                 install.install(None, target, data, autostart=not args.no_autostart, shortcut=not args.no_shortcut,
                                 desktop=not args.no_desktop, language=lang or ""))
    except (OSError, RuntimeError) as e:
        print(tr(f"Не выполнено: {e}", f"Failed: {e}"), file=sys.stderr)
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
        print(tr(f"Не выполнено: {e}", f"Failed: {e}"), file=sys.stderr)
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
    action, session = (args.action, None) if args.action else progupdate.take_request(data) or ("auto", None)
    if action == "auto":
        jobs.auto_update(db, data, settings)        # базы — каждый запуск задачи (4 часа); программа — раз в сутки
    try:
        st = progupdate.run(data, settings, action, session=session)
    except updater.UpdateError as e:
        print(e, file=sys.stderr)
        return 2
    if st.get("result"):
        print(st["result"])
    if st.get("error"):
        print(tr(f"Ошибка: {st['error']}", f"Error: {st['error']}"), file=sys.stderr)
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
    import msvcrt
    from avcore import pepool
    with open(sys.executable, "rb") as f, pepool.Pool(1) as pool:   # разборщик PE (avpe.exe) запускается и отвечает
        if pool.analyze(msvcrt.get_osfhandle(f.fileno()), os.fstat(f.fileno()).st_size) is None:
            raise RuntimeError("the PE worker (avpe.exe) does not work")
    engine = YaraEngine([config.BUNDLED_RULES, data / "rules"], data / "rules.compiled")
    v, n = avcore.__version__, len(engine.files)
    print(f"{APP_NAME} {v}: " + tr(f"самопроверка пройдена (YARA {engine.version}, правил: {n})",
                                 f"self-test passed (YARA {engine.version}, rules: {n})"))
    return 0


def cmd_info(args, data: Path, settings: config.Settings, db: Database) -> int:
    engine = YaraEngine([config.BUNDLED_RULES, data / "rules"], data / "rules.compiled")
    never = tr("никогда", "never")
    cscb, full, recent, lol = (db.get_meta(k, never) for k in ("cscb_at", "mb_full_at", "mb_recent_at", "loldrivers_at"))
    admin = tr("да", "yes") if is_admin() else tr("нет", "no")
    yara_files = ', '.join(engine.files) or tr("нет", "none")
    own = config.own_key(settings)
    key = (tr("свой", "own") if own else tr("стандартный (abusech.key)", "standard (abusech.key)") if config.builtin_key()
           else tr("не задан", "not set"))
    print(tr(f"Папка данных:        {data}", f"Data folder:          {data}"))
    print(tr(f"Права администратора: {admin}", f"Administrator rights: {admin}"))
    print(tr(f"Хешей в базе:        {db.hash_count()}", f"Hashes in database:   {db.hash_count()}"))
    print(tr(f"Блок-лист сертиф.:   {db.cert_count()} (обновлён {cscb})",
             f"Cert. blocklist:      {db.cert_count()} (updated {cscb})"))
    print(tr(f"MalwareBazaar:       полное {full}, свежее {recent}", f"MalwareBazaar:        full {full}, recent {recent}"))
    print(tr(f"LOLDrivers:          {db.driver_count()} хешей (обновлён {lol})",
             f"LOLDrivers:           {db.driver_count()} hashes (updated {lol})"))
    print(tr(f"YARA:                версия {engine.version}, файлы: {yara_files}",
             f"YARA:                 version {engine.version}, files: {yara_files}"))
    for ns, err in engine.broken:
        print(tr(f"  пропущен {ns}: {err}", f"  skipped {ns}: {err}"))
    print(tr(f"Ключ abuse.ch:       {key}", f"abuse.ch key:         {key}"))
    return 0


def choose_language() -> None:
    """Язык консоли: AV_LANG, иначе из настроек папки данных; настройки не читаются — язык по умолчанию."""
    try:
        i18n.choose(config.load_settings(config.data_path()).language)
    except Exception:                              # сломанный settings.json не мешает запуску
        i18n.choose("en")


def main(argv: list[str] | None = None) -> int:
    utf8 = "utf-8" if os.environ.get("AV_UTF8_OUTPUT") else None     # setup.exe читает вывод как UTF-8
    for stream in (sys.stdout, sys.stderr):
        stream.reconfigure(encoding=utf8, errors="replace")
    choose_language()                              # до справки и сообщений argparse
    ap = argparse.ArgumentParser(prog="avscan", description=tr(
        "Антивирусный сканер: хеши, YARA, подписи, PE-эвристика, автозапуск, процессы и память, драйверы, руткиты",
        "Antivirus scanner: hashes, YARA, signatures, PE heuristics, autoruns, processes and memory, drivers, rootkits"))
    ap.add_argument("--data-dir", help=tr("папка данных (по умолчанию %%ProgramData%%\\Antivirus)",
                                          "data folder (default %%ProgramData%%\\Antivirus)"))
    ap.add_argument("-v", "--verbose", action="store_true")
    sub = ap.add_subparsers(dest="cmd", required=True)
    threads = tr("число потоков", "number of threads")
    size = tr("лимит размера файла, МБ", "file size limit, MB")
    no_cache = tr("перепроверить файлы, игнорируя кэш", "rescan files, ignoring the cache")

    def scan_opts(p):
        p.add_argument("--workers", type=int, help=tr("число потоков (по умолчанию 2×CPU, максимум 32)",
                                                      "number of threads (default 2×CPU, max 32)"))
        p.add_argument("--max-size", type=int, help=size)
        p.add_argument("--no-cache", action="store_true", help=tr("перепроверить всё, игнорируя кэш",
                                                                  "rescan everything, ignoring the cache"))
        p.add_argument("--no-vss", action="store_true",
                       help=tr("не создавать теневую копию: занятые файлы читать только через MFT",
                               "don't create a shadow copy: read locked files only through the MFT"))

    def module_opts(p, workers=True):
        if workers:
            p.add_argument("--workers", type=int, help=threads)
        p.add_argument("--max-size", type=int, help=size)
        p.add_argument("--no-cache", action="store_true", help=no_cache)

    scan_opts(sub.add_parser("quick", help=tr("быстрая проверка типичных мест заражения",
                                              "quick scan of common infection spots")))
    scan_opts(sub.add_parser("full", help=tr("полная проверка всех локальных дисков + поиск скрытого (rootkit)",
                                             "full scan of all local disks + search for hidden items (rootkit)")))
    p = sub.add_parser("scan", help=tr("проверить указанные файлы/папки (все типы файлов)",
                                       "scan the given files/folders (all file types)"))
    p.add_argument("paths", nargs="+")
    scan_opts(p)
    module_opts(sub.add_parser("autoruns", help=tr(
        "проверить автозапуск: Run, службы, драйверы, задачи, WMI, IFEO, LSA…",
        "check autoruns: Run, services, drivers, tasks, WMI, IFEO, LSA…")))
    p = sub.add_parser("memory", help=tr("проверить процессы и их память: внедрённый код, подмена образа, модули",
                                         "check processes and their memory: injected code, image tampering, modules"))
    p.add_argument("--deep", action="store_true",
                   help=tr("ещё и YARA по данным процессов (не только по исполняемой памяти) — дольше",
                           "also run YARA on process data (not only on executable memory) — slower"))
    p.add_argument("--pid", type=int, nargs="+", help=tr("проверить только эти процессы", "check only these processes"))
    module_opts(p)
    module_opts(sub.add_parser("drivers", help=tr(
        "проверить драйверы ядра: подпись, файл на диске, список LOLDrivers, Code Integrity",
        "check kernel drivers: signature, file on disk, LOLDrivers list, Code Integrity")))
    module_opts(sub.add_parser("rootkit", help=tr(
        "поиск скрытого (руткитов): процессы, перехваты функций, скрытые DLL, службы, задачи, файлы и реестр — "
        "сравнением двух способов чтения",
        "search for hidden items (rootkits): processes, function hooks, hidden DLLs, services, tasks, files and "
        "registry — by comparing two ways of reading")))
    module_opts(sub.add_parser("boot", help=tr(
        "проверить загрузочные области: MBR, GPT, VBR, раздел EFI, записи загрузки UEFI, Secure Boot (буткиты)",
        "check boot areas: MBR, GPT, VBR, EFI partition, UEFI boot entries, Secure Boot (bootkits)")), workers=False)
    module_opts(sub.add_parser("network", help=tr(
        "проверить сеть: соединения и открытые порты (с процессами), адреса и домены по блок-листам, файл hosts, "
        "DNS-серверы, прокси, правила NRPT",
        "check the network: connections and open ports (with processes), addresses and domains against blocklists, "
        "hosts file, DNS servers, proxy, NRPT rules")))
    p = sub.add_parser("offline", help=tr(
        "офлайн-проверка Windows, которая не запущена (с флешки WinPE или диск, подключённый к этому компьютеру): "
        "файлы, автозапуск, драйверы, загрузка",
        "offline scan of a Windows that is not running (from a WinPE USB stick or a disk connected to this "
        "computer): files, autoruns, drivers, boot"))
    p.add_argument("--target", help=tr("корень диска проверяемой Windows, например E:\\ (по умолчанию — найти самому)",
                                       "root of the disk with the Windows to scan, e.g. E:\\ (default: find it "
                                       "automatically)"))
    p.add_argument("--list", action="store_true", help=tr("только показать найденные установки Windows",
                                                          "only show the Windows installations found"))
    p.add_argument("--quick", action="store_true", help=tr("только типичные места заражения, а не весь диск",
                                                           "only common infection spots, not the whole disk"))
    p.add_argument("--workers", type=int, help=threads)
    p.add_argument("--max-size", type=int, help=size)
    p.add_argument("--no-cache", action="store_true", help=argparse.SUPPRESS)   # офлайн кэш не используется всегда
    u = sub.add_parser("update", help=tr("обновить базы", "update databases"))
    u.add_argument("--key", help=tr("Auth-Key abuse.ch (сохраняется в настройках)", "abuse.ch Auth-Key (saved in settings)"))
    u.add_argument("--full", action="store_true", help=tr("принудительно скачать полный дамп MalwareBazaar",
                                                          "force a download of the full MalwareBazaar dump"))
    u.add_argument("--yara-package", choices=updater.YARA_PACKAGES, help=tr("пакет YARA Forge", "YARA Forge package"))
    u.add_argument("--only", choices=("hashes", "yara", "loldrivers", "network"))
    u.add_argument("--direct", action="store_true", help=tr("напрямую из источников, мимо подписанного канала",
                                                            "straight from the sources, bypassing the signed channel"))
    a = sub.add_parser("allow", help=tr("разрешённые файлы (ложные срабатывания)", "allowed files (false positives)"))
    a.add_argument("action", choices=("add", "remove", "list"))
    a.add_argument("target", nargs="?", help=tr("путь к файлу или SHA-256", "file path or SHA-256"))
    a.add_argument("--note", help=tr("комментарий", "comment"))
    a.add_argument("--force", action="store_true", help=tr("разрешить даже известное ВПО", "allow even known malware"))
    q = sub.add_parser("quarantine", help=tr("карантин: поместить, вернуть, удалить; лечение по отчёту проверки",
                                             "quarantine: add, restore, delete; clean up from a scan report"))
    q.add_argument("action", choices=("report", "add", "list", "restore", "delete"), help=tr(
        "report [ОТЧЁТ.json] — пройти находки отчёта (по умолчанию последнего); add ФАЙЛ… — файлы; "
        "list — содержимое; restore №… — вернуть; delete №… — удалить копию навсегда",
        "report [REPORT.json] — go through the findings of a report (the latest by default); add FILE… — files; "
        "list — contents; restore #… — restore; delete #… — delete the copy permanently"))
    q.add_argument("targets", nargs="*", help=tr("файлы, отчёт или номера", "files, a report or numbers"))
    q.add_argument("--yes", action="store_true", help=tr("не спрашивать: согласие на всё предложенное",
                                                         "don't ask: agree to everything offered"))
    q.add_argument("--kill", action="store_true", help=tr("завершать процессы, запущенные из помещаемого файла",
                                                          "end processes started from the file being quarantined"))
    q.add_argument("--no-restore-point", action="store_true", help=tr("не создавать точку восстановления Windows",
                                                                      "don't create a Windows restore point"))
    q.add_argument("--to", help=tr("restore: в эту папку, а не на прежнее место",
                                   "restore: to this folder instead of the original location"))
    q.add_argument("--overwrite", action="store_true", help=tr("restore: заменить существующий файл или значение",
                                                               "restore: replace an existing file or value"))
    q.add_argument("--allow", action="store_true", help=tr("restore: добавить файл в разрешённые (ложное срабатывание)",
                                                           "restore: add the file to allowed (false positive)"))
    m = sub.add_parser("monitor", help=tr("монитор в реальном времени: новые файлы, шифровальщики, процессы, автозапуск",
                                          "real-time monitor: new files, ransomware, processes, autoruns"))
    m.add_argument("action", nargs="?", default="run", choices=("run", "status", "events", "install", "uninstall"),
                   help=tr("run — работать в этой консоли (по умолчанию); status — работает ли; events — последние "
                           "события; install/uninstall — запуск при входе в Windows со значком в трее (нужны права "
                           "администратора)",
                           "run — run in this console (default); status — whether it is running; events — recent "
                           "events; install/uninstall — start at Windows sign-in with a tray icon (needs administrator "
                           "rights)"))
    m.add_argument("--limit", type=int, default=30, help=tr("events: сколько событий показать",
                                                            "events: how many events to show"))
    i = sub.add_parser("install", help=tr(
        "установить собранную программу: Program Files, папка данных только для администраторов, ярлыки в «Пуск» и "
        "на рабочем столе, "
        "монитор при входе (от администратора)",
        "install the built program: Program Files, data folder for administrators only, \"Start\" menu and desktop "
        "shortcuts, "
        "monitor at sign-in (as administrator)"))
    i.add_argument("--target", help=tr("куда установить (по умолчанию Program Files\\Antivirus)",
                                       "where to install (default Program Files\\Antivirus)"))
    i.add_argument("--no-autostart", action="store_true", help=tr("не запускать монитор при входе в Windows",
                                                                  "don't start the monitor at Windows sign-in"))
    i.add_argument("--no-shortcut", action="store_true", help=tr("без ярлыка в меню «Пуск»",
                                                                 "no shortcut in the \"Start\" menu"))
    i.add_argument("--no-desktop", action="store_true", help=tr("без ярлыка на рабочем столе",
                                                                "no shortcut on the desktop"))
    i.add_argument("--lang", choices=tuple(i18n.LANGS), help=tr(
        "язык программы: en — английский, ru — русский (сохраняется в настройках)",
        "program language: en — English, ru — Russian (saved in settings)"))
    u = sub.add_parser("uninstall", help=tr("удалить программу (данные, отчёты и карантин остаются; от администратора)",
                                            "uninstall the program (data, reports and quarantine stay; as administrator)"))
    u.add_argument("--target", help=tr("папка программы (по умолчанию — из записи об установке)",
                                       "program folder (default: from the install record)"))
    d = sub.add_parser("driver", help=tr(
        "свой драйвер ядра (этап 15, только виртуальная машина): load ФАЙЛ.sys | unload | status; загруженный "
        "драйвер сверяет и avscan rootkit",
        "own kernel driver (stage 15, virtual machine only): load FILE.sys | unload | status; avscan rootkit also "
        "cross-checks with the loaded driver"))
    d.add_argument("action", choices=("load", "unload", "status"))
    d.add_argument("path", nargs="?", help=tr("load: путь к avkm.sys (driver\\build.ps1)",
                                              "load: path to avkm.sys (driver\\build.ps1)"))
    sub.add_parser("info", help=tr("состояние баз и настроек", "status of databases and settings"))
    pu = sub.add_parser("update-program", help=tr(
        "обновить программу (подписанные выпуски); так её запускает задача «Antivirus Update» от SYSTEM",
        "update the program (signed releases); this is how the \"Antivirus Update\" task runs it as SYSTEM"))
    pu.add_argument("--action", choices=("auto", "check", "install"), help=tr(
        "auto — по режиму из настроек (по умолчанию); check — только проверить; install — установить",
        "auto — by the mode in settings (default); check — only check; install — install"))
    sub.add_parser("selftest", help=tr("самопроверка программы (её запускает обновление перед переключением версии)",
                                       "program self-test (the update runs it before switching versions)"))
    args = ap.parse_args(argv)
    if args.cmd == "driver" and args.action == "load" and not args.path:
        ap.error(tr("driver load: укажите путь к avkm.sys", "driver load: specify the path to avkm.sys"))

    if args.data_dir:
        os.environ["AV_DATA_DIR"] = args.data_dir
        choose_language()                          # язык — из настроек этой папки данных
    if args.cmd in ("install", "uninstall"):
        # До папки данных: установка сама создаёт её сразу с нужными правами, а недоверенную отодвигает в сторону.
        # data_dir() создал бы её с правами ProgramData (писать могут все), а журнал и база в ней — открытые файлы,
        # из-за которых папку не переименовать: на чистом компьютере установка не проходила никогда
        logging.basicConfig(level=logging.DEBUG if args.verbose else logging.WARNING, format="%(levelname)s %(message)s")
        return cmd_install(args, config.data_path())
    data = config.data_dir()
    if not config.writable(data):
        print(tr(f"Папка данных {data} доступна на запись только администраторам (так её закрывает установка) — "
                 f"запустите консоль от имени администратора.",
                 f"Only administrators can write to the data folder {data} (the install locks it this way) — "
                 f"run the console as administrator."), file=sys.stderr)
        return 2
    setup_logging(data, args.verbose)
    settings = config.load_settings(data)
    db = Database(data / "av.db")
    handler = {**dict.fromkeys(jobs.KINDS, cmd_job), "offline": cmd_offline, "update": cmd_update, "allow": cmd_allow, "quarantine": cmd_quarantine, "monitor": cmd_monitor,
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
