"""Отчёты по сканированию: JSON (для машин) и самодостаточный HTML (для человека)."""
import json
from collections import defaultdict
from html import escape
from pathlib import Path

from .models import SEVERITY_RU, ScanResult, Severity

SEV_COLOR = {
    Severity.CRITICAL: "#b3261e", Severity.HIGH: "#d9480f", Severity.MEDIUM: "#e8a317",
    Severity.LOW: "#5c7cfa", Severity.INFO: "#868e96",
}
STAT_RU = {
    "files": "Найдено файлов", "scanned": "Проверено", "cached": "Из кэша (не менялись)",
    "filtered": "Пропущено фильтром быстрой проверки", "allowed": "Разрешены пользователем (avscan allow)", "duplicate": "Жёсткие ссылки (уже проверены)",
    "cloud": "Облачные файлы (не скачивались)", "link": "Символические ссылки", "gone": "Исчезли во время проверки",
    "skipped": "Не удалось проверить", "findings": "Находок", "bytes": "Прочитано байт",
    "dirs": "Папок", "streams": "Альтернативных потоков NTFS (ADS)",
    "locked": "Занятых файлов прочитано (теневая копия / MFT)",
    "autoruns": "Записей автозапуска", "autoruns_files": "Файлов автозапуска проверено",
    "processes": "Процессов", "processes_memory": "Процессов, чья память прочитана",
    "modules": "Загруженных модулей (DLL)", "modules_files": "Файлов модулей проверено",
    "memory_bytes": "Байт памяти проверено YARA",
    "drivers": "Загруженных драйверов", "drivers_lol": "Из них в списке LOLDrivers",
    "crossview_hidden": "Скрытых объектов (cross-view)", "hooks_legit": "Перехватов из подписанных модулей (норма)",
    "boot_areas": "Загрузочных областей и записей загрузки", "esp_files": "Файлов в разделе EFI",
    "net_conns": "Сетевых соединений и портов", "net_listen": "Портов, открытых в сеть (не только для себя)",
    "dns_names": "Имён в кэше DNS", "net_ioc": "Записей в сетевых блок-листах",
}
SEV_RANK = {v: k for k, v in SEVERITY_RU.items()}
SKIPPED_SHOWN = 300

CSS = """
body{font:14px/1.45 system-ui,Segoe UI,sans-serif;margin:0;background:#f6f7f9;color:#1d2125}
main{max-width:1100px;margin:0 auto;padding:24px}
h1{font-size:22px;margin:0 0 4px} h2{font-size:17px;margin:28px 0 10px}
.meta{color:#5f6b7a} table{border-collapse:collapse;background:#fff}
td,th{padding:6px 12px;border-bottom:1px solid #e3e6ea;text-align:left;vertical-align:top}
.card{background:#fff;border:1px solid #e3e6ea;border-left:5px solid;border-radius:6px;padding:12px 16px;margin:10px 0}
.sev{display:inline-block;color:#fff;border-radius:4px;padding:1px 8px;font-weight:600;margin-right:8px}
.path,code{font-family:Consolas,monospace;font-size:13px;word-break:break-all}
ul{margin:6px 0 6px 18px;padding:0} .ok{color:#2b8a3e;font-weight:600}
details{background:#fff;border:1px solid #e3e6ea;border-radius:6px;padding:6px 12px;margin:6px 0}
.warn{background:#fff4e6;border:1px solid #ffc078;border-radius:6px;padding:8px 12px}
table.inv{width:100%;font-size:13px} table.inv td{max-width:380px}
"""


def autoruns_table(rows: list[dict]) -> str:
    e = escape
    out = ["<table class='inv'><tr><th>Категория</th><th>Где / имя</th><th>Что запускается</th>"
           "<th>Подпись</th><th>Вердикт</th></tr>"]
    for i in rows:
        user = f" <span class='meta'>[{e(i['user'])}]</span>" if i["user"] else ""
        note = f"<br><span class='meta'>{e(i['note'])}</span>" if i["note"] else ""
        state = ", ".join(x for x in (i["status"], "" if i["enabled"] else "отключено") if x)
        state = f"<br><span class='meta'>{e(state)}</span>" if state else ""
        sha = f"<br><span class='meta'>SHA-256 {i['sha256'][:16]}…</span>" if i["sha256"] else ""
        verdict = f"<b>{e(i['verdict'])}</b>" if i["verdict"] else ("ок" if i["exists"] else "—")
        out.append(f"<tr><td>{e(i['category'])}</td><td class='path'>{e(i['location'])}<br><b>{e(i['name'])}</b>{user}</td>"
                   f"<td class='path'>{e(i['command'])}{note}</td><td>{e(i['signature'] or '—')}{state}{sha}</td>"
                   f"<td>{verdict}</td></tr>")
    out.append("</table>")
    return "\n".join(out)


def processes_table(rows: list[dict]) -> str:
    e = escape
    out = ["<table class='inv'><tr><th>PID</th><th>Процесс</th><th>Файл и командная строка</th>"
           "<th>Подпись</th><th>Память</th><th>Вердикт</th></tr>"]
    for i in rows:
        parent = f"<br><span class='meta'>родитель: {e(i['parent'] or '?')} ({i['ppid']})</span>"
        user = f"<br><span class='meta'>{e(i['user'])}</span>" if i["user"] else ""
        cmd = f"<br><span class='meta'>{e(i['command'][:400])}</span>" if i["command"] else ""
        verdict = f"<b>{e(i['verdict'])}</b>" if i["verdict"] else "ок"
        out.append(f"<tr><td>{i['pid']}</td><td><b>{e(i['name'])}</b>{parent}{user}</td>"
                   f"<td class='path'>{e(i['exe'] or '—')}{cmd}</td><td>{e(i['signature'] or '—')}</td>"
                   f"<td>{e(i['memory'])}</td><td>{verdict}</td></tr>")
    out.append("</table>")
    return "\n".join(out)


def drivers_table(rows: list[dict]) -> str:
    e = escape
    out = ["<table class='inv'><tr><th>Драйвер</th><th>Файл</th><th>Служба</th><th>Подпись</th>"
           "<th>LOLDrivers</th><th>Вердикт</th></tr>"]
    for i in rows:
        status = f"<br><span class='meta'>{e(i['status'])}</span>" if i["status"] else ""
        sha = f"<br><span class='meta'>SHA-256 {i['sha256'][:16]}…</span>" if i["sha256"] else ""
        start = f"<br><span class='meta'>{e(i['start'])}</span>" if i["start"] else ""
        verdict = f"<b>{e(i['verdict'])}</b>" if i["verdict"] else "ок"
        out.append(f"<tr><td><b>{e(i['name'])}</b></td><td class='path'>{e(i['path'])}{status}</td>"
                   f"<td>{e(i['service'] or '—')}{start}</td><td>{e(i['signature'] or '—')}{sha}</td>"
                   f"<td>{e(i['lol'] or '—')}</td><td>{verdict}</td></tr>")
    out.append("</table>")
    return "\n".join(out)


def crossview_table(rows: list[dict]) -> str:
    e = escape
    out = ["<table class='inv'><tr><th>Проверка</th><th>Что с чем сравнивается</th><th>Объектов</th>"
           "<th>Результат</th></tr>"]
    for i in rows:
        status = f"<b>{e(i['status'])}</b>" if i["hidden"] else e(i["status"])
        out.append(f"<tr><td><b>{e(i['check'])}</b></td><td>{e(i['how'])}</td><td>{e(i['count'])}</td>"
                   f"<td>{status}</td></tr>")
    out.append("</table>")
    return "\n".join(out)


def hooks_table(rows: list[dict]) -> str:
    e = escape
    out = ["<table class='inv'><tr><th>Процесс</th><th>Функция</th><th>Куда ведёт</th><th>Вердикт</th></tr>"]
    for i in rows:
        pids = ", ".join(map(str, i["pids"][:8])) + (f" и ещё {len(i['pids']) - 8}" if len(i["pids"]) > 8 else "")
        out.append(f"<tr><td><b>{e(i['process'])}</b><br><span class='meta'>PID {e(pids)}</span></td>"
                   f"<td class='path'>{e(i['function'])}</td><td class='path'>{e(i['target'])}</td>"
                   f"<td>{e(i['verdict'])}<br><span class='meta'>{e(i['note'])}</span></td></tr>")
    out.append("</table>")
    return "\n".join(out)


def conns_table(rows: list[dict]) -> str:
    e = escape
    out = ["<table class='inv'><tr><th>Протокол</th><th>Локальный адрес</th><th>Удалённый адрес</th>"
           "<th>Состояние</th><th>Процесс</th><th>Подпись</th><th>Блок-лист</th></tr>"]
    for i in rows:
        names = f"<br><span class='meta'>{e(i['names'])}</span>" if i["names"] else ""
        path = f"<br><span class='meta path'>{e(i['path'])}</span>" if i["path"] else ""
        listed = "<b>да</b>" if i["listed"] else ""
        out.append(f"<tr><td>{e(i['proto'])}</td><td class='path'>{e(i['local'])}</td>"
                   f"<td class='path'>{e(i['remote'] or '—')}{names}</td><td>{e(i['state'] or '—')}</td>"
                   f"<td><b>{e(i['process'])}</b>{path}</td><td>{e(i['signature'] or '—')}</td><td>{listed}</td></tr>")
    out.append("</table>")
    return "\n".join(out)


def plain_table(heads: list[str], keys: list[str], rows: list[dict]) -> str:
    """Простая таблица инвентаря: первый столбец жирный, вердикт — жирный, если есть."""
    e = escape
    out = ["<table class='inv'><tr>" + "".join(f"<th>{e(h)}</th>" for h in heads) + "</tr>"]
    for i in rows:
        cells = [f"<b>{e(str(i[k]))}</b>" if n == 0 or (k == "verdict" and i[k]) else e(str(i[k]))
                 for n, k in enumerate(keys)]
        out.append("<tr>" + "".join(f"<td>{c}</td>" for c in cells) + "</tr>")
    out.append("</table>")
    return "\n".join(out)


def render_html(r: ScanResult) -> str:
    e = escape
    # CSP: в отчёте только разметка и встроенные стили — ни скриптов, ни загрузок (вторая линия защиты за escape:
    # в отчёте имена файлов, значения реестра и командные строки, их пишет кто угодно)
    out = [f"<!DOCTYPE html><html lang='ru'><head><meta charset='utf-8'>"
           f"<meta http-equiv='Content-Security-Policy' content=\"default-src 'none'; style-src 'unsafe-inline'\">"
           f"<title>Отчёт: {e(r.profile)}</title><style>{CSS}</style></head><body><main>"]
    duration = (r.finished - r.started).total_seconds() if r.finished else 0
    out.append(f"<h1>Отчёт о проверке — {e(r.profile)}</h1><div class='meta'>"
               f"{e(r.started.strftime('%Y-%m-%d %H:%M:%S'))}, длительность {duration:.0f} с</div>")
    if r.interrupted:
        out.append("<p class='warn'>Проверка прервана пользователем — результат неполный.</p>")
    for w in r.info.get("warnings", []):
        out.append(f"<p class='warn'>{e(w)}</p>")

    out.append("<h2>Находки</h2>")
    if not r.findings:
        out.append("<p class='ok'>Угроз не найдено.</p>")
    for f in sorted(r.findings, key=lambda f: (-f.severity, -f.confidence, f.path)):
        color = SEV_COLOR[f.severity]
        out.append(f"<div class='card' style='border-left-color:{color}'>"
                   f"<span class='sev' style='background:{color}'>{e(SEVERITY_RU[f.severity])}</span>"
                   f"<b>{e(f.title)}</b> <span class='meta'>уверенность {f.confidence}% · модуль {e(f.module)}</span>"
                   f"<div class='path'>{e(f.path)}</div><ul>")
        out += [f"<li>{e(reason)}</li>" for reason in f.reasons]
        out.append("</ul>")
        for k, v in f.evidence.items():
            val = ", ".join(map(str, v)) if isinstance(v, list) else str(v)
            if val:
                out.append(f"<div class='meta'>{e(k)}: <code>{e(val)}</code></div>")
        action = {"quarantine": "рекомендуется карантин — после вашего подтверждения: avscan quarantine report",
                  "review": "проверьте вручную"}.get(f.action, f.action)
        out.append(f"<div class='meta'>Действие: {e(action)}</div></div>")

    inv = r.inventory.get("autoruns")
    if inv is not None:
        other = sorted((i for i in inv if not i["ms"]),
                       key=lambda i: (-SEV_RANK.get(i["verdict"], -1), i["category"], i["name"].lower()))
        ms = [i for i in inv if i["ms"]]
        out.append(f"<h2>Автозапуск ({len(inv)})</h2><p class='meta'>Ниже — записи, файлы которых не подписаны "
                   f"Microsoft ({len(other)}). Записи с кодом Microsoft ({len(ms)}) свёрнуты в конце раздела.</p>")
        out.append(autoruns_table(other))
        out.append(f"<details><summary>Код Microsoft — {len(ms)}</summary>{autoruns_table(ms)}</details>")

    inv = r.inventory.get("processes")
    if inv is not None:
        other = sorted((i for i in inv if not i["ms"]),
                       key=lambda i: (-SEV_RANK.get(i["verdict"], -1), i["name"].lower(), i["pid"]))
        ms = sorted((i for i in inv if i["ms"]), key=lambda i: (i["name"].lower(), i["pid"]))
        out.append(f"<h2>Процессы ({len(inv)})</h2><p class='meta'>Ниже — процессы, чей файл не подписан Microsoft "
                   f"или с находками ({len(other)}). Процессы Windows без находок ({len(ms)}) свёрнуты в конце "
                   f"раздела. «Без файла» — исполняемая память, не связанная с файлом на диске (у браузеров и .NET "
                   f"с JIT это норма).</p>")
        out.append(processes_table(other))
        out.append(f"<details><summary>Процессы Windows — {len(ms)}</summary>{processes_table(ms)}</details>")

    inv = r.inventory.get("drivers")
    if inv is not None:
        other = sorted((i for i in inv if not i["ms"]),
                       key=lambda i: (-SEV_RANK.get(i["verdict"], -1), i["name"].lower()))
        ms = sorted((i for i in inv if i["ms"]), key=lambda i: i["name"].lower())
        which = "зарегистрированные в системе (офлайн)" if r.profile == "offline" else "загруженные"
        out.append(f"<h2>Драйверы ядра ({len(inv)})</h2><p class='meta'>Ниже — {which} драйверы, не подписанные "
                   f"Microsoft, без файла или с находками ({len(other)}). Драйверы Windows ({len(ms)}) свёрнуты в конце "
                   f"раздела. Подписи WHQL («Microsoft Windows Hardware Compatibility Publisher») — это драйверы "
                   f"сторонних производителей, проверенные Microsoft, а не код Windows.</p>")
        out.append(drivers_table(other))
        out.append(f"<details><summary>Драйверы Windows — {len(ms)}</summary>{drivers_table(ms)}</details>")

    rows = r.inventory.get("boot")
    if rows is not None:
        esp = r.inventory.get("esp", [])
        out.append("<h2>Загрузочные области</h2><p class='meta'>Код, который выполняется до Windows: MBR, загрузочная "
                   "запись тома (VBR), раздел EFI и записи загрузки UEFI. Коды MBR и VBR сравниваются с эталоном из "
                   "файлов этой же Windows; таблица разделов на диске — с тем, что показывает Windows. Секторы "
                   "читаются на уровне диска: буткит, перехватывающий чтение диска в ядре, может отдать чистую "
                   "копию — против него нужна проверка с загрузочного носителя.</p>")
        out.append(plain_table(["Область", "Что найдено", "Состояние", "Вердикт"],
                               ["area", "details", "state", "verdict"], rows))
        if esp:
            out.append(f"<details><summary>Файлы раздела EFI — {len(esp)}</summary>" + plain_table(
                ["Файл", "Тип", "Подпись", "Запись загрузки", "Вердикт"],
                ["path", "kind", "signature", "boot", "verdict"], esp) + "</details>")

    rows = r.inventory.get("net_config")
    if rows is not None:
        out.append("<h2>Сеть</h2><p class='meta'>Настройки, через которые вредоносы перенаправляют трафик: файл hosts, "
                   "DNS-серверы, прокси, правила NRPT. Адреса и домены сверяются с блок-листами ThreatFox и Spamhaus "
                   "DROP. Соединения и порты получены из таблиц Windows (как у netstat): руткит в ядре может скрыть "
                   "их от любой программы на этом компьютере.</p>")
        out.append(plain_table(["Что", "Значение", "Состояние", "Вердикт"], ["area", "details", "state", "verdict"], rows))
        conns = r.inventory.get("net_conns")
        if conns is not None:
            key = lambda c: (not c["listed"], not c["exposed"], c["process"].lower(), c["local"])
            main = sorted((c for c in conns if c["listed"] or c["public"] or c["exposed"]), key=key)
            rest = sorted((c for c in conns if not (c["listed"] or c["public"] or c["exposed"])), key=key)
            out.append(f"<p class='meta'>Соединения с интернетом и порты, открытые в сеть ({len(main)}); соединения "
                       f"внутри компьютера и локальной сети ({len(rest)}) свёрнуты ниже.</p>")
            out.append(conns_table(main))
            out.append(f"<details><summary>Внутри компьютера и локальной сети — {len(rest)}</summary>"
                       f"{conns_table(rest)}</details>")

    rows = r.inventory.get("crossview")
    if rows is not None:
        hooks = r.inventory.get("hooks", [])
        out.append("<h2>Поиск скрытого (cross-view)</h2><p class='meta'>Одно и то же читается двумя независимыми "
                   "способами; объект, который виден одним способом и не виден другим, кто-то прячет. Руткит в ядре "
                   "может подделать оба способа — против него нужна проверка с загрузочного носителя.</p>")
        out.append(crossview_table(rows))
        if hooks:
            out.append(f"<details><summary>Изменённый код системных библиотек в памяти процессов — {len(hooks)} "
                       f"(перехваты из подписанных модулей — норма: так работают песочница Chromium, "
                       f"защитные программы)</summary>{hooks_table(hooks)}</details>")

    out.append("<h2>Статистика</h2><table>")
    names = {**STAT_RU, "drivers": "Зарегистрированных драйверов"} if r.profile == "offline" else STAT_RU
    for k, v in r.stats.items():
        num = f"{v:,}".replace(",", " ")
        out.append(f"<tr><td>{e(names.get(k, k))}</td><td>{num}</td></tr>")
    out.append("</table><h2>Базы и параметры системы</h2><table>")
    for k, v in r.info.items():
        if k != "warnings":
            out.append(f"<tr><td>{e(k)}</td><td>{e(str(v))}</td></tr>")
    out.append("</table>")

    out.append(f"<h2>Не удалось проверить ({len(r.skipped)})</h2>")
    if not r.skipped:
        out.append("<p class='ok'>Все найденные объекты проверены.</p>")
    groups = defaultdict(list)
    for s in r.skipped:
        groups[s.reason].append(s.path)
    for reason, paths in sorted(groups.items(), key=lambda kv: -len(kv[1])):
        out.append(f"<details><summary>{e(reason)} — {len(paths)}</summary><ul>")
        out += [f"<li class='path'>{e(p)}</li>" for p in paths[:SKIPPED_SHOWN]]
        if len(paths) > SKIPPED_SHOWN:
            out.append(f"<li>… и ещё {len(paths) - SKIPPED_SHOWN} (полный список в JSON)</li>")
        out.append("</ul></details>")
    out.append("</main></body></html>")
    return "\n".join(out)


def write_reports(r: ScanResult, out_dir: Path) -> tuple[Path, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    stem = f"scan-{r.started.strftime('%Y%m%d-%H%M%S')}-{r.profile}"
    html_path, json_path = out_dir / f"{stem}.html", out_dir / f"{stem}.json"
    html_path.write_text(render_html(r), encoding="utf-8")
    json_path.write_text(json.dumps(r.to_dict(), ensure_ascii=False, indent=1), encoding="utf-8")
    return html_path, json_path
