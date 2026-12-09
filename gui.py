"""Антивирус — графический интерфейс (PySide6): главная, проверка, угрозы и лечение, карантин, защита в реальном
времени, настройки.

Логика та же, что у avscan (cli.py): проверки — avcore.jobs, лечение — avcore.quarantine, монитор —
avcore.realtime. Долгие операции (проверка, обновление баз, точка восстановления) идут в отдельном потоке, окно не
замирает. Ничего не меняется без подтверждения: перед лечением — список действий и точка восстановления, всё можно
вернуть из карантина. Оформление — design.py: боковое меню из плиток, на главной — крупный знак состояния и одна
широкая кнопка; белая или тёмная тема — как в Windows или по выбору (кнопка внизу меню, «Настройки»); главное на
виду, подробности — по щелчку.

С --tray — монитор в реальном времени со значком в трее (так его запускает задача планировщика при входе); окно
открывается из меню значка, закрытие окна его только прячет.
"""
import argparse
import ctypes
import hashlib
import html
import json
import logging
import logging.handlers
import os
import re
import subprocess
import sys
import threading
from datetime import datetime
from pathlib import Path

from PySide6.QtCore import QObject, Qt, QThread, QTimer, QUrl, Signal
from PySide6.QtGui import QAction, QDesktopServices, QIcon, QPixmap
from PySide6.QtWidgets import (QAbstractItemView, QApplication, QButtonGroup, QCheckBox, QFileDialog,
                               QFormLayout, QFrame, QGridLayout, QHBoxLayout, QHeaderView, QLabel, QLayout, QLineEdit,
                               QListWidget,
                               QMainWindow, QMenu, QMessageBox, QPlainTextEdit, QProgressBar,
                               QPushButton, QScrollArea, QSizePolicy, QSplitter, QStackedWidget,
                               QSystemTrayIcon, QTableWidget, QTableWidgetItem, QTextBrowser, QVBoxLayout, QWidget)

import design
from avcore import APP_NAME, SETUP_FILE, __version__, config, files, jobs, progupdate, quarantine, realtime, report, restorepoint
from avcore import bases, updater, updclient
from avcore.db import Database
from avcore import i18n
from avcore.i18n import LANGS, Texts, tr
from avcore.models import SEVERITY_NAME, Severity
from avcore.winapi import is_admin, split_stream, system_dir
from design import T, Disclosure, EmptyState, card, label, styled

log = logging.getLogger("avgui")
MODULE = Texts({"files": ("Файлы", "Files"), "autoruns": ("Автозапуск", "Autorun"), "processes": ("Процессы", "Processes"),
                "memory": ("Память", "Memory"), "drivers": ("Драйверы", "Drivers"), "crossview": ("Скрытое", "Hidden"),
                "rootkit": ("Скрытое", "Hidden"), "boot": ("Загрузка", "Boot"), "network": ("Сеть", "Network")})
SHOWN = 15            # сколько строк списка показывать в окне подтверждения
TRAY = {"full": "#2e7d32", "limited": "#f9a825", "alert": "#c62828", "off": "#78909c"}
TRAY_TEXT = Texts({"full": ("защита включена", "protection is on"),
                   "limited": ("защита включена, но ограниченно: без прав администратора",
                               "protection is on, but limited: no administrator rights"),
                   "alert": ("есть события, которые ждут вашего решения", "some events are waiting for your decision"),
                   "off": ("защита в реальном времени выключена", "real-time protection is off")})
KIND_NAME = Texts({"file": ("Новый файл", "New file"), "ransomware": ("Шифровальщик", "Ransomware"),
                   "process": ("Процесс", "Process"), "autorun": ("Автозапуск", "Autorun"), "status": ("Монитор", "Monitor")})
KIND_HINT = Texts({
    "autoruns": ("Всё, что запускается вместе с Windows: службы, задачи планировщика, записи реестра, папки "
                 "автозагрузки.",
                 "Everything that starts with Windows: services, scheduled tasks, registry entries, startup folders."),
    "memory": ("Запущенные процессы и их память — в том числе угрозы, у которых нет файла на диске.",
               "Running processes and their memory, including threats that have no file on disk."),
    "drivers": ("Драйверы ядра, среди них — уязвимые, которыми пользуются злоумышленники.",
                "Kernel drivers, including vulnerable ones that attackers abuse."),
    "rootkit": ("Сравнение того, что показывает Windows, с тем, что есть на самом деле: скрытые процессы, перехваты, "
                "службы, задачи, файлы и записи реестра.",
                "Compares what Windows shows with what is really there: hidden processes, hooks, services, tasks, "
                "files and registry entries."),
    "boot": ("Загрузочные области дисков (MBR, GPT, VBR), раздел EFI и записи загрузки UEFI.",
             "Disk boot areas (MBR, GPT, VBR), the EFI partition and UEFI boot entries."),
    "network": ("Соединения, открытые порты, файл hosts, DNS и прокси — связь с известными вредоносными адресами.",
                "Connections, open ports, the hosts file, DNS and proxy: links to known malicious addresses."),
    "offline": ("Windows, которая сейчас не запущена: диск другого компьютера, подключённый к этому, или вторая "
                "установленная система. Её руткит не работает и ничего не скроет. С загрузочной флешки WinPE эта "
                "проверка запускается из консольного меню.",
                "A Windows that is not running right now: another computer's disk connected to this one, or a second "
                "installed system. Its rootkit is not running and cannot hide anything. From a WinPE boot USB drive "
                "this scan is started from the console menu."),
})
STATE_LOOK = {"clean": ("safe", "check"), "threats": ("danger", "!"), "warn": ("warn", "!"), "none": ("accent", None)}


def profiles() -> dict:
    """Виды проверок → название на текущем языке."""
    return {**jobs.KINDS, "offline": tr("Офлайн-проверка", "Offline scan")}


def scan_cards() -> list[tuple[str, str, str, str, str]]:
    """Карточки выбора проверки: (вид, название, метка, описание, сколько идёт)."""
    return [("quick", tr("Быстрая", "Quick"), tr("Рекомендуется", "Recommended"),
             tr("Автозапуск, процессы и память, драйверы, загрузочные области, сеть и папки, где обычно прячутся "
                "угрозы.",
                "Autorun, processes and memory, drivers, boot areas, network and the folders where threats usually "
                "hide."), tr("Несколько минут", "A few minutes")),
            ("full", tr("Полная", "Full"), "",
             tr("Все диски целиком, всё из быстрой и поиск скрытого.",
                "All drives in full, everything from the quick scan, plus a search for hidden items."),
             tr("Час и больше", "An hour or more")),
            ("scan", tr("Файлы и папки", "Files and folders"), "",
             tr("Только то, что вы выберете.", "Only what you choose."), tr("Зависит от объёма", "Depends on the size"))]


CARD_GLYPH = {"quick": "bolt", "full": "drive", "scan": "folder"}
OTHER_LINE = Texts({     # плитки «Другие проверки» — одной строкой; подробно — KIND_HINT под выбранной
    "autoruns": ("Службы, задачи, автозагрузка", "Services, tasks, startup"),
    "memory": ("Запущенные процессы и их память", "Running processes and their memory"),
    "drivers": ("Драйверы ядра, в том числе уязвимые", "Kernel drivers, vulnerable ones too"),
    "rootkit": ("Скрытые процессы, файлы и перехваты", "Hidden processes, files and hooks"),
    "boot": ("MBR, GPT, раздел EFI", "MBR, GPT, EFI partition"),
    "network": ("Соединения, порты, hosts, DNS", "Connections, ports, hosts, DNS"),
    "offline": ("Другая Windows: диск или папка", "Another Windows: a drive or folder"),
})


def threats_hint() -> str:
    return tr("Посмотрите, что найдено, и решите, что с этим делать: без вашего подтверждения ничего не удаляется и не "
              "попадает в карантин.",
              "Look at what was found and decide what to do with it: nothing is deleted or quarantined without your "
              "confirmation.")


# ---------- общие мелочи

def plain(box: QMessageBox) -> QMessageBox:
    """Текст окна — только текст (в нём пути, имена из реестра и командные строки; см. design.label)."""
    box.setTextFormat(Qt.TextFormat.PlainText)
    for w in box.findChildren(QLabel, "qt_msgbox_informativelabel"):
        w.setTextFormat(Qt.TextFormat.PlainText)
        w.setOpenExternalLinks(False)
    return box


def confirm(parent: QWidget | None, text: str, title: str | None = None) -> bool:
    B = QMessageBox.StandardButton
    box = QMessageBox(QMessageBox.Icon.Question, title or tr("Подтверждение", "Confirm"), text, B.Yes | B.No, parent)
    return plain(box).exec() == B.Yes


def inform(parent: QWidget | None, text: str, error: bool = False) -> None:
    icon = QMessageBox.Icon.Warning if error else QMessageBox.Icon.Information
    plain(QMessageBox(icon, APP_NAME, text, QMessageBox.StandardButton.Ok, parent)).exec()


def listing(lines: list[str]) -> str:
    more = len(lines) - SHOWN
    return "\n".join(lines[:SHOWN] + ([tr(f"… и ещё {more}", f"… and {more} more")] if more > 0 else []))


def title(text: str) -> QLabel:
    return label(text, "title")


def button(text: str, slot, primary: bool = False, kind: str | None = None) -> QPushButton:
    """Кнопка; kind — "link" (как ссылка) или "danger" (необратимое). Фокус — только с клавиатуры (Tab), чтобы
    рамка фокуса была видна при работе с клавиатуры и не оставалась после щелчка мышью."""
    b = QPushButton(text)
    b.clicked.connect(slot)
    if primary or kind:
        b.setObjectName("primary" if primary else kind)
    b.setFocusPolicy(Qt.FocusPolicy.TabFocus)
    if kind == "link":
        b.setCursor(Qt.CursorShape.PointingHandCursor)
    return b


def row(*widgets, stretch: bool = True) -> QHBoxLayout:
    lay = QHBoxLayout()
    lay.setSpacing(8)
    for w in widgets:
        if w is None:
            lay.addStretch(1)
        else:
            lay.addWidget(w)
    if stretch:
        lay.addStretch(1)
    return lay


def column(*items, margins: int = 0, spacing: int = 8) -> QWidget:
    """Виджет со столбцом виджетов и раскладок (для раскрывающихся блоков и вкладышей)."""
    w = QWidget()
    lay = QVBoxLayout(w)
    lay.setContentsMargins(margins, margins, margins, margins)
    lay.setSpacing(spacing)
    for it in items:
        lay.addLayout(it) if isinstance(it, QLayout) else lay.addWidget(it)
    return w


def page_layout(page: QWidget) -> QVBoxLayout:
    lay = QVBoxLayout(page)
    lay.setContentsMargins(36, 28, 36, 20)
    lay.setSpacing(14)
    return lay


def scroll_page(page: QWidget, max_width: int | None = None) -> tuple[QVBoxLayout, QVBoxLayout]:
    """Страница с прокруткой (раскрытые подробности не сжимают её) → (раскладка содержимого, внешняя раскладка)."""
    inner = QWidget()
    if max_width:
        inner.setMaximumWidth(max_width)
    lay = page_layout(inner)
    scroll = QScrollArea()
    scroll.setObjectName("plain")
    scroll.setWidgetResizable(True)
    scroll.setFrameShape(QFrame.Shape.NoFrame)
    scroll.setWidget(inner)
    outer = QVBoxLayout(page)
    outer.setContentsMargins(0, 0, 0, 0)
    outer.setSpacing(0)
    outer.addWidget(scroll, 1)
    return lay, outer


def table(heads: list[str]) -> QTableWidget:
    t = QTableWidget(0, len(heads))
    t.setHorizontalHeaderLabels(heads)
    t.verticalHeader().hide()
    t.verticalHeader().setDefaultSectionSize(40)
    t.setShowGrid(False)
    t.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
    t.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
    t.setWordWrap(False)
    t.setTextElideMode(Qt.TextElideMode.ElideMiddle)
    head = t.horizontalHeader()
    head.setDefaultAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
    head.setHighlightSections(False)
    head.setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
    head.setStretchLastSection(True)
    return t


def fill(t: QTableWidget, rows: list[list[str]], sevs: list[str | None] | None = None, col: int = 0) -> None:
    """Строки таблицы; sevs — имена уровней для колонки col (её рисует design.ChipDelegate)."""
    t.setRowCount(0)
    t.setRowCount(len(rows))
    for i, values in enumerate(rows):
        for j, v in enumerate(values):
            item = QTableWidgetItem(v)
            item.setToolTip(v)
            if j == col and sevs and sevs[i]:
                item.setData(Qt.ItemDataRole.UserRole, sevs[i])
            t.setItem(i, j, item)


def selected_rows(t: QTableWidget) -> list[int]:
    return sorted({i.row() for i in t.selectedIndexes()})


def reports(data: Path) -> list[Path]:
    """JSON-отчёты проверок, новые первыми."""
    return sorted((data / "reports").glob("scan-*.json"), key=lambda p: p.stat().st_mtime, reverse=True)


def started_at(d: dict) -> str:
    return datetime.fromisoformat(d["started"]).strftime("%d.%m.%Y %H:%M") if d.get("started") else "?"


def report_label(d: dict) -> str:
    n = len(d.get("findings", []))
    return (f"{started_at(d)} — {profiles().get(d.get('profile'), d.get('profile'))} — "
            + (tr(f"находок {n}", f"{n} finding" + ("s" if n != 1 else "")) if n else tr("угроз не найдено", "no threats found"))
            + (tr(" (прервана)", " (stopped)") if d.get("interrupted") else ""))


def fmt(v) -> str:
    return v if isinstance(v, str) else json.dumps(v, ensure_ascii=False)


def local_time(v) -> datetime | None:
    """Отметка времени из базы (ISO, с поясом или без) → местное время без пояса; не дата → None."""
    try:
        d = datetime.fromisoformat(str(v))
    except ValueError:
        return None
    return d.astimezone().replace(tzinfo=None) if d.tzinfo else d


def chip_html(severity: str) -> str:
    fg, bg = design.chip(severity)
    return (f"<span style='background:{bg};color:{fg};font-weight:600'>&nbsp;"
            f"{html.escape(SEVERITY_NAME[Severity[severity]])}&nbsp;</span>")


def detail_html(f: dict, tech: bool = False) -> str:
    """Находка простыми словами: что это и что делать, почему подозрительно; технические сведения — по ссылке."""
    e, muted = html.escape, T["muted"]
    action = (tr("рекомендуется карантин: «Обезвредить выбранные…» покажет, что будет сделано, и спросит "
                 "подтверждение; всё можно вернуть на странице «Карантин».",
                 'quarantine is recommended: "Neutralize selected…" shows what will be done and asks for '
                 'confirmation; everything can be restored on the "Quarantine" page.') if f["action"] == "quarantine"
              else tr("проверьте сами — это может быть обычная программа. Если это угроза — «Обезвредить "
                      "выбранные…» (запись автозапуска будет отключена), если ложное срабатывание — «Разрешить файл».",
                      'check it yourself: this may be an ordinary program. If it is a threat, use "Neutralize '
                      'selected…" (the autorun entry will be disabled); if it is a false positive, use "Allow file".'))
    ev = "".join(f"<tr><td style='color:{muted};padding:2px 14px 2px 0'>{e(str(k))}</td><td>{e(fmt(v)[:600])}</td></tr>"
                 for k, v in f.get("evidence", {}).items())
    more = ""
    if ev:
        link = (tr("Скрыть технические сведения", "Hide technical details") if tech else
                tr("Показать технические сведения", "Show technical details"))
        more = (f"<p><a href='#tech'>{link}</a></p>"
                + (f"<table>{ev}</table>" if tech else ""))
    return (f"<p>{chip_html(f['severity'])}&nbsp; <span style='color:{muted}'>"
            f"{tr('уверенность', 'confidence')} {f['confidence']}% · "
            f"{e(MODULE.get(f['module'], f['module']))}</span></p>"
            f"<p style='font-size:18px;font-weight:600;margin:6px 0 2px 0'>{e(f['title'])}</p>"
            f"<p style='font-family:\"{design.family('mono')}\";color:{muted}'>{e(f['path'])}</p>"
            f"<p><b>{tr('Что делать:', 'What to do:')}</b> {e(action)}</p>"
            f"<p><b>{tr('Почему это подозрительно:', 'Why this is suspicious:')}</b></p>"
            f"<ul>{''.join(f'<li>{e(r)}</li>' for r in f['reasons'])}</ul>"
            + more)


def gone(f: dict) -> bool:
    """Файла находки больше нет — удалён или уже в карантине. Только пути на дисках («C:\\…»; у потока ADS — его файл):
    записи реестра, WMI и сектора диска так не проверяются."""
    path = split_stream(f["path"])[0]
    return bool(re.match(r"[A-Za-z]:\\", path)) and not os.path.exists(files.to_long(path))


def open_findings(d: dict) -> list[dict]:
    """Находки отчёта, с которыми ещё есть что делать: без обезвреженных и разрешённых из окна (пометка resolved в
    отчёте) и без тех, чьего файла уже нет."""
    return [f for f in d.get("findings", []) if not f.get("resolved") and not gone(f)]


def mark_resolved(path: Path, done: list[dict], how: str) -> None:
    """Пометить находки в отчёте (how: quarantine | allowed): «Угрозы» и число на значке меню их больше не считают,
    HTML-отчёт остаётся как был. Отчёты меняют только администраторы: без прав пометки нет — пропадут лишь файлы,
    которых уже нет."""
    keys = {(f["module"], f["title"], f["path"]) for f in done}
    try:
        d = json.loads(path.read_text(encoding="utf-8"))
        for f in d.get("findings", []):
            if (f["module"], f["title"], f["path"]) in keys:
                f["resolved"] = how
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(d, ensure_ascii=False, indent=1), encoding="utf-8")
        os.replace(tmp, path)
    except (OSError, ValueError) as e:
        log.warning("Отчёт %s не помечен: %s", path, e)


def dangerous(findings: list[dict]) -> list[dict]:
    """Самые опасные находки — для «Все опасные в карантин»: «Высокий» (вероятное ВПО) и «Критично» (известное).
    «Средний» и ниже — только по выбору: там чаще ложные срабатывания."""
    return [f for f in findings if Severity[f["severity"]] >= Severity.HIGH]


def hint_html(text: str) -> str:
    return f"<p style='color:{T['muted']}'>{html.escape(text)}</p>"


def elevate(data: Path, *extra: str) -> bool:
    """Запустить gui.py от имени администратора (запрос UAC): без extra — это же окно, с extra — одно действие
    (--autostart on|off). → запущено ли (False — отказ в окне UAC)."""
    exe, args = config.gui_command("--data-dir", str(data), *extra)
    return ctypes.windll.shell32.ShellExecuteW(None, "runas", exe, subprocess.list2cmdline(args), None, 1) > 32


# пользователи сеанса без прав администратора: только подать сигнал «покажись» (и прочитать владельца)
SHOW_SDDL = "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x120002;;;IU)S:(ML;;NW;;;ME)"


def show_event_name(data: Path) -> str:
    """Одно окно на папку данных: событие «покажись» в сеансе Windows."""
    key = hashlib.sha1(os.path.normcase(str(Path(data).resolve())).encode("utf-8")).hexdigest()[:16]
    return "Local\\AlgoritmiAntivirus.show." + key


def own_show_event(data: Path):
    """Событие «покажись» для этого окна или None — его держит другое окно или монитор в трее. У окна с правами
    администратора владелец события — «Администраторы»: без их прав такое не создать, и show_running не отдаст
    показ чужому событию с тем же именем. Сигнал подают и без прав — так обычный запуск показывает окно с правами."""
    import pywintypes
    import win32api
    import win32event
    import win32security
    import winerror
    sa = win32security.SECURITY_ATTRIBUTES()
    sa.SECURITY_DESCRIPTOR = win32security.ConvertStringSecurityDescriptorToSecurityDescriptor(
        ("O:BA" if is_admin() else "") + SHOW_SDDL, win32security.SDDL_REVISION_1)
    try:
        event = win32event.CreateEvent(sa, False, False, show_event_name(data))
    except pywintypes.error as e:
        if e.winerror == winerror.ERROR_ACCESS_DENIED:      # есть, создано с правами — полный доступ не дадут
            return None
        raise
    if win32api.GetLastError() == winerror.ERROR_ALREADY_EXISTS:
        event.Close()
        return None
    return event


def show_running(data: Path) -> bool:
    """Окно этой папки данных уже открыто (или работает монитор в трее) — показать его. → показано ли."""
    import pywintypes
    import win32api
    import win32con
    import win32event
    import win32security
    try:
        event = win32event.OpenEvent(win32event.EVENT_MODIFY_STATE | win32con.READ_CONTROL, False,
                                     show_event_name(data))
    except pywintypes.error:
        return False
    try:
        owner = win32security.ConvertSidToStringSid(win32security.GetSecurityInfo(
            event, win32security.SE_KERNEL_OBJECT, win32security.OWNER_SECURITY_INFORMATION).GetSecurityDescriptorOwner())
        trusted = {"S-1-5-18", "S-1-5-32-544"}
        if not is_admin() and config.writable(data):        # без установки окно работает и без прав администратора
            token = win32security.OpenProcessToken(win32api.GetCurrentProcess(), win32con.TOKEN_QUERY)
            trusted.add(win32security.ConvertSidToStringSid(
                win32security.GetTokenInformation(token, win32security.TokenUser)[0]))
        if owner not in trusted:
            return False
        ctypes.windll.user32.AllowSetForegroundWindow(-1)   # ASFW_ANY: окно выйдет вперёд, а не мигнёт на панели
        win32event.SetEvent(event)
        return True
    except pywintypes.error:
        return False
    finally:
        event.Close()


def shield_icon(state: str) -> QIcon:
    """Значок окна и трея: логотип; когда защита не в полном режиме — кружок цвета состояния (TRAY) в углу: с «!» —
    ждёт решения, с галочкой — ограниченная, пустой — выключена (значок .exe — packaging/make_icon.py)."""
    if state == "full":
        return design.logo_icon()
    return design.logo_icon(TRAY[state], {"alert": "!", "off": None}.get(state, "check"))


def just_updated(st: dict) -> bool:
    """Программу обновили только что (из окна или задачей)."""
    try:
        return (st.get("current") == __version__
                and (datetime.now() - datetime.fromisoformat(st["updated"])).total_seconds() < 600)
    except (KeyError, TypeError, ValueError):
        return False


def refresh_icons() -> None:
    """После обновления app\\ указывает на новую версию, а Проводник показывает значок из кэша (бывает и пустой) —
    сказать ему обновить значки. Только из сеанса пользователя: задача обновления (SYSTEM) до Проводника не достаёт."""
    from avcore import install
    try:
        install._refresh_icons()
    except Exception:       # noqa: BLE001 — значки не повод для ошибки в окне
        log.warning("Значки не обновлены", exc_info=True)


def state_badge(state: str, size: int, widget: QWidget) -> QPixmap:
    """Крупный знак состояния главной: контурный щит цвета состояния на мягком круге того же цвета."""
    color, mark = STATE_LOOK[state]
    return design.shield_badge(T[color], T[color + "_soft"], mark, size, widget.devicePixelRatioF())


def event_html(a: realtime.Alert) -> str:
    e, muted = html.escape, T["muted"]
    sev = Severity(a.severity)
    hint = {"kill": tr("«Завершить процесс» — если вы его не запускали",
                       '"End process": if you did not start it'),
            "resume": tr("«Возобновить — это я» — если это вы (например, шифруете архив или пакетно обрабатываете фото)",
                         '"Resume, it\'s me": if it was you (for example, encrypting an archive or batch-editing '
                         'photos)'),
            "suspend": tr("«Приостановить» — остановить процесс, пока вы разбираетесь (обратимо)",
                          '"Suspend": pause the process while you look into it (reversible)'),
            "quarantine": tr("«Обезвредить…» — файл в карантин (покажет план и спросит)",
                             '"Neutralize…": move the file to quarantine (shows the plan and asks first)'),
            "disable": tr("«Обезвредить…» — отключить запись автозапуска (покажет план и спросит)",
                          '"Neutralize…": disable the autorun entry (shows the plan and asks first)'),
            "allow": tr("«Разрешить файл» — если это ложное срабатывание", '"Allow file": if this is a false positive')}
    todo = [hint[x] for x in a.actions if x in hint]
    return (f"<p>{chip_html(sev.name)}&nbsp; <span style='color:{muted}'>{e(KIND_NAME.get(a.kind, a.kind))} · "
            f"{e(a.at.replace('T', ' '))} · {e(realtime.STATE_NAME.get(a.state, a.state))}</span></p>"
            f"<p style='font-size:18px;font-weight:600;margin:6px 0 2px 0'>{e(a.title)}</p>"
            + (f"<p style='font-family:\"{design.family('mono')}\";color:{muted}'>{e(a.path)}</p>" if a.path else "")
            + f"<ul>{''.join(f'<li>{e(r)}</li>' for r in a.reasons)}</ul>"
            + (f"<p><b>{tr('Что можно сделать:', 'What you can do:')}</b></p>"
               f"<ul>{''.join(f'<li>{e(t)}</li>' for t in todo)}</ul>" if todo else ""))


def monitor_status(db: Database, own: "realtime.Monitor | None") -> tuple[str, str, str]:
    """(состояние плашки, заголовок, подробности) — по отметке «жив», которую монитор пишет в базу."""
    st = realtime.state(db)
    if not st:
        if own:
            return ("none", tr("Монитор запускается…", "Monitor is starting…"),
                    tr("Загрузка правил YARA и баз — обычно несколько секунд.",
                       "Loading YARA rules and databases usually takes a few seconds."))
        return "none", tr("Защита в реальном времени выключена", "Real-time protection is off"), ""
    none = tr("нет", "none")
    lines = [tr(f"Режим: {st['mode']}", f"Mode: {st['mode']}"),
             tr("Папки документов (шифрование и новые файлы): ", "Document folders (encryption and new files): ")
             + (", ".join(st["docs"]) or none),
             tr("Папки новых исполняемых файлов: ", "Folders for new executable files: ") + (", ".join(st["drops"]) or none),
             tr(f"Приманок: {st['decoys']}", f"Decoys: {st['decoys']}")]
    lost = st.get("lost", 0) + st.get("dropped", 0) + st.get("overflow", 0)
    if lost:
        lines.append(tr(f"Пропущено событий из-за нагрузки: {lost}", f"Events missed due to high load: {lost}"))
    lines += [f"! {p}" for p in st.get("problems", [])]
    head = tr("Защита в реальном времени работает", "Real-time protection is running")
    return ("clean" if st["etw"] else "warn"), head, "\n".join(lines)


def set_autostart(data: Path, db: Database, on: bool) -> str:
    """Включить/отключить запуск монитора при входе (задача планировщика; нужны права администратора)."""
    if not on:
        return (tr("Автозапуск монитора отключён.", "Monitor autostart is off.") if realtime.remove_autostart() else
                tr("Автозапуска монитора и не было.", "Monitor autostart was not set up."))
    exe, args = config.gui_command("--tray", "--data-dir", str(data))
    realtime.install_autostart(exe, args)
    started = ""
    if not realtime.state(db):
        realtime.run_autostart()
        started = tr(" Монитор запущен.", " The monitor is running.")
    return tr("Монитор будет запускаться при входе в Windows с наивысшими правами (без окна UAC): задача планировщика "
              f"«{realtime.TASK_NAME}».",
              "The monitor will start when you sign in to Windows, with the highest rights (no UAC prompt): scheduled "
              f'task "{realtime.TASK_NAME}".') + started


def urgent(a: realtime.Alert) -> bool:
    """Уведомление внизу экрана — только о самом опасном: критичная угроза (известное ВПО, опасный процесс) или
    приостановленный процесс, который ждёт решения (иначе он так и стоял бы, а вы не знали бы почему)."""
    return a.kind != "status" and (a.severity >= Severity.CRITICAL or "resume" in a.actions)


def toast_text(a: realtime.Alert) -> str:
    if "resume" in a.actions:
        return tr("Процесс приостановлен. Щёлкните, чтобы решить: завершить его или возобновить.",
                  "A process was suspended. Click to decide: end it or resume it.")
    return (a.reasons[0] if a.reasons else a.path) + tr(" — щёлкните, чтобы открыть событие.",
                                                        " — click to open the event.")


UPDATE_MODES = Texts({"ask": ("Спрашивать перед установкой", "Ask before installing"),
                      "auto": ("Автоматически", "Automatically"), "manual": ("Только вручную", "Manually only")})
UPDATE_CHANNELS = Texts({"stable": ("Стабильные выпуски", "Stable releases"), "beta": ("Пробные (beta)", "Beta")})


def update_time(st: dict) -> str:
    d = local_time(st.get("checked"))
    return tr(f"проверено {d:%d.%m.%Y %H:%M}", f"checked {d:%d.%m.%Y %H:%M}") if d else tr("ещё не проверялось",
                                                                                         "not checked yet")


class Task(QThread):
    """fn(task) в отдельном потоке. task.cancel — просьба прервать (её проверяет проверка файлов и модулей)."""
    line = Signal(str)
    progress = Signal(object, str)
    done = Signal(object)
    failed = Signal(str)

    def __init__(self, fn, parent=None):
        super().__init__(parent)
        self.fn, self.cancel = fn, False

    def run(self) -> None:
        try:
            self.done.emit(self.fn(self))
        except BaseException as e:      # noqa: BLE001 — ошибка потока должна дойти до окна, а не пропасть
            log.exception("Ошибка фоновой операции")
            self.failed.emit(str(e) or type(e).__name__)


# ---------- страницы

class Overview(QWidget):
    """Главная: по центру крупный знак состояния, итог последней проверки и одна широкая главная кнопка; защита,
    базы и карантин — карточками внизу."""

    def __init__(self, win: "MainWindow"):
        super().__init__()
        self.win = win
        C = Qt.AlignmentFlag.AlignHCenter
        self.shield = QLabel()
        self.headline = label("", "heroTitle")
        self.when = label("", "heroText", wrap=True)
        self.cta_text = label("", "muted", wrap=True)
        for w, width in ((self.when, 640), (self.cta_text, 540)):
            w.setFixedWidth(width)                    # перенос строк считается от этой ширины
        for w in (self.headline, self.when, self.cta_text):
            w.setAlignment(C)
        self.to_threats = button(tr("Показать угрозы", "Show threats"), lambda: win.go(win.findings_page))
        self.actions = [button(tr("Запустить быструю проверку", "Run quick scan"), lambda: win.scan_page.start("quick")),
                        button(tr("Полная проверка", "Full scan"), lambda: win.scan_page.start("full"), kind="link"),
                        button(tr("Обновить базы", "Update databases"), win.settings_page.update)]
        self.update_button = self.actions[2]          # во время проверки не гаснет: ставит обновление в очередь
        for b, name in ((self.to_threats, "ctaDanger"), (self.actions[0], "cta")):
            b.setObjectName(name)
            b.setCursor(Qt.CursorShape.PointingHandCursor)

        self.elevate = button(tr("Перезапустить от имени администратора", "Restart as administrator"),
                              win.relaunch_admin, kind="link")
        self.banner, self.access = self.notice("warn", self.elevate)
        self.access.setText(tr("Запущено без прав администратора: системные папки, занятые файлы, память служб, "
                               "загрузочные области и кэш DNS не проверяются.",
                               "Running without administrator rights: system folders, locked files, service memory, "
                               "boot areas and the DNS cache are not scanned."))
        self.access.setToolTip(tr("Всё, что не удалось проверить без прав администратора, отчёт покажет в разделе "
                                  "«не удалось проверить».",
                                  'Everything that could not be scanned without administrator rights is listed in the '
                                  'report under "could not be scanned".'))
        self.upd_banner, self.upd_text = self.notice("info", button(tr("Подробнее и установка", "Details and install"),
                                                                    win.show_updates, kind="link"))
        self.bases_banner, self.bases_text = self.notice("warn", button(tr("Обновить базы", "Update databases"),
                                                                        win.settings_page.update, kind="link"))

        self.hero = QFrame()
        self.hero.setObjectName("hero")
        hero = QVBoxLayout(self.hero)
        hero.setContentsMargins(0, 0, 0, 0)
        hero.setSpacing(0)
        hero.addWidget(self.shield, 0, C)
        hero.addSpacing(18)
        hero.addWidget(self.headline, 0, C)
        hero.addSpacing(6)
        # строки с переносом — в row(None, …), а не с выравниванием: у выровненного элемента раскладка берёт высоту
        # одной строки и обрезает остальные
        hero.addLayout(row(None, self.when))
        notes = QVBoxLayout()
        notes.setContentsMargins(0, 16, 0, 0)
        notes.setSpacing(8)
        for w in (self.banner, self.upd_banner, self.bases_banner):
            notes.addLayout(row(None, w))
        hero.addLayout(notes)
        hero.addSpacing(22)
        hero.addLayout(row(None, self.to_threats, self.actions[0]))
        hero.addSpacing(12)
        hero.addLayout(row(None, self.cta_text))
        hero.addSpacing(2)
        hero.addLayout(row(None, self.actions[1], label("·", "muted"),
                           button(tr("Другие проверки", "Other scans"), lambda: win.go(win.scan_page), kind="link")))

        prot, pl = self.info_card("shield", tr("Защита в реальном времени", "Real-time protection"))
        self.monitor = label("", wrap=True, rich=True)          # цветная точка; текст экранирован
        self.monitor_on = button(tr("Включить", "Turn on"), win.start_monitor)
        pl.addWidget(self.monitor)
        pl.addStretch(1)
        pl.addLayout(row(self.monitor_on, button(tr("Открыть", "Open"), lambda: win.go(win.monitor_page), kind="link")))

        bases, bl = self.info_card("bases", tr("Базы угроз", "Threat databases"))
        self.bases_sum = label("", wrap=True)
        self.bases = QFormLayout()
        self.bases.setRowWrapPolicy(QFormLayout.RowWrapPolicy.WrapAllRows)
        self.bases.setVerticalSpacing(6)
        box = column(self.bases)
        for w in (self.bases_sum, Disclosure(tr("Подробнее", "Details"), box), box):
            bl.addWidget(w)
        bl.addStretch(1)
        bl.addLayout(row(self.actions[2]))

        quar, ql = self.info_card("quarantine", tr("Карантин", "Quarantine"))
        self.qcount = label("", wrap=True)
        ql.addWidget(self.qcount)
        ql.addStretch(1)
        ql.addLayout(row(button(tr("Открыть", "Open"), lambda: win.go(win.quarantine_page), kind="link")))

        cards = QHBoxLayout()
        cards.setSpacing(14)
        for c in (prot, bases, quar):
            cards.addWidget(c, 1)
        lay = scroll_page(self)[0]
        lay.addStretch(2)
        lay.addWidget(self.hero)
        lay.addStretch(3)
        lay.addLayout(cards)

    @staticmethod
    def notice(kind: str, action: QPushButton) -> tuple[QFrame, QLabel]:
        """Строка-предупреждение под итогом (warn) или новость (info): значок, текст и одно действие."""
        frame, lay = card("notice", (14, 10, 14, 10))
        frame.setProperty("kind", kind)
        frame.setFixedWidth(700)
        text = label("", wrap=True)
        text.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)
        lay.addLayout(row(label(design.GLYPH["warn" if kind == "warn" else "info"], "glyph"), text, action,
                          stretch=False))
        return frame, text

    @staticmethod
    def info_card(glyph: str, text: str) -> tuple[QFrame, QVBoxLayout]:
        frame, lay = card(margins=(18, 16, 18, 14))
        icon = label(design.GLYPH[glyph], "cardIcon")
        icon.setAlignment(Qt.AlignmentFlag.AlignCenter)
        head = row(icon, label(text, "section"))
        head.setSpacing(10)
        lay.addLayout(head)
        return frame, lay

    def refresh_update(self) -> None:
        avail = progupdate.load_state(self.win.data).get("available")
        self.win.version_link.setText(tr(f"Версия {__version__}", f"Version {__version__}")
                                      + (f" → {avail['version']}" if avail else ""))
        self.upd_banner.setVisible(bool(avail))
        if avail:
            notes = (avail.get("notes") or "").strip().splitlines()
            self.upd_text.setText(tr(f"Доступна новая версия программы — {avail['version']}",
                                     f"A new version of the program is available: {avail['version']}")
                                  + (f": {notes[0][:120]}" if notes else ""))

    def refresh(self) -> None:
        last = reports(self.win.data)
        state, head, n = "none", tr("Проверок ещё не было", "No scans yet"), 0
        when = tr("Начните с быстрой проверки.", "Start with a quick scan.")
        if last:
            try:
                d = json.loads(last[0].read_text(encoding="utf-8"))
                n = len(open_findings(d))           # без обезвреженных, разрешённых и уже удалённых
                kind = profiles().get(d.get("profile"), d.get("profile"))
                when = tr(f"Последняя проверка: {started_at(d)} · {kind}", f"Last scan: {started_at(d)} · {kind}")
                if n:
                    state, head = "threats", tr(f"Найдено угроз: {n}", f"Threats found: {n}")
                elif d.get("findings"):
                    state, head = "clean", tr("Угрозы обезврежены", "Threats neutralized")
                elif d.get("interrupted"):
                    state, head = "warn", tr("Проверка прервана", "Scan stopped")
                    when += tr(". До остановки угроз не найдено — запустите проверку снова.",
                               ". No threats found before it stopped. Run the scan again.")
                else:
                    state, head = "clean", tr("Угроз не найдено", "No threats found")
            except (OSError, ValueError, KeyError) as e:
                state, head, when = ("warn", tr("Отчёт не прочитан", "Report could not be read"),
                                     tr(f"Последний отчёт не прочитан: {e}", f"The last report could not be read: {e}"))
        self.headline.setText(head)
        self.when.setText(when)
        styled(self.headline, state=state)
        self.shield.setPixmap(state_badge(state, 156, self))
        threats = state == "threats"
        self.to_threats.setVisible(threats)           # при угрозах главное — разобраться с ними, проверка — вторая
        self.actions[0].setObjectName("ctaGhost" if threats else "cta")
        styled(self.actions[0])
        self.cta_text.setText(threats_hint() if threats else "{} {}.".format(*scan_cards()[0][3:5]))
        self.win.set_badge(self.win.findings_page, n)
        self.refresh_monitor()
        self.refresh_quarantine()
        self.banner.setVisible(not self.win.admin)
        self.elevate.setVisible(not self.win.admin)
        self.refresh_update()
        problem = bases.problem(self.win.db, self.win.settings)
        self.bases_banner.setVisible(bool(problem))
        if problem:
            self.bases_text.setText(tr(f"Базы не обновлены: {problem}", f"Databases not updated: {problem}"))
        while self.bases.rowCount():
            self.bases.removeRow(0)
        info = jobs.db_info(self.win.db, None)
        dates, never = [], tr("никогда", "never")          # jobs.db_info: дата обновления или «никогда»
        for k, v in info.items():
            at = local_time(v) if isinstance(v, str) else None
            dates += [at] if at else []
            value = label(f"{at:%d.%m.%Y %H:%M}" if at else str(v) if v != never else tr("не загружено", "not loaded"),
                          wrap=True)
            if v in (never, 0):
                value.setObjectName("danger")
            self.bases.addRow(k + ":", value)
        hashes = f"{info[tr('Хешей в базе', 'Hashes in database')]:,}".replace(",", "\u00a0")
        self.bases_sum.setObjectName("" if dates else "danger")
        styled(self.bases_sum)
        built = local_time(self.win.db.get_meta("bases_built")) if bases.in_use(self.win.settings) else None
        when = (tr(f"Собраны: {built:%d.%m.%Y}", f"Built: {built:%d.%m.%Y}") if built else
                tr(f"Обновлены: {max(dates):%d.%m.%Y}", f"Updated: {max(dates):%d.%m.%Y}") if dates else "")
        self.bases_sum.setText(tr(f"Хешей в базе: {hashes}\n{when}", f"Hashes in database: {hashes}\n{when}") if dates
                               else tr("Базы не загружены — обновите их, это несколько минут.",
                                       "Databases are not loaded. Update them, it takes a few minutes."))

    def refresh_monitor(self) -> None:
        state, head, _ = monitor_status(self.win.db, self.win.monitor)
        color = {"clean": T["safe"], "warn": T["warn"]}.get(state, T["faint"])
        # заголовок карточки это уже говорит
        short = head.removeprefix(tr("Защита в реальном времени ", "Real-time protection is ")).split(" (")[0]
        short = short[:1].upper() + short[1:] + (tr(" в ограниченном режиме", " in limited mode") if state == "warn"
                                                 else "")
        self.monitor.setText(f"<span style='color:{color}'>●</span>&nbsp; {html.escape(short)}")
        self.monitor_on.setVisible(not (self.win.monitor or realtime.state(self.win.db)))

    def refresh_quarantine(self) -> None:
        n = sum(1 for r in self.win.quarantine.items() if r["state"] != "restored")
        self.qcount.setText(tr(f"Объектов в карантине: {n}", f"Items in quarantine: {n}") if n else
                            tr("Пусто. Сюда попадают обезвреженные файлы — их можно вернуть.",
                               "Empty. Neutralized files go here, and you can restore them."))


class ScanPage(QWidget):
    def __init__(self, win: "MainWindow"):
        super().__init__()
        self.win = win
        self.kind = design.Combo(self)      # выбранная проверка (карточки ставят её сюда); на странице не показан
        self.kind.hide()
        for k, name in profiles().items():
            self.kind.addItem(name, k)
        self.kind.currentIndexChanged.connect(self.kind_changed)
        self.choices = QButtonGroup(self)
        cards = QHBoxLayout()
        cards.setSpacing(14)
        for kind, name, tag, text, meta in scan_cards():
            cards.addWidget(self.add_choice(self.choice(name, tag, text, meta, CARD_GLYPH[kind]), kind), 1)
        grid = QGridLayout()
        grid.setSpacing(10)
        main = {k for k, *_ in scan_cards()}
        for i, (kind, name) in enumerate((k, n) for k, n in profiles().items() if k not in main):
            grid.addWidget(self.add_choice(self.small_choice(name, OTHER_LINE.get(kind, "")), kind), i // 3, i % 3)
        for c in range(3):
            grid.setColumnStretch(c, 1)
        other = column(grid)
        self.other = Disclosure(tr("Другие проверки", "Other scans"), other)

        self.what = label("", "section")
        self.hint = label("", "muted", wrap=True)
        self.start_button = button(tr("Начать проверку", "Start scan"), lambda: self.start(), primary=True)
        styled(self.start_button, big=True)
        self.cancel_button = button(tr("Остановить", "Stop"), self.cancel)
        self.cancel_button.setEnabled(False)
        self.cancel_button.hide()
        for b in (self.start_button, self.cancel_button):
            b.setSizePolicy(QSizePolicy.Policy.Fixed, QSizePolicy.Policy.Fixed)
        head = QHBoxLayout()
        head.setSpacing(12)
        head.addWidget(column(self.what, self.hint, spacing=2), 1)
        head.addWidget(self.cancel_button, 0, Qt.AlignmentFlag.AlignVCenter)
        head.addWidget(self.start_button, 0, Qt.AlignmentFlag.AlignVCenter)

        self.paths = QListWidget()
        self.paths.setMinimumHeight(72)
        self.paths.setMaximumHeight(120)
        self.path_buttons = [button(tr("Добавить папку…", "Add folder…"), self.add_folder),
                             button(tr("Добавить файл…", "Add file…"), self.add_file),
                             button(tr("Убрать", "Remove"), lambda: [self.paths.takeItem(self.paths.row(i))
                                                                     for i in self.paths.selectedItems()])]
        self.paths_box = column(self.paths, row(*self.path_buttons))
        self.target = design.Combo()
        self.target.setMinimumWidth(420)
        self.targets_found = False
        self.offline_box = column(row(label(tr("Система:", "System:")), self.target, stretch=False),
                                  row(button(tr("Найти установки Windows", "Find Windows installations"),
                                             self.find_targets),
                                      button(tr("Выбрать диск или папку…", "Choose a drive or folder…"),
                                             self.pick_target)))
        self.no_cache = design.switch(tr("Перепроверить всё заново, без кэша проверенных файлов",
                                         "Rescan everything, without the cache of scanned files"))
        self.deep = design.switch(tr("Память: ещё и YARA по данным процессов (дольше)",
                                     "Memory: also run YARA on process data (slower)"))
        self.options = column(design.divider(), self.no_cache, self.deep, spacing=10)
        action, al = card(margins=(22, 18, 22, 18))
        al.setSpacing(14)
        al.addLayout(head)
        for w in (self.paths_box, self.offline_box, self.options):
            al.addWidget(w)

        self.bar = QProgressBar()
        self.bar.setRange(0, 0)
        self.bar.setTextVisible(False)
        self.bar.hide()
        self.state = label("", "section", wrap=True)
        self.current = label("", "mono")
        self.current.setTextFormat(Qt.TextFormat.PlainText)
        self.run_card, rl = card()
        for w in (self.state, self.bar, self.current):
            rl.addWidget(w)
        self.run_card.hide()
        self.log = QPlainTextEdit()
        self.log.setReadOnly(True)
        self.log.setMaximumBlockCount(5000)
        self.log_toggle = Disclosure(tr("Журнал проверки", "Scan log"), self.log)

        lay = page_layout(self)
        lay.addWidget(title(tr("Проверка", "Scan")))
        lay.addLayout(cards)
        for w in (self.other, other, action, self.run_card, self.log_toggle):
            lay.addWidget(w)
        lay.addWidget(self.log, 10)
        lay.addStretch(1)
        self.kind_changed()

    def add_choice(self, b: QPushButton, kind: str) -> QPushButton:
        b.setProperty("kind", kind)
        b.clicked.connect(lambda _=False, k=kind: self.kind.setCurrentIndex(self.kind.findData(k)))
        self.choices.addButton(b)
        return b

    @staticmethod
    def _choice_button(height: int) -> tuple[QPushButton, QVBoxLayout]:
        b = QPushButton()
        b.setObjectName("choice")
        b.setCheckable(True)
        b.setFocusPolicy(Qt.FocusPolicy.TabFocus)
        b.setCursor(Qt.CursorShape.PointingHandCursor)
        b.setMinimumHeight(height)
        b.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Minimum)
        return b, QVBoxLayout(b)

    @staticmethod
    def _passive(*widgets: QWidget) -> None:
        for w in widgets:                   # щелчок по тексту — щелчок по карточке
            w.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents)

    @classmethod
    def choice(cls, name: str, tag: str, text: str, meta: str = "", glyph: str | None = None) -> QPushButton:
        """Крупная карточка выбора проверки: значок, метка, название, описание и сколько идёт."""
        b, lay = cls._choice_button(168)
        lay.setContentsMargins(18, 16, 18, 14)
        lay.setSpacing(4)
        head = QHBoxLayout()
        b.icon = label(design.GLYPH[glyph], "choiceIcon") if glyph else None
        if b.icon:
            head.addWidget(b.icon)
        head.addStretch(1)
        tag_l = label(tag, "tag") if tag else None
        if tag_l:
            head.addWidget(tag_l, 0, Qt.AlignmentFlag.AlignTop)
        lay.addLayout(head)
        lay.addSpacing(6)
        name_l, body = label(name, "choiceTitle"), label(text, "choiceText", wrap=True)
        lay.addWidget(name_l)
        lay.addWidget(body)
        lay.addStretch(1)
        extra = []
        if meta:
            clock, when = label(design.GLYPH["history"], "metaGlyph"), label(meta, "choiceMeta")
            lay.addLayout(row(clock, when))
            extra = [clock, when]
        cls._passive(*[w for w in (b.icon, tag_l) if w], name_l, body, *extra)
        return b

    @classmethod
    def small_choice(cls, name: str, text: str) -> QPushButton:
        """Плитка «Другие проверки»: название и одна строка о том, что проверяется."""
        b, lay = cls._choice_button(62)
        b.icon = None
        lay.setContentsMargins(14, 10, 14, 10)
        lay.setSpacing(2)
        name_l, body = label(name, "choiceSmall"), label(text, "choiceMeta", wrap=True)
        lay.addWidget(name_l)
        lay.addWidget(body)
        cls._passive(name_l, body)
        return b

    def kind_changed(self) -> None:
        kind = self.kind.currentData()
        self.choices.setExclusive(False)
        for b in self.choices.buttons():
            b.setChecked(b.property("kind") == kind)
            if b.icon:
                styled(b.icon, on=b.isChecked())
        self.choices.setExclusive(True)
        if kind not in {k for k, *_ in scan_cards()} and not self.other.isChecked():
            self.other.setChecked(True)             # выбрана проверка из «Других» — их должно быть видно
        self.what.setText(profiles()[kind])
        hint = KIND_HINT.get(kind) or (tr("Добавьте папки или файлы — проверятся только они.",
                                          "Add folders or files: only they will be scanned.") if kind == "scan" else "")
        self.hint.setText(hint)
        self.hint.setVisible(bool(hint))
        for w in [self.paths, self.paths_box, *self.path_buttons]:
            w.setVisible(kind == "scan")
        self.deep.setVisible(kind in ("quick", "full", "memory"))
        self.no_cache.setVisible(kind != "offline")          # офлайн кэш не используется никогда
        self.options.setVisible(kind != "offline")
        self.offline_box.setVisible(kind == "offline")
        if kind == "offline" and not self.targets_found:
            self.find_targets()

    def find_targets(self) -> None:
        self.targets_found = True
        QApplication.setOverrideCursor(Qt.CursorShape.WaitCursor)
        try:
            roots, problems = jobs.offline_targets()
            self.target.clear()
            for root in roots:
                self.target.addItem(jobs.offline_label(root), root)
        finally:
            QApplication.restoreOverrideCursor()
        for p in problems:
            self.log.appendPlainText("! " + p)
        if not roots:
            self.log.appendPlainText(tr("Установок Windows, кроме работающей, не найдено — подключите диск или "
                                        "выберите папку вручную.",
                                        "No Windows installations found other than the running one. Connect a drive "
                                        "or choose a folder yourself."))

    def pick_target(self) -> None:
        if d := QFileDialog.getExistingDirectory(self, tr("Корень проверяемой системы (папка, в которой лежит Windows)",
                                                          "Root of the system to scan (the folder that contains "
                                                          "Windows)")):
            root = os.path.join(os.path.normpath(d), "")
            windir = os.path.join(root, "Windows")
            if not os.path.isfile(os.path.join(windir, "System32", "config", "SYSTEM")):
                inform(self, tr(f"В {root} нет куста реестра Windows\\System32\\config\\SYSTEM — это не корень "
                                f"установки Windows.",
                                f"{root} has no Windows\\System32\\config\\SYSTEM registry hive, so it is not the "
                                f"root of a Windows installation."))
                return
            if os.path.normcase(windir) == os.path.normcase(os.environ.get("SystemRoot", "")):
                inform(self, tr("Это работающая Windows — её проверяют быстрая и полная проверки. Офлайн-проверка — "
                                "для системы, которая сейчас не запущена.",
                                "This is the running Windows: the quick and full scans check it. The offline scan is "
                                "for a system that is not running right now."))
                return
            self.target.insertItem(0, jobs.offline_label(root), root)
            self.target.setCurrentIndex(0)

    def add_folder(self) -> None:
        if d := QFileDialog.getExistingDirectory(self, tr("Папка для проверки", "Folder to scan")):
            self.paths.addItem(os.path.normpath(d))

    def add_file(self) -> None:
        for f in QFileDialog.getOpenFileNames(self, tr("Файлы для проверки", "Files to scan"))[0]:
            self.paths.addItem(os.path.normpath(f))

    def start(self, kind: str | None = None) -> None:
        if kind:
            self.kind.setCurrentIndex(self.kind.findData(kind))
        kind = self.kind.currentData()
        paths = [self.paths.item(i).text() for i in range(self.paths.count())]
        if kind == "scan" and not paths:
            inform(self, tr("Добавьте файлы или папки для проверки.", "Add files or folders to scan."))
            return
        root = self.target.currentData()
        if kind == "offline" and not root:
            inform(self, tr("Выберите систему: «Найти установки Windows» или «Выбрать диск или папку…».",
                            'Choose a system: "Find Windows installations" or "Choose a drive or folder…".'))
            return
        opts = jobs.Options(use_cache=not self.no_cache.isChecked(), deep=self.deep.isChecked(), paths=paths)
        win = self.win

        def work(task: Task):
            hooks = {"progress": lambda s, current: task.progress.emit(dict(s), current), "stage": task.line.emit,
                     "warn": lambda w: task.line.emit("! " + w), "cancelled": lambda: task.cancel}
            try:
                r = (jobs.run_offline(root, win.data, win.settings, win.db, **hooks) if kind == "offline" else
                     jobs.run(kind, win.data, win.settings, win.db, opts, **hooks))
                return r, report.write_reports(r, win.data / "reports")[1]
            finally:
                win.db.close()          # соединение этого потока

        task = win.run_task(work, self.finished, line=self.on_line, progress=self.progress)
        if task:
            win.go(self)
            self.log.clear()
            self.run_card.show()
            name = profiles()[kind]
            self.state.setText(f"{name}…")
            self.current.setText("")
            self.log.appendPlainText(tr(f"{name} — начало {datetime.now():%H:%M:%S}",
                                        f"{name} — started {datetime.now():%H:%M:%S}"))

    def on_line(self, text: str) -> None:
        self.log.appendPlainText(text)
        if not text.startswith("!"):
            self.state.setText(text)

    def progress(self, s: dict, current: str) -> None:
        n = s.get("findings", 0)        # без слабых признаков, если они скрыты (jobs.shown_progress)
        files_, scanned, cached = s.get("files", 0), s.get("scanned", 0), s.get("cached", 0)
        self.state.setText(tr(f"Файлов {files_} · проверено {scanned} · из кэша {cached} · ",
                              f"Files {files_} · scanned {scanned} · from cache {cached} · ")
                           + (tr(f"находок {n} — список появится после проверки",
                                 f"findings {n} — the list appears after the scan") if n else
                              tr("находок нет", "no findings")))
        self.current.setText(f"…{current[-110:]}")

    def cancel(self) -> None:
        if self.win.task and self.win.task.isRunning():
            self.win.task.cancel = True
            self.log.appendPlainText(tr("Остановка… модуль, который уже идёт, доделывается.",
                                        "Stopping… the module already running will finish first."))
            self.state.setText(tr("Остановка…", "Stopping…"))

    def set_busy(self, busy: bool) -> None:
        self.start_button.setEnabled(not busy)
        self.cancel_button.setEnabled(busy)
        self.cancel_button.setVisible(busy)
        self.bar.setVisible(busy)

    def finished(self, out) -> None:
        r, json_path = out
        self.log.appendPlainText(jobs.headline(r))
        for line in jobs.summaries(r):
            self.log.appendPlainText(line)
        self.log.appendPlainText(tr("Отчёт: ", "Report: ") + str(json_path.with_suffix(".html")))
        n = len(r.findings)
        self.state.setText((tr(f"Найдено угроз: {n}", f"Threats found: {n}") if n else
                            tr("Угроз не найдено", "No threats found"))
                           + (tr(" — проверка прервана", " — scan stopped") if r.interrupted else ""))
        self.current.setText(jobs.headline(r))
        self.win.scan_done(json_path, bool(r.findings))


class FindingsPage(QWidget):
    def __init__(self, win: "MainWindow"):
        super().__init__()
        self.win = win
        self.path: Path | None = None
        self.findings: list[dict] = []
        self.tech = False                   # показаны ли технические сведения находки
        self.report = design.Combo()
        self.report.setMinimumWidth(380)
        self.report.activated.connect(lambda i: self.load(self.report.itemData(i)))
        self.summary = label("", "muted", wrap=True)
        self.table = table([tr("Уровень", "Severity"), tr("Уверенность", "Confidence"), tr("Модуль", "Module"),
                            tr("Что найдено", "What was found"), tr("Объект", "Object")])
        self.table.setColumnHidden(1, True)         # уверенность и модуль — в подробностях
        self.table.setColumnHidden(2, True)
        self.table.setItemDelegateForColumn(0, design.ChipDelegate(self.table))
        self.table.itemSelectionChanged.connect(self.show_detail)
        self.table.itemChanged.connect(self.checks_changed)
        self.detail = QTextBrowser()
        self.detail.setOpenLinks(False)
        self.detail.anchorClicked.connect(self.toggle_tech)
        split = QSplitter(Qt.Orientation.Vertical)
        split.addWidget(self.table)
        split.addWidget(self.detail)
        split.setSizes([280, 300])
        self.all_button = button("", self.cure_dangerous, primary=True)
        self.all_button.setToolTip(tr("Угрозы уровня «Высокий» и «Критично» — вероятное и известное ВПО. Сначала "
                                      "покажет список и спросит подтверждение; всё можно вернуть из карантина.",
                                      'Threats of "High" and "Critical" severity: likely and known malware. Shows the '
                                      "list and asks for confirmation first; everything can be restored from "
                                      "quarantine."))
        self.cure_button = button(tr("Обезвредить выбранные…", "Neutralize selected…"), self.cure)
        self.check_all = QCheckBox(tr("Выбрать все", "Select all"))
        self.check_all.clicked.connect(self.set_all_checked)
        content = column(split, row(self.check_all, self.all_button, self.cure_button,
                                    button(tr("Разрешить файл", "Allow file"), self.allow),
                                    button(tr("Показать в папке", "Show in folder"), self.reveal)), spacing=12)
        content.layout().setStretch(0, 1)
        self.empty = EmptyState("check", "", "", button(tr("Быстрая проверка", "Quick scan"),
                                                        lambda: win.scan_page.start("quick")))
        self.body = QStackedWidget()
        self.body.addWidget(content)
        self.body.addWidget(self.empty)
        lay = page_layout(self)
        lay.addLayout(row(title(tr("Угрозы", "Threats")), None, label(tr("Отчёт:", "Report:"), "muted"), self.report,
                          button(tr("HTML-отчёт", "HTML report"), self.open_html, kind="link"), stretch=False))
        lay.addWidget(self.summary)
        lay.addWidget(self.body, 1)

    def reload(self, select: Path | None = None) -> None:
        """Список отчётов; открыть select (по умолчанию — самый новый)."""
        self.report.clear()
        for p in reports(self.win.data):
            try:
                self.report.addItem(report_label(json.loads(p.read_text(encoding="utf-8"))), str(p))
            except (OSError, ValueError, KeyError):
                self.report.addItem(tr(f"{p.name} — не прочитан", f"{p.name} — could not be read"), str(p))
        if select and self.report.findData(str(select)) < 0:
            self.report.insertItem(0, select.name, str(select))
        target = select or (self.report.itemData(0) if self.report.count() else None)
        if target:
            self.load(target)
        else:
            self.summary.setText(tr("Отчётов нет — запустите проверку.", "No reports yet. Run a scan."))
            self.empty.set(tr("Проверок ещё не было", "No scans yet"),
                           tr("Быстрая проверка займёт несколько минут.", "A quick scan takes a few minutes."))
            self.body.setCurrentWidget(self.empty)

    def load(self, path: Path | str) -> None:
        self.report.setCurrentIndex(self.report.findData(str(path)))
        try:
            d = json.loads(Path(path).read_text(encoding="utf-8"))
        except (OSError, ValueError) as e:
            inform(self, tr(f"Отчёт {path} не прочитан: {e}", f"Report {path} could not be read: {e}"), error=True)
            return
        self.path = Path(path)
        rank = {s.name: s for s in Severity}
        self.findings = sorted(open_findings(d), key=lambda f: (-rank.get(f["severity"], 0), -f["confidence"],
                                                                 f["path"]))
        hidden = len(d.get("findings", [])) - len(self.findings)
        last = reports(self.win.data)
        if last and last[0] == self.path:   # значок меню — о последнем отчёте: его могли разобрать в другом окне
            self.win.set_badge(self, len(self.findings))
        self.table.blockSignals(True)       # itemChanged при заполнении — когда ячеек строки ещё нет
        fill(self.table, [[SEVERITY_NAME[rank[f["severity"]]], f"{f['confidence']}%", MODULE.get(f["module"], f["module"]),
                           f["title"], f["path"]] for f in self.findings], [f["severity"] for f in self.findings])
        for i in range(self.table.rowCount()):              # флажки выбора: отметить несколько и обезвредить их
            item = self.table.item(i, 0)
            item.setFlags(item.flags() | Qt.ItemFlag.ItemIsUserCheckable)
            item.setCheckState(Qt.CheckState.Unchecked)
        self.table.blockSignals(False)
        self.checks_changed()
        n = len(dangerous(self.findings))
        self.all_button.setText(tr(f"Все опасные в карантин ({n})…", f"Quarantine all dangerous ({n})…"))
        self.all_button.setVisible(n > 0)
        warnings = (d.get("info") or {}).get("warnings") or []
        skipped, nw = len(d.get("skipped", [])), len(warnings)
        self.summary.setText(tr(f"Не удалось проверить: {skipped}", f"Could not be scanned: {skipped}")
                             + (tr(f"; предупреждений: {nw} (см. HTML-отчёт)", f"; warnings: {nw} (see the HTML report)")
                                if warnings else "")
                             + (tr("; проверка прервана — проверено не всё", "; scan stopped, not everything was scanned")
                                if d.get("interrupted") else "")
                             + (tr(f"; уже обезврежено, разрешено или удалено: {hidden}",
                                   f"; already neutralized, allowed or deleted: {hidden}") if hidden else ""))
        if self.findings:
            self.body.setCurrentIndex(0)
            self.table.selectRow(0)
            self.show_detail()
        else:
            self.empty.set(*((tr("Угрозы обезврежены", "Threats neutralized"),
                              tr(f"Находки проверки {started_at(d)} уже в карантине, разрешены или удалены.",
                                 f"The findings of the {started_at(d)} scan are already quarantined, allowed or "
                                 f"deleted."))
                             if hidden else
                             (tr("Проверка прервана", "Scan stopped"),
                              tr("До остановки угроз не найдено — запустите проверку снова.",
                                 "No threats found before it stopped. Run the scan again."))
                             if d.get("interrupted") else
                             (tr("Угроз не найдено", "No threats found"),
                              tr(f"Проверка {started_at(d)} ничего опасного не нашла.",
                                 f"The scan of {started_at(d)} found nothing dangerous."))))
            self.body.setCurrentWidget(self.empty)

    def checked(self) -> list[int]:
        return [i for i in range(self.table.rowCount()) if self.table.item(i, 0).checkState() == Qt.CheckState.Checked]

    def selected(self) -> list[dict]:
        """Отмеченные флажками, а без флажков — выделенные строки."""
        return [self.findings[i] for i in self.checked() or selected_rows(self.table)]

    def checks_changed(self, _item=None) -> None:
        n = len(self.checked())
        self.cure_button.setText(tr(f"Обезвредить выбранные ({n})…", f"Neutralize selected ({n})…") if n else
                                 tr("Обезвредить выбранные…", "Neutralize selected…"))
        self.check_all.setChecked(bool(n) and n == self.table.rowCount())

    def set_all_checked(self, on: bool) -> None:
        state = Qt.CheckState.Checked if on else Qt.CheckState.Unchecked
        self.table.blockSignals(True)
        for i in range(self.table.rowCount()):
            self.table.item(i, 0).setCheckState(state)
        self.table.blockSignals(False)
        self.table.viewport().update()
        self.checks_changed()

    def show_detail(self) -> None:
        sel = [self.findings[i] for i in selected_rows(self.table)]        # подробности — о выделенной строке
        self.detail.setHtml(detail_html(sel[0], self.tech) if sel else
                            hint_html(tr("Выберите угрозу — здесь будет объяснение, почему она подозрительна, и что "
                                         "делать.",
                                         "Select a threat to see why it is suspicious and what to do.")))

    def toggle_tech(self, _url=None) -> None:
        self.tech = not self.tech
        self.show_detail()

    def open_html(self) -> None:
        if self.path and self.path.with_suffix(".html").exists():
            QDesktopServices.openUrl(QUrl.fromLocalFile(str(self.path.with_suffix(".html"))))

    def reveal(self) -> None:
        for f in self.selected()[:1]:
            path = split_stream(f["path"])[0]          # у потока ADS — его файл
            if os.path.exists(files.to_long(path)) and '"' not in path:
                # полный путь к explorer.exe: голое имя ищется и в текущей папке; имя в кавычках — как одно целое
                subprocess.Popen(f'"{os.path.join(system_dir(windows=True), "explorer.exe")}" /select,"{path}"')
            else:
                inform(self, tr(f"Файла нет: {f['path']}", f"File not found: {f['path']}"))

    def allow(self) -> None:
        self.resolved(self.win.allow_files(self.selected()), "allowed")

    def cure(self) -> None:
        if not self.selected():
            inform(self, tr("Выберите находки в таблице (Ctrl или Shift — несколько).",
                            "Select findings in the table (Ctrl or Shift for several)."))
            return
        self.win.cure(self.selected(), then=self.resolved)

    def cure_dangerous(self) -> None:
        self.win.cure(dangerous(self.findings), then=self.resolved)

    def resolved(self, done: list[dict], how: str = "quarantine") -> None:
        """Обезвреженные или разрешённые находки уходят из списка и из числа на значке меню."""
        if done and self.path:
            mark_resolved(self.path, done, how)
        if self.path:
            self.load(self.path)
        self.win.overview.refresh()

    def set_busy(self, busy: bool) -> None:
        self.cure_button.setEnabled(not busy)
        self.all_button.setEnabled(not busy)


class QuarantinePage(QWidget):
    def __init__(self, win: "MainWindow"):
        super().__init__()
        self.win = win
        self.rows: list[dict] = []
        self.table = table(["№", tr("Состояние", "State"), tr("Добавлено", "Added"), tr("Что", "Type"),
                            tr("Объект", "Object"), tr("Причина", "Reason")])
        self.allow = design.switch(tr("Возвращённые файлы добавить в разрешённые (не находить снова)",
                                  "Add restored files to the allowed list (don't flag them again)"))
        content = column(self.table, self.allow,
                         row(button(tr("Вернуть", "Restore"), lambda: self.restore(False)),
                             button(tr("Вернуть в папку…", "Restore to folder…"), lambda: self.restore(True)), None,
                             button(tr("Удалить навсегда", "Delete permanently"), self.delete, kind="danger"),
                             stretch=False), spacing=12)
        content.layout().setStretch(0, 1)
        self.empty = EmptyState("quarantine", tr("Карантин пуст", "Quarantine is empty"),
                                tr("Сюда попадают обезвреженные файлы и записи автозапуска. Отсюда их можно вернуть.",
                                   "Neutralized files and autorun entries go here. You can restore them from here."))
        self.body = QStackedWidget()
        self.body.addWidget(content)
        self.body.addWidget(self.empty)
        lay = page_layout(self)
        lay.addWidget(title(tr("Карантин", "Quarantine")))
        lay.addWidget(label(tr("Файлы хранятся зашифрованными (AES-256-GCM) и запуститься не могут. Записи "
                               "автозапуска отключены, их прежние значения сохранены.",
                               "Files are stored encrypted (AES-256-GCM) and cannot run. Autorun entries are "
                               "disabled, and their previous values are saved."), "muted", wrap=True))
        lay.addWidget(self.body, 1)

    def refresh(self) -> None:
        self.rows = self.win.quarantine.items()
        fill(self.table, [[str(r["id"]), quarantine.QSTATE.get(r["state"], r["state"]),
                           r["added"].replace("T", " ")[:16], quarantine.QKIND.get(r["kind"], r["kind"]),
                           r["original"] + (f" → {r['name']}" if r["name"] else ""),
                           (r["reason"] or "").splitlines()[0][:200] if r["reason"] else ""] for r in self.rows])
        self.body.setCurrentIndex(0 if self.rows else 1)
        self.win.overview.refresh_quarantine()

    def selected(self) -> list[dict]:
        return [self.rows[i] for i in selected_rows(self.table)]

    def restore(self, to_folder: bool) -> None:
        sel = self.selected()
        if not sel:
            inform(self, tr("Выберите записи карантина.", "Select quarantine entries."))
            return
        to = QFileDialog.getExistingDirectory(self, tr("Куда вернуть файлы", "Where to restore the files")) \
            if to_folder else None
        if to_folder and not to:
            return
        out = []
        for r in sel:
            try:
                try:
                    msg = self.win.quarantine.restore(r["id"], to, False, self.allow.isChecked())
                except quarantine.Conflict:
                    what = (tr("файл", "a file") if r["kind"] == "file" else tr("значение", "a value"))
                    if not confirm(self, tr(f"№{r['id']}: на прежнем месте уже есть {what} {r['original']}."
                                            "\n\nЗаменить его версией из карантина?",
                                            f"№{r['id']}: there is already {what} {r['original']} in the original "
                                            "place.\n\nReplace it with the version from quarantine?")):
                        out.append(tr(f"– №{r['id']}: пропущено — на месте уже есть другой объект",
                                      f"– №{r['id']}: skipped, another object is already in that place"))
                        continue
                    msg = self.win.quarantine.restore(r["id"], to, True, self.allow.isChecked())
                out.append(f"✔ №{r['id']}: {msg}")
            except quarantine.QuarantineError as e:
                out.append(f"✘ №{r['id']}: {e}")
        self.refresh()
        self.win.settings_page.refresh_allowed()
        inform(self, listing(out))

    def delete(self) -> None:
        sel = self.selected()
        if not sel or not confirm(self, tr("Удалить из карантина навсегда? Вернуть будет нельзя.",
                                           "Delete from quarantine permanently? This cannot be undone.") + "\n\n"
                                        + listing([f"№{r['id']}: {r['original']}" for r in sel])):
            return
        out = []
        for r in sel:
            try:
                out.append(f"✔ №{r['id']}: {self.win.quarantine.forget(r['id'])}")
            except quarantine.QuarantineError as e:
                out.append(f"✘ №{r['id']}: {e}")
        self.refresh()
        inform(self, listing(out))


class Bridge(QObject):
    """События монитора приходят из его потоков — в окно их передаёт сигнал (Qt доставит в основной поток)."""
    alert = Signal(object)
    failed = Signal(str)


class MonitorPage(QWidget):
    def __init__(self, win: "MainWindow"):
        super().__init__()
        self.win = win
        self.alerts: list[realtime.Alert] = []
        self.top = -1                     # id самого нового события в таблице: новое — перечитать
        self.status_icon = QLabel()
        self.headline = label("", "statusTitle", wrap=True)
        self.subline = label("", "muted", wrap=True)
        self.details = label("", "muted", wrap=True)
        self.details.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.details_toggle = Disclosure(tr("Подробнее", "Details"), self.details)
        self.on_button = button(tr("Включить защиту", "Turn on protection"), win.start_monitor, primary=True)
        self.off_button = button(tr("Выключить защиту", "Turn off protection"), win.stop_monitor)
        self.auto = label("", "muted", wrap=True)
        self.auto_on = button(tr("Включить", "Turn on"), lambda: self.autostart(True))
        self.auto_off = button(tr("Отключить", "Turn off"), lambda: self.autostart(False))
        # сетка: значок | текст (растягивается, переносится) | кнопка своей ширины — текст не сжимается в столбик
        A = Qt.AlignmentFlag
        grid = QGridLayout()
        grid.setContentsMargins(0, 0, 0, 0)
        grid.setHorizontalSpacing(16)
        grid.setVerticalSpacing(3)
        grid.setColumnStretch(1, 1)
        grid.addWidget(self.status_icon, 0, 0, 4, 1, A.AlignTop | A.AlignHCenter)
        grid.addWidget(self.headline, 0, 1)
        grid.addWidget(self.subline, 1, 1)
        grid.addWidget(self.details_toggle, 2, 1, A.AlignLeft)
        grid.addWidget(self.details, 3, 1)
        grid.addLayout(row(self.on_button, self.off_button, stretch=False), 0, 2, 2, 1, A.AlignTop | A.AlignRight)
        grid.setRowMinimumHeight(4, 14)
        grid.addWidget(design.divider(), 5, 0, 1, 3)
        grid.setRowMinimumHeight(6, 14)
        grid.addWidget(label(design.GLYPH["power"], "cardIcon"), 7, 0, 2, 1, A.AlignVCenter | A.AlignHCenter)
        grid.addWidget(label(tr("Запуск при входе в Windows", "Start at Windows sign-in"), "strong"), 7, 1)
        grid.addWidget(self.auto, 8, 1)
        grid.addLayout(row(self.auto_on, self.auto_off, stretch=False), 7, 2, 2, 1, A.AlignVCenter | A.AlignRight)
        for b in (self.on_button, self.off_button, self.auto_on, self.auto_off):
            b.setSizePolicy(QSizePolicy.Policy.Fixed, QSizePolicy.Policy.Fixed)
        status, sl = card(margins=(22, 20, 22, 20))
        sl.addLayout(grid)

        self.table = table([tr("Время", "Time"), tr("Уровень", "Severity"), tr("Событие", "Event"),
                            tr("Объект", "Object"), tr("Состояние", "State")])
        self.table.setItemDelegateForColumn(1, design.ChipDelegate(self.table))
        self.table.itemSelectionChanged.connect(self.show_detail)
        self.detail = QTextBrowser()
        self.detail.setOpenLinks(False)
        split = QSplitter(Qt.Orientation.Vertical)
        split.addWidget(self.table)
        split.addWidget(self.detail)
        split.setSizes([240, 220])
        self.acts = {"kill": button(tr("Завершить процесс", "End process"), lambda: self.act("kill"), kind="danger"),
                     "resume": button(tr("Возобновить — это я", "Resume, it's me"), lambda: self.act("resume")),
                     "suspend": button(tr("Приостановить", "Suspend"), lambda: self.act("suspend")),
                     "cure": button(tr("Обезвредить…", "Neutralize…"), self.cure, primary=True),
                     "allow": button(tr("Разрешить файл", "Allow file"), self.allow),
                     "seen": button(tr("Просмотрено", "Mark as reviewed"), self.seen)}
        content = column(split, row(*self.acts.values()), spacing=12)
        content.layout().setStretch(0, 1)
        self.empty = EmptyState("shield", tr("Событий пока нет", "No events yet"),
                                tr("Здесь появятся новые опасные файлы, похожие на шифровальщик изменения документов, "
                                   "запуск подозрительных процессов и новые записи автозапуска.",
                                   "New dangerous files, ransomware-like changes to documents, suspicious processes "
                                   "and new autorun entries will appear here."))
        self.body = QStackedWidget()
        self.body.addWidget(content)
        self.body.addWidget(self.empty)
        lay = page_layout(self)
        lay.addWidget(title(tr("Защита в реальном времени", "Real-time protection")))
        lay.addWidget(status)
        lay.addWidget(label(tr("События", "Events"), "section"))
        lay.addWidget(self.body, 1)
        self.show_detail()

    def refresh(self, force: bool = False) -> None:
        state, head, details = monitor_status(self.win.db, self.win.monitor)
        st = realtime.state(self.win.db)
        if st:
            sub = (tr("Следит за новыми файлами, шифрованием документов, запуском процессов и автозапуском.",
                      "Watches new files, document encryption, process starts and autorun.")
                   if st["pid"] == os.getpid() else
                   tr(f"Работает в отдельном процессе (PID {st['pid']}) со значком в трее — выключается в меню значка.",
                      f"Runs in a separate process (PID {st['pid']}) with a tray icon; turn it off from the icon menu."))
            if state == "warn":
                sub = tr(f"Режим: {st['mode']}. ", f"Mode: {st['mode']}. ") + sub
        else:                       # запускается (подробности — что он грузит) или выключен
            sub, details = details or tr("Новые файлы, шифрование документов, запуск процессов и автозапуск сейчас не "
                                         "отслеживаются.",
                                         "New files, document encryption, process starts and autorun are not watched "
                                         "right now."), ""
        self.headline.setText(head)
        styled(self.headline, state=state)
        self.subline.setText(sub)
        self.status_icon.setPixmap(design.shield_pixmap(
            T["safe"] if state == "clean" else T["warn"] if state == "warn" else T["faint"],
            "check" if state == "clean" else "!" if state == "warn" else None, 44, self.devicePixelRatioF(), T["ink"]))
        self.details.setText(details)
        self.details_toggle.setVisible(bool(details))
        self.details.setVisible(bool(details) and self.details_toggle.isChecked())
        running = bool(self.win.monitor or st)
        self.on_button.setEnabled(not running)
        self.off_button.setEnabled(bool(self.win.monitor))
        self.on_button.setVisible(not running)
        self.off_button.setVisible(bool(self.win.monitor))     # монитор другого процесса выключается в его меню
        rows = self.win.db.ev_list(300)
        top = rows[0]["id"] if rows else 0
        if not force and top == self.top:
            return
        self.top = top
        keep = self.current().id if self.current() else None
        self.alerts = [realtime.Alert.from_row(r) for r in rows]
        fill(self.table, [[a.at.replace("T", " ")[5:16], SEVERITY_NAME[Severity(a.severity)], a.title, a.path,
                           realtime.STATE_NAME.get(a.state, a.state)]
                          for a in self.alerts], [Severity(a.severity).name for a in self.alerts], col=1)
        for i, a in enumerate(self.alerts):
            if a.id == keep:
                self.table.selectRow(i)
        self.body.setCurrentIndex(0 if self.alerts else 1)
        self.show_detail()

    def refresh_autostart(self) -> None:
        info = realtime.autostart_info()
        if info:
            self.auto.setText(tr("Включён: монитор запускается сам", "On: the monitor starts by itself")
                              + (tr(", с наивысшими правами и без окна UAC", " with the highest rights and no UAC prompt")
                                 if info["highest"] else "")
                              if info["enabled"] else
                              tr("Задача отключена в планировщике — монитор сам не запустится",
                                 "The task is disabled in Task Scheduler, so the monitor will not start by itself"))
            self.auto.setToolTip(tr(f"Задача планировщика «{realtime.TASK_NAME}»: {info['command']}",
                                    f'Scheduled task "{realtime.TASK_NAME}": {info["command"]}'))
        else:
            self.auto.setText(tr("Выключен: защита работает, пока вы её не выключите или не выйдете из Windows",
                                 "Off: protection runs until you turn it off or sign out of Windows"))
            self.auto.setToolTip(tr("Запуск при входе — с наивысшими правами (полный режим, события ETW) и без окна "
                                    "UAC.",
                                    "Starting at sign-in uses the highest rights (full mode, ETW events) and shows no "
                                    "UAC prompt."))
        self.auto_on.setEnabled(not info)
        self.auto_off.setEnabled(bool(info))
        self.auto_on.setVisible(not info)
        self.auto_off.setVisible(bool(info))

    def autostart(self, on: bool) -> None:
        if self.win.admin:
            try:
                inform(self, set_autostart(self.win.data, self.win.db, on))
            except OSError as e:
                inform(self, tr(f"Не выполнено: {e}", f"Not done: {e}"), error=True)
        elif not elevate(self.win.data, "--autostart", "on" if on else "off"):
            inform(self, tr("Нужны права администратора: запуск отменён в окне UAC.",
                            "Administrator rights are needed: the start was cancelled in the UAC prompt."), error=True)
            return
        QTimer.singleShot(2500, self.refresh_autostart)
        QTimer.singleShot(2500, self.refresh)
        self.refresh_autostart()

    def select(self, alert_id: int | None) -> None:
        """Выделить событие по id (щелчок по уведомлению)."""
        self.refresh(force=True)
        for i, a in enumerate(self.alerts):
            if a.id == alert_id:
                self.table.selectRow(i)
                self.table.scrollToItem(self.table.item(i, 0))
                return

    def current(self) -> realtime.Alert | None:
        rows = selected_rows(self.table)
        return self.alerts[rows[0]] if rows and rows[0] < len(self.alerts) else None

    def show_detail(self) -> None:
        """Подробности события и только те действия, которые к нему применимы."""
        a = self.current()
        self.detail.setHtml(event_html(a) if a else hint_html(tr("Выберите событие — будет объяснение и что можно "
                                                                 "сделать.",
                                                                 "Select an event to see what happened and what you "
                                                                 "can do.")))
        acts = set(a.actions) if a else set()
        for key in ("kill", "resume", "suspend", "allow"):
            self.acts[key].setEnabled(key in acts)
        self.acts["cure"].setEnabled(bool(a and a.finding and acts & {"quarantine", "disable"}) and
                                     not (self.win.task and self.win.task.isRunning()))
        self.acts["seen"].setEnabled(bool(a and a.kind != "status" and a.state == "новое"))      # i18n: keep
        for b in self.acts.values():
            b.setVisible(b.isEnabled())

    def act(self, action: str) -> None:
        a = self.current()
        if not a or (action == "kill" and not confirm(self, tr(f"Завершить процесс PID {a.pid}? Несохранённые данные "
                                                               f"в нём пропадут.",
                                                               f"End process PID {a.pid}? Its unsaved data will be "
                                                               f"lost."))):
            return
        try:
            self.win.statusBar().showMessage(realtime.act(self.win.db, a, action), 8000)
        except (OSError, ValueError) as e:
            inform(self, tr(f"Не выполнено: {e}", f"Not done: {e}"), error=True)
            return
        self.win.resolved(a)

    def cure(self) -> None:
        if a := self.current():
            self.win.cure([a.finding], then=lambda done: done and self.win.resolved(a, "обезврежено"))  # i18n: keep

    def allow(self) -> None:
        a = self.current()
        if a and a.finding and self.win.allow_files([a.finding]):
            self.win.resolved(a, "разрешён")          # i18n: keep — состояние в базе (realtime.STATE_NAME)

    def seen(self) -> None:
        if a := self.current():
            self.win.resolved(a, "просмотрено")       # i18n: keep

    def set_busy(self, busy: bool) -> None:
        self.show_detail()


class SettingsPage(QWidget):
    def __init__(self, win: "MainWindow"):
        super().__init__()
        self.win = win
        s = win.settings
        self.key = QLineEdit(s.abusech_key)
        self.key.setEchoMode(QLineEdit.EchoMode.Password)
        self.key.setPlaceholderText(tr("Пусто — стандартный ключ программы", "Empty: the program's standard key")
                                    if config.builtin_key() else
                                    tr("Необязательно: Auth-Key с auth.abuse.ch для MalwareBazaar и ThreatFox",
                                       "Optional: an Auth-Key from auth.abuse.ch for MalwareBazaar and ThreatFox"))
        show = QCheckBox(tr("показать", "show"))
        show.toggled.connect(lambda on: self.key.setEchoMode(QLineEdit.EchoMode.Normal if on else
                                                             QLineEdit.EchoMode.Password))
        self.yara = design.Combo()
        self.yara.addItems(updater.YARA_PACKAGES)
        self.yara.setCurrentText(s.yara_package)
        self.max_size = design.SpinBox()
        self.max_size.setRange(1, 4096)
        self.max_size.setSuffix(tr(" МБ", " MB"))
        self.max_size.setValue(s.max_file_size_mb)
        self.workers = design.SpinBox()
        self.workers.setRange(0, 32)
        self.workers.setSpecialValueText(tr("авто", "auto"))
        self.workers.setValue(s.workers)
        self.folders = QListWidget()
        self.folders.addItems(s.monitor_folders)
        self.folders.setMaximumHeight(90)
        self.decoys = design.switch(tr("Файлы-приманки в папках документов (скрытые «!avdecoy-do-not-touch.docx»: "
                                   "шифровальщик трогает их первыми)",
                                   'Decoy files in document folders (hidden "!avdecoy-do-not-touch.docx": ransomware '
                                   'touches them first)'))
        self.decoys.setChecked(s.monitor_decoys)
        self.weak = design.switch(tr("Показывать слабые признаки (уровень «Низкий»: среди них бывают ложные тревоги на "
                                 "обычных программах)",
                                 'Show weak indicators (severity "Low": some of them are false positives on ordinary '
                                 'programs)'))
        self.weak.setChecked(s.show_weak)
        self.full = design.switch(tr("Скачать полный дамп MalwareBazaar заново (сотни МБ)",
                                 "Download the full MalwareBazaar dump again (hundreds of MB)"))
        self.update_button = button(tr("Обновить базы", "Update databases"), self.update)
        self.log = QPlainTextEdit()
        self.log.setReadOnly(True)
        self.log.setMinimumHeight(140)
        self.log.setMaximumHeight(220)
        self.log_toggle = Disclosure(tr("Журнал обновления", "Update log"), self.log)
        self.allowed = table(["SHA-256", tr("Добавлен", "Added"), tr("Комментарий", "Comment")])
        self.allowed.setMinimumHeight(180)
        self.upd_mode, self.upd_channel = design.Combo(), design.Combo()
        for combo, items, value in ((self.upd_mode, UPDATE_MODES, s.update_mode),
                                    (self.upd_channel, UPDATE_CHANNELS, s.update_channel)):
            combo.addItems(list(items.values()))
            combo.setCurrentIndex(list(items).index(value) if value in items else 0)
            combo.setMinimumWidth(160)
            combo.setMaximumWidth(260)
        self.upd_status = label("", "muted", wrap=True)
        self.upd_notes = label("", wrap=True)
        self.upd_check = button(tr("Проверить обновления", "Check for updates"), self.check_updates)
        self.upd_install = button(tr("Установить", "Install"), self.install_update, primary=True)
        self.upd_task: Task | None = None
        self.theme = design.Combo()
        self.theme.addItems(list(design.THEMES.values()))
        self.show_theme()
        self.theme.currentIndexChanged.connect(lambda i: win.set_theme(list(design.THEMES)[i]))
        self.language = design.Combo()
        self.language.addItems(list(LANGS.values()))
        self.show_language()
        self.language.currentIndexChanged.connect(lambda i: win.set_language(list(LANGS)[i]))
        for w in (self.yara, self.max_size, self.workers, self.theme, self.language):
            w.setMinimumWidth(160)
            w.setMaximumWidth(220)
        for box in (self.decoys, self.weak):
            box.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)   # длинный текст не растягивает

        look, l0 = card()
        f0 = QFormLayout()
        f0.addRow("Language / Язык:", self.language)          # i18n: keep — найти, не зная текущего языка
        f0.addRow(tr("Тема:", "Theme:"), self.theme)
        for it in (label(tr("Язык и оформление", "Language and appearance"), "section"),
                   label(tr("Светлая или тёмная тема окна; «Как в Windows» — по режиму приложения в параметрах "
                            "Windows. Меняется сразу, без «Сохранить». Язык меняется после перезапуска программы.",
                            'Light or dark window theme; "Same as Windows" follows the app mode in Windows settings. '
                            'Changes right away, no need to "Save". The language changes after the program '
                            'restarts.'), "muted", wrap=True), f0):
            l0.addLayout(it) if isinstance(it, QLayout) else l0.addWidget(it)

        scan, l1 = card()
        f1 = QFormLayout()
        f1.addRow(tr("Не проверять файлы больше:", "Skip files larger than:"), self.max_size)
        f1.addRow(tr("Потоков проверки:", "Scan threads:"), self.workers)
        for it in (label(tr("Проверка", "Scan"), "section"), f1, self.weak):
            l1.addLayout(it) if isinstance(it, QLayout) else l1.addWidget(it)

        prot, l2 = card()
        for w in (label(tr("Защита в реальном времени", "Real-time protection"), "section"),
                  label(tr("Защита следит за шифрованием и новыми файлами в «Документах», на Рабочем столе, в "
                           "Загрузках, Изображениях, Видео и Музыке. Другие папки с документами:",
                           "Protection watches for encryption and new files in Documents, Desktop, Downloads, "
                           "Pictures, Videos and Music. Other folders with documents:"), "muted", wrap=True),
                  self.folders):
            l2.addWidget(w)
        l2.addLayout(row(button(tr("Добавить папку…", "Add folder…"), self.add_folder), button(
            tr("Убрать", "Remove"),
            lambda: [self.folders.takeItem(self.folders.row(i)) for i in self.folders.selectedItems()])))
        l2.addWidget(self.decoys)

        bases, l3 = card()
        key_row = QHBoxLayout()
        key_row.addWidget(self.key, 1)
        key_row.addWidget(show)
        f3 = QFormLayout()
        f3.addRow(tr("Ключ abuse.ch:", "abuse.ch key:"), key_row)
        f3.addRow(tr("Пакет правил YARA Forge:", "YARA Forge rule package:"), self.yara)
        l3.addWidget(label(tr("Базы угроз", "Threat databases"), "section"))
        l3.addWidget(label(tr("MalwareBazaar, YARA Forge, LOLDrivers, ThreatFox и сетевые блок-листы.",
                              "MalwareBazaar, YARA Forge, LOLDrivers, ThreatFox and network blocklists."), "muted",
                           wrap=True))
        l3.addLayout(f3)
        l3.addLayout(row(self.update_button, self.full))
        l3.addWidget(self.log_toggle)
        l3.addWidget(self.log)

        prog, l5 = card()
        f5 = QFormLayout()
        f5.addRow(tr("Устанавливать:", "Install:"), self.upd_mode)
        f5.addRow(tr("Канал:", "Channel:"), self.upd_channel)
        for it in (label(tr("Обновления программы", "Program updates"), "section"), self.upd_status, f5, self.upd_notes,
                   row(self.upd_install, self.upd_check)):
            l5.addLayout(it) if isinstance(it, QLayout) else l5.addWidget(it)

        allowed, l4 = card()
        l4.addWidget(label(tr("Разрешённые файлы", "Allowed files"), "section"))
        l4.addWidget(label(tr("Файлы, которые вы отметили как безопасные. Разрешение — по SHA-256 содержимого: "
                              "изменённый файл проверяется заново.",
                              "Files you marked as safe. Allowing works by the SHA-256 of the content: a changed file "
                              "is scanned again."), "muted", wrap=True))
        l4.addWidget(self.allowed)
        l4.addLayout(row(button(tr("Убрать из разрешённых", "Remove from allowed"), self.unallow), None,
                         # папка данных закрыта для пользователей (карантин, ключ, база) — открывается папка отчётов
                         button(tr("Открыть папку отчётов", "Open reports folder"), lambda: QDesktopServices.openUrl(
                             QUrl.fromLocalFile(str(win.data / "reports"))), kind="link"), stretch=False))

        lay, outer = scroll_page(self, 960)
        self.scroll, self.prog = self.findChild(QScrollArea, "plain"), prog
        lay.addWidget(title(tr("Настройки", "Settings")))
        for c in (prog, look, scan, prot, bases, allowed):       # обновления программы — первыми, на виду
            lay.addWidget(c)
        lay.addStretch(1)
        footer = row(button(tr("Сохранить", "Save"), self.save, primary=True))
        footer.setContentsMargins(36, 10, 36, 16)
        outer.addWidget(design.divider())
        outer.addLayout(footer)
        self.refresh_allowed()
        self.refresh_update()

    def save(self) -> None:
        s = self.win.settings
        s.abusech_key, s.yara_package = self.key.text().strip(), self.yara.currentText()
        s.max_file_size_mb, s.workers = self.max_size.value(), self.workers.value()
        monitor = ([self.folders.item(i).text() for i in range(self.folders.count())], self.decoys.isChecked())
        changed = monitor != (s.monitor_folders, s.monitor_decoys) or s.show_weak != self.weak.isChecked()
        s.show_weak = self.weak.isChecked()
        s.update_mode = list(UPDATE_MODES)[self.upd_mode.currentIndex()]
        s.update_channel = list(UPDATE_CHANNELS)[self.upd_channel.currentIndex()]
        decoys_off = s.monitor_decoys and not monitor[1]
        s.monitor_folders, s.monitor_decoys = monitor
        config.save_settings(self.win.data, s)
        if decoys_off:
            realtime.remove_decoys(realtime.watch_roots(s)[0])
        where = self.win.data / "settings.json"
        self.win.statusBar().showMessage(tr(f"Настройки сохранены в {where}", f"Settings saved to {where}") + (
            tr("; монитор применит их после перезапуска", "; the monitor applies them after a restart")
            if changed and realtime.state(self.win.db) else ""), 8000)

    def show_theme(self) -> None:
        """Список «Тема» — по настройке (без сигнала: это не выбор пользователя)."""
        keys = list(design.THEMES)
        self.theme.blockSignals(True)
        self.theme.setCurrentIndex(keys.index(self.win.settings.theme) if self.win.settings.theme in keys else 0)
        self.theme.blockSignals(False)

    def show_language(self) -> None:
        """Список «Язык» — по настройке (без сигнала)."""
        keys = list(LANGS)
        self.language.blockSignals(True)
        self.language.setCurrentIndex(keys.index(self.win.settings.language) if self.win.settings.language in keys
                                      else 0)
        self.language.blockSignals(False)

    def add_folder(self) -> None:
        if d := QFileDialog.getExistingDirectory(self, tr("Папка с документами для монитора",
                                                          "Folder with documents for the monitor")):
            self.folders.addItem(os.path.normpath(d))

    def update(self, *, queued: bool = False) -> None:
        """queued — запуск из очереди после проверки: страницу не переключать, на экране её результат.
        Только по имени: clicked(bool) кнопки передал бы значение первому позиционному параметру."""
        self.save()
        full, win = self.full.isChecked(), self.win
        if win.task and win.task.isRunning():        # одна операция за раз — обновление сразу после текущей
            win.after_task = lambda: self.update(queued=True)
            self.update_buttons(False, tr("Обновление в очереди", "Update queued"))
            win.statusBar().showMessage(tr("Базы обновятся сразу после окончания текущей операции",
                                           "The databases will update right after the current operation"), 10000)
            return

        def work(task: Task) -> bool:
            try:
                return jobs.update(win.db, win.data, win.settings, full=full,
                                   say=lambda text, ok: task.line.emit(text if ok else "! " + text))
            finally:
                win.db.close()

        if win.run_task(work, self.updated, line=self.log.appendPlainText):
            self.update_buttons(False, tr("Обновление баз…", "Updating databases…"))
            self.log.clear()
            self.log.appendPlainText(tr("Обновление баз…", "Updating databases…"))
            if queued:
                win.statusBar().showMessage(tr("Обновляю базы — ход — в «Настройках», «Журнал обновления»",
                                               'Updating databases. Progress: "Settings", "Update log"'), 10000)
            else:
                win.go(self)
                self.log_toggle.setChecked(True)

    def updated(self, ok: bool) -> None:
        self.log.appendPlainText(tr("Готово.", "Done.") if ok else
                                 tr("Готово, но не всё обновилось — см. строки с «!».",
                                    'Done, but not everything was updated. See the lines with "!".'))
        self.win.statusBar().showMessage(tr("Базы обновлены", "Databases updated") if ok else
                                         tr("Базы обновились не все — см. «Настройки»",
                                            'Not all databases were updated. See "Settings"'), 10000)
        self.win.overview.refresh()

    def refresh_update(self) -> None:
        st = progupdate.load_state(self.win.data)
        avail = st.get("available") or {}
        ready = updclient.configured()
        checking = bool(self.upd_task and self.upd_task.isRunning())
        parts = [tr(f"Версия {__version__}", f"Version {__version__}"), update_time(st)]
        if not ready:
            parts.append(tr("проверка недоступна: в этой сборке не настроен источник обновлений (его создаёт "
                            "packaging\\release.ps1 init, после него — новая сборка)",
                            "checking is not available: this build has no update source set up (packaging\\"
                            "release.ps1 init creates it, then a new build is needed)"))
        elif st.get("error"):
            parts.append(tr(f"ошибка: {st['error']}", f"error: {st['error']}"))
        elif st.get("result"):
            parts.append(st["result"])
        self.upd_status.setText(tr("Проверяю обновления…", "Checking for updates…") if checking else " · ".join(parts))
        self.upd_check.setEnabled(ready and not checking)
        self.upd_install.setEnabled(not checking)
        self.upd_install.setVisible(bool(avail))
        version = avail.get("version", "")
        self.upd_install.setText(tr(f"Установить {version}", f"Install {version}"))
        self.upd_notes.setVisible(bool(avail.get("notes")))
        self.upd_notes.setText(tr(f"Что нового в {version}:", f"What's new in {version}:") + "\n"
                               + avail.get("notes", "") if avail else "")

    def check_updates(self) -> None:
        self.save()
        data, settings = self.win.data, self.win.settings
        task = Task(lambda t: progupdate.run(data, settings, "check"), self)
        task.done.connect(self.updates_checked)
        task.failed.connect(lambda msg: self.updates_checked({"error": msg}))
        task.finished.connect(self.refresh_update)
        self.upd_task = task
        task.start()
        self.refresh_update()

    def updates_checked(self, st: dict) -> None:
        self.win.statusBar().showMessage(tr(f"Обновления не проверены: {st['error']}",
                                            f"Updates were not checked: {st['error']}") if st.get("error") else
                                         st.get("result", ""), 10000)
        self.win.overview.refresh_update()

    def install_update(self) -> None:
        avail = progupdate.load_state(self.win.data).get("available") or {}
        if not avail:
            return
        if not progupdate.task_exists():
            inform(self, tr("Обновление ставится только в установленной программе: установите её "
                            f"({SETUP_FILE}), дальше новые версии — из этого окна.",
                            f"Updates install only in the installed program: install it ({SETUP_FILE}), then "
                            "get new versions from this window."), error=True)
            return
        if self.win.task and self.win.task.isRunning():
            inform(self, tr("Дождитесь окончания текущей операции: при установке обновления окно закроется.",
                            "Wait for the current operation to finish: the window closes while the update installs."))
            return
        v = avail["version"]
        if not confirm(self, tr(f"Установить версию {v}?", f"Install version {v}?") + "\n\n"
                       + tr("Окно закроется на время установки и откроется снова, защита в реальном времени выключится "
                            "на несколько секунд и запустится уже в новой версии. Если новая версия не запустится, "
                            "вернётся текущая.",
                            "The window will close during the install and open again, and real-time protection will "
                            "stop for a few seconds and start again in the new version. If the new version does not "
                            "start, the current one comes back.")):
            return
        import win32ts
        progupdate.request(self.win.data, "install", win32ts.ProcessIdToSessionId(os.getpid()))   # здесь же откроется снова
        try:
            progupdate.run_task()
        except OSError as e:
            inform(self, tr(f"Установка не запущена: {e}", f"The install did not start: {e}"), error=True)
            return
        self.upd_install.setEnabled(False)
        self.upd_check.setEnabled(False)
        self.upd_status.setText(tr(f"Устанавливается версия {v} — окно закроется и откроется снова",
                                   f"Installing version {v}. The window will close and open again"))

    def refresh_allowed(self) -> None:
        self.allowed_rows = self.win.db.allow_list()
        fill(self.allowed, [[sha.hex(), added.replace("T", " ")[:16], note] for sha, note, added in self.allowed_rows])

    def unallow(self) -> None:
        sel = [self.allowed_rows[i] for i in selected_rows(self.allowed)]
        if sel and confirm(self, tr(f"Убрать из разрешённых ({len(sel)})? Эти файлы снова будут проверяться.",
                                    f"Remove from allowed ({len(sel)})? These files will be scanned again.")):
            for sha, _, _ in sel:
                self.win.db.allow_remove(sha)
            self.refresh_allowed()

    def update_buttons(self, enabled: bool, text: str | None = None) -> None:
        for b in (self.update_button, self.win.overview.update_button):
            b.setEnabled(enabled)
            b.setText(text or tr("Обновить базы", "Update databases"))

    def set_busy(self, busy: bool) -> None:
        """Во время чужой операции кнопка остаётся: нажатие ставит обновление в очередь (update)."""
        if not busy:
            self.update_buttons(True)


# ---------- окно

class MainWindow(QMainWindow):
    def __init__(self, data: Path, host: bool = False):
        """host — монитор работает в этом процессе, со значком в трее (если трей есть): окно скрыто, закрытие его
        прячет, выход — из меню значка. Без трея монитор живёт, пока открыто окно."""
        super().__init__()
        self.data, self.settings = data, config.load_settings(data)
        self.db = Database(data / "av.db")
        self.quarantine = quarantine.Quarantine(data, self.db)
        try:
            self.quarantine.finish_pending()        # занятые при лечении оригиналы — по ID файла, со сверкой хеша
        except Exception:
            log.exception("Отложенные удаления карантина не выполнены")
        self.admin = is_admin()
        self.task: Task | None = None
        self.after_task = None                        # что запустить, когда закончится текущая операция
        self.monitor: realtime.Monitor | None = None
        self.monitor_boot: threading.Thread | None = None
        self.attention: set[int] = set()        # id событий, ждущих решения (значок красный)
        self.quitting = False
        self.toast_event: int | None = None     # событие последнего уведомления (щелчок по нему открывает его)
        self.bridge = Bridge()
        self.bridge.alert.connect(self.on_alert)
        self.bridge.failed.connect(self.monitor_failed)
        self.tray: QSystemTrayIcon | None = None
        self.host = host
        self.setWindowTitle(APP_NAME + (tr(" — администратор", " — administrator") if self.admin
                                                             else ""))
        self.resize(1180, 800)
        self.setMinimumSize(980, 660)
        self.settings_page = SettingsPage(self)
        self.scan_page = ScanPage(self)
        self.findings_page = FindingsPage(self)
        self.quarantine_page = QuarantinePage(self)
        self.monitor_page = MonitorPage(self)
        self.overview = Overview(self)
        self.pages = [(tr("Главная", "Home"), self.overview), (tr("Проверка", "Scan"), self.scan_page),
                      (tr("Угрозы", "Threats"), self.findings_page), (tr("Карантин", "Quarantine"), self.quarantine_page),
                      (tr("Защита", "Protection"), self.monitor_page), (tr("Настройки", "Settings"), self.settings_page)]
        self.nav = design.SideNav()                 # плитки «значок над подписью»; настройки — внизу
        self.stack = QStackedWidget()
        for (name, page), glyph in zip(self.pages, ("home", "scan", "threats", "quarantine", "shield", "settings")):
            self.nav.add(name, design.GLYPH[glyph], bottom=page is self.settings_page)
            self.stack.addWidget(page)
        self.nav.currentRowChanged.connect(self.page_changed)
        self.brand_icon = QLabel()
        self.theme_button = button("", self.toggle_theme)
        self.theme_button.setObjectName("themeToggle")
        self.theme_button.setCursor(Qt.CursorShape.PointingHandCursor)
        side = QFrame()
        side.setObjectName("sidebar")
        side.setFixedWidth(152)
        sl = QVBoxLayout(side)
        sl.setContentsMargins(0, 20, 0, 12)
        sl.setSpacing(0)
        brand = row(None, self.brand_icon, label(APP_NAME.replace(" ", "\n"), "brand"))
        brand.setSpacing(8)
        sl.addLayout(brand)
        sl.addSpacing(22)
        sl.addWidget(self.nav, 1)
        sl.addSpacing(8)
        sl.addWidget(self.theme_button, 0, Qt.AlignmentFlag.AlignHCenter)
        who = label(tr("Администратор", "Administrator") if self.admin else tr("Обычный пользователь", "Standard user"),
                    "caption")
        who.setToolTip(tr(f"Данные: {data}", f"Data: {data}"))
        who.setAlignment(Qt.AlignmentFlag.AlignHCenter)
        self.version_link = button("", self.show_updates)     # текст — Overview.refresh_update
        self.version_link.setObjectName("versionLink")
        self.version_link.setCursor(Qt.CursorShape.PointingHandCursor)
        self.version_link.setToolTip(tr("Обновления программы: проверка и установка",
                                        "Program updates: check and install"))
        sl.addSpacing(4)
        sl.addWidget(who)
        sl.addWidget(self.version_link, 0, Qt.AlignmentFlag.AlignHCenter)
        central = QWidget()
        lay = QHBoxLayout(central)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(0)
        lay.addWidget(side)
        lay.addWidget(self.stack, 1)
        self.setCentralWidget(central)
        self.statusBar().setSizeGripEnabled(False)
        self.statusBar().messageChanged.connect(lambda text: self.statusBar().setVisible(bool(text)))
        self.statusBar().hide()
        self.retheming = False
        self.paint_icons()
        self.overview.refresh()
        self.findings_page.reload()
        self.quarantine_page.refresh()
        self.monitor_page.refresh(force=True)
        # запрос к планировщику (COM, ≈0,2 с) — после показа окна: строка автозапуска на странице «Защита»,
        # а окно открывается на главной
        QTimer.singleShot(0, self.monitor_page.refresh_autostart)
        self.nav.setCurrentRow(0)
        self.show_event = None
        self.update_seen = progupdate.load_state(data)
        if just_updated(self.update_seen):
            refresh_icons()
        self.timer = QTimer(self)
        self.timer.timeout.connect(self.tick)
        self.timer.start(3000)
        QApplication.styleHints().colorSchemeChanged.connect(self.retheme)
        if host and QSystemTrayIcon.isSystemTrayAvailable():
            self.make_tray()

    def paint_icons(self) -> None:
        """Значки, которые окно рисует само: логотип и переключатель темы (он предлагает противоположную)."""
        dpr, dark = self.devicePixelRatioF(), T["scheme"] == "dark"
        self.brand_icon.setPixmap(design.logo_pixmap(32, dpr))
        self.theme_button.setText(tr("Светлая тема", "Light theme") if dark else tr("Тёмная тема", "Dark theme"))
        self.theme_button.setIcon(design.glyph_icon(design.GLYPH["sun" if dark else "moon"], T["muted"], 16, dpr))
        self.theme_button.setToolTip(tr("Сменить оформление окна; «Как в Windows» — в «Настройках», «Язык и "
                                        "оформление»",
                                        'Change the window theme; "Same as Windows" is in "Settings", "Language and '
                                        'appearance"'))

    def toggle_theme(self) -> None:
        self.set_theme("light" if T["scheme"] == "dark" else "dark")

    def set_theme(self, theme: str) -> None:
        """Оформление окна: system (как в Windows) | light | dark — сразу и в настройках."""
        if theme not in design.THEMES:
            return
        self.settings.theme = theme
        try:
            config.save_settings(self.data, self.settings)
        except OSError as e:
            self.statusBar().showMessage(tr(f"Тема не сохранена: {e}", f"Theme not saved: {e}"), 8000)
        self.retheme()
        self.settings_page.show_theme()

    def set_language(self, code: str) -> None:
        """Язык интерфейса (en | ru): в настройки; окно на новом языке — после перезапуска (restart)."""
        if code == self.settings.language:
            return
        self.settings.language = code
        try:
            config.save_settings(self.data, self.settings)
        except OSError as e:
            self.statusBar().showMessage(tr(f"Язык не сохранён: {e}", f"Language not saved: {e}"), 8000)
            return
        if confirm(self, tr("Язык сменится после перезапуска программы. Перезапустить сейчас?",
                            "The language changes after the program restarts. Restart now?")):
            self.restart()

    def restart(self) -> None:
        """Запустить окно заново тем же способом (с монитором в трее — и монитор), этот процесс — выход. Монитор,
        который работает в другом процессе, сменит язык при своём следующем запуске."""
        if self.task and self.task.isRunning():
            inform(self, tr("Дождитесь окончания текущей операции.", "Wait for the current operation to finish."))
            return
        if self.host:
            self.stop_monitor(ask=False)         # иначе два монитора на одной базе
        self.drop_show()                         # иначе новый процесс показал бы этот, который сейчас закроется
        try:
            for extra in ([["--tray"]] if self.host else []) + [[]]:
                exe, args = config.gui_command("--data-dir", str(self.data), *extra)
                subprocess.Popen([exe, *args])
        except OSError as e:
            inform(self, tr(f"Программа не перезапущена: {e}", f"The program did not restart: {e}"), error=True)
            return
        self.quitting = True
        if self.tray:
            self.tray.hide()
        self.close()
        QApplication.quit()

    def retheme(self, *_) -> None:
        """Тема сменилась (в Windows или в окне): новые цвета и перерисовка того, что окно рисует само (HTML,
        значки). Повторный вход — сигнал смены темы от самого apply() — пропускается."""
        if self.retheming:
            return
        self.retheming = True
        try:
            design.apply(QApplication.instance(), self.settings.theme)
            self.paint_icons()
            self.overview.refresh()
            self.findings_page.show_detail()
            self.monitor_page.refresh(force=True)
            self.nav.repaint_tiles()
        finally:
            self.retheming = False

    def set_badge(self, page: QWidget, n: int) -> None:
        self.nav.set_badge(self.stack.indexOf(page), n)

    def page_changed(self, i: int) -> None:
        self.stack.setCurrentIndex(i)
        page = self.stack.widget(i)
        if page is self.overview:
            self.overview.refresh()
        elif page is self.quarantine_page:
            self.quarantine_page.refresh()
        elif page is self.findings_page and page.path:
            page.load(page.path)                # файлы, которые удалили или убрали в карантин не из окна, — пропадают

    def make_tray(self) -> None:
        self.tray = QSystemTrayIcon(self)
        menu = QMenu(self)
        menu.addAction(tr("Открыть антивирус", "Open antivirus"), lambda: self.show_page(self.overview))
        menu.addAction(tr("События защиты", "Protection events"), lambda: self.show_page(self.monitor_page))
        menu.addSeparator()
        self.toggle_action = QAction(tr("Включить защиту", "Turn on protection"), self)
        self.toggle_action.triggered.connect(lambda: self.stop_monitor() if self.monitor else self.start_monitor())
        menu.addAction(self.toggle_action)
        menu.addSeparator()
        menu.addAction(tr("Выход", "Exit"), self.quit_tray)
        self.tray.setContextMenu(menu)
        self.tray.activated.connect(lambda reason: self.show_page(self.monitor_page) if reason in (
            QSystemTrayIcon.ActivationReason.Trigger, QSystemTrayIcon.ActivationReason.DoubleClick) else None)
        self.tray.messageClicked.connect(self.open_toast_event)
        self.update_tray()
        self.tray.show()

    def open_toast_event(self) -> None:
        """Щелчок по уведомлению: страница «Защита» с этим событием."""
        self.show_page(self.monitor_page)
        self.monitor_page.select(self.toast_event)

    def tick(self) -> None:
        """Раз в 3 с: состояние монитора (он может работать в другом процессе), новые события, итог обновления.
        Итог обновления программы — в окне (строка на главной, «Настройки»), без уведомления: оно не об опасности.
        Итог пишет задача — окно следит за ним само, без повторной проверки."""
        if (st := progupdate.load_state(self.data)) != self.update_seen:
            if st.get("updated") != self.update_seen.get("updated"):
                refresh_icons()
            self.update_seen = st
            self.settings_page.refresh_update()
            self.overview.refresh_update()
        if self.tray and (notice := progupdate.pop_notice(self.data)) and self.isVisible():
            self.statusBar().showMessage(notice, 15000)
        if self.isVisible():
            page = self.stack.currentWidget()
            if page is self.monitor_page:
                self.monitor_page.refresh()
            elif page is self.overview:
                self.overview.refresh_monitor()

    def go(self, page: QWidget) -> None:
        self.nav.setCurrentRow(self.stack.indexOf(page))

    def show_updates(self) -> None:
        """«Настройки» → «Обновления программы» (номер версии внизу меню, строка о новой версии на главной)."""
        self.go(self.settings_page)
        self.settings_page.scroll.ensureWidgetVisible(self.settings_page.prog, 0, 0)

    def run_task(self, fn, done, line=None, progress=None) -> Task | None:
        """Одна фоновая операция за раз: проверка, обновление баз или точка восстановления."""
        if self.task and self.task.isRunning():
            inform(self, tr("Дождитесь окончания текущей операции.", "Wait for the current operation to finish."))
            return None
        task = Task(fn, self)
        if line:
            task.line.connect(line)
        if progress:
            task.progress.connect(progress)
        task.done.connect(done)
        task.failed.connect(lambda msg: inform(self, tr(f"Операция не выполнена: {msg}", f"The operation failed: {msg}"),
                                               error=True))
        task.finished.connect(self.task_finished)
        self.task = task
        self.set_busy(True)
        task.start()
        return task

    def task_finished(self) -> None:
        self.set_busy(False)
        if self.after_task:
            after, self.after_task = self.after_task, None
            after()

    def set_busy(self, busy: bool) -> None:
        progupdate.set_busy(self.data, busy)        # автоматическая установка обновления ждёт конца операции
        for page in (self.scan_page, self.findings_page, self.settings_page, self.monitor_page):
            page.set_busy(busy)
        for b in self.overview.actions:
            if b is not self.overview.update_button:
                b.setEnabled(not busy)

    def scan_done(self, json_path: Path, threats: bool) -> None:
        self.overview.refresh()
        self.findings_page.reload(json_path)
        if threats:
            self.go(self.findings_page)

    # --- лечение (страницы «Угрозы» и «Защита», окно решения из трея)
    def allow_files(self, sel: list[dict]) -> list[dict]:
        """Добавить файлы находок в разрешённые → находки, чьи файлы добавлены."""
        sel = [f for f in sel if os.path.isabs(f["path"]) and os.path.isfile(files.to_long(f["path"]))]
        if not sel:
            inform(self, tr("Выберите находку с файлом, который есть на диске.",
                            "Select a finding whose file exists on disk."))
            return []
        if not confirm(self, tr("Добавить в разрешённые (ложное срабатывание)?", "Add to allowed (false positive)?")
                       + "\n\n" + listing([f["path"] for f in sel]) + "\n\n"
                       + tr("Разрешение — по SHA-256 содержимого: если файл изменится, он будет проверен заново.",
                            "Allowing works by the SHA-256 of the content: if the file changes, it will be scanned "
                            "again.")):
            return []
        out, done = [], []
        for f in sel:
            try:
                sha256, md5 = files.hash_file(f["path"])
            except OSError as e:
                out.append(tr(f"✘ {f['path']} — не прочитан: {files.skip_reason(e)}",
                              f"✘ {f['path']} — could not be read: {files.skip_reason(e)}"))
                continue
            if known := self.db.lookup_hash(sha256, md5):
                name = known[0] or tr("без имени", "no name")
                out.append(tr(f"✘ {f['path']} — совпадает с известным ВПО ({known[1]}: {name}), не разрешён",
                              f"✘ {f['path']} — matches known malware ({known[1]}: {name}), not allowed"))
                continue
            self.db.allow_add(sha256, os.path.basename(f["path"]))
            out.append(f"✔ {f['path']}")
            done.append(f)
        self.settings_page.refresh_allowed()
        inform(self, "\n".join(out))
        return done

    def cure(self, sel: list[dict], then=None) -> None:
        """Обезвредить находки: план, подтверждение, точка восстановления, карантин. then(обезвреженные находки).
        Файлы, не опасные сами по себе (уровень «Средний» — «проверьте сами»), — только после отдельного вопроса."""
        todo, manual = quarantine.cure_plan(sel)
        extra = [x for x in quarantine.cure_plan(sel, force=True)[0] if x not in todo]
        if extra and confirm(self, tr("Это не явное ВПО — может быть обычная программа, и после карантина она "
                                      "перестанет работать:",
                                      "This is not clear malware: it may be an ordinary program, and it will stop "
                                      "working after quarantine:")
                             + "\n" + listing([f"• {f['path']}" for f, _ in extra]) + "\n\n"
                             + tr("Всё равно поместить в карантин? Вернуть можно на странице «Карантин».",
                                  'Quarantine anyway? You can restore it on the "Quarantine" page.')):
            todo, manual = quarantine.cure_plan(sel, force=True)
        manual_lines = [f"• {f['title']} — {why}" for f, why in manual]
        if not todo:
            inform(self, tr("Автоматически здесь делать нечего:", "There is nothing to do automatically here:")
                   + "\n\n" + listing(manual_lines))
            return
        lines = [(tr("• отключить запись автозапуска: ", "• disable the autorun entry: ") if how == "entry" else
                  tr("• в карантин: ", "• quarantine: ")) + f["path"] for f, how in todo]
        if not confirm(self, tr("Будет сделано:", "This will be done:") + "\n" + listing(lines)
                       + ("\n\n" + tr(f"Только вручную ({len(manual)}):", f"Manual only ({len(manual)}):") + "\n"
                          + listing(manual_lines) if manual else "")
                       + "\n\n" + tr("Перед этим будет создана точка восстановления Windows. Всё можно вернуть на "
                                      "странице «Карантин». Продолжить?",
                                      'A Windows restore point will be created first. Everything can be restored on '
                                      'the "Quarantine" page. Continue?')):
            return
        point_name = APP_NAME + tr(": перед лечением", ": before neutralizing")
        self.run_task(lambda task: restorepoint.create(point_name),
                      lambda point: self.apply_cure(todo, point, then))

    def apply_cure(self, todo: list[tuple[dict, str]], point: tuple[bool, str], then=None) -> None:
        ok, msg = point
        if not ok and not confirm(self, tr(f"Точка восстановления не создана: {msg}", f"No restore point was created: "
                                                                                       f"{msg}") + "\n\n"
                                  + tr("Продолжить без неё? Всё, что попадёт в карантин, можно вернуть на странице "
                                       "«Карантин».",
                                       'Continue without it? Everything that goes to quarantine can be restored on '
                                       'the "Quarantine" page.')):
            return

        def kill(procs) -> bool:
            QApplication.restoreOverrideCursor()
            try:
                return confirm(self, tr("Файл занят процессом: ", "The file is in use by a process: ")
                               + ", ".join(f"{n} (PID {p})" for p, n in procs) + ".\n\n"
                               + tr("Завершить процесс? Иначе файл будет удалён при перезагрузке.",
                                    "End the process? Otherwise the file will be deleted on restart."))
            finally:
                QApplication.setOverrideCursor(Qt.CursorShape.WaitCursor)

        out, done = [], []
        QApplication.setOverrideCursor(Qt.CursorShape.WaitCursor)
        # ponytail: карантин идёт в основном потоке — окно ждёт шифрования файла (секунды для файлов в сотни МБ);
        # в поток — если появятся гигабайтные файлы (вопрос «завершить процесс?» тогда через сигнал)
        try:
            for f, how in todo:
                reason = "\n".join([f["title"], *f["reasons"]])
                try:
                    r = (self.quarantine.add_entry(f["evidence"], f["path"], reason, kill) if how == "entry"
                         else self.quarantine.add_file(f["path"], reason, kill))
                    out.append(f"✔ №{r.id}: {f['path']} — {r.message}")
                    done.append(f)
                except quarantine.QuarantineError as e:
                    out.append(f"✘ {f['path']} — {e}")
        finally:
            QApplication.restoreOverrideCursor()
        self.quarantine_page.refresh()
        inform(self, (tr("Точка восстановления: ", "Restore point: ") + msg + "\n\n" if ok else "") + listing(out))
        if then:
            then(done)

    # --- монитор в реальном времени
    def start_monitor(self) -> None:
        st = realtime.state(self.db)
        if self.monitor or st:
            if st and st["pid"] != os.getpid():
                inform(self, tr(f"Монитор уже работает в другом процессе (PID {st['pid']}) — его значок в трее.",
                                f"The monitor is already running in another process (PID {st['pid']}); its icon is "
                                f"in the tray."))
            return
        if not self.host:            # обычное окно: монитор живёт в своём процессе со значком в трее
            try:
                if realtime.autostart_info():
                    realtime.run_autostart()        # с правами задачи (наивысшими), без окна UAC
                else:
                    exe, args = config.gui_command("--tray", "--data-dir", str(self.data))
                    subprocess.Popen([exe, *args])
            except OSError as e:
                inform(self, tr(f"Монитор не запущен: {e}", f"The monitor did not start: {e}"), error=True)
                return
            self.statusBar().showMessage(tr("Монитор запускается — значок появится в трее",
                                            "The monitor is starting. Its icon will appear in the tray"), 8000)
            return
        m = self.monitor = realtime.Monitor(self.data, self.settings, self.db, self.bridge.alert.emit)

        def boot() -> None:
            try:
                m.start()
            except Exception as e:      # noqa: BLE001 — сообщить в окно, а не потерять в потоке
                log.exception("Монитор не запущен")
                self.bridge.failed.emit(str(e) or type(e).__name__)
            finally:
                self.db.close()

        self.monitor_boot = threading.Thread(target=boot, name="monitor: start", daemon=True)
        self.monitor_boot.start()
        self.update_tray()

    def monitor_failed(self, msg: str) -> None:
        self.monitor = None
        self.update_tray()
        inform(self, tr(f"Монитор не запущен: {msg}", f"The monitor did not start: {msg}"), error=True)

    def stop_monitor(self, ask: bool = True) -> None:
        if not self.monitor or (ask and not confirm(
                self, tr("Выключить защиту в реальном времени? Новые файлы, шифрование документов, запуск процессов "
                         "и новые записи автозапуска перестанут отслеживаться.",
                         "Turn off real-time protection? New files, document encryption, process starts and new "
                         "autorun entries will no longer be watched."))):
            return
        m, self.monitor = self.monitor, None
        self.monitor_boot.join()
        m.stop()
        self.attention.clear()
        self.update_tray()
        self.monitor_page.refresh(force=True)

    def on_alert(self, a: realtime.Alert) -> None:
        """Событие монитора (из его потоков через сигнал — здесь уже основной поток). Окон поверх работы нет: всё — в
        списке событий («Защита»), опасное — красным значком в трее, и только самое опасное (urgent) — уведомлением
        внизу экрана; щелчок по нему открывает это событие."""
        self.monitor_page.refresh(force=True)
        if a.kind != "status" and a.severity >= Severity.HIGH:
            self.attention.add(a.id)
        self.update_tray()
        if self.host and self.tray and a.notify and urgent(a):
            self.toast_event = a.id
            self.tray.showMessage(a.title, toast_text(a), QSystemTrayIcon.MessageIcon.Critical, 15000)

    def resolved(self, a: realtime.Alert, state: str = "") -> None:
        if state:
            a.state = state
            self.db.ev_update(a.id, state)
        self.attention.discard(a.id)
        self.update_tray()
        self.monitor_page.refresh(force=True)

    def update_tray(self) -> None:
        if not self.tray:
            return
        m = self.monitor
        state = "off" if not m or not m.mode else "alert" if self.attention else "full" if m.etw else "limited"
        self.tray.setIcon(shield_icon(state))
        self.tray.setToolTip(f"{APP_NAME} — " + TRAY_TEXT[state])
        self.toggle_action.setText(tr("Выключить защиту", "Turn off protection") if m else
                                   tr("Включить защиту", "Turn on protection"))

    def listen_show(self, event) -> None:
        """Повторный запуск программы показывает это окно (own_show_event, show_running)."""
        import win32event
        self.show_event = event
        self.show_timer = QTimer(self)
        self.show_timer.timeout.connect(
            lambda: win32event.WaitForSingleObject(event, 0) == win32event.WAIT_OBJECT_0 and self.bring_up())
        self.show_timer.start(250)

    def drop_show(self) -> None:
        if self.show_event:
            self.show_timer.stop()
            self.show_event.Close()
            self.show_event = None

    def bring_up(self) -> None:
        self.setWindowState(self.windowState() & ~Qt.WindowState.WindowMinimized)
        self.show()
        self.raise_()
        self.activateWindow()

    def show_page(self, page: QWidget) -> None:
        self.go(page)
        self.showNormal()
        self.raise_()
        self.activateWindow()

    def quit_tray(self) -> None:
        if self.monitor and not confirm(None, tr("Выйти из антивируса? Защита в реальном времени выключится до "
                                                 "следующего входа в Windows или до запуска из окна.",
                                                 "Exit the antivirus? Real-time protection will stay off until you "
                                                 "next sign in to Windows or turn it on from the window.")):
            return
        self.stop_monitor(ask=False)
        self.quitting = True
        self.tray.hide()
        self.close()
        QApplication.quit()

    def relaunch_admin(self) -> None:
        if self.task and self.task.isRunning():
            inform(self, tr("Дождитесь окончания текущей операции.", "Wait for the current operation to finish."))
        elif elevate(self.data):
            self.close()
        else:
            inform(self, tr("Запуск от имени администратора отменён.", "Running as administrator was cancelled."),
                   error=True)

    def closeEvent(self, event) -> None:
        if self.tray and not self.quitting:         # окно монитора: закрытие прячет, монитор работает дальше (значок)
            event.ignore()
            self.hide()
            return
        if self.task and self.task.isRunning():
            if not confirm(self, tr("Идёт операция. Остановить и закрыть окно?", "An operation is running. Stop it and "
                                                                                 "close the window?") + "\n\n"
                           + tr("Проверка остановится с пометкой «прервано»; обновление баз и точка восстановления "
                                "доделаются.",
                                'A scan stops and is marked "stopped"; a database update or restore point will '
                                'finish first.')):
                event.ignore()
                return
            self.after_task = None                      # окно закрывается — очередь не запускать
            self.task.cancel = True
            self.task.wait()
        self.stop_monitor(ask=False)
        self.db.close()
        event.accept()


def main(argv: list[str] | None = None) -> int:
    # справка окна в консоли не видна (pythonw/avgui.exe без консоли) — только по-английски
    ap = argparse.ArgumentParser(prog="avgui", description=f"{APP_NAME}: graphical interface")
    ap.add_argument("--data-dir", help="data folder (default %%ProgramData%%\\Antivirus)")
    ap.add_argument("--tray", action="store_true", help="real-time monitor with a tray icon, window hidden")
    ap.add_argument("--autostart", choices=("on", "off"),
                    help="turn monitor start at Windows sign-in on/off (needs administrator rights)")
    ap.add_argument("--uninstall", action="store_true",
                    help='uninstall the program (this is how "Apps & features" starts it)')
    args = ap.parse_args(argv)
    if args.data_dir:
        os.environ["AV_DATA_DIR"] = args.data_dir
    data = config.data_dir()
    try:
        settings = config.load_settings(data)
    except (OSError, ValueError, TypeError):
        settings = config.Settings()        # испорченные настройки покажет окно; до тех пор — по умолчанию
    i18n.choose(settings.language)
    if not (args.tray or args.uninstall or args.autostart) and show_running(data):
        return 0                            # окно уже открыто — показано оно, второе не нужно
    if not is_admin() and (args.uninstall or not config.writable(data)):
        # после установки папка данных закрыта на запись для всех, кроме администраторов: перезапуск с запросом UAC
        app = QApplication.instance() or QApplication(sys.argv[:1])
        app.setWindowIcon(shield_icon("full"))
        extra = ["--tray"] * args.tray + ["--uninstall"] * args.uninstall + (["--autostart", args.autostart]
                                                                           if args.autostart else [])
        if elevate(data, *extra):
            return 0
        inform(None, tr("Удаление программы — только от имени администратора.",
                        "Uninstalling the program needs administrator rights.") if args.uninstall else
               tr(f"Папка данных {data} доступна на запись только администраторам (так её закрывает установка) — "
                  f"без их прав окно не откроется.",
                  f"The data folder {data} is writable only by administrators (the installer locks it this way), so "
                  f"the window will not open without their rights."), error=True)
        return 2
    (data / "logs").mkdir(exist_ok=True)
    fh = logging.handlers.RotatingFileHandler(data / "logs" / "gui.log", maxBytes=5 * 2**20, backupCount=3,
                                              encoding="utf-8")
    fh.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
    logging.basicConfig(level=logging.INFO, handlers=[fh])
    app = QApplication.instance() or QApplication(sys.argv[:1])
    app.setStyle(design.Style())
    design.apply(app, settings.theme)       # выбранная в настройках или как в Windows; смену темы ловит MainWindow
    app.setWindowIcon(shield_icon("full"))

    def excepthook(tp, value, tb):
        log.error("Необработанная ошибка", exc_info=(tp, value, tb))
        inform(None, tr(f"Ошибка: {value}", f"Error: {value}") + "\n\n"
               + tr(f"Подробности — в {data / 'logs' / 'gui.log'}", f"Details: {data / 'logs' / 'gui.log'}"), error=True)

    sys.excepthook = excepthook
    if args.autostart:                      # одно действие от администратора (кнопка на странице «Защита»)
        db = Database(data / "av.db")
        try:
            inform(None, set_autostart(data, db, args.autostart == "on"))
            return 0
        except OSError as e:
            inform(None, tr(f"Автозапуск монитора не изменён: {e}", f"Monitor autostart was not changed: {e}"),
                   error=True)
            return 2
        finally:
            db.close()
    if args.uninstall:
        from avcore import install
        if not confirm(None, tr("Удалить антивирус? Монитор остановится, программа удалится из папки установки.",
                                "Uninstall the antivirus? The monitor will stop, and the program will be removed from "
                                "the install folder.") + "\n\n"
                       + tr(f"Данные, отчёты и карантин останутся в {data}.",
                            f"Data, reports and quarantine stay in {data}.")):
            return 1
        try:
            inform(None, "\n".join(install.uninstall(data=data)))
            return 0
        except (OSError, RuntimeError) as e:
            inform(None, tr(f"Удаление не выполнено: {e}", f"Uninstall failed: {e}"), error=True)
            return 2
    if args.tray:
        db = Database(data / "av.db")
        st = realtime.state(db)
        db.close()
        if st:                              # второй монитор не нужен (задача при входе + запуск вручную)
            log.info("Монитор уже работает (PID %s) — выход", st["pid"])
            return 0
        if QSystemTrayIcon.isSystemTrayAvailable():
            app.setQuitOnLastWindowClosed(False)
        else:
            log.warning("Трей недоступен — монитор работает, пока открыто окно")
    show_event = own_show_event(data)
    win = MainWindow(data, host=args.tray)
    if show_event:
        win.listen_show(show_event)
    if args.tray:
        win.start_monitor()
    if not win.tray:
        win.show()
    return app.exec()


if __name__ == "__main__":
    sys.exit(main())
