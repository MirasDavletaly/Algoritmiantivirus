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
import html
import json
import logging
import logging.handlers
import os
import subprocess
import sys
import threading
from datetime import datetime
from pathlib import Path

from PySide6.QtCore import QObject, Qt, QThread, QTimer, QUrl, Signal
from PySide6.QtGui import QAction, QDesktopServices, QIcon, QPixmap
from PySide6.QtWidgets import (QAbstractItemView, QApplication, QButtonGroup, QCheckBox, QFileDialog,
                               QFormLayout, QFrame, QHBoxLayout, QHeaderView, QLabel, QLayout, QLineEdit, QListWidget,
                               QMainWindow, QMenu, QMessageBox, QPlainTextEdit, QProgressBar,
                               QPushButton, QScrollArea, QSizePolicy, QSplitter, QStackedWidget,
                               QSystemTrayIcon, QTableWidget, QTableWidgetItem, QTextBrowser, QVBoxLayout, QWidget)

import design
from avcore import __version__, config, files, jobs, progupdate, quarantine, realtime, report, restorepoint
from avcore import updater, updclient
from avcore.db import Database
from avcore.models import SEVERITY_RU, Severity
from avcore.winapi import is_admin, split_stream, system_dir
from design import T, Disclosure, EmptyState, card, label, styled

log = logging.getLogger("avgui")
PROFILE = {**jobs.KINDS, "offline": "Офлайн-проверка"}
MODULE = {"files": "Файлы", "autoruns": "Автозапуск", "processes": "Процессы", "memory": "Память",
          "drivers": "Драйверы", "crossview": "Скрытое", "rootkit": "Скрытое", "boot": "Загрузка", "network": "Сеть"}
SHOWN = 15            # сколько строк списка показывать в окне подтверждения
TRAY = {"full": ("#2e7d32", "защита включена"),
        "limited": ("#f9a825", "защита включена, но ограниченно: без прав администратора"),
        "alert": ("#c62828", "есть события, которые ждут вашего решения"),
        "off": ("#78909c", "защита в реальном времени выключена")}
KIND_RU = {"file": "Новый файл", "ransomware": "Шифровальщик", "process": "Процесс", "autorun": "Автозапуск",
           "status": "Монитор"}
SCAN_CARDS = [("quick", "Быстрая", "Рекомендуется", "Автозапуск, процессы и память, драйверы, загрузочные области, "
               "сеть и папки, где обычно прячутся угрозы. Несколько минут."),
              ("full", "Полная", "", "Все диски целиком, всё из быстрой и поиск скрытого. Может занять час и больше."),
              ("scan", "Файлы и папки", "", "Только то, что вы выберете.")]
KIND_HINT = {
    "autoruns": "Всё, что запускается вместе с Windows: службы, задачи планировщика, записи реестра, папки "
                "автозагрузки.",
    "memory": "Запущенные процессы и их память — в том числе угрозы, у которых нет файла на диске.",
    "drivers": "Драйверы ядра, среди них — уязвимые, которыми пользуются злоумышленники.",
    "rootkit": "Сравнение того, что показывает Windows, с тем, что есть на самом деле: скрытые процессы, перехваты, "
               "службы, задачи, файлы и записи реестра.",
    "boot": "Загрузочные области дисков (MBR, GPT, VBR), раздел EFI и записи загрузки UEFI.",
    "network": "Соединения, открытые порты, файл hosts, DNS и прокси — связь с известными вредоносными адресами.",
    "offline": "Windows, которая сейчас не запущена: диск другого компьютера, подключённый к этому, или вторая "
               "установленная система. Её руткит не работает и ничего не скроет. С загрузочной флешки WinPE эта "
               "проверка запускается из консольного меню.",
}
STATE_LOOK = {"clean": ("safe", "check"), "threats": ("danger", "!"), "warn": ("warn", "!"), "none": ("accent", None)}
THREATS_HINT = ("Посмотрите, что найдено, и решите, что с этим делать: без вашего подтверждения ничего не удаляется и не "
                "попадает в карантин.")


# ---------- общие мелочи

def plain(box: QMessageBox) -> QMessageBox:
    """Текст окна — только текст (в нём пути, имена из реестра и командные строки; см. design.label)."""
    box.setTextFormat(Qt.TextFormat.PlainText)
    for w in box.findChildren(QLabel, "qt_msgbox_informativelabel"):
        w.setTextFormat(Qt.TextFormat.PlainText)
        w.setOpenExternalLinks(False)
    return box


def confirm(parent: QWidget | None, text: str, title: str = "Подтверждение") -> bool:
    B = QMessageBox.StandardButton
    return plain(QMessageBox(QMessageBox.Icon.Question, title, text, B.Yes | B.No, parent)).exec() == B.Yes


def inform(parent: QWidget | None, text: str, error: bool = False) -> None:
    icon = QMessageBox.Icon.Warning if error else QMessageBox.Icon.Information
    plain(QMessageBox(icon, "Антивирус", text, QMessageBox.StandardButton.Ok, parent)).exec()


def listing(lines: list[str]) -> str:
    return "\n".join(lines[:SHOWN] + ([f"… и ещё {len(lines) - SHOWN}"] if len(lines) > SHOWN else []))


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
    return (f"{started_at(d)} — {PROFILE.get(d.get('profile'), d.get('profile'))} — "
            + (f"находок {n}" if n else "угроз не найдено") + (" (прервана)" if d.get("interrupted") else ""))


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
            f"{html.escape(SEVERITY_RU[Severity[severity]])}&nbsp;</span>")


def detail_html(f: dict, tech: bool = False) -> str:
    """Находка простыми словами: что это и что делать, почему подозрительно; технические сведения — по ссылке."""
    e, muted = html.escape, T["muted"]
    action = ("рекомендуется карантин: «Обезвредить…» покажет, что будет сделано, и спросит подтверждение; всё можно "
              "вернуть на странице «Карантин»." if f["action"] == "quarantine" else
              "проверьте сами — это может быть обычная программа. Если это угроза — «Обезвредить…» (запись "
              "автозапуска будет отключена), если ложное срабатывание — «Разрешить файл».")
    ev = "".join(f"<tr><td style='color:{muted};padding:2px 14px 2px 0'>{e(str(k))}</td><td>{e(fmt(v)[:600])}</td></tr>"
                 for k, v in f.get("evidence", {}).items())
    more = ""
    if ev:
        more = (f"<p><a href='#tech'>{'Скрыть' if tech else 'Показать'} технические сведения</a></p>"
                + (f"<table>{ev}</table>" if tech else ""))
    return (f"<p>{chip_html(f['severity'])}&nbsp; <span style='color:{muted}'>уверенность {f['confidence']}% · "
            f"{e(MODULE.get(f['module'], f['module']))}</span></p>"
            f"<p style='font-size:18px;font-weight:600;margin:6px 0 2px 0'>{e(f['title'])}</p>"
            f"<p style='font-family:\"{design.family('mono')}\";color:{muted}'>{e(f['path'])}</p>"
            f"<p><b>Что делать:</b> {e(action)}</p>"
            f"<p><b>Почему это подозрительно:</b></p><ul>{''.join(f'<li>{e(r)}</li>' for r in f['reasons'])}</ul>"
            + more)


def hint_html(text: str) -> str:
    return f"<p style='color:{T['muted']}'>{html.escape(text)}</p>"


def elevate(data: Path, *extra: str) -> bool:
    """Запустить gui.py от имени администратора (запрос UAC): без extra — это же окно, с extra — одно действие
    (--autostart on|off). → запущено ли (False — отказ в окне UAC)."""
    exe, args = config.gui_command("--data-dir", str(data), *extra)
    return ctypes.windll.shell32.ShellExecuteW(None, "runas", exe, subprocess.list2cmdline(args), None, 1) > 32


def shield_icon(state: str, size: int = 64) -> QIcon:
    """Значок монитора: щит цвета состояния (TRAY), с галочкой, когда защита работает, с «!» — когда ждёт решения.
    Рисуется в координатах 64×64 и масштабируется (значок .exe — packaging/make_icon.py)."""
    return QIcon(design.shield_pixmap(TRAY[state][0], {"alert": "!", "off": None}.get(state, "check"), size))


def state_badge(state: str, size: int, widget: QWidget) -> QPixmap:
    """Крупный знак состояния главной: контурный щит цвета состояния на мягком круге того же цвета."""
    color, mark = STATE_LOOK[state]
    return design.shield_badge(T[color], T[color + "_soft"], mark, size, widget.devicePixelRatioF())


def event_html(a: realtime.Alert) -> str:
    e, muted = html.escape, T["muted"]
    sev = Severity(a.severity)
    hint = {"kill": "«Завершить процесс» — если вы его не запускали", "resume": "«Возобновить — это я» — если это вы "
            "(например, шифруете архив или пакетно обрабатываете фото)", "suspend": "«Приостановить» — остановить "
            "процесс, пока вы разбираетесь (обратимо)", "quarantine": "«Обезвредить…» — файл в карантин (покажет "
            "план и спросит)", "disable": "«Обезвредить…» — отключить запись автозапуска (покажет план и спросит)",
            "allow": "«Разрешить файл» — если это ложное срабатывание"}
    todo = [hint[x] for x in a.actions if x in hint]
    return (f"<p>{chip_html(sev.name)}&nbsp; <span style='color:{muted}'>{e(KIND_RU.get(a.kind, a.kind))} · "
            f"{e(a.at.replace('T', ' '))} · {e(a.state)}</span></p>"
            f"<p style='font-size:18px;font-weight:600;margin:6px 0 2px 0'>{e(a.title)}</p>"
            + (f"<p style='font-family:\"{design.family('mono')}\";color:{muted}'>{e(a.path)}</p>" if a.path else "")
            + f"<ul>{''.join(f'<li>{e(r)}</li>' for r in a.reasons)}</ul>"
            + (f"<p><b>Что можно сделать:</b></p><ul>{''.join(f'<li>{e(t)}</li>' for t in todo)}</ul>" if todo else ""))


def monitor_status(db: Database, own: "realtime.Monitor | None") -> tuple[str, str, str]:
    """(состояние плашки, заголовок, подробности) — по отметке «жив», которую монитор пишет в базу."""
    st = realtime.state(db)
    if not st:
        if own:
            return "none", "Монитор запускается…", "Загрузка правил YARA и баз — обычно несколько секунд."
        return "none", "Защита в реальном времени выключена", ""
    where = "" if st["pid"] == os.getpid() else f" (процесс PID {st['pid']}, значок в трее)"
    lines = [f"Режим: {st['mode']}", "Папки документов (шифрование и новые файлы): " + (", ".join(st["docs"]) or "нет"),
             "Папки новых исполняемых файлов: " + (", ".join(st["drops"]) or "нет"), f"Приманок: {st['decoys']}"]
    lost = st.get("lost", 0) + st.get("dropped", 0) + st.get("overflow", 0)
    if lost:
        lines.append(f"Пропущено событий из-за нагрузки: {lost}")
    lines += [f"! {p}" for p in st.get("problems", [])]
    return ("clean" if st["etw"] else "warn"), f"Защита в реальном времени работает{where}", "\n".join(lines)


def set_autostart(data: Path, db: Database, on: bool) -> str:
    """Включить/отключить запуск монитора при входе (задача планировщика; нужны права администратора)."""
    if not on:
        return "Автозапуск монитора отключён." if realtime.remove_autostart() else "Автозапуска монитора и не было."
    exe, args = config.gui_command("--tray", "--data-dir", str(data))
    realtime.install_autostart(exe, args)
    started = ""
    if not realtime.state(db):
        realtime.run_autostart()
        started = " Монитор запущен."
    return ("Монитор будет запускаться при входе в Windows с наивысшими правами (без окна UAC): задача планировщика "
            f"«{realtime.TASK_NAME}»." + started)


def decide_dialog(a: realtime.Alert) -> str | None:
    """Окно решения по опасному процессу → kill | resume | None (решить позже)."""
    box = QMessageBox(QMessageBox.Icon.Warning, "Антивирус — монитор", a.title)
    box.setInformativeText("\n".join(a.reasons[:14] + ([f"… и ещё {len(a.reasons) - 14}"] if len(a.reasons) > 14
                                                         else [])))
    box.setWindowFlag(Qt.WindowType.WindowStaysOnTopHint)
    plain(box)
    choice = {}
    if "kill" in a.actions:
        choice[box.addButton("Завершить и обезвредить…" if a.finding else "Завершить процесс",
                             QMessageBox.ButtonRole.DestructiveRole)] = "kill"
    if "resume" in a.actions:
        choice[box.addButton("Возобновить — это я", QMessageBox.ButtonRole.AcceptRole)] = "resume"
    box.addButton("Решить позже" if choice else "Понятно", QMessageBox.ButtonRole.RejectRole)
    box.exec()
    return choice.get(box.clickedButton())


UPDATE_MODES = {"ask": "Спрашивать перед установкой", "auto": "Автоматически", "manual": "Только вручную"}
UPDATE_CHANNELS = {"stable": "Стабильные выпуски", "beta": "Пробные (beta)"}


def update_time(st: dict) -> str:
    d = local_time(st.get("checked"))
    return f"проверено {d:%d.%m.%Y %H:%M}" if d else "ещё не проверялось"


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
        self.to_threats = button("Показать угрозы", lambda: win.go(win.findings_page))
        self.actions = [button("Запустить быструю проверку", lambda: win.scan_page.start("quick")),
                        button("Полная проверка", lambda: win.scan_page.start("full"), kind="link"),
                        button("Обновить базы", win.settings_page.update)]
        self.update_button = self.actions[2]          # во время проверки не гаснет: ставит обновление в очередь
        for b, name in ((self.to_threats, "ctaDanger"), (self.actions[0], "cta")):
            b.setObjectName(name)
            b.setCursor(Qt.CursorShape.PointingHandCursor)

        self.elevate = button("Перезапустить от имени администратора", win.relaunch_admin, kind="link")
        self.banner, self.access = self.notice("warn", self.elevate)
        self.access.setText("Запущено без прав администратора: системные папки, занятые файлы, память служб, "
                            "загрузочные области и кэш DNS не проверяются.")
        self.access.setToolTip("Всё, что не удалось проверить без прав администратора, отчёт покажет в разделе "
                               "«не удалось проверить».")
        self.upd_banner, self.upd_text = self.notice("info", button("Подробнее и установка", win.show_updates,
                                                                    kind="link"))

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
        for w in (self.banner, self.upd_banner):
            notes.addLayout(row(None, w))
        hero.addLayout(notes)
        hero.addSpacing(22)
        hero.addLayout(row(None, self.to_threats, self.actions[0]))
        hero.addSpacing(12)
        hero.addLayout(row(None, self.cta_text))
        hero.addSpacing(2)
        hero.addLayout(row(None, self.actions[1], label("·", "muted"),
                           button("Другие проверки", lambda: win.go(win.scan_page), kind="link")))

        prot, pl = self.info_card("shield", "Защита в реальном времени")
        self.monitor = label("", wrap=True, rich=True)          # цветная точка; текст экранирован
        self.monitor_on = button("Включить", win.start_monitor)
        pl.addWidget(self.monitor)
        pl.addStretch(1)
        pl.addLayout(row(self.monitor_on, button("Открыть", lambda: win.go(win.monitor_page), kind="link")))

        bases, bl = self.info_card("bases", "Базы угроз")
        self.bases_sum = label("", wrap=True)
        self.bases = QFormLayout()
        self.bases.setRowWrapPolicy(QFormLayout.RowWrapPolicy.WrapAllRows)
        self.bases.setVerticalSpacing(6)
        box = column(self.bases)
        for w in (self.bases_sum, Disclosure("Подробнее", box), box):
            bl.addWidget(w)
        bl.addStretch(1)
        bl.addLayout(row(self.actions[2]))

        quar, ql = self.info_card("quarantine", "Карантин")
        self.qcount = label("", wrap=True)
        ql.addWidget(self.qcount)
        ql.addStretch(1)
        ql.addLayout(row(button("Открыть", lambda: win.go(win.quarantine_page), kind="link")))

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
        self.win.version_link.setText(f"Версия {__version__}" + (f" → {avail['version']}" if avail else ""))
        self.upd_banner.setVisible(bool(avail))
        if avail:
            notes = (avail.get("notes") or "").strip().splitlines()
            self.upd_text.setText(f"Доступна новая версия программы — {avail['version']}"
                                  + (f": {notes[0][:120]}" if notes else ""))

    def refresh(self) -> None:
        last = reports(self.win.data)
        state, head, n = "none", "Проверок ещё не было", 0
        when = "Начните с быстрой проверки."
        if last:
            try:
                d = json.loads(last[0].read_text(encoding="utf-8"))
                n = len(d.get("findings", []))
                when = f"Последняя проверка: {started_at(d)} · {PROFILE.get(d.get('profile'), d.get('profile'))}"
                if n:
                    state, head = "threats", f"Найдено угроз: {n}"
                elif d.get("interrupted"):
                    state, head = "warn", "Проверка прервана"
                    when += ". До остановки угроз не найдено — запустите проверку снова."
                else:
                    state, head = "clean", "Угроз не найдено"
            except (OSError, ValueError, KeyError) as e:
                state, head, when = "warn", "Отчёт не прочитан", f"Последний отчёт не прочитан: {e}"
        self.headline.setText(head)
        self.when.setText(when)
        styled(self.headline, state=state)
        self.shield.setPixmap(state_badge(state, 156, self))
        threats = state == "threats"
        self.to_threats.setVisible(threats)           # при угрозах главное — разобраться с ними, проверка — вторая
        self.actions[0].setObjectName("ctaGhost" if threats else "cta")
        styled(self.actions[0])
        self.cta_text.setText(THREATS_HINT if threats else SCAN_CARDS[0][3])
        self.win.set_badge(self.win.findings_page, n)
        self.refresh_monitor()
        self.refresh_quarantine()
        self.banner.setVisible(not self.win.admin)
        self.elevate.setVisible(not self.win.admin)
        self.refresh_update()
        while self.bases.rowCount():
            self.bases.removeRow(0)
        info = jobs.db_info(self.win.db, None)
        dates = []
        for k, v in info.items():
            at = local_time(v) if k.startswith("Обновление") else None
            dates += [at] if at else []
            value = label(f"{at:%d.%m.%Y %H:%M}" if at else str(v) if v != "никогда" else "не загружено", wrap=True)
            if v in ("никогда", 0):
                value.setObjectName("danger")
            self.bases.addRow(k + ":", value)
        hashes = info["Хешей в базе"]
        self.bases_sum.setObjectName("" if dates else "danger")
        styled(self.bases_sum)
        self.bases_sum.setText(f"Хешей в базе: {hashes:,}".replace(",", " ") + f"\nОбновлены: {max(dates):%d.%m.%Y}"
                               if dates else "Базы не загружены — обновите их, это несколько минут.")

    def refresh_monitor(self) -> None:
        state, head, _ = monitor_status(self.win.db, self.win.monitor)
        color = {"clean": T["safe"], "warn": T["warn"]}.get(state, T["faint"])
        short = head.removeprefix("Защита в реальном времени ").split(" (")[0]     # заголовок карточки это уже говорит
        short = short[:1].upper() + short[1:] + (" в ограниченном режиме" if state == "warn" else "")
        self.monitor.setText(f"<span style='color:{color}'>●</span>&nbsp; {html.escape(short)}")
        self.monitor_on.setVisible(not (self.win.monitor or realtime.state(self.win.db)))

    def refresh_quarantine(self) -> None:
        n = sum(1 for r in self.win.quarantine.items() if r["state"] != "restored")
        self.qcount.setText(f"Объектов в карантине: {n}" if n else "Пусто. Сюда попадают обезвреженные файлы — их "
                                                                   "можно вернуть.")


class ScanPage(QWidget):
    def __init__(self, win: "MainWindow"):
        super().__init__()
        self.win = win
        self.kind = design.Combo()
        for k, name in PROFILE.items():
            self.kind.addItem(name, k)
        self.kind.setMinimumWidth(300)
        self.kind.currentIndexChanged.connect(self.kind_changed)
        self.choices = QButtonGroup(self)
        cards = QHBoxLayout()
        cards.setSpacing(14)
        for kind, name, tag, text in SCAN_CARDS:
            b = self.choice(name, tag, text)
            b.clicked.connect(lambda _=False, k=kind: self.kind.setCurrentIndex(self.kind.findData(k)))
            self.choices.addButton(b)
            b.setProperty("kind", kind)
            cards.addWidget(b, 1)

        self.target = design.Combo()
        self.target.setMinimumWidth(420)
        self.targets_found = False
        self.offline_box = column(row(label("Система:"), self.target, stretch=False),
                                  row(button("Найти установки Windows", self.find_targets),
                                      button("Выбрать диск или папку…", self.pick_target)))
        self.hint = label("", "muted", wrap=True)
        other = column(row(label("Проверка:"), self.kind), self.hint, self.offline_box)
        self.other = Disclosure("Другие проверки", other)

        self.paths = QListWidget()
        self.paths.setMaximumHeight(120)
        self.path_buttons = [button("Добавить папку…", self.add_folder), button("Добавить файл…", self.add_file),
                             button("Убрать", lambda: [self.paths.takeItem(self.paths.row(i))
                                                       for i in self.paths.selectedItems()])]
        self.paths_box, pl = card(margins=(18, 14, 18, 14))
        pl.addWidget(label("Что проверить", "section"))
        pl.addWidget(self.paths)
        pl.addLayout(row(*self.path_buttons))

        self.no_cache = QCheckBox("Перепроверить всё заново, без кэша проверенных файлов")
        self.deep = QCheckBox("Память: ещё и YARA по данным процессов (дольше)")
        options = column(self.no_cache, self.deep, spacing=6)
        self.options = Disclosure("Параметры", options)

        self.start_button = button("Начать проверку", lambda: self.start(), primary=True)
        self.cancel_button = button("Остановить", self.cancel)
        self.cancel_button.setEnabled(False)
        self.cancel_button.hide()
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
        self.log_toggle = Disclosure("Журнал проверки", self.log)

        lay = page_layout(self)
        lay.addWidget(title("Проверка"))
        lay.addLayout(cards)
        for w in (self.other, other, self.paths_box, self.options, options):
            lay.addWidget(w)
        lay.addLayout(row(self.start_button, self.cancel_button))
        lay.addWidget(self.run_card)
        lay.addWidget(self.log_toggle)
        lay.addWidget(self.log, 10)
        lay.addStretch(1)
        self.kind_changed()

    @staticmethod
    def choice(name: str, tag: str, text: str) -> QPushButton:
        """Крупная карточка выбора проверки (кнопка с заголовком и пояснением)."""
        b = QPushButton()
        b.setObjectName("choice")
        b.setCheckable(True)
        b.setFocusPolicy(Qt.FocusPolicy.TabFocus)
        b.setCursor(Qt.CursorShape.PointingHandCursor)
        b.setMinimumHeight(132)
        b.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Minimum)
        head = QHBoxLayout()
        parts = [label(name, "choiceTitle"), *([label(tag, "tag")] if tag else [])]
        lay = QVBoxLayout(b)
        lay.setContentsMargins(18, 16, 18, 16)
        lay.setSpacing(6)
        body = label(text, "choiceText", wrap=True)
        for w in (*parts, body):
            w.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents)
        for w in parts:
            head.addWidget(w)
        head.addStretch(1)
        lay.addLayout(head)
        lay.addWidget(body)
        lay.addStretch(1)
        return b

    def kind_changed(self) -> None:
        kind = self.kind.currentData()
        self.choices.setExclusive(False)
        for b in self.choices.buttons():
            b.setChecked(b.property("kind") == kind)
        self.choices.setExclusive(True)
        if kind not in {k for k, *_ in SCAN_CARDS} and not self.other.isChecked():
            self.other.setChecked(True)             # выбрана проверка из списка — список должно быть видно
        self.hint.setText(KIND_HINT.get(kind, ""))
        self.hint.setVisible(kind in KIND_HINT)
        for w in [self.paths, self.paths_box, *self.path_buttons]:
            w.setVisible(kind == "scan")
        self.deep.setVisible(kind in ("quick", "full", "memory"))
        self.no_cache.setVisible(kind != "offline")          # офлайн кэш не используется никогда
        self.options.setVisible(kind != "offline")
        self.options.body.setVisible(kind != "offline" and self.options.isChecked())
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
            self.log.appendPlainText("Установок Windows, кроме работающей, не найдено — подключите диск или выберите "
                                     "папку вручную.")

    def pick_target(self) -> None:
        if d := QFileDialog.getExistingDirectory(self, "Корень проверяемой системы (папка, в которой лежит Windows)"):
            root = os.path.join(os.path.normpath(d), "")
            windir = os.path.join(root, "Windows")
            if not os.path.isfile(os.path.join(windir, "System32", "config", "SYSTEM")):
                inform(self, f"В {root} нет куста реестра Windows\\System32\\config\\SYSTEM — это не корень установки "
                             f"Windows.")
                return
            if os.path.normcase(windir) == os.path.normcase(os.environ.get("SystemRoot", "")):
                inform(self, "Это работающая Windows — её проверяют быстрая и полная проверки. Офлайн-проверка — для "
                             "системы, которая сейчас не запущена.")
                return
            self.target.insertItem(0, jobs.offline_label(root), root)
            self.target.setCurrentIndex(0)

    def add_folder(self) -> None:
        if d := QFileDialog.getExistingDirectory(self, "Папка для проверки"):
            self.paths.addItem(os.path.normpath(d))

    def add_file(self) -> None:
        for f in QFileDialog.getOpenFileNames(self, "Файлы для проверки")[0]:
            self.paths.addItem(os.path.normpath(f))

    def start(self, kind: str | None = None) -> None:
        if kind:
            self.kind.setCurrentIndex(self.kind.findData(kind))
        kind = self.kind.currentData()
        paths = [self.paths.item(i).text() for i in range(self.paths.count())]
        if kind == "scan" and not paths:
            inform(self, "Добавьте файлы или папки для проверки.")
            return
        root = self.target.currentData()
        if kind == "offline" and not root:
            inform(self, "Выберите систему: «Найти установки Windows» или «Выбрать диск или папку…».")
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
            self.state.setText(f"{PROFILE[kind]}…")
            self.current.setText("")
            self.log.appendPlainText(f"{PROFILE[kind]} — начало {datetime.now():%H:%M:%S}")

    def on_line(self, text: str) -> None:
        self.log.appendPlainText(text)
        if not text.startswith("!"):
            self.state.setText(text)

    def progress(self, s: dict, current: str) -> None:
        n = s.get("findings", 0)        # без слабых признаков, если они скрыты (jobs.shown_progress)
        self.state.setText(f"Файлов {s.get('files', 0)} · проверено {s.get('scanned', 0)} · из кэша "
                           f"{s.get('cached', 0)} · " + (f"находок {n} — список появится после проверки" if n else
                                                        "находок нет"))
        self.current.setText(f"…{current[-110:]}")

    def cancel(self) -> None:
        if self.win.task and self.win.task.isRunning():
            self.win.task.cancel = True
            self.log.appendPlainText("Остановка… модуль, который уже идёт, доделывается.")
            self.state.setText("Остановка…")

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
        self.log.appendPlainText(f"Отчёт: {json_path.with_suffix('.html')}")
        n = len(r.findings)
        self.state.setText((f"Найдено угроз: {n}" if n else "Угроз не найдено")
                           + (" — проверка прервана" if r.interrupted else ""))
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
        self.table = table(["Уровень", "Уверенность", "Модуль", "Что найдено", "Объект"])
        self.table.setColumnHidden(1, True)         # уверенность и модуль — в подробностях
        self.table.setColumnHidden(2, True)
        self.table.setItemDelegateForColumn(0, design.ChipDelegate(self.table))
        self.table.itemSelectionChanged.connect(self.show_detail)
        self.detail = QTextBrowser()
        self.detail.setOpenLinks(False)
        self.detail.anchorClicked.connect(self.toggle_tech)
        split = QSplitter(Qt.Orientation.Vertical)
        split.addWidget(self.table)
        split.addWidget(self.detail)
        split.setSizes([280, 300])
        self.cure_button = button("Обезвредить…", self.cure, primary=True)
        content = column(split, row(self.cure_button, button("Разрешить файл", self.allow),
                                    button("Показать в папке", self.reveal)), spacing=12)
        content.layout().setStretch(0, 1)
        self.empty = EmptyState("check", "", "", button("Быстрая проверка", lambda: win.scan_page.start("quick")))
        self.body = QStackedWidget()
        self.body.addWidget(content)
        self.body.addWidget(self.empty)
        lay = page_layout(self)
        lay.addLayout(row(title("Угрозы"), None, label("Отчёт:", "muted"), self.report,
                          button("HTML-отчёт", self.open_html, kind="link"), stretch=False))
        lay.addWidget(self.summary)
        lay.addWidget(self.body, 1)

    def reload(self, select: Path | None = None) -> None:
        """Список отчётов; открыть select (по умолчанию — самый новый)."""
        self.report.clear()
        for p in reports(self.win.data):
            try:
                self.report.addItem(report_label(json.loads(p.read_text(encoding="utf-8"))), str(p))
            except (OSError, ValueError, KeyError):
                self.report.addItem(f"{p.name} — не прочитан", str(p))
        if select and self.report.findData(str(select)) < 0:
            self.report.insertItem(0, select.name, str(select))
        target = select or (self.report.itemData(0) if self.report.count() else None)
        if target:
            self.load(target)
        else:
            self.summary.setText("Отчётов нет — запустите проверку.")
            self.empty.set("Проверок ещё не было", "Быстрая проверка займёт несколько минут.")
            self.body.setCurrentWidget(self.empty)

    def load(self, path: Path | str) -> None:
        self.report.setCurrentIndex(self.report.findData(str(path)))
        try:
            d = json.loads(Path(path).read_text(encoding="utf-8"))
        except (OSError, ValueError) as e:
            inform(self, f"Отчёт {path} не прочитан: {e}", error=True)
            return
        self.path = Path(path)
        rank = {s.name: s for s in Severity}
        self.findings = sorted(d.get("findings", []), key=lambda f: (-rank.get(f["severity"], 0), -f["confidence"],
                                                                      f["path"]))
        fill(self.table, [[SEVERITY_RU[rank[f["severity"]]], f"{f['confidence']}%", MODULE.get(f["module"], f["module"]),
                           f["title"], f["path"]] for f in self.findings], [f["severity"] for f in self.findings])
        warnings = (d.get("info") or {}).get("warnings") or []
        self.summary.setText(f"Не удалось проверить: {len(d.get('skipped', []))}"
                             + (f"; предупреждений: {len(warnings)} (см. HTML-отчёт)" if warnings else "")
                             + ("; проверка прервана — проверено не всё" if d.get("interrupted") else ""))
        if self.findings:
            self.body.setCurrentIndex(0)
            self.table.selectRow(0)
            self.show_detail()
        else:
            self.empty.set(*(("Проверка прервана", "До остановки угроз не найдено — запустите проверку снова.")
                             if d.get("interrupted") else
                             ("Угроз не найдено", f"Проверка {started_at(d)} ничего опасного не нашла.")))
            self.body.setCurrentWidget(self.empty)

    def selected(self) -> list[dict]:
        return [self.findings[i] for i in selected_rows(self.table)]

    def show_detail(self) -> None:
        sel = self.selected()
        self.detail.setHtml(detail_html(sel[0], self.tech) if sel else
                            hint_html("Выберите угрозу — здесь будет объяснение, почему она подозрительна, и что "
                                      "делать."))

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
                inform(self, f"Файла нет: {f['path']}")

    def allow(self) -> None:
        self.win.allow_files(self.selected())

    def cure(self) -> None:
        if not self.selected():
            inform(self, "Выберите находки в таблице (Ctrl или Shift — несколько).")
            return
        self.win.cure(self.selected())

    def set_busy(self, busy: bool) -> None:
        self.cure_button.setEnabled(not busy)


class QuarantinePage(QWidget):
    def __init__(self, win: "MainWindow"):
        super().__init__()
        self.win = win
        self.rows: list[dict] = []
        self.table = table(["№", "Состояние", "Добавлено", "Что", "Объект", "Причина"])
        self.allow = QCheckBox("Возвращённые файлы добавить в разрешённые (не находить снова)")
        content = column(self.table, self.allow,
                         row(button("Вернуть", lambda: self.restore(False)),
                             button("Вернуть в папку…", lambda: self.restore(True)), None,
                             button("Удалить навсегда", self.delete, kind="danger"), stretch=False), spacing=12)
        content.layout().setStretch(0, 1)
        self.empty = EmptyState("quarantine", "Карантин пуст", "Сюда попадают обезвреженные файлы и записи "
                                "автозапуска. Отсюда их можно вернуть.")
        self.body = QStackedWidget()
        self.body.addWidget(content)
        self.body.addWidget(self.empty)
        lay = page_layout(self)
        lay.addWidget(title("Карантин"))
        lay.addWidget(label("Файлы хранятся зашифрованными (AES-256-GCM) и запуститься не могут. Записи автозапуска "
                            "отключены, их прежние значения сохранены.", "muted", wrap=True))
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
            inform(self, "Выберите записи карантина.")
            return
        to = QFileDialog.getExistingDirectory(self, "Куда вернуть файлы") if to_folder else None
        if to_folder and not to:
            return
        out = []
        for r in sel:
            try:
                try:
                    msg = self.win.quarantine.restore(r["id"], to, False, self.allow.isChecked())
                except quarantine.Conflict:
                    if not confirm(self, f"№{r['id']}: на прежнем месте уже есть {'файл' if r['kind'] == 'file' else 'значение'}"
                                         f" {r['original']}.\n\nЗаменить его версией из карантина?"):
                        out.append(f"– №{r['id']}: пропущено — на месте уже есть другой объект")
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
        if not sel or not confirm(self, "Удалить из карантина навсегда? Вернуть будет нельзя.\n\n"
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
        self.details = label("", "muted", wrap=True)
        self.details.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.details_toggle = Disclosure("Подробнее", self.details)
        self.on_button = button("Включить защиту", win.start_monitor, primary=True)
        self.off_button = button("Выключить защиту", win.stop_monitor)
        self.auto = label("", wrap=True)
        self.auto_on = button("Запускать при входе в Windows", lambda: self.autostart(True))
        self.auto_off = button("Не запускать при входе", lambda: self.autostart(False))
        status, sl = card(margins=(22, 18, 22, 18))
        head = QVBoxLayout()
        head.setSpacing(2)
        for w in (self.headline, self.details_toggle, self.details):
            head.addWidget(w)
        top = QHBoxLayout()
        top.setSpacing(16)
        top.addWidget(self.status_icon, 0, Qt.AlignmentFlag.AlignTop)
        top.addLayout(head, 1)
        top.addWidget(self.on_button, 0, Qt.AlignmentFlag.AlignTop)
        top.addWidget(self.off_button, 0, Qt.AlignmentFlag.AlignTop)
        sl.addLayout(top)
        sl.addWidget(design.divider())
        self.auto.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)
        sl.addLayout(row(self.auto, self.auto_on, self.auto_off, stretch=False))

        self.table = table(["Время", "Уровень", "Событие", "Объект", "Состояние"])
        self.table.setItemDelegateForColumn(1, design.ChipDelegate(self.table))
        self.table.itemSelectionChanged.connect(self.show_detail)
        self.detail = QTextBrowser()
        self.detail.setOpenLinks(False)
        split = QSplitter(Qt.Orientation.Vertical)
        split.addWidget(self.table)
        split.addWidget(self.detail)
        split.setSizes([240, 220])
        self.acts = {"kill": button("Завершить процесс", lambda: self.act("kill"), kind="danger"),
                     "resume": button("Возобновить — это я", lambda: self.act("resume")),
                     "suspend": button("Приостановить", lambda: self.act("suspend")),
                     "cure": button("Обезвредить…", self.cure, primary=True),
                     "allow": button("Разрешить файл", self.allow),
                     "seen": button("Просмотрено", self.seen)}
        content = column(split, row(*self.acts.values()), spacing=12)
        content.layout().setStretch(0, 1)
        self.empty = EmptyState("shield", "Событий пока нет", "Здесь появятся новые опасные файлы, похожие на "
                                "шифровальщик изменения документов, запуск подозрительных процессов и новые записи "
                                "автозапуска.")
        self.body = QStackedWidget()
        self.body.addWidget(content)
        self.body.addWidget(self.empty)
        lay = page_layout(self)
        lay.addWidget(title("Защита в реальном времени"))
        lay.addWidget(status)
        lay.addWidget(label("События", "section"))
        lay.addWidget(self.body, 1)
        self.show_detail()

    def refresh(self, force: bool = False) -> None:
        state, head, details = monitor_status(self.win.db, self.win.monitor)
        self.headline.setText(head)
        styled(self.headline, state=state)
        self.status_icon.setPixmap(design.shield_pixmap(
            T["safe"] if state == "clean" else T["warn"] if state == "warn" else T["faint"],
            "check" if state == "clean" else "!" if state == "warn" else None, 40, self.devicePixelRatioF(), T["ink"]))
        self.details.setText(details)
        self.details_toggle.setVisible(bool(details))
        self.details.setVisible(bool(details) and self.details_toggle.isChecked())
        running = bool(self.win.monitor or realtime.state(self.win.db))
        self.on_button.setEnabled(not running)
        self.off_button.setEnabled(bool(self.win.monitor))
        self.on_button.setVisible(not running)
        self.off_button.setVisible(running)
        self.off_button.setToolTip("" if self.win.monitor or not running else
                                   "Монитор работает в другом процессе: выключите его в меню значка в трее")
        rows = self.win.db.ev_list(300)
        top = rows[0]["id"] if rows else 0
        if not force and top == self.top:
            return
        self.top = top
        keep = self.current().id if self.current() else None
        self.alerts = [realtime.Alert.from_row(r) for r in rows]
        fill(self.table, [[a.at.replace("T", " ")[5:16], SEVERITY_RU[Severity(a.severity)], a.title, a.path, a.state]
                          for a in self.alerts], [Severity(a.severity).name for a in self.alerts], col=1)
        for i, a in enumerate(self.alerts):
            if a.id == keep:
                self.table.selectRow(i)
        self.body.setCurrentIndex(0 if self.alerts else 1)
        self.show_detail()

    def refresh_autostart(self) -> None:
        info = realtime.autostart_info()
        if info:
            self.auto.setText("Запуск при входе в Windows: да" + (", с наивысшими правами" if info["highest"] else "")
                              + ("" if info["enabled"] else " — задача ОТКЛЮЧЕНА в планировщике"))
            self.auto.setToolTip(f"Задача планировщика «{realtime.TASK_NAME}»: {info['command']}")
        else:
            self.auto.setText("Запуск при входе в Windows: нет. Защита работает, пока вы её не выключите или не "
                              "выйдете из Windows.")
            self.auto.setToolTip("Запуск при входе — с наивысшими правами (полный режим, события ETW) и без окна UAC.")
        self.auto_on.setEnabled(not info)
        self.auto_off.setEnabled(bool(info))
        self.auto_on.setVisible(not info)
        self.auto_off.setVisible(bool(info))

    def autostart(self, on: bool) -> None:
        if self.win.admin:
            try:
                inform(self, set_autostart(self.win.data, self.win.db, on))
            except OSError as e:
                inform(self, f"Не выполнено: {e}", error=True)
        elif not elevate(self.win.data, "--autostart", "on" if on else "off"):
            inform(self, "Нужны права администратора: запуск отменён в окне UAC.", error=True)
            return
        QTimer.singleShot(2500, self.refresh_autostart)
        QTimer.singleShot(2500, self.refresh)
        self.refresh_autostart()

    def current(self) -> realtime.Alert | None:
        rows = selected_rows(self.table)
        return self.alerts[rows[0]] if rows and rows[0] < len(self.alerts) else None

    def show_detail(self) -> None:
        """Подробности события и только те действия, которые к нему применимы."""
        a = self.current()
        self.detail.setHtml(event_html(a) if a else hint_html("Выберите событие — будет объяснение и что можно "
                                                              "сделать."))
        acts = set(a.actions) if a else set()
        for key in ("kill", "resume", "suspend", "allow"):
            self.acts[key].setEnabled(key in acts)
        self.acts["cure"].setEnabled(bool(a and a.finding and acts & {"quarantine", "disable"}) and
                                     not (self.win.task and self.win.task.isRunning()))
        self.acts["seen"].setEnabled(bool(a and a.kind != "status" and a.state == "новое"))
        for b in self.acts.values():
            b.setVisible(b.isEnabled())

    def act(self, action: str) -> None:
        a = self.current()
        if not a or (action == "kill" and not confirm(self, f"Завершить процесс PID {a.pid}? Несохранённые данные в "
                                                            f"нём пропадут.")):
            return
        try:
            self.win.statusBar().showMessage(realtime.act(self.win.db, a, action), 8000)
        except (OSError, ValueError) as e:
            inform(self, f"Не выполнено: {e}", error=True)
            return
        self.win.resolved(a)

    def cure(self) -> None:
        if a := self.current():
            self.win.cure([a.finding], then=lambda done: done and self.win.resolved(a, "обезврежено"))

    def allow(self) -> None:
        a = self.current()
        if a and a.finding and self.win.allow_files([a.finding]):
            self.win.resolved(a, "разрешён")

    def seen(self) -> None:
        if a := self.current():
            self.win.resolved(a, "просмотрено")

    def set_busy(self, busy: bool) -> None:
        self.show_detail()


class SettingsPage(QWidget):
    def __init__(self, win: "MainWindow"):
        super().__init__()
        self.win = win
        s = win.settings
        self.key = QLineEdit(s.abusech_key)
        self.key.setEchoMode(QLineEdit.EchoMode.Password)
        self.key.setPlaceholderText("Пусто — стандартный ключ программы" if config.builtin_key() else
                                    "Необязательно: Auth-Key с auth.abuse.ch для MalwareBazaar и ThreatFox")
        show = QCheckBox("показать")
        show.toggled.connect(lambda on: self.key.setEchoMode(QLineEdit.EchoMode.Normal if on else
                                                             QLineEdit.EchoMode.Password))
        self.yara = design.Combo()
        self.yara.addItems(updater.YARA_PACKAGES)
        self.yara.setCurrentText(s.yara_package)
        self.max_size = design.SpinBox()
        self.max_size.setRange(1, 4096)
        self.max_size.setSuffix(" МБ")
        self.max_size.setValue(s.max_file_size_mb)
        self.workers = design.SpinBox()
        self.workers.setRange(0, 32)
        self.workers.setSpecialValueText("авто")
        self.workers.setValue(s.workers)
        self.folders = QListWidget()
        self.folders.addItems(s.monitor_folders)
        self.folders.setMaximumHeight(90)
        self.decoys = QCheckBox("Файлы-приманки в папках документов (скрытые «!avdecoy-do-not-touch.docx»: шифровальщик "
                                "трогает их первыми)")
        self.decoys.setChecked(s.monitor_decoys)
        self.weak = QCheckBox("Показывать слабые признаки (уровень «Низкий»: среди них бывают ложные тревоги на обычных "
                              "программах)")
        self.weak.setChecked(s.show_weak)
        self.full = QCheckBox("Скачать полный дамп MalwareBazaar заново (сотни МБ)")
        self.update_button = button("Обновить базы", self.update)
        self.log = QPlainTextEdit()
        self.log.setReadOnly(True)
        self.log.setMinimumHeight(140)
        self.log.setMaximumHeight(220)
        self.log_toggle = Disclosure("Журнал обновления", self.log)
        self.allowed = table(["SHA-256", "Добавлен", "Комментарий"])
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
        self.upd_check = button("Проверить обновления", self.check_updates)
        self.upd_install = button("Установить", self.install_update, primary=True)
        self.upd_task: Task | None = None
        self.theme = design.Combo()
        self.theme.addItems(list(design.THEMES.values()))
        self.show_theme()
        self.theme.currentIndexChanged.connect(lambda i: win.set_theme(list(design.THEMES)[i]))
        for w in (self.yara, self.max_size, self.workers, self.theme):
            w.setMinimumWidth(160)
            w.setMaximumWidth(220)
        for box in (self.decoys, self.weak):
            box.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)   # длинный текст не растягивает

        look, l0 = card()
        f0 = QFormLayout()
        f0.addRow("Тема:", self.theme)
        for it in (label("Оформление", "section"),
                   label("Светлая или тёмная тема окна; «Как в Windows» — по режиму приложения в параметрах Windows. "
                         "Меняется сразу, без «Сохранить».", "muted", wrap=True), f0):
            l0.addLayout(it) if isinstance(it, QLayout) else l0.addWidget(it)

        scan, l1 = card()
        f1 = QFormLayout()
        f1.addRow("Не проверять файлы больше:", self.max_size)
        f1.addRow("Потоков проверки:", self.workers)
        for it in (label("Проверка", "section"), f1, self.weak):
            l1.addLayout(it) if isinstance(it, QLayout) else l1.addWidget(it)

        prot, l2 = card()
        for w in (label("Защита в реальном времени", "section"),
                  label("Защита следит за шифрованием и новыми файлами в «Документах», на Рабочем столе, в Загрузках, "
                        "Изображениях, Видео и Музыке. Другие папки с документами:", "muted", wrap=True),
                  self.folders):
            l2.addWidget(w)
        l2.addLayout(row(button("Добавить папку…", self.add_folder), button(
            "Убрать", lambda: [self.folders.takeItem(self.folders.row(i)) for i in self.folders.selectedItems()])))
        l2.addWidget(self.decoys)

        bases, l3 = card()
        key_row = QHBoxLayout()
        key_row.addWidget(self.key, 1)
        key_row.addWidget(show)
        f3 = QFormLayout()
        f3.addRow("Ключ abuse.ch:", key_row)
        f3.addRow("Пакет правил YARA Forge:", self.yara)
        l3.addWidget(label("Базы угроз", "section"))
        l3.addWidget(label("MalwareBazaar, YARA Forge, LOLDrivers, ThreatFox и сетевые блок-листы.", "muted",
                           wrap=True))
        l3.addLayout(f3)
        l3.addLayout(row(self.update_button, self.full))
        l3.addWidget(self.log_toggle)
        l3.addWidget(self.log)

        prog, l5 = card()
        f5 = QFormLayout()
        f5.addRow("Устанавливать:", self.upd_mode)
        f5.addRow("Канал:", self.upd_channel)
        for it in (label("Обновления программы", "section"), self.upd_status, f5, self.upd_notes,
                   row(self.upd_install, self.upd_check)):
            l5.addLayout(it) if isinstance(it, QLayout) else l5.addWidget(it)

        allowed, l4 = card()
        l4.addWidget(label("Разрешённые файлы", "section"))
        l4.addWidget(label("Файлы, которые вы отметили как безопасные. Разрешение — по SHA-256 содержимого: изменённый "
                           "файл проверяется заново.", "muted", wrap=True))
        l4.addWidget(self.allowed)
        l4.addLayout(row(button("Убрать из разрешённых", self.unallow), None,
                         # папка данных закрыта для пользователей (карантин, ключ, база) — открывается папка отчётов
                         button("Открыть папку отчётов", lambda: QDesktopServices.openUrl(
                             QUrl.fromLocalFile(str(win.data / "reports"))), kind="link"), stretch=False))

        lay, outer = scroll_page(self, 960)
        self.scroll, self.prog = self.findChild(QScrollArea, "plain"), prog
        lay.addWidget(title("Настройки"))
        for c in (prog, look, scan, prot, bases, allowed):       # обновления программы — первыми, на виду
            lay.addWidget(c)
        lay.addStretch(1)
        footer = row(button("Сохранить", self.save, primary=True))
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
        self.win.statusBar().showMessage(f"Настройки сохранены в {self.win.data / 'settings.json'}" + (
            "; монитор применит их после перезапуска" if changed and realtime.state(self.win.db) else ""),
            8000)

    def show_theme(self) -> None:
        """Список «Тема» — по настройке (без сигнала: это не выбор пользователя)."""
        keys = list(design.THEMES)
        self.theme.blockSignals(True)
        self.theme.setCurrentIndex(keys.index(self.win.settings.theme) if self.win.settings.theme in keys else 0)
        self.theme.blockSignals(False)

    def add_folder(self) -> None:
        if d := QFileDialog.getExistingDirectory(self, "Папка с документами для монитора"):
            self.folders.addItem(os.path.normpath(d))

    def update(self, *, queued: bool = False) -> None:
        """queued — запуск из очереди после проверки: страницу не переключать, на экране её результат.
        Только по имени: clicked(bool) кнопки передал бы значение первому позиционному параметру."""
        self.save()
        full, win = self.full.isChecked(), self.win
        if win.task and win.task.isRunning():        # одна операция за раз — обновление сразу после текущей
            win.after_task = lambda: self.update(queued=True)
            self.update_buttons(False, "Обновление в очереди")
            win.statusBar().showMessage("Базы обновятся сразу после окончания текущей операции", 10000)
            return

        def work(task: Task) -> bool:
            try:
                return jobs.update(win.db, win.data, win.settings, full=full,
                                   say=lambda text, ok: task.line.emit(text if ok else "! " + text))
            finally:
                win.db.close()

        if win.run_task(work, self.updated, line=self.log.appendPlainText):
            self.update_buttons(False, "Обновление баз…")
            self.log.clear()
            self.log.appendPlainText("Обновление баз…")
            if queued:
                win.statusBar().showMessage("Обновляю базы — ход — в «Настройках», «Журнал обновления»", 10000)
            else:
                win.go(self)
                self.log_toggle.setChecked(True)

    def updated(self, ok: bool) -> None:
        self.log.appendPlainText("Готово." if ok else "Готово, но не всё обновилось — см. строки с «!».")
        self.win.statusBar().showMessage("Базы обновлены" if ok else "Базы обновились не все — см. «Настройки»", 10000)
        self.win.overview.refresh()

    def refresh_update(self) -> None:
        st = progupdate.load_state(self.win.data)
        avail = st.get("available") or {}
        ready = updclient.configured()
        checking = bool(self.upd_task and self.upd_task.isRunning())
        parts = [f"Версия {__version__}", update_time(st)]
        if not ready:
            parts.append("проверка недоступна: в этой сборке не настроен источник обновлений (его создаёт "
                         "packaging\\release.ps1 init, после него — новая сборка)")
        elif st.get("error"):
            parts.append(f"ошибка: {st['error']}")
        elif st.get("result"):
            parts.append(st["result"])
        self.upd_status.setText("Проверяю обновления…" if checking else " · ".join(parts))
        self.upd_check.setEnabled(ready and not checking)
        self.upd_install.setVisible(bool(avail))
        self.upd_install.setText(f"Установить {avail.get('version', '')}")
        self.upd_notes.setVisible(bool(avail.get("notes")))
        self.upd_notes.setText(f"Что нового в {avail.get('version')}:\n{avail.get('notes', '')}" if avail else "")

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
        self.win.statusBar().showMessage(f"Обновления не проверены: {st['error']}" if st.get("error") else
                                         st.get("result", ""), 10000)
        self.win.overview.refresh_update()

    def install_update(self) -> None:
        avail = progupdate.load_state(self.win.data).get("available") or {}
        if not avail:
            return
        if not progupdate.task_exists():
            inform(self, "Обновление ставится только в установленной программе: установите её (Antivirus-Setup.exe), "
                         "дальше новые версии — из этого окна.", error=True)
            return
        if self.win.task and self.win.task.isRunning():
            inform(self, "Дождитесь окончания текущей операции: при установке обновления окно закроется.")
            return
        if not confirm(self, f"Установить версию {avail['version']}?\n\nОкно закроется, защита в реальном времени "
                             "выключится на несколько секунд и запустится уже в новой версии. Если новая версия не "
                             "запустится, вернётся текущая."):
            return
        progupdate.request(self.win.data, "install")
        try:
            progupdate.run_task()
        except OSError as e:
            inform(self, f"Установка не запущена: {e}", error=True)
            return
        self.upd_install.setEnabled(False)
        self.upd_check.setEnabled(False)
        self.upd_status.setText(f"Устанавливается версия {avail['version']} — окно закроется само")

    def refresh_allowed(self) -> None:
        self.allowed_rows = self.win.db.allow_list()
        fill(self.allowed, [[sha.hex(), added.replace("T", " ")[:16], note] for sha, note, added in self.allowed_rows])

    def unallow(self) -> None:
        sel = [self.allowed_rows[i] for i in selected_rows(self.allowed)]
        if sel and confirm(self, f"Убрать из разрешённых ({len(sel)})? Эти файлы снова будут проверяться."):
            for sha, _, _ in sel:
                self.win.db.allow_remove(sha)
            self.refresh_allowed()

    def update_buttons(self, enabled: bool, text: str = "Обновить базы") -> None:
        for b in (self.update_button, self.win.overview.update_button):
            b.setEnabled(enabled)
            b.setText(text)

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
        self.quitting = self.hidden_once = False
        self.bridge = Bridge()
        self.bridge.alert.connect(self.on_alert)
        self.bridge.failed.connect(self.monitor_failed)
        self.tray: QSystemTrayIcon | None = None
        self.host = host
        self.setWindowTitle("Антивирус" + (" — администратор" if self.admin else ""))
        self.resize(1180, 800)
        self.setMinimumSize(980, 660)
        self.settings_page = SettingsPage(self)
        self.scan_page = ScanPage(self)
        self.findings_page = FindingsPage(self)
        self.quarantine_page = QuarantinePage(self)
        self.monitor_page = MonitorPage(self)
        self.overview = Overview(self)
        self.pages = [("Главная", self.overview), ("Проверка", self.scan_page), ("Угрозы", self.findings_page),
                      ("Карантин", self.quarantine_page), ("Защита", self.monitor_page),
                      ("Настройки", self.settings_page)]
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
        brand = row(None, self.brand_icon, label("Антивирус", "brand"))
        brand.setSpacing(8)
        sl.addLayout(brand)
        sl.addSpacing(22)
        sl.addWidget(self.nav, 1)
        sl.addSpacing(8)
        sl.addWidget(self.theme_button, 0, Qt.AlignmentFlag.AlignHCenter)
        who = label("Администратор" if self.admin else "Обычный пользователь", "caption")
        who.setToolTip(f"Данные: {data}")
        who.setAlignment(Qt.AlignmentFlag.AlignHCenter)
        self.version_link = button(f"Версия {__version__}", self.show_updates)     # текст — Overview.refresh_update
        self.version_link.setObjectName("versionLink")
        self.version_link.setCursor(Qt.CursorShape.PointingHandCursor)
        self.version_link.setToolTip("Обновления программы: проверка и установка")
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
        self.monitor_page.refresh_autostart()
        self.nav.setCurrentRow(0)
        self.timer = QTimer(self)
        self.timer.timeout.connect(self.tick)
        self.timer.start(3000)
        QApplication.styleHints().colorSchemeChanged.connect(self.retheme)
        if host and QSystemTrayIcon.isSystemTrayAvailable():
            self.make_tray()

    def paint_icons(self) -> None:
        """Значки, которые окно рисует само: логотип и переключатель темы (он предлагает противоположную)."""
        dpr, dark = self.devicePixelRatioF(), T["scheme"] == "dark"
        self.brand_icon.setPixmap(design.shield_pixmap(T["accent"], "check", 24, dpr, "#FFFFFF"))
        self.theme_button.setText("Светлая тема" if dark else "Тёмная тема")
        self.theme_button.setIcon(design.glyph_icon(design.GLYPH["sun" if dark else "moon"], T["muted"], 16, dpr))
        self.theme_button.setToolTip("Сменить оформление окна; «Как в Windows» — в «Настройках», «Оформление»")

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
            self.statusBar().showMessage(f"Тема не сохранена: {e}", 8000)
        self.retheme()
        self.settings_page.show_theme()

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

    def make_tray(self) -> None:
        self.tray = QSystemTrayIcon(self)
        menu = QMenu(self)
        menu.addAction("Открыть антивирус", lambda: self.show_page(self.overview))
        menu.addAction("События защиты", lambda: self.show_page(self.monitor_page))
        menu.addSeparator()
        self.toggle_action = QAction("Включить защиту", self)
        self.toggle_action.triggered.connect(lambda: self.stop_monitor() if self.monitor else self.start_monitor())
        menu.addAction(self.toggle_action)
        menu.addSeparator()
        menu.addAction("Выход", self.quit_tray)
        self.tray.setContextMenu(menu)
        self.tray.activated.connect(lambda reason: self.show_page(self.monitor_page) if reason in (
            QSystemTrayIcon.ActivationReason.Trigger, QSystemTrayIcon.ActivationReason.DoubleClick) else None)
        self.tray.messageClicked.connect(lambda: self.show_page(self.monitor_page))
        self.update_tray()
        self.tray.show()

    def tick(self) -> None:
        """Раз в 3 с: состояние монитора (он может работать в другом процессе), новые события, итог обновления."""
        if self.tray and (notice := progupdate.pop_notice(self.data)):
            self.tray.showMessage("Антивирус", notice, QSystemTrayIcon.MessageIcon.Information, 10000)
            self.settings_page.refresh_update()
            self.overview.refresh_update()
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
            inform(self, "Дождитесь окончания текущей операции.")
            return None
        task = Task(fn, self)
        if line:
            task.line.connect(line)
        if progress:
            task.progress.connect(progress)
        task.done.connect(done)
        task.failed.connect(lambda msg: inform(self, f"Операция не выполнена: {msg}", error=True))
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
    def allow_files(self, sel: list[dict]) -> bool:
        """Добавить файлы находок в разрешённые → добавлен ли хоть один."""
        sel = [f for f in sel if os.path.isabs(f["path"]) and os.path.isfile(files.to_long(f["path"]))]
        if not sel:
            inform(self, "Выберите находку с файлом, который есть на диске.")
            return False
        if not confirm(self, "Добавить в разрешённые (ложное срабатывание)?\n\n" + listing([f["path"] for f in sel])
                       + "\n\nРазрешение — по SHA-256 содержимого: если файл изменится, он будет проверен заново."):
            return False
        out = []
        for f in sel:
            try:
                sha256, md5 = files.hash_file(f["path"])
            except OSError as e:
                out.append(f"✘ {f['path']} — не прочитан: {files.skip_reason(e)}")
                continue
            if known := self.db.lookup_hash(sha256, md5):
                out.append(f"✘ {f['path']} — совпадает с известным ВПО ({known[1]}: {known[0] or 'без имени'}), "
                           f"не разрешён")
                continue
            self.db.allow_add(sha256, os.path.basename(f["path"]))
            out.append(f"✔ {f['path']}")
        self.settings_page.refresh_allowed()
        inform(self, "\n".join(out))
        return any(line.startswith("✔") for line in out)

    def cure(self, sel: list[dict], then=None) -> None:
        """Обезвредить находки: план, подтверждение, точка восстановления, карантин. then(сделано ли хоть что-то)."""
        todo, manual = quarantine.cure_plan(sel)
        manual_lines = [f"• {f['title']} — {why}" for f, why in manual]
        if not todo:
            inform(self, "Автоматически здесь делать нечего:\n\n" + listing(manual_lines))
            return
        lines = [("• отключить запись автозапуска: " if how == "entry" else "• в карантин: ") + f["path"]
                 for f, how in todo]
        if not confirm(self, "Будет сделано:\n" + listing(lines)
                       + (f"\n\nТолько вручную ({len(manual)}):\n" + listing(manual_lines) if manual else "")
                       + "\n\nПеред этим будет создана точка восстановления Windows. Всё можно вернуть на странице "
                         "«Карантин». Продолжить?"):
            return
        self.run_task(lambda task: restorepoint.create("Антивирус: перед лечением"),
                      lambda point: self.apply_cure(todo, point, then))

    def apply_cure(self, todo: list[tuple[dict, str]], point: tuple[bool, str], then=None) -> None:
        ok, msg = point
        if not ok and not confirm(self, f"Точка восстановления не создана: {msg}\n\nПродолжить без неё? Всё, что "
                                        f"попадёт в карантин, можно вернуть на странице «Карантин»."):
            return

        def kill(procs) -> bool:
            QApplication.restoreOverrideCursor()
            try:
                return confirm(self, "Файл занят процессом: " + ", ".join(f"{n} (PID {p})" for p, n in procs)
                               + ".\n\nЗавершить процесс? Иначе файл будет удалён при перезагрузке.")
            finally:
                QApplication.setOverrideCursor(Qt.CursorShape.WaitCursor)

        out = []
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
                except quarantine.QuarantineError as e:
                    out.append(f"✘ {f['path']} — {e}")
        finally:
            QApplication.restoreOverrideCursor()
        self.quarantine_page.refresh()
        inform(self, ("Точка восстановления: " + msg + "\n\n" if ok else "") + listing(out))
        if then:
            then(any(line.startswith("✔") for line in out))

    # --- монитор в реальном времени
    def start_monitor(self) -> None:
        st = realtime.state(self.db)
        if self.monitor or st:
            if st and st["pid"] != os.getpid():
                inform(self, f"Монитор уже работает в другом процессе (PID {st['pid']}) — его значок в трее.")
            return
        if not self.host:            # обычное окно: монитор живёт в своём процессе со значком в трее
            try:
                if realtime.autostart_info():
                    realtime.run_autostart()        # с правами задачи (наивысшими), без окна UAC
                else:
                    exe, args = config.gui_command("--tray", "--data-dir", str(self.data))
                    subprocess.Popen([exe, *args])
            except OSError as e:
                inform(self, f"Монитор не запущен: {e}", error=True)
                return
            self.statusBar().showMessage("Монитор запускается — значок появится в трее", 8000)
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

        self.monitor_boot = threading.Thread(target=boot, name="monitor: запуск", daemon=True)
        self.monitor_boot.start()
        self.update_tray()

    def monitor_failed(self, msg: str) -> None:
        self.monitor = None
        self.update_tray()
        inform(self, f"Монитор не запущен: {msg}", error=True)

    def stop_monitor(self, ask: bool = True) -> None:
        if not self.monitor or (ask and not confirm(
                self, "Выключить защиту в реальном времени? Новые файлы, шифрование документов, запуск процессов и "
                      "новые записи автозапуска перестанут отслеживаться.")):
            return
        m, self.monitor = self.monitor, None
        self.monitor_boot.join()
        m.stop()
        self.attention.clear()
        self.update_tray()
        self.monitor_page.refresh(force=True)

    def on_alert(self, a: realtime.Alert) -> None:
        """Событие монитора (из его потоков через сигнал — здесь уже основной поток)."""
        self.monitor_page.refresh(force=True)
        if a.kind != "status" and a.severity >= Severity.HIGH:
            self.attention.add(a.id)
        self.update_tray()
        if not self.host or (a.kind == "status" and a.severity < Severity.MEDIUM):
            return
        if a.kind == "ransomware" or "resume" in a.actions:
            if self.tray:
                self.tray.showMessage("Антивирус", a.title, QSystemTrayIcon.MessageIcon.Critical, 10000)
            self.decide(a)
        elif a.notify and self.tray:
            self.tray.showMessage(a.title, a.reasons[0] if a.reasons else a.path,
                                  QSystemTrayIcon.MessageIcon.Warning if a.severity >= Severity.MEDIUM else
                                  QSystemTrayIcon.MessageIcon.Information, 10000)

    def decide(self, a: realtime.Alert) -> None:
        choice = decide_dialog(a)
        if not choice:
            return
        try:
            self.statusBar().showMessage(realtime.act(self.db, a, choice), 8000)
        except (OSError, ValueError) as e:
            inform(None, f"Не выполнено: {e}", error=True)
            return
        self.resolved(a)
        if choice == "kill" and a.finding:
            self.cure([a.finding], then=lambda done: done and self.resolved(a, "обезврежено"))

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
        self.tray.setToolTip("Антивирус — " + TRAY[state][1])
        self.toggle_action.setText("Выключить защиту" if m else "Включить защиту")

    def show_page(self, page: QWidget) -> None:
        self.go(page)
        self.showNormal()
        self.raise_()
        self.activateWindow()

    def quit_tray(self) -> None:
        if self.monitor and not confirm(None, "Выйти из антивируса? Защита в реальном времени выключится до "
                                              "следующего входа в Windows или до запуска из окна."):
            return
        self.stop_monitor(ask=False)
        self.quitting = True
        self.tray.hide()
        self.close()
        QApplication.quit()

    def relaunch_admin(self) -> None:
        if self.task and self.task.isRunning():
            inform(self, "Дождитесь окончания текущей операции.")
        elif elevate(self.data):
            self.close()
        else:
            inform(self, "Запуск от имени администратора отменён.", error=True)

    def closeEvent(self, event) -> None:
        if self.tray and not self.quitting:         # окно монитора: закрытие прячет, монитор работает дальше
            event.ignore()
            self.hide()
            if not self.hidden_once:
                self.hidden_once = True
                self.tray.showMessage("Антивирус", "Монитор продолжает работать — значок в трее. Выход — в его меню.",
                                      QSystemTrayIcon.MessageIcon.Information, 5000)
            return
        if self.task and self.task.isRunning():
            if not confirm(self, "Идёт операция. Остановить и закрыть окно?\n\nПроверка остановится с пометкой "
                                 "«прервано»; обновление баз и точка восстановления доделаются."):
                event.ignore()
                return
            self.after_task = None                      # окно закрывается — очередь не запускать
            self.task.cancel = True
            self.task.wait()
        self.stop_monitor(ask=False)
        self.db.close()
        event.accept()


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="avgui", description="Антивирус — графический интерфейс")
    ap.add_argument("--data-dir", help="папка данных (по умолчанию %%ProgramData%%\\Antivirus)")
    ap.add_argument("--tray", action="store_true", help="монитор в реальном времени со значком в трее, окно скрыто")
    ap.add_argument("--autostart", choices=("on", "off"),
                    help="включить/отключить запуск монитора при входе в Windows (нужны права администратора)")
    ap.add_argument("--uninstall", action="store_true",
                    help="удалить установленную программу (так её запускает «Приложения и возможности»)")
    args = ap.parse_args(argv)
    if args.data_dir:
        os.environ["AV_DATA_DIR"] = args.data_dir
    data = config.data_dir()
    if not is_admin() and (args.uninstall or not config.writable(data)):
        # после установки папка данных закрыта на запись для всех, кроме администраторов: перезапуск с запросом UAC
        app = QApplication.instance() or QApplication(sys.argv[:1])
        extra = ["--tray"] * args.tray + ["--uninstall"] * args.uninstall + (["--autostart", args.autostart]
                                                                           if args.autostart else [])
        if elevate(data, *extra):
            return 0
        inform(None, "Удаление программы — только от имени администратора." if args.uninstall else
               f"Папка данных {data} доступна на запись только администраторам (так её закрывает установка) — "
               f"без их прав окно не откроется.", error=True)
        return 2
    (data / "logs").mkdir(exist_ok=True)
    fh = logging.handlers.RotatingFileHandler(data / "logs" / "gui.log", maxBytes=5 * 2**20, backupCount=3,
                                              encoding="utf-8")
    fh.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
    logging.basicConfig(level=logging.INFO, handlers=[fh])
    app = QApplication.instance() or QApplication(sys.argv[:1])
    app.setStyle(design.Style())
    try:
        theme = config.load_settings(data).theme
    except (OSError, ValueError, TypeError):
        theme = "system"                    # испорченные настройки покажет окно; оформление — как в Windows
    design.apply(app, theme)                # выбранная в настройках или как в Windows; смену темы ловит MainWindow
    app.setWindowIcon(shield_icon("full"))

    def excepthook(tp, value, tb):
        log.error("Необработанная ошибка", exc_info=(tp, value, tb))
        inform(None, f"Ошибка: {value}\n\nПодробности — в {data / 'logs' / 'gui.log'}", error=True)

    sys.excepthook = excepthook
    if args.autostart:                      # одно действие от администратора (кнопка на странице «Защита»)
        db = Database(data / "av.db")
        try:
            inform(None, set_autostart(data, db, args.autostart == "on"))
            return 0
        except OSError as e:
            inform(None, f"Автозапуск монитора не изменён: {e}", error=True)
            return 2
        finally:
            db.close()
    if args.uninstall:
        from avcore import install
        if not confirm(None, "Удалить антивирус? Монитор остановится, программа удалится из папки установки.\n\n"
                             f"Данные, отчёты и карантин останутся в {data}."):
            return 1
        try:
            inform(None, "\n".join(install.uninstall(data=data)))
            return 0
        except (OSError, RuntimeError) as e:
            inform(None, f"Удаление не выполнено: {e}", error=True)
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
    win = MainWindow(data, host=args.tray)
    if args.tray:
        win.start_monitor()
    if not win.tray:
        win.show()
    return app.exec()


if __name__ == "__main__":
    sys.exit(main())
