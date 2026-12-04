"""Антивирус — графический интерфейс (PySide6): обзор, проверки, находки и лечение, карантин, настройки.

Логика та же, что у avscan (cli.py): проверки — avcore.jobs, лечение — avcore.quarantine. Долгие операции
(проверка, обновление баз, точка восстановления) идут в отдельном потоке, окно не замирает. Ничего не меняется
без подтверждения: перед лечением — список действий и точка восстановления, всё можно вернуть из карантина.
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
from datetime import datetime
from pathlib import Path

from PySide6.QtCore import Qt, QThread, QUrl, Signal
from PySide6.QtGui import QColor, QDesktopServices
from PySide6.QtWidgets import (QAbstractItemView, QApplication, QCheckBox, QComboBox, QFileDialog, QFormLayout,
                               QHBoxLayout, QHeaderView, QLabel, QLineEdit, QListWidget, QMainWindow, QMessageBox,
                               QPlainTextEdit, QProgressBar, QPushButton, QSpinBox, QSplitter, QStackedWidget,
                               QTableWidget, QTableWidgetItem, QTextBrowser, QVBoxLayout, QWidget)

from avcore import config, files, jobs, quarantine, report, restorepoint, updater
from avcore.db import Database
from avcore.models import SEVERITY_RU, Severity
from avcore.winapi import is_admin

log = logging.getLogger("avgui")
PROFILE = {**jobs.KINDS, "offline": "Офлайн-проверка"}
MODULE = {"files": "Файлы", "autoruns": "Автозапуск", "processes": "Процессы", "memory": "Память",
          "drivers": "Драйверы", "crossview": "Скрытое", "rootkit": "Скрытое", "boot": "Загрузка", "network": "Сеть"}
SEV_COLOR = {"CRITICAL": "#b71c1c", "HIGH": "#d32f2f", "MEDIUM": "#e65100", "LOW": "#b8860b", "INFO": "#607d8b"}
SHOWN = 15            # сколько строк списка показывать в окне подтверждения
STYLE = """
QListWidget#nav { background: #1f2933; color: #cbd2d9; border: none; font-size: 15px; padding-top: 16px; outline: 0; }
QListWidget#nav::item { padding: 11px 20px; }
QListWidget#nav::item:selected { background: #2f6fdb; color: white; }
QLabel#title { font-size: 22px; font-weight: 600; margin-bottom: 4px; }
QLabel#headline { font-size: 16px; padding: 14px 16px; border-radius: 6px; }
QLabel#headline[state="clean"] { background: #e3f4e8; color: #1b5e20; }
QLabel#headline[state="threats"] { background: #fde7e7; color: #8e1b1b; }
QLabel#headline[state="none"] { background: #eef2f7; color: #334e68; }
QLabel#muted { color: #627d98; }
QTableWidget { selection-background-color: #cfe0fb; selection-color: #102a43; }
QPushButton { padding: 6px 14px; }
QPushButton#primary { background: #2f6fdb; color: white; border: none; border-radius: 4px; padding: 8px 18px;
                      font-weight: 600; }
QPushButton#primary:hover { background: #255fc0; }
QPushButton#primary:disabled { background: #a8c0e8; }
"""


# ---------- общие мелочи

def confirm(parent: QWidget | None, text: str, title: str = "Подтверждение") -> bool:
    return QMessageBox.question(parent, title, text) == QMessageBox.StandardButton.Yes


def inform(parent: QWidget | None, text: str, error: bool = False) -> None:
    (QMessageBox.warning if error else QMessageBox.information)(parent, "Антивирус", text)


def listing(lines: list[str]) -> str:
    return "\n".join(lines[:SHOWN] + ([f"… и ещё {len(lines) - SHOWN}"] if len(lines) > SHOWN else []))


def title(text: str) -> QLabel:
    label = QLabel(text)
    label.setObjectName("title")
    return label


def button(text: str, slot, primary: bool = False) -> QPushButton:
    b = QPushButton(text)
    b.clicked.connect(slot)
    if primary:
        b.setObjectName("primary")
    return b


def row(*widgets) -> QHBoxLayout:
    lay = QHBoxLayout()
    for w in widgets:
        lay.addWidget(w)
    lay.addStretch(1)
    return lay


def table(heads: list[str]) -> QTableWidget:
    t = QTableWidget(0, len(heads))
    t.setHorizontalHeaderLabels(heads)
    t.verticalHeader().hide()
    t.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
    t.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
    t.setWordWrap(False)
    t.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
    t.horizontalHeader().setStretchLastSection(True)
    return t


def fill(t: QTableWidget, rows: list[list[str]], colors: list[str | None] | None = None) -> None:
    t.setRowCount(0)
    t.setRowCount(len(rows))
    for i, values in enumerate(rows):
        for j, v in enumerate(values):
            item = QTableWidgetItem(v)
            item.setToolTip(v)
            if j == 0 and colors and colors[i]:
                item.setForeground(QColor(colors[i]))
                font = item.font()
                font.setBold(True)
                item.setFont(font)
            t.setItem(i, j, item)


def selected_rows(t: QTableWidget) -> list[int]:
    return sorted({i.row() for i in t.selectedIndexes()})


def reports(data: Path) -> list[Path]:
    """JSON-отчёты проверок, новые первыми."""
    return sorted((data / "reports").glob("scan-*.json"), key=lambda p: p.stat().st_mtime, reverse=True)


def report_label(d: dict) -> str:
    started = datetime.fromisoformat(d["started"]).strftime("%d.%m.%Y %H:%M") if d.get("started") else "?"
    n = len(d.get("findings", []))
    return (f"{started} — {PROFILE.get(d.get('profile'), d.get('profile'))} — "
            + (f"находок {n}" if n else "угроз не найдено") + (" (прервана)" if d.get("interrupted") else ""))


def fmt(v) -> str:
    return v if isinstance(v, str) else json.dumps(v, ensure_ascii=False)


def detail_html(f: dict) -> str:
    e = html.escape
    sev = f["severity"]
    action = ("рекомендуется карантин: «Обезвредить…» покажет, что будет сделано, и спросит подтверждение; всё можно "
              "вернуть на странице «Карантин»." if f["action"] == "quarantine" else
              "проверьте сами — это может быть обычная программа. Если это угроза — «Обезвредить…» (запись "
              "автозапуска будет отключена), если ложное срабатывание — «Разрешить файл».")
    ev = "".join(f"<tr><td style='color:#627d98;padding-right:12px'>{e(str(k))}</td><td>{e(fmt(v)[:600])}</td></tr>"
                 for k, v in f.get("evidence", {}).items())
    return (f"<h3 style='color:{SEV_COLOR.get(sev, '#000')}'>{e(SEVERITY_RU[Severity[sev]])}, уверенность "
            f"{f['confidence']}% — {e(f['title'])}</h3><p><code>{e(f['path'])}</code></p>"
            f"<p><b>Почему это подозрительно:</b></p><ul>{''.join(f'<li>{e(r)}</li>' for r in f['reasons'])}</ul>"
            f"<p><b>Что делать:</b> {e(action)}</p>" + (f"<p><b>Сведения</b></p><table>{ev}</table>" if ev else ""))


def elevate(data: Path) -> bool:
    """Запустить это же окно от имени администратора (запрос UAC). → запущено ли (False — отказ в окне UAC)."""
    if getattr(sys, "frozen", False):             # собранный .exe (этап 14)
        exe, args = sys.executable, []
    else:
        windowless = Path(sys.executable).with_name("pythonw.exe")
        exe, args = str(windowless if windowless.exists() else sys.executable), [os.path.abspath(__file__)]
    params = subprocess.list2cmdline(args + ["--data-dir", str(data)])
    return ctypes.windll.shell32.ShellExecuteW(None, "runas", exe, params, None, 1) > 32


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
    def __init__(self, win: "MainWindow"):
        super().__init__()
        self.win = win
        self.headline = QLabel()
        self.headline.setObjectName("headline")
        self.headline.setWordWrap(True)
        self.access = QLabel()
        self.access.setWordWrap(True)
        self.elevate = button("Перезапустить от имени администратора", win.relaunch_admin)
        self.bases = QFormLayout()
        self.actions = [button("Быстрая проверка", lambda: win.scan_page.start("quick"), primary=True),
                        button("Полная проверка", lambda: win.scan_page.start("full")),
                        button("Обновить базы", win.settings_page.update)]
        lay = QVBoxLayout(self)
        lay.addWidget(title("Обзор"))
        lay.addWidget(self.headline)
        lay.addLayout(row(*self.actions))
        lay.addSpacing(10)
        lay.addWidget(self.access)
        lay.addLayout(row(self.elevate))
        lay.addSpacing(10)
        lay.addWidget(QLabel("<b>Базы</b>"))
        lay.addLayout(self.bases)
        lay.addStretch(1)

    def refresh(self) -> None:
        last = reports(self.win.data)
        state, text = "none", "Проверок ещё не было — начните с быстрой проверки."
        if last:
            try:
                d = json.loads(last[0].read_text(encoding="utf-8"))
                state = "threats" if d.get("findings") else "clean"
                text = "Последняя проверка: " + report_label(d)
            except (OSError, ValueError, KeyError) as e:
                text = f"Последний отчёт не прочитан: {e}"
        self.headline.setText(text)
        self.headline.setProperty("state", state)
        self.headline.style().polish(self.headline)
        self.access.setText("Запущено от имени администратора: проверяются системные папки, память всех процессов, "
                            "загрузочные области и кэш DNS." if self.win.admin else
                            "Запущено без прав администратора: системные папки, занятые файлы, память служб, "
                            "загрузочные области и кэш DNS не проверяются — они попадут в «не удалось проверить».")
        self.elevate.setVisible(not self.win.admin)
        while self.bases.rowCount():
            self.bases.removeRow(0)
        for k, v in jobs.db_info(self.win.db, None).items():
            value = QLabel(str(v) if v != "никогда" else "не загружено — «Обновить базы»")
            if v in ("никогда", 0):
                value.setStyleSheet("color: #b71c1c")
            self.bases.addRow(k + ":", value)


class ScanPage(QWidget):
    def __init__(self, win: "MainWindow"):
        super().__init__()
        self.win = win
        self.kind = QComboBox()
        for k, name in jobs.KINDS.items():
            self.kind.addItem(name, k)
        self.kind.currentIndexChanged.connect(self.kind_changed)
        self.paths = QListWidget()
        self.paths.setMaximumHeight(110)
        self.path_buttons = [button("Добавить папку…", self.add_folder), button("Добавить файл…", self.add_file),
                             button("Убрать", lambda: [self.paths.takeItem(self.paths.row(i))
                                                       for i in self.paths.selectedItems()])]
        self.no_cache = QCheckBox("Перепроверить всё заново, без кэша проверенных файлов")
        self.deep = QCheckBox("Память: ещё и YARA по данным процессов (дольше)")
        self.start_button = button("Начать проверку", lambda: self.start(), primary=True)
        self.cancel_button = button("Остановить", self.cancel)
        self.cancel_button.setEnabled(False)
        self.bar = QProgressBar()
        self.bar.setRange(0, 0)
        self.bar.setTextVisible(False)
        self.bar.hide()
        self.state = QLabel("")
        self.state.setObjectName("muted")
        self.log = QPlainTextEdit()
        self.log.setReadOnly(True)
        self.log.setMaximumBlockCount(5000)
        form = QFormLayout()
        form.addRow("Что проверить:", self.kind)
        lay = QVBoxLayout(self)
        lay.addWidget(title("Проверка"))
        lay.addLayout(form)
        lay.addWidget(self.paths)
        lay.addLayout(row(*self.path_buttons))
        lay.addWidget(self.no_cache)
        lay.addWidget(self.deep)
        lay.addLayout(row(self.start_button, self.cancel_button))
        lay.addWidget(self.bar)
        lay.addWidget(self.state)
        lay.addWidget(self.log, 1)
        self.kind_changed()

    def kind_changed(self) -> None:
        own = self.kind.currentData() == "scan"
        for w in [self.paths, *self.path_buttons]:
            w.setVisible(own)
        self.deep.setVisible(self.kind.currentData() in ("quick", "full", "memory"))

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
        opts = jobs.Options(use_cache=not self.no_cache.isChecked(), deep=self.deep.isChecked(), paths=paths)
        win = self.win

        def work(task: Task):
            try:
                r = jobs.run(kind, win.data, win.settings, win.db, opts,
                             progress=lambda s, current: task.progress.emit(dict(s), current), stage=task.line.emit,
                             warn=lambda w: task.line.emit("! " + w), cancelled=lambda: task.cancel)
                return r, report.write_reports(r, win.data / "reports")[1]
            finally:
                win.db.close()          # соединение этого потока

        task = win.run_task(work, self.finished, line=self.log.appendPlainText, progress=self.progress)
        if task:
            win.go(self)
            self.log.clear()
            self.state.setText("")
            self.log.appendPlainText(f"{jobs.KINDS[kind]} — начало {datetime.now():%H:%M:%S}")

    def progress(self, s: dict, current: str) -> None:
        self.state.setText(f"Файлов {s.get('files', 0)} · проверено {s.get('scanned', 0)} · из кэша "
                           f"{s.get('cached', 0)} · находок {s.get('findings', 0)}\n…{current[-110:]}")

    def cancel(self) -> None:
        if self.win.task and self.win.task.isRunning():
            self.win.task.cancel = True
            self.log.appendPlainText("Остановка… модуль, который уже идёт, доделывается.")

    def set_busy(self, busy: bool) -> None:
        self.start_button.setEnabled(not busy)
        self.cancel_button.setEnabled(busy)
        self.bar.setVisible(busy)

    def finished(self, out) -> None:
        r, json_path = out
        self.log.appendPlainText(jobs.headline(r))
        for line in jobs.summaries(r):
            self.log.appendPlainText(line)
        self.log.appendPlainText(f"Отчёт: {json_path.with_suffix('.html')}")
        self.win.scan_done(json_path, bool(r.findings))


class FindingsPage(QWidget):
    def __init__(self, win: "MainWindow"):
        super().__init__()
        self.win = win
        self.path: Path | None = None
        self.findings: list[dict] = []
        self.report = QComboBox()
        self.report.setMinimumWidth(420)
        self.report.activated.connect(lambda i: self.load(self.report.itemData(i)))
        self.summary = QLabel()
        self.summary.setWordWrap(True)
        self.summary.setObjectName("muted")
        self.table = table(["Уровень", "Уверенность", "Модуль", "Что найдено", "Объект"])
        self.table.itemSelectionChanged.connect(self.show_detail)
        self.detail = QTextBrowser()
        self.detail.setOpenLinks(False)
        split = QSplitter(Qt.Orientation.Vertical)
        split.addWidget(self.table)
        split.addWidget(self.detail)
        split.setSizes([330, 230])
        self.cure_button = button("Обезвредить…", self.cure, primary=True)
        lay = QVBoxLayout(self)
        lay.addWidget(title("Находки"))
        lay.addLayout(row(QLabel("Отчёт:"), self.report, button("Открыть HTML-отчёт", self.open_html),
                          button("Обновить список", lambda: self.reload(self.path))))
        lay.addWidget(self.summary)
        lay.addWidget(split, 1)
        lay.addLayout(row(self.cure_button, button("Разрешить файл", self.allow), button("Показать в папке", self.reveal)))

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
                           f["title"], f["path"]] for f in self.findings],
             [SEV_COLOR.get(f["severity"]) for f in self.findings])
        warnings = (d.get("info") or {}).get("warnings") or []
        self.summary.setText(report_label(d) + f"; не удалось проверить: {len(d.get('skipped', []))}"
                             + (f"; предупреждений: {len(warnings)} (см. HTML-отчёт)" if warnings else ""))
        self.detail.setHtml("<p style='color:#627d98'>Выберите находку — здесь будет объяснение, почему она "
                            "подозрительна.</p>" if self.findings else "<p>Угроз не найдено.</p>")

    def selected(self) -> list[dict]:
        return [self.findings[i] for i in selected_rows(self.table)]

    def show_detail(self) -> None:
        sel = self.selected()
        if sel:
            self.detail.setHtml(detail_html(sel[0]))

    def open_html(self) -> None:
        if self.path and self.path.with_suffix(".html").exists():
            QDesktopServices.openUrl(QUrl.fromLocalFile(str(self.path.with_suffix(".html"))))

    def reveal(self) -> None:
        for f in self.selected()[:1]:
            if os.path.exists(files.to_long(f["path"])):
                subprocess.Popen(f'explorer /select,"{f["path"]}"')
            else:
                inform(self, f"Файла нет: {f['path']}")

    def allow(self) -> None:
        sel = [f for f in self.selected() if os.path.isabs(f["path"]) and os.path.isfile(files.to_long(f["path"]))]
        if not sel:
            inform(self, "Выберите находку с файлом, который есть на диске.")
            return
        if not confirm(self, "Добавить в разрешённые (ложное срабатывание)?\n\n" + listing([f["path"] for f in sel])
                       + "\n\nРазрешение — по SHA-256 содержимого: если файл изменится, он будет проверен заново."):
            return
        out = []
        for f in sel:
            try:
                sha256, md5 = files.hash_file(f["path"])
            except OSError as e:
                out.append(f"✘ {f['path']} — не прочитан: {files.skip_reason(e)}")
                continue
            if known := self.win.db.lookup_hash(sha256, md5):
                out.append(f"✘ {f['path']} — совпадает с известным ВПО ({known[1]}: {known[0] or 'без имени'}), "
                           f"не разрешён")
                continue
            self.win.db.allow_add(sha256, os.path.basename(f["path"]))
            out.append(f"✔ {f['path']}")
        self.win.settings_page.refresh_allowed()
        inform(self, "\n".join(out))

    def cure(self) -> None:
        sel = self.selected()
        if not sel:
            inform(self, "Выберите находки в таблице (Ctrl или Shift — несколько).")
            return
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
        self.win.run_task(lambda task: restorepoint.create("Антивирус: перед лечением"),
                          lambda point: self.apply(todo, point))

    def apply(self, todo: list[tuple[dict, str]], point: tuple[bool, str]) -> None:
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
                    r = (self.win.quarantine.add_entry(f["evidence"], f["path"], reason, kill) if how == "entry"
                         else self.win.quarantine.add_file(f["path"], reason, kill))
                    out.append(f"✔ №{r.id}: {f['path']} — {r.message}")
                except quarantine.QuarantineError as e:
                    out.append(f"✘ {f['path']} — {e}")
        finally:
            QApplication.restoreOverrideCursor()
        self.win.quarantine_page.refresh()
        inform(self, ("Точка восстановления: " + msg + "\n\n" if ok else "") + listing(out))

    def set_busy(self, busy: bool) -> None:
        self.cure_button.setEnabled(not busy)


class QuarantinePage(QWidget):
    def __init__(self, win: "MainWindow"):
        super().__init__()
        self.win = win
        self.rows: list[dict] = []
        self.table = table(["№", "Состояние", "Добавлено", "Что", "Объект", "Причина"])
        self.allow = QCheckBox("Возвращённые файлы добавить в разрешённые (не находить снова)")
        lay = QVBoxLayout(self)
        lay.addWidget(title("Карантин"))
        hint = QLabel("Файлы хранятся зашифрованными (AES-256-GCM) и запуститься не могут. Записи автозапуска "
                      "отключены, их прежние значения сохранены.")
        hint.setWordWrap(True)
        hint.setObjectName("muted")
        lay.addWidget(hint)
        lay.addWidget(self.table, 1)
        lay.addWidget(self.allow)
        lay.addLayout(row(button("Вернуть", lambda: self.restore(False)),
                          button("Вернуть в папку…", lambda: self.restore(True)),
                          button("Удалить навсегда", self.delete), button("Обновить", self.refresh)))

    def refresh(self) -> None:
        self.rows = self.win.quarantine.items()
        fill(self.table, [[str(r["id"]), quarantine.QSTATE.get(r["state"], r["state"]),
                           r["added"].replace("T", " ")[:16], quarantine.QKIND.get(r["kind"], r["kind"]),
                           r["original"] + (f" → {r['name']}" if r["name"] else ""),
                           (r["reason"] or "").splitlines()[0][:200] if r["reason"] else ""] for r in self.rows])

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


class SettingsPage(QWidget):
    def __init__(self, win: "MainWindow"):
        super().__init__()
        self.win = win
        s = win.settings
        self.key = QLineEdit(s.abusech_key)
        self.key.setEchoMode(QLineEdit.EchoMode.Password)
        self.key.setPlaceholderText("Auth-Key с auth.abuse.ch — нужен для MalwareBazaar и ThreatFox")
        show = QCheckBox("показать")
        show.toggled.connect(lambda on: self.key.setEchoMode(QLineEdit.EchoMode.Normal if on else
                                                             QLineEdit.EchoMode.Password))
        self.yara = QComboBox()
        self.yara.addItems(updater.YARA_PACKAGES)
        self.yara.setCurrentText(s.yara_package)
        self.max_size = QSpinBox()
        self.max_size.setRange(1, 4096)
        self.max_size.setSuffix(" МБ")
        self.max_size.setValue(s.max_file_size_mb)
        self.workers = QSpinBox()
        self.workers.setRange(0, 32)
        self.workers.setSpecialValueText("авто")
        self.workers.setValue(s.workers)
        self.full = QCheckBox("Скачать полный дамп MalwareBazaar заново (сотни МБ)")
        self.update_button = button("Обновить базы", self.update, primary=True)
        self.log = QPlainTextEdit()
        self.log.setReadOnly(True)
        self.log.setMaximumHeight(130)
        self.allowed = table(["SHA-256", "Добавлен", "Комментарий"])
        for w in (self.yara, self.max_size, self.workers):
            w.setMaximumWidth(180)
        key_row = QHBoxLayout()
        key_row.addWidget(self.key, 1)
        key_row.addWidget(show)
        form = QFormLayout()
        form.addRow("Ключ abuse.ch:", key_row)
        form.addRow("Пакет правил YARA Forge:", self.yara)
        form.addRow("Файлы больше этого не проверять:", self.max_size)
        form.addRow("Потоков проверки:", self.workers)
        lay = QVBoxLayout(self)
        lay.addWidget(title("Настройки"))
        lay.addLayout(form)
        lay.addLayout(row(button("Сохранить", self.save)))
        lay.addSpacing(8)
        lay.addLayout(row(self.update_button, self.full))
        lay.addWidget(self.log)
        lay.addWidget(QLabel("<b>Разрешённые файлы</b> (ложные срабатывания)"))
        lay.addWidget(self.allowed, 1)
        lay.addLayout(row(button("Убрать из разрешённых", self.unallow),
                          button("Открыть папку данных", lambda: QDesktopServices.openUrl(
                              QUrl.fromLocalFile(str(win.data))))))
        self.refresh_allowed()

    def save(self) -> None:
        s = self.win.settings
        s.abusech_key, s.yara_package = self.key.text().strip(), self.yara.currentText()
        s.max_file_size_mb, s.workers = self.max_size.value(), self.workers.value()
        config.save_settings(self.win.data, s)
        self.win.statusBar().showMessage(f"Настройки сохранены в {self.win.data / 'settings.json'}", 5000)

    def update(self) -> None:
        self.save()
        full, win = self.full.isChecked(), self.win

        def work(task: Task) -> bool:
            try:
                return jobs.update(win.db, win.data, win.settings, full=full,
                                   say=lambda text, ok: task.line.emit(text if ok else "! " + text))
            finally:
                win.db.close()

        if win.run_task(work, self.updated, line=self.log.appendPlainText):
            win.go(self)
            self.log.clear()
            self.log.appendPlainText("Обновление баз…")

    def updated(self, ok: bool) -> None:
        self.log.appendPlainText("Готово." if ok else "Готово, но не всё обновилось — см. строки с «!».")
        self.win.overview.refresh()

    def refresh_allowed(self) -> None:
        self.allowed_rows = self.win.db.allow_list()
        fill(self.allowed, [[sha.hex(), added.replace("T", " ")[:16], note] for sha, note, added in self.allowed_rows])

    def unallow(self) -> None:
        sel = [self.allowed_rows[i] for i in selected_rows(self.allowed)]
        if sel and confirm(self, f"Убрать из разрешённых ({len(sel)})? Эти файлы снова будут проверяться."):
            for sha, _, _ in sel:
                self.win.db.allow_remove(sha)
            self.refresh_allowed()

    def set_busy(self, busy: bool) -> None:
        self.update_button.setEnabled(not busy)


# ---------- окно

class MainWindow(QMainWindow):
    def __init__(self, data: Path):
        super().__init__()
        self.data, self.settings = data, config.load_settings(data)
        self.db = Database(data / "av.db")
        self.quarantine = quarantine.Quarantine(data, self.db)
        self.admin = is_admin()
        self.task: Task | None = None
        self.setWindowTitle("Антивирус" + (" — администратор" if self.admin else ""))
        self.resize(1120, 740)
        self.settings_page = SettingsPage(self)
        self.scan_page = ScanPage(self)
        self.findings_page = FindingsPage(self)
        self.quarantine_page = QuarantinePage(self)
        self.overview = Overview(self)
        self.pages = [("Обзор", self.overview), ("Проверка", self.scan_page), ("Находки", self.findings_page),
                      ("Карантин", self.quarantine_page), ("Настройки", self.settings_page)]
        self.nav = QListWidget()
        self.nav.setObjectName("nav")
        self.nav.setFixedWidth(190)
        self.stack = QStackedWidget()
        for name, page in self.pages:
            self.nav.addItem(name)
            page.layout().setContentsMargins(24, 18, 24, 18)
            self.stack.addWidget(page)
        self.nav.currentRowChanged.connect(self.stack.setCurrentIndex)
        central = QWidget()
        lay = QHBoxLayout(central)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(0)
        lay.addWidget(self.nav)
        lay.addWidget(self.stack, 1)
        self.setCentralWidget(central)
        self.statusBar().showMessage(f"{'Администратор' if self.admin else 'Обычный пользователь'} · данные: {data}")
        self.overview.refresh()
        self.findings_page.reload()
        self.quarantine_page.refresh()
        self.nav.setCurrentRow(0)

    def go(self, page: QWidget) -> None:
        self.nav.setCurrentRow(self.stack.indexOf(page))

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
        task.finished.connect(lambda: self.set_busy(False))
        self.task = task
        self.set_busy(True)
        task.start()
        return task

    def set_busy(self, busy: bool) -> None:
        for page in (self.scan_page, self.findings_page, self.settings_page):
            page.set_busy(busy)
        for b in self.overview.actions:
            b.setEnabled(not busy)

    def scan_done(self, json_path: Path, threats: bool) -> None:
        self.overview.refresh()
        self.findings_page.reload(json_path)
        if threats:
            self.go(self.findings_page)

    def relaunch_admin(self) -> None:
        if self.task and self.task.isRunning():
            inform(self, "Дождитесь окончания текущей операции.")
        elif elevate(self.data):
            self.close()
        else:
            inform(self, "Запуск от имени администратора отменён.", error=True)

    def closeEvent(self, event) -> None:
        if self.task and self.task.isRunning():
            if not confirm(self, "Идёт операция. Остановить и закрыть окно?\n\nПроверка остановится с пометкой "
                                 "«прервано»; обновление баз и точка восстановления доделаются."):
                event.ignore()
                return
            self.task.cancel = True
            self.task.wait()
        self.db.close()
        event.accept()


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="avgui", description="Антивирус — графический интерфейс")
    ap.add_argument("--data-dir", help="папка данных (по умолчанию %%ProgramData%%\\Antivirus)")
    args = ap.parse_args(argv)
    if args.data_dir:
        os.environ["AV_DATA_DIR"] = args.data_dir
    data = config.data_dir()
    (data / "logs").mkdir(exist_ok=True)
    fh = logging.handlers.RotatingFileHandler(data / "logs" / "gui.log", maxBytes=5 * 2**20, backupCount=3,
                                              encoding="utf-8")
    fh.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
    logging.basicConfig(level=logging.INFO, handlers=[fh])
    app = QApplication.instance() or QApplication(sys.argv[:1])
    app.setStyle("Fusion")
    app.styleHints().setColorScheme(Qt.ColorScheme.Light)   # цвета уровней и плашек — под светлую тему
    app.setStyleSheet(STYLE)

    def excepthook(tp, value, tb):
        log.error("Необработанная ошибка", exc_info=(tp, value, tb))
        inform(None, f"Ошибка: {value}\n\nПодробности — в {data / 'logs' / 'gui.log'}", error=True)

    sys.excepthook = excepthook
    win = MainWindow(data)
    win.show()
    return app.exec()


if __name__ == "__main__":
    sys.exit(main())
