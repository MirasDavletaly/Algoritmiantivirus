"""Тесты этапа 12 (GUI). Окно строится без экрана (QT_QPA_PLATFORM=offscreen), диалоги подменены: confirm
отвечает «да» и записывает вопрос, inform записывает сообщение. Без сети и без прав администратора."""
import ctypes
import hashlib
import json
import os
import re

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
from PySide6.QtWidgets import QApplication  # noqa: E402

import gui  # noqa: E402
from avcore import config, jobs  # noqa: E402


@pytest.fixture(scope="module")
def app():
    return QApplication.instance() or QApplication([])


@pytest.fixture
def win(app, tmp_path, monkeypatch):
    said = []
    monkeypatch.setattr(gui, "confirm", lambda parent, text, title="": said.append(text) or True)
    monkeypatch.setattr(gui, "inform", lambda parent, text, error=False: said.append(text))
    monkeypatch.setattr(gui.restorepoint, "create", lambda desc: (False, "тест: точка не создаётся"))
    data = tmp_path / "data"
    data.mkdir()
    w = gui.MainWindow(data)
    w.said = said
    yield w
    w.close()


def wait(win) -> None:
    assert win.task.wait(180_000)
    for _ in range(5):
        QApplication.processEvents()


def victim(tmp_path, win):
    """Безвредный файл, который временная база считает «известным ВПО»."""
    bad = tmp_path / "victim" / "invoice.exe"
    bad.parent.mkdir(exist_ok=True)
    bad.write_bytes(os.urandom(4096))
    win.db.add_hashes([(hashlib.sha256(bad.read_bytes()).digest(), "Test.Harmless (тест)", "test")])
    return bad


def test_window_pages(win):
    assert [n for n, _ in win.pages] == ["Главная", "Проверка", "Угрозы", "Карантин", "Защита", "Настройки"]
    assert win.nav.count() == win.stack.count() == 6
    assert "Проверок ещё не было" in win.overview.headline.text()
    labels = [win.overview.bases.itemAt(i, gui.QFormLayout.ItemRole.LabelRole).widget().text()
              for i in range(win.overview.bases.rowCount())]
    assert "Хешей в базе:" in labels and "Обновление ThreatFox:" in labels
    assert win.overview.elevate.isHidden() == win.admin
    assert "Отчётов нет" in win.findings_page.summary.text()
    assert win.quarantine_page.table.rowCount() == 0
    win.nav.setCurrentRow(3)
    assert win.stack.currentWidget() is win.quarantine_page


def test_scan_cure_restore_allow(win, tmp_path):
    """Проверка папки в потоке → находка с объяснением → «Обезвредить» (точка восстановления не создана — окно
    спрашивает, продолжать ли) → карантин → вернуть с «разрешить» → повторная проверка чистая."""
    bad = victim(tmp_path, win)
    win.scan_page.paths.addItem(str(bad.parent))
    win.scan_page.start("scan")
    assert not win.scan_page.start_button.isEnabled()
    wait(win)
    assert win.scan_page.start_button.isEnabled()
    assert "файлов 1" in win.scan_page.log.toPlainText()
    fp = win.findings_page
    assert win.stack.currentWidget() is fp
    assert [f["severity"] for f in fp.findings] == ["CRITICAL"]
    assert fp.table.item(0, 0).text() == "Критично" and fp.table.item(0, 4).text() == str(bad)
    fp.table.selectRow(0)
    assert "Test.Harmless" in fp.detail.toPlainText() and "Почему это подозрительно" in fp.detail.toPlainText()
    assert "Найдено угроз: 1" in win.overview.headline.text() and win.nav.badge(2) == 1

    fp.cure()
    assert "в карантин: " + str(bad) in win.said[-1]
    wait(win)                                    # точка восстановления — в потоке
    assert not bad.exists()
    assert any("Точка восстановления не создана" in s for s in win.said)
    assert "✔ №1" in win.said[-1]
    qp = win.quarantine_page
    assert qp.table.rowCount() == 1 and qp.table.item(0, 1).text() == "в карантине"
    assert qp.table.item(0, 4).text() == str(bad)

    qp.table.selectRow(0)
    qp.allow.setChecked(True)
    qp.restore(False)
    assert bad.exists() and qp.table.item(0, 1).text() == "восстановлен"
    assert win.settings_page.allowed.rowCount() == 1

    win.scan_page.start("scan")
    wait(win)
    assert fp.findings == [] and "Угроз не найдено" in win.overview.headline.text()


def test_restore_conflict_asks_overwrite(win, tmp_path):
    f = tmp_path / "doc.bin"
    f.write_bytes(b"old" * 100)
    win.quarantine.add_file(str(f), "тест")
    f.write_bytes(b"new")
    win.quarantine_page.refresh()
    win.quarantine_page.table.selectRow(0)
    win.quarantine_page.restore(False)
    assert any("Заменить" in s for s in win.said) and f.read_bytes() == b"old" * 100


def test_cancel_marks_interrupted(win, tmp_path):
    d = tmp_path / "many"
    d.mkdir()
    for i in range(50):
        (d / f"{i}.txt").write_text("x" * i)
    win.scan_page.paths.addItem(str(d))
    win.scan_page.start("scan")
    win.scan_page.cancel()
    wait(win)
    assert "ПРЕРВАНО" in win.scan_page.log.toPlainText()
    assert "прервана" in win.findings_page.summary.text() and "(прервана)" in win.findings_page.report.currentText()


def test_report_actions_allow_and_manual(win, tmp_path):
    """Отчёт с диска: «разрешить» отказывает известному ВПО; находка «проверить вручную» не лечится сама."""
    bad = victim(tmp_path, win)
    good = tmp_path / "tool.exe"
    good.write_bytes(os.urandom(2048))
    finding = {"module": "files", "title": "Подозрительный файл", "severity": "LOW", "confidence": 30,
               "reasons": ["тест"], "action": "review", "evidence": {}}
    rep = {"profile": "scan", "started": "2026-12-04T10:00:00", "findings": [
        {**finding, "path": str(good)}, {**finding, "path": str(bad)},
        {**finding, "module": "processes", "path": "PID 4"}], "skipped": [], "info": {"warnings": ["w"]}}
    (win.data / "reports").mkdir()
    (win.data / "reports" / "scan-20261204-100000-scan.json").write_text(json.dumps(rep, ensure_ascii=False),
                                                                          encoding="utf-8")
    fp = win.findings_page
    fp.reload()
    assert fp.table.rowCount() == 3 and "предупреждений: 1" in fp.summary.text()
    fp.table.selectAll()
    fp.allow()
    assert "✔ " + str(good) in win.said[-1] and "известным ВПО" in win.said[-1]
    assert [n for _, n, _ in win.db.allow_list()] == ["tool.exe"]
    # из списка ушёл только разрешённый файл; известное ВПО и процесс — остались
    assert [f["path"] for f in fp.findings] == [str(bad), "PID 4"]
    fp.table.clearSelection()
    fp.table.selectRow(1)
    fp.cure()
    assert "Автоматически здесь делать нечего" in win.said[-1] and win.task is None


def test_standard_abusech_key(tmp_path, monkeypatch):
    """Свой ключ (настройки, ABUSECH_AUTH_KEY) важнее стандартного; стандартный — abusech.key рядом с программой.
    Обновление баз берёт ключ отсюда."""
    std = tmp_path / "abusech.key"
    monkeypatch.setattr(config, "builtin_key_file", lambda: std)
    monkeypatch.delenv("ABUSECH_AUTH_KEY", raising=False)
    s = config.Settings()
    assert config.abusech_key(s) == ""
    std.write_text("std-key\r\n", encoding="ascii")
    assert config.abusech_key(s) == "std-key"
    used = []
    monkeypatch.setattr(jobs.updater, "update_hashes", lambda db, key, data, force_full: used.append(key) or
                        {"file": "recent.csv", "records": 0, "added": 0, "total": 0})
    monkeypatch.setattr(jobs.updater, "update_certs", lambda db, key, data: 0)
    assert jobs.update(None, tmp_path, s, only="hashes") and used == ["std-key"]
    monkeypatch.setenv("ABUSECH_AUTH_KEY", "env-key")
    assert config.abusech_key(s) == "env-key"
    s.abusech_key = "own-key"
    assert config.abusech_key(s) == "own-key"


def test_settings_save_and_update_thread(win, monkeypatch):
    sp = win.settings_page
    sp.key.setText(" key123 ")
    sp.yara.setCurrentText("extended")
    sp.max_size.setValue(64)
    sp.workers.setValue(4)
    sp.save()
    s = config.load_settings(win.data)
    assert (s.abusech_key, s.yara_package, s.max_file_size_mb, s.workers) == ("key123", "extended", 64, 4)

    def fake_update(db, data, settings, only=None, full=False, say=lambda t, ok: None):
        say("YARA Forge: ok", True)
        say("MalwareBazaar: нет ключа", False)
        return False

    monkeypatch.setattr(jobs, "update", fake_update)
    sp.update()
    wait(win)
    log = sp.log.toPlainText()
    assert "YARA Forge: ok" in log and "! MalwareBazaar: нет ключа" in log and "не всё обновилось" in log


def test_update_during_scan_is_queued(win, monkeypatch):
    """Во время проверки «Обновить базы» не гаснет: нажатие ставит обновление в очередь, оно запускается сразу после
    проверки и не уводит со страницы с её результатом."""
    import threading
    gate, calls = threading.Event(), []
    monkeypatch.setattr(jobs, "update", lambda *a, **k: calls.append(k) or True)
    assert win.run_task(lambda task: gate.wait(30), lambda result: None)          # «проверка»
    win.go(win.findings_page)
    assert win.overview.update_button.isEnabled() and not win.overview.actions[0].isEnabled()
    win.overview.update_button.click()
    assert not calls and not win.said
    assert [b.text() for b in (win.overview.update_button, win.settings_page.update_button)] == ["Обновление в очереди"] * 2
    gate.set()
    assert win.task.wait(30_000)
    for _ in range(5):
        QApplication.processEvents()
    wait(win)                                                                     # обновление из очереди
    assert len(calls) == 1 and win.stack.currentWidget() is win.findings_page
    assert win.settings_page.update_button.isEnabled() and win.settings_page.update_button.text() == "Обновить базы"
    assert "Готово." in win.settings_page.log.toPlainText()


def test_side_menu_tiles(win):
    """Меню — плитки по порядку страниц, «Настройки» — внизу отдельно; стрелки переходят к соседней плитке."""
    nav = win.nav
    assert [t.text() for t in nav.tiles] == [n for n, _ in win.pages]
    assert nav.bottom.indexOf(nav.tiles[5]) == 0 and nav.top.count() == 5
    nav.tiles[1].click()
    assert nav.currentRow() == 1 and win.stack.currentWidget() is win.scan_page
    nav._step(1, 1)
    assert win.stack.currentWidget() is win.findings_page
    nav._step(0, -1)                              # с первой вверх — на последнюю
    assert win.stack.currentWidget() is win.settings_page
    win.overview.refresh()
    assert nav.badge(2) == 0


def test_overview_threats_layout(win, tmp_path):
    """При угрозах главная кнопка — «Показать угрозы», проверка — второй; без угроз — одна широкая кнопка проверки."""
    ov = win.overview
    ov.refresh()
    assert ov.to_threats.isHidden() and ov.actions[0].objectName() == "cta"
    assert "Несколько минут" in ov.cta_text.text()
    report = win.data / "reports" / "scan-test.json"
    report.parent.mkdir(exist_ok=True)
    (tmp_path / "x.exe").write_bytes(b"MZ")        # находка с удалённым файлом не считается
    report.write_text(json.dumps({"started": "2026-12-08T10:00:00", "profile": "quick", "findings": [
        {"severity": "HIGH", "confidence": 90, "module": "files", "title": "t", "path": str(tmp_path / "x.exe"),
         "action": "quarantine", "reasons": ["r"], "evidence": {}}]}), encoding="utf-8")
    ov.refresh()
    assert not ov.to_threats.isHidden() and ov.to_threats.objectName() == "ctaDanger"
    assert ov.actions[0].objectName() == "ctaGhost" and "без вашего подтверждения" in ov.cta_text.text()
    assert win.nav.badge(2) == 1 and ov.shield.pixmap() and not ov.shield.pixmap().isNull()


def test_theme_switch(win):
    """Тема: кнопка внизу меню переключает белую и тёмную, список в «Настройках» — ещё и «как в Windows»; выбор
    сразу применяется и сохраняется в settings.json."""
    app = QApplication.instance()
    try:
        win.set_theme("dark")
        assert gui.design.T["scheme"] == "dark" and config.load_settings(win.data).theme == "dark"
        assert win.theme_button.text() == "Светлая тема"
        assert win.settings_page.theme.currentText() == "Тёмная"
        assert gui.design.DARK["bg"] in app.styleSheet() or gui.design.DARK["text"] in app.styleSheet()
        win.theme_button.click()
        assert gui.design.T["scheme"] == "light" and config.load_settings(win.data).theme == "light"
        assert win.theme_button.text() == "Тёмная тема" and win.settings_page.theme.currentText() == "Светлая"
        win.settings_page.theme.setCurrentIndex(list(gui.design.THEMES).index("dark"))     # выбор в «Настройках»
        assert gui.design.T["scheme"] == "dark" and config.load_settings(win.data).theme == "dark"
        win.settings_page.theme.setCurrentIndex(0)
        assert config.load_settings(win.data).theme == "system"
        win.set_theme("purple")                   # неизвестная — не принимается
        assert config.load_settings(win.data).theme == "system"
    finally:
        gui.design.apply(app, "system")


def ui_texts(w) -> list[str]:
    """Всё, что окно показывает словами: подписи, кнопки, пункты списков, заголовки и ячейки таблиц, подсказки,
    тексты подробностей и журналов. Путь к исходникам (в нём «Антивирус») — не текст интерфейса."""
    from PySide6.QtWidgets import (QAbstractButton, QComboBox, QLabel, QLineEdit, QPlainTextEdit, QSpinBox,
                                   QTableWidget, QTextEdit, QWidget)
    out = [w.windowTitle()]
    for c in w.findChildren(QWidget):
        out.append(c.toolTip())
        if isinstance(c, (QLabel, QAbstractButton)):
            out.append(c.text())
        if isinstance(c, QComboBox):
            out += [c.itemText(i) for i in range(c.count())]
        if isinstance(c, QLineEdit):
            out.append(c.placeholderText())
        if isinstance(c, QSpinBox):
            out += [c.suffix(), c.specialValueText()]
        if isinstance(c, (QPlainTextEdit, QTextEdit)):
            out.append(c.toPlainText())
        if isinstance(c, QTableWidget):
            out += [c.horizontalHeaderItem(i).text() for i in range(c.columnCount()) if c.horizontalHeaderItem(i)]
            out += [c.item(r, k).text() for r in range(c.rowCount()) for k in range(c.columnCount()) if c.item(r, k)]
    root = os.path.dirname(os.path.abspath(gui.__file__))
    return [t.replace(root, "<root>") for t in out if t]


def test_window_in_english(win, tmp_path):
    """Английский — язык по умолчанию: после проверки с находкой и с событием монитора ни в одной подписи, кнопке,
    списке, таблице, подсказке, подробностях и журнале нет русских букв. Исключения — название языка «Русский» в
    списке языков и подпись этого списка «Language / Язык» (её находят, не зная текущего языка)."""
    from avcore import i18n
    i18n.set_lang("en")
    w = gui.MainWindow(win.data)            # окно строится заново — уже на английском
    try:
        bad = tmp_path / "victim" / "invoice.exe"
        bad.parent.mkdir()
        bad.write_bytes(os.urandom(4096))
        w.db.add_hashes([(hashlib.sha256(bad.read_bytes()).digest(), "Test.Harmless", "test")])
        w.scan_page.paths.addItem(str(bad.parent))
        w.scan_page.start("scan")
        wait(w)
        w.findings_page.table.selectRow(0)
        w.findings_page.toggle_tech()                       # и технические сведения
        w.db.ev_add("file", 3, "Threat in a new file: x.exe", r"C:\x.exe", 0, '{"reasons": ["reason"]}', "новое")
        w.monitor_page.refresh(force=True)
        w.monitor_page.table.selectRow(0)
        w.overview.refresh()
        assert w.findings_page.table.item(0, 0).text() == "Critical"
        assert "Why this is suspicious" in w.findings_page.detail.toPlainText()
        assert "new" in w.monitor_page.detail.toPlainText()
        allowed = {"Русский", "Language / Язык:"}
        russian = [t for t in ui_texts(w) if t not in allowed and re.search("[А-Яа-яЁё]", t)]
        assert not russian, "\n".join(russian[:40])
    finally:
        w.close()
        i18n.set_lang("ru")


def test_language_switch(win, monkeypatch):
    """«Язык» в настройках: выбор сохраняется в settings.json, программа предлагает перезапуск; перезапуск — то же
    окно новым процессом (с монитором в трее — и монитор), этот процесс выходит."""
    restarted, started = [], []
    monkeypatch.setattr(win, "restart", lambda: restarted.append(True))
    combo = win.settings_page.language
    assert [combo.itemText(i) for i in range(combo.count())] == ["English", "Русский"]
    assert combo.currentText() == "English"                 # по умолчанию
    combo.setCurrentIndex(1)
    assert config.load_settings(win.data).language == "ru" and restarted and "перезапуска" in win.said[-1]
    monkeypatch.undo()
    monkeypatch.setattr(gui.subprocess, "Popen", lambda cmd: started.append(cmd))
    monkeypatch.setattr(gui, "QApplication", type("App", (), {"quit": staticmethod(lambda: started.append("quit"))}))
    win.host = True
    win.restart()
    assert started[-1] == "quit" and len(started) == 3
    assert "--tray" in started[0] and "--tray" not in started[1] and str(win.data) in started[1]


def test_elevate_uses_runas(monkeypatch, tmp_path):
    calls = []
    monkeypatch.setattr(ctypes.windll.shell32, "ShellExecuteW",
                        lambda hwnd, verb, exe, params, cwd, show: calls.append((verb, exe, params)) or 42)
    assert gui.elevate(tmp_path)
    verb, exe, params = calls[0]
    assert verb == "runas" and exe.lower().endswith(("pythonw.exe", "python.exe"))
    assert "gui.py" in params and f'--data-dir {tmp_path}' in params.replace('"', "")
    monkeypatch.setattr(ctypes.windll.shell32, "ShellExecuteW", lambda *a: 5)      # отказ в окне UAC
    assert not gui.elevate(tmp_path)
