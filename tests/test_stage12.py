"""Тесты этапа 12 (GUI). Окно строится без экрана (QT_QPA_PLATFORM=offscreen), диалоги подменены: confirm
отвечает «да» и записывает вопрос, inform записывает сообщение. Без сети и без прав администратора."""
import ctypes
import hashlib
import json
import os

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
    assert "Найдено угроз: 1" in win.overview.headline.text() and win.nav.item(2).data(gui.design.BADGE) == 1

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
    fp.table.clearSelection()
    fp.table.selectRow(2)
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
