# Этап 17: обновление программы из окна — план реализации

> Для исполнителя: задачи по порядку, TDD (тест → падает → код → проходит → коммит). Шаги — чекбоксы.

**Цель:** программа сама проверяет, скачивает (только изменённые файлы), проверяет подписи и ставит новую версию
рядом со старой, переключается и откатывается при сбое — без установщика.

**Архитектура:** `versions.py` — файловая система A/B (junction `app` → `versions\<v>`); `updclient.py` — сеть и TUF
(метаданные, манифест выпуска, файлы по SHA-256); `progupdate.py` — порядок обновления, состояние, задача SYSTEM;
`packaging/release.py` — репозиторий выпусков (ключи, подписи, публикация) и онлайн-подпись в GitHub Actions.

**Технологии:** Python 3.12, tuf 7.0.1 (ngclient + api.metadata), securesystemslib 1.6 (CryptoSigner), cryptography,
pywin32 (планировщик), PySide6.

**Спецификация:** `docs/superpowers/specs/2026-12-08-program-update-design.md`

## Общие ограничения

- Ничего не удалять у пользователя без его действия: обновление трогает только папку программы и `<данные>\updates`.
- Только HTTPS в настоящих зеркалах (`update_mirrors.json`); тесты передают http://127.0.0.1 в обход списка.
- `abusech.key` никогда не попадает в выпуск и публичный репозиторий; копируется из текущей версии.
- Ключи подписи — только `%USERPROFILE%\AntivirusKeys` (PEM, зашифрован паролем); онлайн-ключ — только секрет GitHub.
- Ошибки обновления для пользователя — `avcore.updater.UpdateError` с понятным текстом по-русски.
- Окончания строк файлов сохраняются (CRLF: gui.py, cli.py?, db.py, realtime.py, files.py; LF: новые файлы).
- Один коммит на задачу, в конце `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.
- Тесты: `PYTHONIOENCODING=utf-8 %USERPROFILE%\.venvs\antivirus\Scripts\python.exe -m pytest -q -p no:cacheprovider`.

---

### Задача 1: `avcore/versions.py` — версии рядом (A/B)

**Файлы:** создать `avcore/versions.py`, `tests/test_stage17.py`.

**Интерфейс (его используют задачи 3, 5):**
- `KEEP_FILES = ("abusech.key",)`
- `parse(v: str) -> tuple[int, int, int, int]` — `ValueError` на неверной строке; `"0.2" == "0.2.0"`.
- `safe_rel(rel: str) -> PurePosixPath` — `ValueError` для абсолютных, `..`, `\`, `:`, пустых частей, имён устройств,
  точки/пробела в конце, `KEEP_FILES`.
- `sha256_file(path) -> str`; `file_hashes(folder) -> {rel_posix: {"sha256", "size"}}` (без `KEEP_FILES`).
- `current(root) -> Path | None` — настоящая папка, на которую указывает junction `root\app`.
- `link(root, vdir)` — `app.new` → vdir, `app` → `app.old`, `app.new` → `app`, удалить `app.old`; `app` —
  обычная папка → `OSError`. `repair(root)` — после сбоя между переименованиями вернуть `app`.
- `stage(root, version, files, have: {sha: Path}, downloads: Path, keep_from: Path | None) -> Path` — сборка в
  `versions\.staging-<v>`, сверка каждого файла, `KEEP_FILES` из `keep_from`, переименование в `versions\<v>`;
  несовпадение → `ValueError`, итоговой папки нет.
- `cleanup(root, keep: set[str])` — удалить остальные `versions\*` (кроме текущей).
- `selftest(vdir, data) -> tuple[bool, str]` — `vdir\avscan.exe --data-dir <data> selftest`, 120 с.

**Тесты:** переключение и `repair`; отказ на обычной папке `app`; `safe_rel` (список плохих и хороших путей);
`stage` — копия из текущей по SHA, из загрузки, подменённая загрузка → `ValueError` и нет `versions\<v>`;
`cleanup` не трогает текущую.

### Задача 2: репозиторий выпусков (`packaging/release.py`, часть Repo) и клиент (`avcore/updclient.py`)

**Файлы:** создать `packaging/release.py` (класс `Repo`, `sign_online`), `avcore/updclient.py`; тесты в
`tests/test_stage17.py` (release.py грузится через `importlib.util.spec_from_file_location`: имя `packaging`
занято пакетом PyPI).

**Интерфейс:**
- `release.Repo(path)`; `Repo.create(path, root_signer, targets_signer, online_public_key) -> Repo` — `1.root.json`
  (consistent_snapshot, root 3 года), `1.targets.json` (1 год).
- `Repo.add_release(version, files, source, signer, channel="stable", notes="", min_version=None)` — blobs в
  `targets/blobs/<sha>`, цели `releases/<v>.json`, `channels/<канал>.json` (на диске `<sha256>.<имя>`), новая версия
  `targets.json`.
- `release.sign_online(path, signer, *, days=14, force=False) -> bool` — snapshot/timestamp, если targets новее или
  до истечения меньше 7 дней.
- `updclient.ROOT_FILE`, `MIRRORS_FILE` (в `avcore/`), `mirrors() -> list[str]` (только https), `configured()`.
- `updclient.Release(version, notes, date, min_version, files, mirror)`.
- `updclient.check(metadata_dir, channel="stable", mirror_list=None) -> Release` — зеркала по порядку, любая ошибка →
  следующее, все → `UpdateError`. Манифест проверяется: версия = указателю, `safe_rel`, sha256 64 hex, размер int,
  нет дублей без учёта регистра, есть avscan.exe и avgui.exe.
- `updclient.download_blobs(mirror, need: {sha: size}, dest)` — `.part`, лимит размера, SHA-256; готовые и сверенные
  не качаются.

**Тесты (локальный HTTP-сервер):** выпуск находится; beta берёт большую; подменённый манифест на сервере; просроченная
метка времени; чужой root; путь `../x` в манифесте; подменённый blob → `UpdateError`, файла нет; повторная загрузка
не качает уже скачанное.

### Задача 3: `avcore/progupdate.py` — порядок обновления

**Интерфейс:**
- `TASK_NAME = "Antivirus Update"`; `load_state(data)`, `save_state(data, st)` (`<данные>\updates\state.json`).
- `request(data, action)` / `take_request(data)` — файл `updates\request` ("check" | "install").
- `set_busy(data, on)` — файл `updates\busy` с PID (окно во время проверки файлов); `busy(data) -> bool`.
- `pop_notice(data) -> str | None` — сообщение для трея (и удалить его).
- `install_root() -> Path | None` — зарегистрированная папка с `versions\` и junction `app`.
- `class Monitor(data)`: `running()`, `stop(folders)`, `start() -> bool`, `healthy(since, timeout=60) -> bool`.
- `run(data, settings, action="auto", root=None) -> dict` — порядок из спецификации, п. 2–10; ошибки → `st["error"]`.
- `install_task(exe, data)`, `remove_task() -> bool`, `run_task()`, `task_exists() -> bool`.

**Тесты:** установка 1.0.0 → 1.1.0 (качаются только изменённые файлы, `abusech.key` скопирован, хранятся текущая и
предыдущая), затем 1.2.0 (1.0.0 удалена); «Спрашивать» — только «доступна» и уведомление; «Вручную» — сети нет;
версия ниже текущей; самопроверка не прошла — без переключения, версия «плохая», авто её пропускает; монитор не
отметился — откат; `min_version`; занятость (busy) откладывает авто; два запуска одновременно → «уже идёт».

### Задача 4: консоль и настройки

**Файлы:** `cli.py` (`selftest`, `update-program [--action check|install|auto]` с перезапуском из настоящей папки),
`avcore/config.py` (`update_mode="ask"`, `update_channel="stable"`).
**Тесты:** `cli.main(["--data-dir", d, "selftest"]) == 0`; настройки по умолчанию и сохранение.

### Задача 5: установка по схеме A/B

**Файлы:** `avcore/install.py`: `versions\<__version__>` + `app`; переход с плоской папки; ярлык, запись
«Приложения», задачи — на `app\`; `is_installed` принимает вложенные папки; `_ours` узнаёт новую схему;
`set_display_version(root, v)`; задача обновлений при установке, удаление обеих задач; `rmdir` junction до rmtree.
**Тесты:** `install(...)` без прав нельзя — тест функций схемы через `_layout(source, target)` во временной папке
(плоская → A/B, повторная установка той же версии, сохранение предыдущей). Настоящая установка — тест этапа 14
(администратор, «разрешаю»).

### Задача 6: окно

**Файлы:** `gui.py`: карточка «Обновления программы» в «Настройках» (версия, итог проверки, режим, канал,
«Проверить обновления», «Установить X» с предупреждением, список изменений); карточка «Доступна версия X» на главной;
трей — `pop_notice` в `tick`; `set_busy` вокруг `run_task`.
**Тесты (offscreen):** карточка показывает версию и режим; при `available` в state.json — карточка на главной;
кнопка «Установить» без задачи — подсказка.

### Задача 7: публикация

**Файлы:** `packaging/release.py` (команды `init`, `publish`, `refresh`, `prune`, `online`), `packaging/release.ps1`,
шаблон `.github/workflows/sign.yml` (строка в release.py), `pyproject.toml` (`tuf==7.0.1`), `packaging/antivirus.spec`
(DATAS: `update_root.json`, `update_mirrors.json`, если есть), README.
**Тесты:** `Repo.prune` оставляет N выпусков и нужные blobs; ключи: создать → зашифрованный PEM → загрузить с паролем
→ подпись проверяется; неверный пароль → понятная ошибка.

### Задача 8: проверка целиком

Полный набор тестов, сборка (`build.ps1`), проверка, что в сборке есть tuf и `selftest` проходит из `dist`;
обновить память проекта.
