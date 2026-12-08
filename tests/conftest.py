"""Общее для всех тестов."""
import os

import pytest

from avcore import config


@pytest.fixture(autouse=True)
def no_real_abusech_key(tmp_path, monkeypatch):
    """Настоящий ключ abuse.ch разработчика (AntivirusBuild\\abusech.key, ABUSECH_AUTH_KEY) тестам не виден: иначе они
    ходили бы в abuse.ch с его ключом и суточным лимитом, а подставные загрузки получали бы запросы, которых не ждут."""
    monkeypatch.setattr(config, "builtin_key_file", lambda: tmp_path / "no-abusech.key")
    monkeypatch.delenv("ABUSECH_AUTH_KEY", raising=False)


@pytest.fixture(autouse=True)
def russian_ui(monkeypatch):
    """Тесты сверяют тексты по-русски (обе половины tr() стоят рядом в коде); английский — в своих тестах. Перед каждым
    тестом заново: тест, который включил английский и упал, не переключит остальные. AV_LANG — для консоли и окна,
    которые при запуске берут язык из настроек (там по умолчанию английский)."""
    from avcore import i18n
    monkeypatch.setenv("AV_LANG", "ru")
    i18n.set_lang("ru")


@pytest.fixture(autouse=True)
def no_real_user_folders(tmp_path_factory, monkeypatch):
    """Приманки — только во временных папках тестов. Настоящие «Документы», Рабочий стол и другие папки пользователя
    тесты не трогают: там приманки работающего монитора, и их удаление он считает атакой шифровальщика (так и было —
    тест настроек выключал приманки, окно убирало настоящие, монитор показывал тревогу). Путь вне временной папки —
    ошибка теста, а не тихое удаление."""
    from avcore import realtime
    base = os.path.normcase(os.path.abspath(str(tmp_path_factory.getbasetemp()))) + os.sep
    for name in ("plant_decoys", "remove_decoys"):
        def guarded(roots, _real=getattr(realtime, name), _name=name):
            outside = [r for r in roots if not os.path.normcase(os.path.abspath(r)).startswith(base)]
            assert not outside, f"тест тронул бы настоящие папки пользователя: realtime.{_name}({outside})"
            return _real(roots)
        monkeypatch.setattr(realtime, name, guarded)


@pytest.fixture(autouse=True)
def no_real_shortcuts(tmp_path, monkeypatch):
    """Ярлыки программы в «Пуске» и на рабочем столе — во временной папке теста: установка и удаление в тестах (от
    администратора) иначе создали бы или стёрли настоящие ярлыки установленного антивируса."""
    from avcore import install
    monkeypatch.setattr(install, "shortcut_path", lambda: tmp_path / "start" / f"{install.app_name()}.lnk")
    monkeypatch.setattr(install, "desktop_path", lambda: tmp_path / "desktop" / f"{install.app_name()}.lnk")


@pytest.fixture(autouse=True)
def no_real_update_channel(tmp_path, monkeypatch):
    """Канал обновлений сборки разработчика (avcore/update_root.json и update_mirrors.json после release.ps1 init)
    тестам не виден: иначе обновление баз в тестах пошло бы в настоящий канал вместо подставных источников."""
    from avcore import updclient
    monkeypatch.setattr(updclient, "ROOT_FILE", tmp_path / "no-update_root.json")
    monkeypatch.setattr(updclient, "MIRRORS_FILE", tmp_path / "no-update_mirrors.json")
