"""Общее для всех тестов."""
import pytest

from avcore import config


@pytest.fixture(autouse=True)
def no_real_abusech_key(tmp_path, monkeypatch):
    """Настоящий ключ abuse.ch разработчика (AntivirusBuild\\abusech.key, ABUSECH_AUTH_KEY) тестам не виден: иначе они
    ходили бы в abuse.ch с его ключом и суточным лимитом, а подставные загрузки получали бы запросы, которых не ждут."""
    monkeypatch.setattr(config, "builtin_key_file", lambda: tmp_path / "no-abusech.key")
    monkeypatch.delenv("ABUSECH_AUTH_KEY", raising=False)
