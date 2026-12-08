"""Язык интерфейса: английский (по умолчанию) или русский — окно, консоль, отчёты, тексты находок и событий.

tr(ru, en) — текст на текущем языке; обе строки стоят рядом в коде (в том числе f-строки: tr(f"…{n}", f"…{n}")),
поэтому перевод не теряется и не расходится с оригиналом. Texts({ключ: (ru, en)}) — подписи по ключам (виды проверок,
уровни, состояния): значение выбирается при каждом обращении. tr() нельзя вызывать при импорте модуля (в константах
верхнего уровня): язык ставится после импорта, из настроек (set_lang в gui.main и cli.main) — для таких мест Texts или
функция. Полноту перевода проверяет tests/test_i18n.py: русская строка интерфейса без английской — ошибка теста.

Текст, сохранённый раньше (отчёты проверок, события монитора в базе), остаётся на языке, на котором он был создан.
"""
import os
from collections.abc import Iterator, Mapping

LANGS = {"en": "English", "ru": "Русский"}      # i18n: keep — название языка на нём самом
_lang = "en"


def set_lang(code: str) -> None:
    """Язык интерфейса: en | ru (неизвестный — английский)."""
    global _lang
    _lang = code if code in LANGS else "en"


def choose(setting: str) -> None:
    """Язык при запуске программы: AV_LANG из окружения (en | ru), иначе из настроек."""
    set_lang(os.environ.get("AV_LANG") or setting)


def lang() -> str:
    return _lang


def tr(ru: str, en: str) -> str:
    """Текст на текущем языке."""
    return ru if _lang == "ru" else en


class Texts(Mapping):
    """Подписи по ключам на текущем языке: Texts({"quick": ("Быстрая проверка", "Quick scan")})["quick"]. Ведёт себя
    как словарь (get, items, in, перебор ключей), значение — по языку в момент обращения."""

    def __init__(self, pairs: dict):
        self._pairs = dict(pairs)

    def __getitem__(self, key) -> str:
        return tr(*self._pairs[key])

    def __iter__(self) -> Iterator:
        return iter(self._pairs)

    def __len__(self) -> int:
        return len(self._pairs)

    def pairs(self) -> dict:
        """{ключ: (ru, en)} — для сравнения с текстом, сохранённым на любом из языков."""
        return dict(self._pairs)
