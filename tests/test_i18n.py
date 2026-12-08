"""Язык интерфейса (avcore.i18n): полнота перевода и переключение.

Полнота — по исходникам: каждая русская строка в коде окна, консоли и движка — либо русская половина tr(ru, en) или
пары («ru», «en») внутри Texts({...}), либо то, что пользователь не видит: описание функции (docstring), запись в
журнал (log.info(...) и т. п.), строка с пометкой «# i18n: keep» (данные: имена из Windows, сохранённые состояния,
шаблоны поиска). Английская половина — без русских букв. tr() не вызывается при импорте модуля: язык ставится позже.
"""
import ast
import re
from pathlib import Path

import pytest

from avcore import i18n

ROOT = Path(__file__).resolve().parent.parent
FILES = sorted([ROOT / "gui.py", ROOT / "design.py", ROOT / "cli.py", *(ROOT / "avcore").rglob("*.py")])
CYR = re.compile("[А-Яа-яЁё]")
LOG_METHODS = {"debug", "info", "warning", "error", "exception", "critical"}
LOGGERS = {"log", "logging", "logger"}


def _name(func: ast.expr) -> str:
    return func.id if isinstance(func, ast.Name) else func.attr if isinstance(func, ast.Attribute) else ""


def problems(path: Path) -> list[str]:
    """Строки интерфейса без перевода и неправильные вызовы tr() в файле → «файл:строка: текст»."""
    src = path.read_text(encoding="utf-8")
    lines = src.splitlines()
    tree = ast.parse(src)
    parent: dict[ast.AST, ast.AST] = {}
    for node in ast.walk(tree):
        for child in ast.iter_child_nodes(node):
            parent[child] = node
    docs = {id(n.body[0].value) for n in ast.walk(tree)
            if isinstance(n, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)) and n.body
            and isinstance(n.body[0], ast.Expr) and isinstance(n.body[0].value, ast.Constant)}
    rel = path.relative_to(ROOT).as_posix()

    def kept(node: ast.AST) -> bool:
        return any("# i18n: keep" in lines[i - 1] for i in range(node.lineno, (node.end_lineno or node.lineno) + 1))

    out = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and _name(node.func) == "tr":
            starred = any(isinstance(a, ast.Starred) for a in node.args)          # tr(*пара) внутри Texts
            if not starred and (len(node.args) != 2 or node.keywords):
                out.append(f"{rel}:{node.lineno}: tr() — ровно два аргумента: tr(ru, en)")
            up = parent.get(node)
            while up and not isinstance(up, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
                up = parent.get(up)
            if up is None:
                out.append(f"{rel}:{node.lineno}: tr() при импорте модуля — язык ещё не выбран (Texts или функция)")
        if not (isinstance(node, ast.Constant) and isinstance(node.value, str) and CYR.search(node.value)):
            continue
        if id(node) in docs or kept(node):
            continue
        ok, child, up = False, node, parent.get(node)
        while up is not None:
            if isinstance(up, ast.Call):
                name = _name(up.func)
                if name == "tr" and up.args:
                    if child is up.args[0]:
                        ok = True
                    elif len(up.args) > 1 and child is up.args[1]:
                        out.append(f"{rel}:{node.lineno}: русские буквы в английской половине tr(): {node.value!r}")
                        ok = True
                    break
                if name in LOG_METHODS and isinstance(up.func, ast.Attribute) and _name(up.func.value) in LOGGERS:
                    ok = True
                    break
            if isinstance(up, ast.Tuple) and len(up.elts) == 2:
                outer = parent.get(up)
                while outer is not None and not isinstance(outer, ast.Call):
                    outer = parent.get(outer)
                if outer is not None and _name(outer.func) == "Texts":
                    if child is up.elts[0]:
                        ok = True
                    else:
                        out.append(f"{rel}:{node.lineno}: русские буквы в английской половине пары Texts: "
                                   f"{node.value!r}")
                        ok = True
                    break
            child, up = up, parent.get(up)
        if not ok:
            out.append(f"{rel}:{node.lineno}: без перевода: {node.value[:70]!r}")
    return out


@pytest.mark.parametrize("path", FILES, ids=lambda p: p.relative_to(ROOT).as_posix())
def test_every_ui_string_translated(path):
    found = problems(path)
    assert not found, f"{len(found)} строк без перевода:\n" + "\n".join(found[:60])


def test_tr_and_texts_follow_language():
    names = i18n.Texts({"quick": ("Быстрая проверка", "Quick scan")})
    try:
        i18n.set_lang("en")
        assert i18n.tr("Карантин", "Quarantine") == "Quarantine" and names["quick"] == "Quick scan"
        i18n.set_lang("ru")
        assert i18n.tr("Карантин", "Quarantine") == "Карантин" and dict(names) == {"quick": "Быстрая проверка"}
        i18n.set_lang("xx")                       # неизвестный — английский
        assert i18n.lang() == "en"
    finally:
        i18n.set_lang("ru")
