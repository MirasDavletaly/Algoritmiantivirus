"""Сигнатурный анализ: YARA-правила и их классификация (вердикт по файлу — в verdict.py)."""
import hashlib
import io
import logging
import msvcrt
import os
import re
from pathlib import Path

import yara

from .models import Severity
from .winapi import FILE_SHARE_READ, GENERIC_READ, is_admin, only_admins_write, open_handle

log = logging.getLogger(__name__)

DEFAULT_SCORE = 70          # если в правиле нет meta score
YARA_TIMEOUT = 60           # секунд на файл
MAX_STRINGS_SHOWN = 5


def _read_compiled(path: Path) -> bytes | None:
    """Содержимое скомпилированных правил или None, если загружать их нельзя. yara.load разбирает двоичный формат без
    проверок (документация YARA: не загружать чужие скомпилированные правила), поэтому процесс администратора берёт
    только файл, который могли записать лишь администраторы. Проверка и чтение — через один дескриптор, открытый без
    общего доступа на запись. Процессу без прав подмена ничего не даёт — ему проверка не нужна."""
    if not is_admin():
        return path.read_bytes()
    h = open_handle(str(path), GENERIC_READ, share=FILE_SHARE_READ)
    with open(msvcrt.open_osfhandle(h, os.O_RDONLY | os.O_BINARY), "rb") as f:
        return f.read() if only_admins_write(h) else None


class YaraEngine:
    """Компилирует все *.yar/*.yara из заданных папок. Битые файлы исключаются, остальные работают.

    Исходники читаются самим Python и передаются строкой: libyara открывает пути через ANSI-API
    и ломается на кириллице/длинных путях.
    """

    def __init__(self, rule_dirs: list[Path], compiled_path: Path):
        sources: dict[str, str] = {}
        for d in rule_dirs:
            if not d.is_dir():
                continue
            for p in sorted(d.iterdir()):
                if p.suffix.lower() not in (".yar", ".yara") or not p.is_file():
                    continue
                ns = p.stem
                while ns in sources:            # одинаковые имена файлов в разных папках
                    ns += "_"
                sources[ns] = p.read_text(encoding="utf-8", errors="replace")

        digest = hashlib.sha256(yara.__version__.encode())
        for ns in sorted(sources):
            digest.update(ns.encode() + b"\0" + sources[ns].encode() + b"\0")
        self.version = digest.hexdigest()[:16]
        self.files = sorted(sources)
        self.broken: list[tuple[str, str]] = []
        self.rules: yara.Rules | None = None
        if sources:
            self.rules = self._load_or_compile(sources, compiled_path)

    def _load_or_compile(self, sources: dict[str, str], compiled_path: Path) -> yara.Rules | None:
        ver_path = compiled_path.with_name(compiled_path.name + ".ver")
        ver_lines = ver_path.read_text(encoding="utf-8").splitlines() if ver_path.exists() else []
        if compiled_path.exists() and ver_lines and ver_lines[0] == self.version:
            try:
                data = _read_compiled(compiled_path)
                if data is not None:
                    rules = yara.load(file=io.BytesIO(data))
                    self.broken = [(ns, err) for ns, _, err in (line.partition("\t") for line in ver_lines[1:])]
                    return rules
                log.warning("%s могли записать не только администраторы — не загружается, перекомпилирую", compiled_path)
            except (yara.Error, OSError) as e:
                log.warning("Скомпилированные правила повреждены, перекомпилирую: %s", e)

        rules = self._compile(sources)
        if rules is not None:
            tmp = compiled_path.with_name(compiled_path.name + ".tmp")
            with open(tmp, "wb") as f:
                rules.save(file=f)
            os.replace(tmp, compiled_path)
            ver_path.write_text("\n".join([self.version] + [f"{ns}\t{' '.join(err.split())}" for ns, err in self.broken]),
                                encoding="utf-8")
        return rules

    def _compile(self, sources: dict[str, str]) -> yara.Rules | None:
        try:
            return yara.compile(sources=sources, includes=False)
        except yara.Error:
            pass
        good = {}
        for ns, src in sources.items():
            try:
                yara.compile(sources={ns: src}, includes=False)
                good[ns] = src
            except yara.Error as e:
                self.broken.append((ns, str(e)))
                log.warning("Файл правил %s пропущен: %s", ns, e)
        return yara.compile(sources=good, includes=False) if good else None

    def match(self, data) -> list[dict]:
        """data — bytes или mmap. Возвращает сериализуемые описания совпадений (их же кладём в кэш)."""
        if self.rules is None:
            return []
        return [_hit(m) for m in self.rules.match(data=data, timeout=YARA_TIMEOUT)]


def _hit(m: yara.Match) -> dict:
    try:
        score = int(m.meta.get("score", DEFAULT_SCORE))
    except (TypeError, ValueError):
        score = DEFAULT_SCORE
    strings = []
    for s in m.strings:
        for inst in s.instances[:1]:
            strings.append(f"{s.identifier}@0x{inst.offset:x}")
        if len(strings) >= MAX_STRINGS_SHOWN:
            break
    return {
        "rule": m.rule,
        "ns": m.namespace,
        "score": max(0, min(100, score)),
        "description": str(m.meta.get("description", "")),
        "author": str(m.meta.get("author", "")),
        "strings": strings,
    }


# Общие/эвристические правила (а не конкретное семейство ВПО) дают больше ложных срабатываний.
# ponytail: классификация по токенам имени/описания; точнее — вести свой список правил, когда накопится статистика
GENERIC_TOKENS = frozenset({"susp", "suspicious", "generic", "gen", "hktl", "hacktool", "pua",
                            "anomaly", "heuristic", "heur", "indicator", "indicators",
                            "hunting"})    # для ручного поиска угроз: Brooxml_Hunting — любой Office-файл в кэше браузера
GENERIC_WORDS = re.compile(r"\b(generic|suspicious|heuristic|hack ?tool)\b", re.I)
# Оценка ниже — сам автор правила считает совпадение лишь подозрительным (соглашение THOR/LOKI: 40–60 — для ручного
# поиска, 75+ — ВПО; правилам без оценки YARA Forge ставит 75). «God Mode» (60) и Check_Installed_Software (45) из
# полного набора совпадали с подписанными RustDesk, сервисом ASUS AURA и Advanced Uninstaller PRO
WEAK_SCORE = 70


def is_generic(hit: dict) -> bool:
    return bool(hit["score"] < WEAK_SCORE or GENERIC_TOKENS & set(re.split(r"[_\W]+", hit["rule"].lower()))
                or GENERIC_WORDS.search(hit["description"]))


def is_autogenerated(hit: dict) -> bool:
    """Правило создано автоматически по последовательностям кода (Malpedia, yara-signator): совпадает и с общим
    кодом компиляторов и библиотек — на подписанных программах это почти всегда ложное срабатывание."""
    return bool(re.search(r"autogenerated|yara-signator", hit["description"], re.I))


def severity_for_hit(hit: dict) -> Severity:
    """У ~90% правил YARA Forge оценка по умолчанию 75, поэтому решает и тип правила, а не только score."""
    if is_generic(hit):
        return Severity.MEDIUM if hit["score"] >= 80 else Severity.LOW
    return Severity.HIGH if hit["score"] >= 80 else Severity.MEDIUM
