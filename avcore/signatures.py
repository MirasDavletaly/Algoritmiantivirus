"""Сигнатурный анализ: YARA-правила и вердикт по совпадениям хеша/YARA."""
import hashlib
import logging
import os
import re
from pathlib import Path

import yara

from .models import Finding, Severity

log = logging.getLogger(__name__)

DEFAULT_SCORE = 70          # если в правиле нет meta score
YARA_TIMEOUT = 60           # секунд на файл
MAX_STRINGS_SHOWN = 5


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
                with open(compiled_path, "rb") as f:
                    rules = yara.load(file=f)
                self.broken = [(ns, err) for ns, _, err in (line.partition("\t") for line in ver_lines[1:])]
                return rules
            except yara.Error as e:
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
                            "anomaly", "heuristic", "heur", "indicator", "indicators"})
GENERIC_WORDS = re.compile(r"\b(generic|suspicious|heuristic|hack ?tool)\b", re.I)


def is_generic(hit: dict) -> bool:
    return bool(GENERIC_TOKENS & set(re.split(r"[_\W]+", hit["rule"].lower()))
                or GENERIC_WORDS.search(hit["description"]))


def severity_for_hit(hit: dict) -> Severity:
    """У ~90% правил YARA Forge оценка по умолчанию 75, поэтому решает и тип правила, а не только score."""
    if is_generic(hit):
        return Severity.MEDIUM if hit["score"] >= 80 else Severity.LOW
    return Severity.HIGH if hit["score"] >= 80 else Severity.MEDIUM


def file_finding(path: str, sha256: bytes, md5: bytes,
                 hash_hit: tuple[str, str] | None, hits: list[dict]) -> Finding | None:
    """Одна находка на файл: объединяет совпадение хеша и все YARA-правила."""
    if not hash_hit and not hits:
        return None
    reasons: list[str] = []
    severity, confidence = Severity.INFO, 0

    if hash_hit:
        name, source = hash_hit
        reasons.append(f"SHA-256/MD5 файла совпадает с известным образцом из базы «{source}»"
                       + (f": {name}" if name else ""))
        severity, confidence = Severity.CRITICAL, 99

    for h in sorted(hits, key=lambda h: (severity_for_hit(h), h["score"]), reverse=True):
        generic = is_generic(h)
        line = (f"Сработало YARA-правило {h['ns']}:{h['rule']} (оценка {h['score']}/100, "
                f"{'общее эвристическое — возможны ложные срабатывания' if generic else 'конкретное семейство/инструмент'})")
        if h["description"]:
            line += f" — {h['description']}"
        if h["strings"]:
            line += f"; совпадения: {', '.join(h['strings'])}"
        reasons.append(line)
        severity = max(severity, severity_for_hit(h))
        confidence = max(confidence, min(60 if generic else 95, h["score"]))

    if not hash_hit and len({h["rule"] for h in hits}) >= 2 and severity < Severity.HIGH:
        severity = Severity(severity + 1)
        reasons.append(f"Независимо сработали {len({h['rule'] for h in hits})} разных правил — уровень повышен")

    if hash_hit:
        title = f"Известное ВПО: {hash_hit[0] or 'образец из ' + hash_hit[1]}"
    else:
        top = max(hits, key=lambda h: h["score"])
        title = f"YARA: {top['rule']}"
    return Finding(
        module="files",
        title=title,
        path=path,
        severity=severity,
        confidence=confidence,
        reasons=reasons,
        evidence={"sha256": sha256.hex(), "md5": md5.hex(),
                  "yara": [f"{h['ns']}:{h['rule']}" for h in hits]},
        action="quarantine" if severity >= Severity.HIGH else "review",
    )
