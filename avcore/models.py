"""Общие структуры данных: находка, пропущенный объект, результат сканирования."""
from dataclasses import asdict, dataclass, field
from datetime import datetime
from enum import IntEnum

from .i18n import Texts, tr


class Severity(IntEnum):
    INFO = 0
    LOW = 1        # подозрительно, низкая уверенность
    MEDIUM = 2     # подозрительно, высокая уверенность
    HIGH = 3       # вероятно вредоносно
    CRITICAL = 4   # известное ВПО (точное совпадение хеша)


SEVERITY_NAME = Texts({
    Severity.INFO: ("Инфо", "Info"),
    Severity.LOW: ("Низкий", "Low"),
    Severity.MEDIUM: ("Средний", "Medium"),
    Severity.HIGH: ("Высокий", "High"),
    Severity.CRITICAL: ("Критично", "Critical"),
})


@dataclass
class Finding:
    module: str
    title: str
    path: str
    severity: Severity
    confidence: int          # 0..100
    reasons: list[str]       # почему это подозрительно — обязательно
    evidence: dict = field(default_factory=dict)
    action: str = "review"   # review | quarantine | none

    def __post_init__(self):
        if not self.reasons:
            raise ValueError(tr(f"Находка без объяснения недопустима: {self.title}",
                                f"A finding must explain why: {self.title}"))
        if not 0 <= self.confidence <= 100:
            raise ValueError(tr(f"confidence вне 0..100: {self.confidence}",
                                f"confidence outside 0..100: {self.confidence}"))


@dataclass
class Skipped:
    """То, что проверить не удалось. Всегда попадает в отчёт — слепые зоны должны быть видны."""
    path: str
    reason: str


@dataclass
class ScanResult:
    profile: str
    started: datetime
    finished: datetime | None = None
    findings: list[Finding] = field(default_factory=list)
    skipped: list[Skipped] = field(default_factory=list)
    stats: dict = field(default_factory=dict)
    info: dict = field(default_factory=dict)   # версии баз и т.п.
    inventory: dict = field(default_factory=dict)   # перечни объектов без находок, например {"autoruns": [...]}
    interrupted: bool = False

    def to_dict(self) -> dict:
        d = asdict(self)
        d["started"] = self.started.isoformat(timespec="seconds")
        d["finished"] = self.finished.isoformat(timespec="seconds") if self.finished else None
        for f in d["findings"]:
            f["severity"] = Severity(f["severity"]).name
        return d
