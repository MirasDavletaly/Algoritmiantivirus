"""Итоговый вердикт по файлу: хеш + YARA + подпись + эвристика → одна находка с объяснением всех причин.

Правила безопасности (из спецификации):
- код Microsoft (действительная подпись, корень Microsoft, подписант Microsoft) никогда не предлагается
  к карантину и не оценивается эвристикой — иначе можно сломать Windows;
- у действительно подписанных сторонних файлов баллы признаков снижаются (подпись — сильный довод «за»),
  но совпадения хеша/YARA и блок-лист сертификатов работают в полную силу (бывает ВПО с украденными сертификатами).
"""
from . import pe_heuristics as peh
from .models import Finding, Severity
from .signatures import is_generic, severity_for_hit
from .winapi import split_stream

HEURISTIC_MIN = 30          # меньше — не находка
SIGNED_FACTOR = 0.3         # множитель баллов признаков для файлов с действительной сторонней подписью
BLOCKED_CERT_POINTS = 60


def heuristic_severity(score: int) -> Severity | None:
    if score >= 80:
        return Severity.HIGH
    if score >= 60:
        return Severity.MEDIUM
    if score >= HEURISTIC_MIN:
        return Severity.LOW
    return None


def file_verdict(path: str, sha256: bytes, md5: bytes, hash_hit: tuple[str, str] | None,
                 analysis: dict, cert_hit: str | None = None, extra=(), forced=(),
                 driver_hit: dict | None = None) -> Finding | None:
    """analysis = {"yara": [...], "pe": {"valid", "rules", "features", "trust"} | None}.

    extra  — признаки контекста, относящиеся к файлу (например, «неподписанный файл в автозапуске»):
             как и признаки содержимого, снижаются подписью и не учитываются для кода Microsoft;
    forced — признаки настройки, которая запускает файл (Debugger у sethc.exe, -EncodedCommand): учитываются
             всегда — подписанный Microsoft powershell.exe безопасен, а команда, которую ему дали, может быть нет.
    driver_hit — совпадение со списком LOLDrivers (Database.lookup_driver): вредоносный драйвер — как известное
             ВПО; уязвимый — признак, который учитывается всегда (уязвимые драйверы подписаны, в том числе WHQL).
    """
    hits = analysis.get("yara") or []
    pe = analysis.get("pe")
    trust = pe.get("trust") if pe else None
    signed_ok = bool(trust and trust["status"] == "valid")
    ms = bool(signed_ok and trust.get("ms"))
    reasons: list[str] = []
    severity, confidence = Severity.INFO, 0
    evidence: dict = {"sha256": sha256.hex(), "md5": md5.hex()}
    _, stream = split_stream(path)

    # 1. Совпадение с базой известного ВПО
    if hash_hit:
        name, source = hash_hit
        line = f"SHA-256/MD5 файла совпадает с известным образцом из базы «{source}»" + (f": {name}" if name else "")
        if ms:
            reasons.append(line + ". Но файл подписан Microsoft — вероятно, это легитимный компонент, "
                                  "который используют в атаке (подмена DLL, LOLBin)")
            severity, confidence = Severity.LOW, 40
        else:
            reasons.append(line)
            severity, confidence = Severity.CRITICAL, 99

    # 1б. Список LOLDrivers
    driver_points, bad_driver = [], driver_hit and driver_hit["category"] == "malicious"
    if driver_hit:
        name = driver_hit["name"] or "без имени"
        how = "хеш кода Authentihash — он одинаков и у переподписанной копии" if driver_hit["auth"] else "хеш файла"
        note = "" if driver_hit["verified"] else " (запись пока не подтверждена мейнтейнерами LOLDrivers)"
        ref = f"https://www.loldrivers.io/drivers/{driver_hit['ref']}/"
        if bad_driver:
            line = f"Совпал {how} с вредоносным драйвером из списка LOLDrivers: {name}{note} — {ref}"
            if ms:
                reasons.append(line + ". Но файл подписан Microsoft — проверьте вручную")
                severity, confidence = max(severity, Severity.LOW), max(confidence, 40)
            else:
                reasons.append(line)
                severity, confidence = Severity.CRITICAL, 99
        else:
            driver_points.append((40 if driver_hit["verified"] else 30,
                                  f"известный уязвимый драйвер {name} из списка LOLDrivers (совпал {how}){note}. "
                                  "Сам по себе он не вредоносный — такие ставят утилиты для железа, разгона, "
                                  "мониторинга и античиты, — но злоумышленник с правами администратора загружает его, "
                                  f"чтобы через уязвимость попасть в ядро и отключить защиту (атака BYOVD) — {ref}"))

    # 2. YARA (общие правила на коде Microsoft не учитываем — там они почти всегда ложные)
    shown = [h for h in hits if not (ms and is_generic(h))]
    for h in sorted(shown, key=lambda h: (severity_for_hit(h), h["score"]), reverse=True):
        generic = is_generic(h)
        line = (f"Сработало YARA-правило {h['ns']}:{h['rule']} (оценка {h['score']}/100, "
                f"{'общее эвристическое — возможны ложные срабатывания' if generic else 'конкретное семейство/инструмент'})")
        if h["description"]:
            line += f" — {h['description']}"
        if h["strings"]:
            line += f"; совпадения: {', '.join(h['strings'])}"
        reasons.append(line)
        sev = severity_for_hit(h)
        severity = max(severity, min(sev, Severity.MEDIUM) if ms else sev)
        confidence = max(confidence, min(60 if generic else 95, h["score"]))
    rules = {h["rule"] for h in shown}
    if not hash_hit and len(rules) >= 2 and severity < (Severity.MEDIUM if ms else Severity.HIGH):
        severity = Severity(severity + 1)
        reasons.append(f"Независимо сработали {len(rules)} разных правил — уровень повышен")
    if shown:
        evidence["yara"] = [f"{h['ns']}:{h['rule']}" for h in shown]

    # 3. Эвристика: содержимое PE + имя/расположение + подпись (+ контекст и настройка запуска)
    points = []
    if not ms:
        is_pe = pe is not None
        # У потока ADS имя/расположение файла-носителя ничего не говорят («notes.txt:x» — не «.txt с кодом»)
        where = peh.stream_rules(stream, is_pe) if stream else peh.path_rules(path, is_pe)
        signs = [tuple(r) for r in (pe["rules"] if pe else [])] + where + list(extra)
        if signed_ok:
            signs = [(max(1, round(p * SIGNED_FACTOR)), r) for p, r in signs]
        points = signs + (peh.trust_rules(trust) if trust else [])
        if cert_hit:
            points.append((BLOCKED_CERT_POINTS, f"сертификат подписи в блок-листе abuse.ch (им подписывали ВПО): {cert_hit}"))
    points += list(forced) + driver_points
    score = sum(p for p, _ in points)
    hsev = heuristic_severity(score)
    if hsev is not None:
        severity = max(severity, hsev)
        confidence = max(confidence, min(90, score))
        note = " — баллы признаков файла снижены, т.к. подпись действительна" if signed_ok and not ms else ""
        reasons.append(f"Эвристика: {score} баллов (порог {HEURISTIC_MIN}){note}")
        reasons += [f"+{p}: {r}" for p, r in sorted(points, key=lambda x: -x[0])]
        evidence["score"] = score

    if not reasons:
        return None
    if trust:
        reasons.append(peh.trust_text(trust))
        evidence["signer"] = trust.get("signer", "")
    if len(shown) < len(hits):
        reasons.append(f"Не учтено общих YARA-правил: {len(hits) - len(shown)} (файл подписан Microsoft)")

    if hash_hit:
        title = (f"Известное ВПО: {hash_hit[0] or 'образец из ' + hash_hit[1]}" if not ms
                 else "Совпадение с базой ВПО (файл подписан Microsoft)")
    elif driver_hit:
        title = f"{'Вредоносный' if bad_driver else 'Уязвимый'} драйвер (LOLDrivers): {driver_hit['name'] or 'без имени'}"
    elif shown:
        title = f"YARA: {max(shown, key=lambda h: (severity_for_hit(h), h['score']))['rule']}"
    else:
        title = f"{'Подозрительный поток ADS' if stream else 'Подозрительный файл'} ({score} баллов)"
    return Finding(module="files", title=title, path=path, severity=severity, confidence=confidence,
                   reasons=reasons, evidence=evidence,
                   action="quarantine" if severity >= Severity.HIGH and not ms else "review")
