"""Тесты этапа 1. Без сети и без прав администратора; EICAR только в памяти (Defender не мешает)."""
import hashlib
import os
import subprocess
from datetime import datetime

import pytest

from avcore import files, report, updater
from avcore.config import BUNDLED_RULES
from avcore.db import EICAR_MD5, EICAR_SHA256, Database
from avcore.models import Finding, ScanResult, Severity
from avcore.signatures import YaraEngine
from avcore.winapi import GENERIC_READ, INVALID_HANDLE_VALUE, OPEN_EXISTING, kernel32

EICAR = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$" + b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
MARKER = b"AVTEST-MARKER-" + b"7f3a9c"
MARKER_RULE = ('rule AVTEST_Marker { meta: score = 70 description = "test marker" '
               'strings: $m = "AVTEST-MARKER-7f3a9c" condition: $m }')


@pytest.fixture
def env(tmp_path):
    rules = tmp_path / "rules"
    rules.mkdir()
    (rules / "marker.yar").write_text(MARKER_RULE)
    db = Database(tmp_path / "av.db")
    engine = YaraEngine([BUNDLED_RULES, rules], tmp_path / "rules.compiled")
    target = tmp_path / "target"
    target.mkdir()
    yield db, engine, target
    db.close()


def run(db, engine, target, quick=False, use_cache=True):
    return files.scan([files.Target(str(target))], db=db, yara_engine=engine, profile="test",
                      quick_filter=quick, max_size=10 * 2**20, workers=4, use_cache=use_cache)


def test_finding_requires_reasons():
    with pytest.raises(ValueError):
        Finding("files", "t", "p", Severity.LOW, 50, [])


def test_eicar_hash_is_seeded(tmp_path):
    assert hashlib.sha256(EICAR).digest() == EICAR_SHA256
    assert hashlib.md5(EICAR).digest() == EICAR_MD5
    db = Database(tmp_path / "av.db")
    name, source = db.lookup_hash(EICAR_SHA256, b"\0" * 16)
    assert "EICAR" in name and source == "builtin"
    db.close()


def test_eicar_rule_matches_only_at_file_start(env):
    _, engine, _ = env
    assert [h["rule"] for h in engine.match(EICAR)] == ["EICAR_Test_File"]
    assert engine.match(b"x" + EICAR) == []


def test_add_hashes_fills_missing_name(tmp_path):
    db = Database(tmp_path / "av.db")
    h = b"\x01" * 32
    assert db.add_hashes([(h, "", "src")]) == 1
    assert db.add_hashes([(h, "Fam", "src")]) == 0
    assert db.lookup_hash(h, b"\0" * 16) == ("Fam", "src")
    db.close()


def test_hash_detection_cache_and_invalidation(env):
    db, engine, target = env
    sample = target / "sample.bin"
    sample.write_bytes(os.urandom(4096))
    db.add_hashes([(hashlib.sha256(sample.read_bytes()).digest(), "TestFamily", "unit-test")])

    r1 = run(db, engine, target)
    assert r1.stats["scanned"] == 1
    [f] = r1.findings
    assert f.severity == Severity.CRITICAL and "TestFamily" in f.title
    assert any("unit-test" in reason for reason in f.reasons)

    r2 = run(db, engine, target)
    assert r2.stats.get("cached") == 1 and "scanned" not in r2.stats
    assert len(r2.findings) == 1

    sample.write_bytes(os.urandom(4096))          # тот же размер, новое содержимое и mtime
    r3 = run(db, engine, target)
    assert r3.stats["scanned"] == 1 and r3.findings == []


def test_cached_file_is_not_opened_for_reading(env, monkeypatch):
    """Повторный скан берёт файл из кэша по дескриптору «только атрибуты»: открытие на чтение будит сканер другого
    антивируса (≈10 мс на файл у Defender) — из-за него кэш ускорял полный скан лишь на четверть."""
    db, engine, target = env
    (target / "doc.txt").write_bytes(b"hello " + MARKER)
    os.link(target / "doc.txt", target / "same.txt")                 # жёсткая ссылка — проверяется один раз
    r1 = run(db, engine, target)
    assert r1.stats["scanned"] == 1 and r1.stats["duplicate"] == 1 and len(r1.findings) == 1
    reads, real = [], files.open_shared
    monkeypatch.setattr(files, "open_shared", lambda path, flags=0, access=GENERIC_READ:
                        (access == GENERIC_READ and reads.append(path)) or real(path, flags, access))
    r2 = run(db, engine, target)
    assert reads == [] and r2.stats["cached"] == 1 and r2.stats["duplicate"] == 1
    assert [f.title for f in r2.findings] == ["YARA: AVTEST_Marker"]
    (target / "doc.txt").write_bytes(b"other " + MARKER)            # изменён — читается заново (оба имени ссылки)
    assert run(db, engine, target).stats["scanned"] == 1 and len(reads) == 2


def test_yara_marker_detection_explains_itself(env):
    db, engine, target = env
    (target / "doc.txt").write_bytes(b"hello " + MARKER)
    [f] = run(db, engine, target).findings
    assert f.title == "YARA: AVTEST_Marker"
    assert f.severity == Severity.MEDIUM and f.action == "review"
    assert any("AVTEST_Marker" in r and "$m@0x6" in r for r in f.reasons)


def test_generic_rules_are_weak_signs_and_corroboration_raises_level():
    """Общее правило — признак эвристики: одно (jsPDF и «HTML smuggling») не находка, с другими признаками — да."""
    from avcore.verdict import file_verdict
    generic = {"rule": "ELCEEF_HTML_Smuggling_A", "ns": "yf", "score": 75,
               "description": "Generic detection for HTML smuggling", "author": "", "strings": []}
    family = {"rule": "MAL_Emotet_Loader", "ns": "yf", "score": 75, "description": "Detects Emotet",
              "author": "", "strings": []}
    verdict = lambda hits: file_verdict(r"C:\p\x.js", b"\0" * 32, b"\0" * 16, None, {"yara": hits, "pe": None})
    assert verdict([generic]) is None
    strong = verdict([dict(generic, score=85)])
    assert strong.severity == Severity.LOW and strong.title == "Подозрительный файл (30 баллов)"
    assert verdict([generic, dict(generic, rule="SUSP_Other")]).severity == Severity.LOW
    assert verdict([family]).severity == Severity.MEDIUM
    both = verdict([generic, family])
    assert both.severity == Severity.HIGH and any("2 разных правил" in r for r in both.reasons)
    assert both.title == "YARA: MAL_Emotet_Loader"


def test_autogenerated_rules_weak_on_signed_files():
    """Автоматически созданное правило Malpedia на подписанной программе (деинсталлятор Hikvision) — не находка;
    на неподписанной — как правило конкретного семейства."""
    from avcore.verdict import file_verdict
    auto = {"rule": "MALPEDIA_Win_Deepdata_Auto", "ns": "yf", "score": 75,
            "description": "autogenerated rule brought to you by yara-signator", "author": "", "strings": []}
    trust = lambda status: {"status": status, "ms": False, "catalog": False, "signer": "Vendor", "root": "GlobalSign",
                            "code": 0, "root_sha1": "", "leaf_sha1": "", "leaf_sha256": ""}
    pe = lambda status: {"valid": True, "rules": [], "features": {}, "trust": trust(status)}
    verdict = lambda status: file_verdict(r"C:\Program Files\V\uninstall.exe", b"\0" * 32, b"\0" * 16, None,
                                          {"yara": [auto], "pe": pe(status)})
    assert verdict("valid") is None
    assert verdict("unsigned").severity == Severity.MEDIUM


def test_low_score_rules_are_weak_signs_dec8():
    """Быстрая проверка 8 декабря: «God Mode» Neo23x0 (оценка 60, «широкий спектр угроз») на DLL RustDesk и
    Check_Installed_Software RussianPanda (45: программа читает список установленных) на сервисе ASUS AURA и
    Advanced Uninstaller PRO — все подписаны. Оценка ниже 70 — сам автор считает совпадение лишь подозрительным:
    признак эвристики, а не «конкретное семейство»; правило семейства с оценкой 75 — по-прежнему находка."""
    from avcore.signatures import severity_for_hit
    from avcore.verdict import file_verdict
    hit = lambda rule, score, desc: {"rule": rule, "ns": "yara-forge-full", "score": score, "description": desc,
                                     "author": "", "strings": []}
    god = hit("GODMODERULES_IDDQD_God_Mode_Rule", 60, "Detects a wide array of cyber threats, from malware and "
              "ransomware to advanced persistent threats (APTs)")
    soft = hit("RUSSIANPANDA_Check_Installed_Software", 45, "No description has been set in the source file - RussianPanda")
    family = hit("MAL_Emotet_Loader", 75, "Detects Emotet")
    trust = {"status": "valid", "ms": False, "catalog": False, "signer": "ASUSTeK COMPUTER INC.", "root": "DigiCert",
             "code": 0, "root_sha1": "", "leaf_sha1": "", "leaf_sha256": ""}
    pe = {"valid": True, "rules": [], "features": {}, "trust": trust}
    verdict = lambda h: file_verdict(r"C:\Program Files (x86)\LightingService\LightingService.exe", b"\0" * 32,
                                     b"\0" * 16, None, {"yara": [h], "pe": pe})
    assert verdict(god) is None and verdict(soft) is None
    assert severity_for_hit(god) == severity_for_hit(soft) == Severity.LOW
    assert verdict(family).severity == Severity.MEDIUM and severity_for_hit(family) == Severity.MEDIUM


def test_false_alarms_of_full_scan_dec7(monkeypatch, tmp_path):
    """Полная проверка 7 декабря: 48 находок, ни одной угрозы. Правило класса hunting (кэш WhatsApp, PDF) — признак, а не
    находка; правило семейства в документации (.md о расследовании LockBit) и в файле правил YARA — Windows их не
    запускает; на коде Microsoft (xpdAgent.exe Outlook) — только в журнал; API внедрения и hollowing у неподписанной DLL в
    папке, которую меняют только администраторы (msys-2.0.dll Git), снижаются, как у подписанных."""
    from avcore import verdict as V
    hit = lambda rule, desc, score=75: {"rule": rule, "ns": "yf", "score": score, "description": desc, "author": "",
                                        "strings": []}
    hunting = hit("SIGNATURE_BASE_Brooxml_Hunting", "Detects Microsoft OOXML files with prepended data", 70)
    lockbit = hit("SIGNATURE_BASE_MAL_RANSOM_Lockbit_Apr23_1", "Detects indicators found in LockBit ransomware")
    z = (b"\0" * 32, b"\0" * 16, None)
    yara = lambda path, *hits: V.file_verdict(path, *z, {"yara": list(hits), "pe": None})
    assert yara(r"C:\u\Service Worker\CacheStorage\0b3c_0", hunting) is None
    assert yara(r"C:\u\skills\SKILL.md", lockbit) is None
    assert yara(r"C:\u\rules\yara-forge-core.yar", lockbit, hunting) is None
    assert yara(r"C:\u\run.ps1", lockbit).severity == Severity.MEDIUM          # сценарий запускается — находка
    assert yara(r"C:\u\SKILL.md:x", lockbit).severity == Severity.MEDIUM       # в потоке ADS бывает что угодно

    ms = {"status": "valid", "ms": True, "catalog": False, "signer": "Microsoft Corporation",
          "root": "Microsoft Root Certificate Authority 2010", "code": 0, "leaf_sha1": "", "leaf_sha256": "",
          "root_sha1": ""}
    pe = lambda trust, rules=(): {"valid": True, "rules": [list(r) for r in rules], "features": {}, "trust": trust}
    out = V.file_verdict(r"C:\Program Files\WindowsApps\Outlook\xpdAgent.exe", *z,
                         {"yara": [hit("RUSSIANPANDA_Purecrypter", "Detects PureCrypter")], "pe": pe(ms)})
    assert out.severity == Severity.LOW and out.action == "review"

    unsigned = dict(ms, status="unsigned", ms=False, signer="", root="")
    caps = [(30, "набор API для внедрения кода"), (30, "набор API для подмены образа процесса"),
            (15, "секция «.autoloa» исполняемая и записываемая")]
    dll = r"C:\Program Files\Git\usr\bin\msys-2.0.dll"
    monkeypatch.setattr(V, "_admins_only", lambda p: True)
    assert V.file_verdict(dll, *z, {"yara": [], "pe": pe(unsigned, caps)}) is None
    assert V.file_verdict(dll, *z, {"yara": [lockbit], "pe": pe(unsigned, caps)}).severity == Severity.MEDIUM  # как без них
    monkeypatch.setattr(V, "_admins_only", lambda p: not p.endswith("Git"))   # папку программы может менять кто угодно
    assert V.file_verdict(dll, *z, {"yara": [], "pe": pe(unsigned, caps)}).severity == Severity.HIGH
    monkeypatch.undo()
    assert V.protected_location(r"C:\Windows\System32\kernel32.dll")
    (tmp_path / "x.dll").write_bytes(b"MZ")
    assert not V.protected_location(str(tmp_path / "x.dll"))


def test_allowlist_suppresses_finding_until_file_changes(env):
    db, engine, target = env
    p = target / "doc.txt"
    p.write_bytes(b"hello " + MARKER)
    db.allow_add(files.hash_file(str(p))[0], "ложное срабатывание")
    r = run(db, engine, target)
    assert r.findings == [] and r.stats["allowed"] == 1
    p.write_bytes(b"changed " + MARKER)
    assert len(run(db, engine, target).findings) == 1


def test_broken_rule_file_does_not_break_others(tmp_path):
    rules = tmp_path / "rules"
    rules.mkdir()
    (rules / "marker.yar").write_text(MARKER_RULE)
    (rules / "broken.yar").write_text("rule { nope")
    for _ in range(2):                             # второй раз — из скомпилированного кэша
        engine = YaraEngine([rules], tmp_path / "rules.compiled")
        assert [ns for ns, _ in engine.broken] == ["broken"]
        assert [h["rule"] for h in engine.match(MARKER)] == ["AVTEST_Marker"]


def test_quick_filter_checks_extension_and_mz_header(env):
    db, engine, target = env
    (target / "plain.txt").write_bytes(b"just text " + MARKER)
    (target / "fake.txt").write_bytes(b"MZ" + MARKER)       # исполняемый под чужим расширением
    (target / "script.ps1").write_bytes(b"Write-Host 1")
    r = run(db, engine, target, quick=True)
    assert r.stats["filtered"] == 1 and r.stats["scanned"] == 2
    assert [os.path.basename(f.path) for f in r.findings] == ["fake.txt"]


def test_locked_file_is_reported_not_crashed(env):
    db, engine, target = env
    p = target / "locked.bin"
    p.write_bytes(b"data")
    # чтение+запись без общего доступа (блокировку только на чтение обходит SeBackupPrivilege у администратора)
    handle = kernel32.CreateFileW(str(p), GENERIC_READ | 0x40000000, 0, None, OPEN_EXISTING, 0, None)
    assert handle != INVALID_HANDLE_VALUE
    try:
        r = run(db, engine, target)
    finally:
        kernel32.CloseHandle(handle)
    reasons = [s.reason for s in r.skipped if s.path.endswith("locked.bin")]
    assert len(reasons) == 1 and reasons[0].startswith(files.skip_reason(OSError(None, "", None, 32)))


def test_walk_depth_and_junction_loop(tmp_path):
    (tmp_path / "sub" / "deep").mkdir(parents=True)
    for rel in ("f0", "sub/f1", "sub/deep/f2"):
        (tmp_path / rel).write_bytes(b"x")
    subprocess.run(["cmd", "/c", "mklink", "/J", str(tmp_path / "sub" / "loop"), str(tmp_path)],
                   check=True, capture_output=True)
    names = lambda depth: sorted(os.path.basename(p) for p, st in files.walk([files.Target(str(tmp_path), depth)]) if st)
    assert names(1) == ["f0", "f1"]
    assert names(None) == ["f0", "f1", "f2"]       # по junction не пошли — петли нет


def test_parse_mb_csv_uses_header_and_validates_hex():
    sha, md5, sha1 = "a" * 64, "b" * 32, "c" * 40
    text = (
        "################\n# MalwareBazaar full data dump (CSV)\n#\n"
        '# "first_seen_utc","sha256_hash","md5_hash","sha1_hash","reporter","file_name",'
        '"file_type_guess","mime_type","signature"\n'
        f'"2026-12-01 10:00:00", "{sha}", "{md5}", "{sha1}", "r", "a.exe", "exe", "application/x-dosexec", "AgentTesla"\n'
        f'"2026-12-01 10:00:01", "broken", "{md5}", "", "r", "b.exe", "exe", "x", "n/a"\n'
    )
    assert list(updater.parse_mb_csv(text.splitlines(True))) == [
        (bytes.fromhex(sha), bytes.fromhex(md5), "AgentTesla"),
        (None, bytes.fromhex(md5), ""),
    ]
    reordered = f'# "signature","md5_hash","sha256_hash"\n"Emotet", "{md5}", "{sha}"\n'
    assert list(updater.parse_mb_csv(reordered.splitlines(True))) == [
        (bytes.fromhex(sha), bytes.fromhex(md5), "Emotet")]


def test_html_report_escapes_untrusted_names():
    evil = "C:\\x\\<script>alert(1)</script>.exe"
    r = ScanResult(profile="test", started=datetime.now(), finished=datetime.now(),
                   findings=[Finding("files", "YARA: <b>x</b>", evil, Severity.HIGH, 90, ["<img src=x>"])])
    html = report.render_html(r)
    assert "&lt;script&gt;" in html and "<script>alert" not in html and "<img src=x>" not in html
    assert "default-src 'none'" in html and "<script" not in html          # CSP: ни скриптов, ни загрузок


def test_weak_findings_hidden_unless_asked():
    """Уровни «Низкий» и «Инфо» — не тревога: в результате только угрозы от «Среднего», если не включено show_weak."""
    from avcore import config, jobs

    def result():
        mk = lambda sev: Finding("files", f"f{int(sev)}", rf"C:\x{int(sev)}.exe", sev, 50, ["причина"])
        return ScanResult("quick", datetime.now(), findings=[mk(Severity.INFO), mk(Severity.LOW), mk(Severity.MEDIUM),
                                                            mk(Severity.CRITICAL)],
                          inventory={"autoruns": [{"verdict": "Низкий"}, {"verdict": "Средний"}, {"verdict": ""}]})
    r = jobs.hide_weak(result(), config.Settings())
    assert [f.severity for f in r.findings] == [Severity.MEDIUM, Severity.CRITICAL]
    assert r.stats == {"findings": 2, "weak_hidden": 2}
    assert [i["verdict"] for i in r.inventory["autoruns"]] == ["", "Средний", ""]
    assert len(jobs.hide_weak(result(), config.Settings(show_weak=True)).findings) == 4
    # счётчик во время проверки — тоже без слабых признаков, иначе обещает находки, которых в итоге не будет
    from collections import Counter
    live = Counter(files=10, findings=5, weak=3)
    assert jobs.shown_progress(live, config.Settings()) == Counter(files=10, findings=2)
    assert jobs.shown_progress(live, config.Settings(show_weak=True))["findings"] == 5
    r = result()
    r.stats = {"findings": 4, "weak": 2}
    assert "weak" not in jobs.hide_weak(r, config.Settings(show_weak=True)).stats


def test_monitor_hides_weak_alerts(tmp_path):
    from avcore import config, realtime
    seen = []
    m = realtime.Monitor.__new__(realtime.Monitor)
    m.settings, m.db, m.on_alert = config.Settings(), Database(tmp_path / "av.db"), seen.append
    try:
        assert not m._emit(realtime.Alert("autorun", Severity.INFO, "новая запись автозапуска"))
        assert not m._emit(realtime.Alert("file", Severity.LOW, "слабый признак"))
        assert m._emit(realtime.Alert("file", Severity.MEDIUM, "угроза"))
        assert m._emit(realtime.Alert("status", Severity.INFO, "Монитор запущен"))
        assert [a.title for a in seen] == ["угроза", "Монитор запущен"]
        m.settings.show_weak = True
        assert m._emit(realtime.Alert("file", Severity.LOW, "слабый признак"))
    finally:
        m.db.close()
