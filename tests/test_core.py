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


def test_yara_marker_detection_explains_itself(env):
    db, engine, target = env
    (target / "doc.txt").write_bytes(b"hello " + MARKER)
    [f] = run(db, engine, target).findings
    assert f.title == "YARA: AVTEST_Marker"
    assert f.severity == Severity.MEDIUM and f.action == "review"
    assert any("AVTEST_Marker" in r and "$m@0x6" in r for r in f.reasons)


def test_generic_rules_are_low_and_corroboration_raises_level():
    from avcore.verdict import file_verdict
    generic = {"rule": "ELCEEF_HTML_Smuggling_A", "ns": "yf", "score": 75,
               "description": "Generic detection for HTML smuggling", "author": "", "strings": []}
    family = {"rule": "MAL_Emotet_Loader", "ns": "yf", "score": 75, "description": "Detects Emotet",
              "author": "", "strings": []}
    verdict = lambda hits: file_verdict(r"C:\p\x.js", b"\0" * 32, b"\0" * 16, None, {"yara": hits, "pe": None})
    f = verdict([generic])
    assert f.severity == Severity.LOW and f.confidence == 60 and f.action == "review"
    assert verdict([family]).severity == Severity.MEDIUM
    both = verdict([generic, family])
    assert both.severity == Severity.HIGH and any("2 разных правил" in r for r in both.reasons)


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
