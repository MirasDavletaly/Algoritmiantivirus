"""Тесты этапа 2: подписи (на реальных файлах Windows), PE-эвристика, вердикт, блок-лист сертификатов."""
import msvcrt
import os
import shutil
import sys
from pathlib import Path

import pytest

from avcore import files, pe_heuristics as peh, updater
from avcore.config import BUNDLED_RULES
from avcore.db import Database
from avcore.models import Severity
from avcore.signatures import YaraEngine
from avcore.trust import verify
from avcore.verdict import file_verdict
from avcore.winapi import open_shared

SYS32 = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32"
CATALOG_SIGNED = SYS32 / "notepad.exe"          # в Windows 10/11 подписан каталогом
EMBEDDED_MS = SYS32 / "MpSigStub.exe"           # встроенная подпись Microsoft
UNSIGNED = Path(sys.executable).parent / "pytest.exe"   # лаунчер pip — без подписи


def trust_of(path) -> dict:
    with open_shared(str(path)) as f:
        return verify(str(path), msvcrt.get_osfhandle(f.fileno()))


def tampered_copy(src: Path, dst: Path) -> Path:
    data = bytearray(src.read_bytes())
    data[0x400] ^= 0xFF                         # байт в теле первой секции
    dst.write_bytes(data)
    return dst


def test_catalog_signature_is_microsoft():
    t = trust_of(CATALOG_SIGNED)
    assert t["status"] == "valid" and t["catalog"] and t["ms"]


@pytest.mark.skipif(not EMBEDDED_MS.exists(), reason="нет MpSigStub.exe")
def test_embedded_signature_and_tampering(tmp_path):
    t = trust_of(EMBEDDED_MS)
    assert t["status"] == "valid" and not t["catalog"] and t["ms"]
    bad = trust_of(tampered_copy(EMBEDDED_MS, tmp_path / "mod.exe"))
    assert bad["status"] == "bad_digest" and not bad["ms"] and bad["signer"] == "Microsoft Corporation"


def test_catalog_file_tampered_becomes_unsigned(tmp_path):
    assert trust_of(tampered_copy(CATALOG_SIGNED, tmp_path / "np.exe"))["status"] == "unsigned"


def test_unsigned_launcher():
    assert trust_of(UNSIGNED)["status"] == "unsigned"


def test_pe_analyze_real_file():
    with open_shared(str(CATALOG_SIGNED)) as f:
        data = f.read()
    r = peh.analyze(data, len(data))
    assert r["valid"] and r["features"]["imports"] and r["features"]["x64"]


def test_analyze_never_raises_on_garbage():
    r = peh.analyze(b"MZ" + b"\0" * 10, 12)
    assert r["valid"] is False and r["rules"][0][0] == 10


def features(**over):
    f = {"sections": [{"name": ".text", "entropy": 6.1, "exec": True, "write": False, "va": 0x1000, "vsize": 0x5000, "raw": 0x5000}],
         "ep": 0x1100, "ep_section": 0, "imports": ["createfilew", "readfile"], "dll": False, "driver": False,
         "dotnet": False, "x64": True, "overlay_size": 0, "overlay_entropy": 0.0}
    f.update(over)
    return f


def test_content_rules_clean_and_suspicious():
    assert peh.content_rules(features()) == []
    inj = peh.content_rules(features(imports=["virtualallocex", "writeprocessmemory", "createremotethread"]))
    assert [p for p, _ in inj] == [30] and "внедрения" in inj[0][1]
    packed = peh.content_rules(features(
        sections=[{"name": "UPX0", "entropy": 0.0, "exec": True, "write": True, "va": 0x1000, "vsize": 0x9000, "raw": 0},
                  {"name": "UPX1", "entropy": 7.9, "exec": True, "write": True, "va": 0xA000, "vsize": 0x3000, "raw": 0x3000}],
        ep=0xA100, ep_section=1, imports=["loadlibrarya", "getprocaddress", "virtualprotect"]))
    assert sum(p for p, _ in packed) == 10 + 15 + 15 + 10 + 10   # упаковщик, энтропия, W+X, EP в последней, стаб-импорты
    assert any(p == 25 for p, _ in peh.content_rules(features(ep=0x90000, ep_section=None)))


def test_path_rules():
    win = r"C:\Windows"
    temp = r"C:\Users\u\AppData\Local\Temp"
    assert peh.path_rules(r"C:\Program Files\App\app.exe", True, win) == []
    assert peh.path_rules(win + r"\System32\svchost.exe", True, win) == []
    assert any(p == 40 for p, _ in peh.path_rules("C:\\x\\photo\u202egpj.exe", True, win))
    assert any(p == 30 for p, _ in peh.path_rules(r"C:\x\invoice.pdf.exe", True, win))
    assert any(p == 30 for p, _ in peh.path_rules(r"C:\x\invoice.docx.js", False, win))
    assert peh.path_rules(r"C:\x\node_modules\core-js\modules\es.iterator.zip.js", False, win) == []
    assert any("расширением .jpg" in r for _, r in peh.path_rules(r"C:\x\cat.jpg", True, win))
    masq = peh.path_rules(temp + r"\svchost.exe", True, win)
    assert sorted(p for p, _ in masq) == [10, 40]
    assert any("одной буквой" in r for _, r in peh.path_rules(r"C:\x\svch0st.exe", True, win))
    assert peh.path_rules(r"C:\x\cat.jpg", False, win) == []          # обычная картинка


MS = {"status": "valid", "ms": True, "catalog": True, "signer": "Microsoft Windows", "root": "Microsoft Root Certificate Authority 2010",
      "code": 0, "leaf_sha1": "", "leaf_sha256": "", "root_sha1": ""}
THIRD = dict(MS, ms=False, catalog=False, signer="Vendor LLC", root="DigiCert")
UNSIGNED_T = dict(MS, status="unsigned", ms=False, catalog=False, signer="", root="")
INJECT = [[30, "набор API для внедрения кода"]]
GENERIC_HIT = {"rule": "SUSP_Something", "ns": "yf", "score": 75, "description": "", "author": "", "strings": []}
TEMP_EXE = r"C:\Users\u\AppData\Local\Temp\tool.exe"


def pe(trust, rules=()):
    return {"valid": True, "rules": [list(r) for r in rules], "features": {}, "trust": trust}


def test_verdict_never_flags_microsoft_heuristically():
    v = file_verdict(r"C:\x\svchost.exe", b"\0" * 32, b"\0" * 16, None, {"yara": [GENERIC_HIT], "pe": pe(MS, INJECT)})
    assert v is None
    hit = file_verdict(TEMP_EXE, b"\0" * 32, b"\0" * 16, ("Fam", "MalwareBazaar"), {"yara": [], "pe": pe(MS)})
    assert hit.severity == Severity.LOW and hit.action == "review" and "Microsoft" in hit.reasons[0]


def test_verdict_unsigned_vs_signed():
    v = file_verdict(TEMP_EXE, b"\0" * 32, b"\0" * 16, None, {"yara": [], "pe": pe(UNSIGNED_T, INJECT)})
    assert v.severity == Severity.LOW and v.evidence["score"] == 30 + 10 + 5
    assert any(r.startswith("+30:") for r in v.reasons) and v.reasons[-1].startswith("Цифровой подписи нет")
    assert file_verdict(TEMP_EXE, b"\0" * 32, b"\0" * 16, None, {"yara": [], "pe": pe(THIRD, INJECT)}) is None
    blocked = file_verdict(TEMP_EXE, b"\0" * 32, b"\0" * 16, None, {"yara": [], "pe": pe(THIRD, INJECT)}, "Evil Ltd — malware")
    assert blocked.severity == Severity.MEDIUM and any("блок-листе" in r for r in blocked.reasons)
    bad = file_verdict(r"C:\Program Files\a.exe", b"\0" * 32, b"\0" * 16, None,
                       {"yara": [], "pe": pe(dict(THIRD, status="bad_digest"))})
    assert bad.severity == Severity.LOW and any("изменён после подписания" in r for r in bad.reasons)


def test_scan_end_to_end_signature_and_heuristics(tmp_path):
    db = Database(tmp_path / "av.db")
    engine = YaraEngine([BUNDLED_RULES], tmp_path / "rules.compiled")
    target = tmp_path / "target"
    target.mkdir()
    shutil.copy(UNSIGNED, target / "photo.jpg")          # исполняемый под видом картинки
    shutil.copy(UNSIGNED, target / "svchost.exe")        # системное имя не на своём месте
    shutil.copy(CATALOG_SIGNED, target / "notepad.exe")  # код Microsoft вне System32 — не ложное срабатывание
    r = files.scan([files.Target(str(target))], db=db, yara_engine=engine, profile="test",
                   quick_filter=False, max_size=50 * 2**20, workers=2)
    by_name = {os.path.basename(f.path): f for f in r.findings}
    assert set(by_name) == {"photo.jpg", "svchost.exe"}
    assert any("расширением .jpg" in x for x in by_name["photo.jpg"].reasons)
    assert any("имя системного процесса" in x for x in by_name["svchost.exe"].reasons)
    r2 = files.scan([files.Target(str(target))], db=db, yara_engine=engine, profile="test",
                    quick_filter=False, max_size=50 * 2**20, workers=2)
    assert r2.stats["cached"] == 3 and len(r2.findings) == 2    # из кэша — тот же вердикт
    db.close()


def test_parse_cscb_and_lookup(tmp_path):
    t1, t2 = "ab" * 20, "cd" * 32
    text = ("# abuse.ch CSCB\n"
            '# "first_seen_utc","serial_number","thumbprint","thumbprint_algorithm","subject_cn","issuer_cn","cscb_reason"\n'
            f'"2026-01-01", "01", "{t1}", "SHA1", "Evil Ltd", "CA", "Used to sign AgentTesla"\n'
            f'"2026-01-02", "02", "{t2}", "SHA256", "Bad LLC", "CA", ""\n'
            '"2026-01-03", "03", "not-hex", "SHA1", "X", "CA", "r"\n')
    rows = list(updater.parse_cscb(text.splitlines(True)))
    assert rows == [(bytes.fromhex(t1), "Evil Ltd", "Used to sign AgentTesla"),
                    (bytes.fromhex(t2), "Bad LLC", "в блок-листе abuse.ch")]
    db = Database(tmp_path / "av.db")
    db.replace_certs(rows)
    assert db.lookup_cert("", t1) == "Evil Ltd — Used to sign AgentTesla"
    assert db.lookup_cert("00" * 20) is None
    db.close()


def test_download_limits_and_https_only(tmp_path, monkeypatch):
    """Перенаправление с https на http — отказ (данные подменили бы в пути), без адреса в тексте (в нём ключ);
    ответ больше предела — отказ без остатка на диске; CSV в архиве больше предела — не читается (zip-бомба)."""
    import io
    import urllib.request
    import zipfile
    h = updater._HttpsOnly()
    req = urllib.request.Request("https://example.org/v2/files/exports/SECRETKEY/full.csv.zip")
    with pytest.raises(updater.UpdateError, match="только https") as e:
        h.redirect_request(req, None, 302, "Found", {}, "http://mirror.example/SECRETKEY")
    assert "SECRETKEY" not in str(e.value)
    assert h.redirect_request(req, None, 302, "Found", {}, "https://mirror.example/x").full_url == "https://mirror.example/x"

    class Resp(io.BytesIO):
        def __enter__(self):
            return self
    monkeypatch.setattr(updater, "MAX_DOWNLOAD", 3 << 20)
    monkeypatch.setattr(updater.opener(), "open", lambda req, timeout: Resp(b"x" * (4 << 20)))
    with pytest.raises(updater.UpdateError, match="больше 3 МБ"):
        updater.download("https://example.org/big", tmp_path / "big.bin", "Тест")
    assert list(tmp_path.iterdir()) == []
    with zipfile.ZipFile(tmp_path / "bomb.zip", "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("full.csv", b"0" * (2 << 20))
    monkeypatch.setattr(updater, "MAX_STREAMED", 1 << 20)
    with pytest.raises(updater.UpdateError, match="не читается"):
        list(updater._lines(tmp_path / "bomb.zip"))
