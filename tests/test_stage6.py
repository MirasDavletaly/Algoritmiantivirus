"""Тесты этапа 6: драйверы ядра.

Ничего не загружается в ядро и ничего не скачивается: «уязвимые» и «вредоносные» драйверы — это записи
синтетического списка LOLDrivers с хешами безвредных файлов (копия null.sys из Windows, копия лаунчера pytest.exe).
Проверка живой системы только читает список модулей ядра, файлы драйверов и реестр.
"""
import hashlib
import json
import os
import shutil
import sys
from pathlib import Path

import pefile
import pytest

import cli
from avcore import cmdline, drivers as D, files, memory, report, trust, updater
from avcore.config import BUNDLED_RULES
from avcore.db import Database
from avcore.models import Severity
from avcore.signatures import YaraEngine
from avcore.verdict import file_verdict
from test_stage4 import MS_TRUST, FakeRegistry

SYS32 = cmdline.SYSTEM32
NULL_SYS = os.path.join(SYS32, "drivers", "null.sys")
BEEP_SYS = os.path.join(SYS32, "drivers", "beep.sys")
UNSIGNED = Path(sys.executable).parent / "pytest.exe"     # безвредный неподписанный PE (лаунчер pip)
WHQL = {**MS_TRUST, "ms": False, "catalog": False, "signer": "Microsoft Windows Hardware Compatibility Publisher"}
PE = {"valid": True, "rules": [], "features": {}}


def entry(cat, *, sha256="", md5="", auth="", verified="TRUE", tag="x.sys", id_="id-1"):
    return {"Id": id_, "Category": cat, "Tags": [tag], "Verified": verified,
            "KnownVulnerableSamples": [{"SHA256": sha256, "MD5": md5, "Authentihash": {"SHA256": auth},
                                        "ResearchEvidence": {"Filename": ""}}]}


def h(n: int, length: int = 64) -> str:
    return f"{n:0{length}x}"


def ref_authentihash(path: str) -> bytes:
    """Authentihash по описанию формата PE: всё, кроме CheckSum, записи таблицы сертификатов и самой таблицы;
    длина дополняется нулями до кратной 8 (таблица сертификатов выравнивается на 8 — так считает и Windows)."""
    data = open(path, "rb").read()
    pe = pefile.PE(data=data, fast_load=True)
    cs = pe.OPTIONAL_HEADER.get_field_absolute_offset("CheckSum")
    sec = pe.OPTIONAL_HEADER.DATA_DIRECTORY[4]          # IMAGE_DIRECTORY_ENTRY_SECURITY: VirtualAddress — смещение в файле
    dd = sec.get_file_offset()
    end = sec.VirtualAddress or len(data)
    tail = data[sec.VirtualAddress + sec.Size:] if sec.VirtualAddress else b""
    pad = b"\0" * (-(len(data) - sec.Size) % 8)
    return hashlib.sha256(data[:cs] + data[cs + 4:dd] + data[dd + 8:end] + tail + pad).digest()


@pytest.fixture
def db(tmp_path):
    d = Database(tmp_path / "av.db")
    yield d
    d.close()


def test_parse_and_lookup(db):
    entries = [
        entry("vulnerable driver", sha256=h(1), md5=h(2, 32), auth=h(3), tag="vuln.sys", id_="v1"),
        entry("malicious", sha256=h(1), md5=h(4, 32), tag="evil.sys", id_="m1"),   # тот же SHA-256 — побеждает malicious
        entry("vulnerable driver", sha256=h(5), verified="FALSE", id_="v2"),
        entry("vulnerable driver", sha256="не-hex", md5=h(6, 31)),                 # мусор пропускается
        "строка вместо записи", {"Category": "malicious", "KnownVulnerableSamples": [None]},
    ]
    rows = updater.parse_loldrivers(entries)
    assert rows[0][2] == "malicious"                       # вредоносные — первыми
    assert db.replace_drivers(rows) == 5                   # h1, h4, h2, h3, h5
    hit = db.lookup_driver(bytes.fromhex(h(1)), b"")
    assert hit == {"name": "evil.sys", "category": "malicious", "ref": "m1", "verified": True, "auth": False}
    hit = db.lookup_driver(bytes.fromhex(h(9)), bytes.fromhex(h(9, 32)), bytes.fromhex(h(3)))
    assert hit["category"] == "vulnerable" and hit["auth"] and hit["name"] == "vuln.sys"
    assert db.lookup_driver(bytes.fromhex(h(5)), b"")["verified"] is False
    assert db.lookup_driver(bytes.fromhex(h(7)), b"") is None and db.lookup_driver(b"", b"") is None
    assert db.replace_drivers(rows[:1]) == 1               # обновление заменяет список целиком


def test_update_loldrivers_offline(db, tmp_path, monkeypatch):
    def fake_download(url, dest, label):
        assert url == updater.LOLDRIVERS
        dest.write_text(json.dumps([entry("malicious", sha256=h(1))]), encoding="utf-8")
        return dest
    monkeypatch.setattr(updater, "download", fake_download)
    assert updater.update_loldrivers(db, tmp_path) == 1 and db.get_meta("loldrivers_at")

    monkeypatch.setattr(updater, "download", lambda url, dest, label: dest.write_text("{}") and dest)
    with pytest.raises(updater.UpdateError):
        updater.update_loldrivers(db, tmp_path)
    assert db.driver_count() == 1                          # сломанный ответ не стирает рабочий список


def test_file_verdict_driver_hit():
    pe = {**PE, "trust": WHQL}
    bad = {"name": "evil.sys", "category": "malicious", "ref": "m1", "verified": True, "auth": True}
    f = file_verdict("C:\\x\\evil.sys", b"\1" * 32, b"\2" * 16, None, {"yara": [], "pe": pe}, driver_hit=bad)
    assert f.severity == Severity.CRITICAL and f.action == "quarantine"
    assert f.title == "Вредоносный драйвер (LOLDrivers): evil.sys"
    assert any("Authentihash" in r and "loldrivers.io/drivers/m1/" in r for r in f.reasons)

    vuln = {**bad, "category": "vulnerable", "name": "vuln.sys"}
    f = file_verdict("C:\\x\\vuln.sys", b"\1" * 32, b"\2" * 16, None, {"yara": [], "pe": pe}, driver_hit=vuln)
    assert f.severity == Severity.LOW and f.action == "review" and f.title.startswith("Уязвимый драйвер")
    assert any(r.startswith("+40: известный уязвимый драйвер vuln.sys") for r in f.reasons)   # подпись не снижает
    ms = file_verdict("C:\\x\\vuln.sys", b"\1" * 32, b"\2" * 16, None, {"yara": [], "pe": {**PE, "trust": MS_TRUST}},
                      driver_hit=vuln)
    assert ms is not None and ms.action == "review"        # уязвимый драйвер с подписью Microsoft — тоже находка
    f = file_verdict("C:\\x\\vuln.sys", b"\1" * 32, b"\2" * 16, None, {"yara": [], "pe": pe},
                     driver_hit={**vuln, "verified": False})
    assert any(r.startswith("+30:") and "не подтверждена" in r for r in f.reasons)


@pytest.mark.parametrize("path", [NULL_SYS, os.path.join(SYS32, "ntoskrnl.exe"), str(UNSIGNED)])
def test_authentihash_matches_reference(path):
    assert trust.authentihash(path) == ref_authentihash(path)


def test_kernel_info():
    mods = D.kernel_modules()
    assert len(mods) > 50 and os.path.basename(mods[0]).lower() == "ntoskrnl.exe"
    assert sum(os.path.isfile(D.win32_path(m)) for m in mods) > len(mods) * 0.9
    assert D.win32_path(r"\SystemRoot\system32\drivers\a.sys").lower() == \
        os.path.join(cmdline.WINDIR, r"system32\drivers\a.sys").lower()
    assert D.win32_path(r"\??\C:\Tools\b.sys") == r"C:\Tools\b.sys"
    assert D.win32_path(r"\Windows\x.sys").lower() == os.path.join(cmdline.WINDIR, "x.sys").lower()
    dev, drive = next((d, l) for d, l in memory._devices() if l.lower() == SYS32[:3].lower())
    assert D.win32_path(dev + r"Tools\c.sys").lower() == (drive + r"Tools\c.sys").lower()
    opts = D.code_integrity()
    assert isinstance(opts, int) and opts & D.CI_ENABLED


def test_dump_original(tmp_path):
    orig = tmp_path / "stor.sys"
    orig.write_bytes(b"MZ")
    assert D.dump_original(r"C:\Windows\System32\drivers\dump_stor.sys", [str(orig)]) == str(orig)
    assert D.dump_original(r"C:\x\hiber_stor.sys", [str(orig)]) == str(orig)
    assert D.dump_original(r"C:\x\stor.sys", [str(orig)]) == ""
    assert D.dump_original(r"C:\x\dump_nothing_here.sys", []) == ""


def test_driver_services():
    svc = D.SERVICES
    reg = FakeRegistry({
        rf"{svc}\Kern": {"Type": 1, "Start": 0, "ImagePath": r"\SystemRoot\System32\drivers\kern.sys"},
        rf"{svc}\NoPath": {"Type": 2, "Start": 3},                                  # путь по умолчанию
        rf"{svc}\Tool": {"Type": 1, "Start": 3, "ImagePath": r"\??\C:\Tools\tool.sys"},
        rf"{svc}\Win32": {"Type": 0x10, "Start": 2, "ImagePath": r"C:\x\svc.exe"},  # обычная служба — не драйвер
    })
    out = D.driver_services(reg)
    k = os.path.normcase(os.path.join(cmdline.WINDIR, r"System32\drivers\kern.sys"))
    assert out[k][:2] == ("Kern", 0)
    assert out[os.path.normcase(os.path.join(cmdline.WINDIR, r"System32\drivers\NoPath.sys"))][0] == "NoPath"
    assert out[os.path.normcase(r"C:\Tools\tool.sys")] == ("Tool", 3, r"C:\Tools\tool.sys")
    assert not any(v[0] == "Win32" for v in out.values())


def test_ci_findings():
    assert D.ci_findings(D.CI_ENABLED | D.CI_HVCI, None) == []
    assert D.ci_findings(D.CI_ENABLED, 1) == [] and D.ci_findings(None, None) == []
    f, = D.ci_findings(D.CI_ENABLED | D.CI_TESTSIGN, None)
    assert f.severity == Severity.MEDIUM and f.action == "review" and f.module == "drivers"
    assert any("тестовый режим подписи" in r for r in f.reasons)
    assert D.ci_findings(0, 0)[0].severity == Severity.HIGH          # 80 + 30
    assert D.ci_findings(D.CI_ENABLED, 0)[0].severity == Severity.LOW
    info = D.ci_info(D.CI_ENABLED | D.CI_HVCI, None)
    assert info["Проверка подписи драйверов"] == "включена" and info["Целостность памяти (HVCI)"] == "да"
    assert D.ci_info(0, 0)["Проверка подписи драйверов"] == "ВЫКЛЮЧЕНА"


def test_evaluate(tmp_path, db):
    """Нет файла / драйвер Windows / неподписанный «драйвер» во временной папке с хешем кода из списка
    вредоносных / копия null.sys из списка уязвимых (сам null.sys в списке загруженных не участвует —
    у него тот же хеш)."""
    gone = str(tmp_path / "gone.sys")
    evil = str(tmp_path / "evil.sys")
    shutil.copy(UNSIGNED, evil)
    vuln = str(tmp_path / "vuln.sys")
    shutil.copy(NULL_SYS, vuln)
    db.replace_drivers([(trust.authentihash(evil), "evil.sys", "malicious", "m1", 1),
                        (hashlib.sha256(open(vuln, "rb").read()).digest(), "vuln.sys", "vulnerable", "v1", 1)])
    engine = YaraEngine([BUNDLED_RULES], tmp_path / "rules.compiled")
    scanner = files.FileScanner(db, engine, quick_filter=False, max_size=50 * 2**20, use_cache=False,
                                dedup_links=False)
    services = {os.path.normcase(BEEP_SYS): ("Beep", 1, BEEP_SYS)}
    findings, skipped, inv, _ = D.evaluate([gone, BEEP_SYS, evil, vuln, BEEP_SYS], services, scanner, workers=2)

    assert [i["name"] for i in inv] == ["gone.sys", "beep.sys", "evil.sys", "vuln.sys"]   # повтор убран
    by = {f.path: f for f in findings}
    assert set(by) == {gone, evil, vuln} and not skipped

    f = by[gone]
    assert f.severity == Severity.HIGH and f.action == "review" and f.title == "Драйвер gone.sys"   # 60 + 30 (Temp)
    assert "файл не найден" in f.reasons[0] and "Служба: не найдена" in f.reasons[1]
    assert any("файла на диске нет" in r for r in f.reasons)
    assert inv[0]["status"] == "файл не найден"

    assert inv[1]["ms"] and inv[1]["service"] == "Beep" and not inv[1]["verdict"]

    f = by[evil]
    text = "\n".join(f.reasons)
    assert f.severity == Severity.CRITICAL and f.action == "quarantine"     # опасен сам файл — карантин
    assert f.title == "Драйвер evil.sys — вредоносный (LOLDrivers)" and "Authentihash" in text
    assert "+50: у загруженного драйвера нет действительной подписи" in text
    assert "+30: драйвер загружен из профиля пользователя или временной папки" in text
    assert inv[2]["lol"] == "evil.sys (вредоносный)"

    f = by[vuln]
    # 40 (список) + 30 (Temp); карантина нет: сам файл — лишь уязвимый драйвер с подписью Microsoft. Без Temp было бы
    # 40 — «Низкий»: уязвимый драйвер производителя железа сам по себе не угроза (слабый признак, не показывается)
    assert f.severity == Severity.MEDIUM and f.action == "review" and f.evidence["score"] == 70
    assert inv[3]["lol"] == "vuln.sys (уязвимый)" and not inv[3]["ms"]


def test_scan_on_this_pc(tmp_path, monkeypatch):
    """Живая система: список ядра, службы, Code Integrity; без внутренних ошибок; отчёт строится; CLI работает."""
    db = Database(tmp_path / "av.db")
    try:
        r = D.scan(db, YaraEngine([BUNDLED_RULES], tmp_path / "rules.compiled"), max_size=50 * 2**20, workers=8)
    finally:
        db.close()
    inv = r.inventory["drivers"]
    assert len(inv) > 50 and r.stats["drivers"] == len(inv)
    nt = next(i for i in inv if i["name"].lower() == "ntoskrnl.exe")
    assert nt["ms"] and not nt["verdict"]
    assert sum(i["ms"] for i in inv) > len(inv) / 2
    assert r.info["Проверка подписи драйверов"] == "включена"
    assert not [f for f in r.findings if f.action == "quarantine"]        # на рабочей системе карантина нет
    assert "Драйверы ядра (" in report.render_html(r)

    data = tmp_path / "data"
    monkeypatch.setenv("AV_DATA_DIR", str(data))
    assert cli.main(["--data-dir", str(data), "drivers"]) in (0, 1)
    assert list((data / "reports").glob("*drivers.html"))
