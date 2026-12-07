"""Тесты этапа 10: сеть — разбор блок-листов, сверка адресов и доменов, hosts, DNS-серверы, прокси, NRPT,
соединения и открытые порты, CLI.

Ничего опасного: «вредоносные» адреса — документационные и выдуманные, записаны только во временную базу;
соединения и порты для логики подменяются списком, настоящий слушающий сокет — на 127.0.0.1 (не трогает
брандмауэр); загрузка блок-листов подменяется локальными файлами.
"""
import json
import os
import shutil
import socket
import zipfile
from pathlib import Path

import pytest

import cli
from avcore import cmdline, network as N, offline, updater
from avcore.config import BUNDLED_RULES
from avcore.db import Database
from avcore.models import Severity
from avcore.signatures import YaraEngine
from avcore.winapi import is_admin
from test_stage4 import UNSIGNED, FakeRegistry
from test_stage9 import target  # noqa: F401 — фикстура: выключенная «система» во временной папке

C2 = "45.9.20.10"            # «управляющий сервер» — только во временной базе
TF_CSV = """################################################################
# ThreatFox IOCs: CSV export                                   #
# "first_seen_utc","ioc_id","ioc_value","ioc_type","threat_type","fk_malware","malware_alias","malware_printable","last_seen_utc","confidence_level","reference","tags","anonymous","reporter"
"2026-11-01 10:00:00", "1", "45.9.20.10:443", "ip:port", "botnet_cc", "win.cobalt_strike", "", "Cobalt Strike", "", "100", "", "", "0", "abuse_ch"
"2026-11-01 10:00:01", "2", "evil.example", "domain", "payload_delivery", "win.lumma", "", "Lumma Stealer", "", "75", "", "", "0", "x"
"2026-11-01 10:00:02", "3", "https://github.com/x/y.exe", "url", "payload_delivery", "win.lumma", "", "Lumma Stealer", "", "50", "", "", "0", "x"
"2026-11-01 10:00:03", "4", "[2a0b:4140::5]:8080", "ip:port", "botnet_cc", "win.sliver", "", "Sliver", "", "90", "", "", "0", "x"
"2026-11-01 10:00:04", "5", "bad:port", "ip:port", "botnet_cc", "x", "", "X", "", "", "", "", "0", "x"
"""
DROP = ['{"cidr":"91.200.0.0/16","sblid":"SBL1","rir":"ripencc"}',
        '{"type":"metadata","timestamp":1764800000,"size":1,"records":1}', "мусор"]
SID = "S-1-5-21-1-2-3-1001"
INET = rf"HKU\{SID}\{N.INET}"


@pytest.fixture
def env(tmp_path):
    db = Database(tmp_path / "av.db")
    db.replace_net("threatfox", list(updater.parse_threatfox(TF_CSV.splitlines())))
    db.replace_net("spamhaus-drop", list(updater.parse_drop(DROP)))
    engine = YaraEngine([BUNDLED_RULES], tmp_path / "rules.compiled")
    yield db, engine
    db.close()


def test_parse_threatfox():
    rows = list(updater.parse_threatfox(TF_CSV.splitlines()))
    vals = {v: (k, t) for v, k, t in rows}
    assert vals["45.9.20.10:443"][0] == "ipport" and vals["45.9.20.10"][0] == "ip"
    assert vals["45.9.20.10"][1] == "Cobalt Strike (botnet_cc, достоверность 100%)"
    assert vals["evil.example"][0] == "domain"
    assert vals["2a0b:4140::5:8080"][0] == "ipport" and "2a0b:4140::5" in vals
    assert not any("github" in v for v in vals) and len(rows) == 5      # URL и испорченная строка не берутся


def test_parse_drop():
    assert list(updater.parse_drop(DROP)) == [("91.200.0.0/16", "net", "Spamhaus DROP SBL1")]


def test_db_replace_net_per_source(env):
    db, _ = env
    assert db.net_count() == 6
    assert db.replace_net("spamhaus-drop", [("1.2.3.0/24", "net", "SBL2")]) == 1
    assert db.net_count() == 6 and db.lookup_net(["evil.example"])["evil.example"][2] == "threatfox"
    assert db.net_blocks() == [("1.2.3.0/24", "SBL2", "spamhaus-drop")]


def test_blocklist(env):
    bl = N.Blocklist(env[0])
    assert bl.ip(C2, 443)[0][0] == 90
    assert bl.ip(C2, 80)[0][0] == 40 and bl.ip(f"::ffff:{C2}", 443)[0][0] == 90
    assert "ThreatFox (abuse.ch): Cobalt Strike" in bl.ip(C2, 443)[0][1]
    assert bl.ip("91.200.5.5", 25) == [(50, bl.ip("91.200.5.5")[0][1])] and "SBL1" in bl.ip("91.200.5.5")[0][1]
    assert bl.ip("10.0.0.1") == bl.ip("127.0.0.1") == bl.ip("not-ip") == []
    assert bl.domain("CDN.Evil.Example.")[0][0] == 80 and bl.domain("notevil.example") == []
    assert bl.domain(C2) == [] and bl.domain("example") == []        # IP-запись — не домен
    assert bl.host("evil.example") and bl.host(C2, 443)


def test_hosts(env):
    text = ("# comment\n127.0.0.1 localhost\n0.0.0.0 ads.example vortex.data.microsoft.com\n"
            "0.0.0.0 www.kaspersky.com\n6.6.6.6 update.microsoft.com\n6.6.6.7 accounts.google.com # x\n"
            "127.0.0.1 google.com\n0.0.0.0 evil.example\n45.9.20.10 innocent.example\nbad line\n")
    entries = N.parse_hosts(text)
    assert ("6.6.6.7", "accounts.google.com") in entries and not any(n == "line" for _, n in entries)
    signs = dict((p, t) for p, t in N.hosts_signs(entries, N.Blocklist(env[0])))
    assert set(signs) == {50, 70, 80}
    assert "www.kaspersky.com" in signs[50] and "vortex" not in signs[50]
    texts70 = [t for p, t in N.hosts_signs(entries, N.Blocklist(env[0])) if p == 70]
    assert any("update.microsoft.com" in t for t in texts70) and any("accounts.google.com" in t for t in texts70)
    assert "innocent.example" in signs[80] and "evil.example →" not in signs[80]   # блокировка вредного — защита
    assert N.hosts_signs(N.parse_hosts("0.0.0.0 ads.example\n0.0.0.0 vortex.data.microsoft.com\n"),
                         N.Blocklist(env[0])) == []


def test_hosts_path(tmp_path):
    default = os.path.join(cmdline.SYSTEM32, "drivers", "etc")
    assert N.hosts_path(FakeRegistry({})) == (default, "")
    std = FakeRegistry({N.TCPIP: {"DataBasePath": r"%SystemRoot%\System32\drivers\etc"}})
    assert N.hosts_path(std) == (default, "")
    assert N.hosts_path(FakeRegistry({N.TCPIP: {"DataBasePath": str(tmp_path)}})) == (str(tmp_path), str(tmp_path))


def test_dns_servers_and_known():
    reg = FakeRegistry({
        N.TCPIP: {"NameServer": "8.8.8.8"},
        rf"{N.TCPIP}\Interfaces\{{A}}": {"NameServer": "5.6.7.8,1.1.1.1", "DhcpNameServer": "192.168.1.1 5.6.7.9"},
        rf"{N.ADAPTERS}\{{A}}\Connection": {"Name": "Ethernet"},
        rf"{N.TCPIP6}\Interfaces\{{B}}": {"DhcpNameServer": "fd7a:115c:a1e0::53"},
    })
    got = N.dns_servers(reg)
    assert ("все адаптеры", "static", "8.8.8.8") in got and ("Ethernet", "static", "5.6.7.8") in got
    assert ("Ethernet", "dhcp", "5.6.7.9") in got and ("{B}", "dhcp", "fd7a:115c:a1e0::53") in got
    assert N.known_dns("8.8.8.8") == "публичный DNS Google" and N.known_dns("1.1.1.1").endswith("Cloudflare")
    assert N.known_dns("100.100.100.100").startswith("локальная") and N.known_dns("5.6.7.8") == ""


def test_proxy_hosts():
    assert N.proxy_hosts("127.0.0.1:8888") == [("127.0.0.1", 8888)]
    assert N.proxy_hosts("http=proxy.corp:3128;https=proxy.corp:3129;") == [("proxy.corp", 3128), ("proxy.corp", 3129)]
    assert N.proxy_hosts("socks=[::1]:1080") == [("::1", 1080)] and N.proxy_hosts("host:99999") == [("host", 0)]


def test_dns_cache_from_wmi(monkeypatch):
    """Разбор строк MSFT_DNSClientCache: A/AAAA, CNAME (цель тоже имя), несуществующее имя (DGA), .arpa — мимо."""
    import win32com.client
    from types import SimpleNamespace as R
    rows = [R(Entry="www.Evil.example.", Name="www.evil.example", Type=5, Data="cdn.bad.example"),
            R(Entry="cdn.bad.example", Name="cdn.bad.example", Type=1, Data=C2),
            R(Entry="cdn.bad.example", Name="cdn.bad.example", Type=1, Data=C2),
            R(Entry="v6.example", Name="v6.example", Type=28, Data="2a0b:4140::5"),
            R(Entry="qzxj7.example", Name="qzxj7.example", Type=1, Data=None),
            R(Entry="1.0.0.127.in-addr.arpa", Name="1.0.0.127.in-addr.arpa", Type=12, Data="localhost")]
    wmi = R(ExecQuery=lambda q: rows if "MSFT_DNSClientCache" in q else [])
    monkeypatch.setattr(win32com.client, "GetObject", lambda moniker: wmi)
    got = N.dns_cache()
    assert got == {"www.evil.example": [], "cdn.bad.example": [C2], "v6.example": ["2a0b:4140::5"], "qzxj7.example": []}
    rows.clear()
    monkeypatch.setattr(N, "is_admin", lambda: False)
    with pytest.raises(OSError, match="только администратор"):
        N.dns_cache()
    monkeypatch.setattr(N, "is_admin", lambda: True)
    assert N.dns_cache() == {}                                    # у администратора пустой кэш — просто пуст


def test_scan_settings_offline(env, tmp_path):
    """Только настройки (как офлайн): hosts перенаправлен и подменён, DNS вручную, прокси, NRPT VPN и в интернет."""
    db, engine = env
    (tmp_path / "hosts").write_text("6.6.6.6 update.microsoft.com\n", encoding="utf-8")
    reg = FakeRegistry({
        N.TCPIP: {"DataBasePath": str(tmp_path)},
        rf"{N.TCPIP}\Interfaces\{{A}}": {"NameServer": "5.6.7.8 8.8.8.8", "DhcpNameServer": "5.6.7.9"},
        INET: {"ProxyEnable": 1, "ProxyServer": "evil.example:8080", "AutoConfigURL": "http://pac.evil.example/p.pac"},
        rf"{N.NRPT[1]}\{{T1}}": {"Name": [".ts.net"], "GenericDNSServers": "100.100.100.100"},
        rf"{N.NRPT[0]}\{{T2}}": {"Name": [".bank.example"], "GenericDNSServers": "5.6.7.8"},
    }, users=[(SID, "bob", r"C:\Users\bob")])
    r = N.scan(db, engine, max_size=50 * 2**20, workers=2, use_cache=False, reg=reg, live=False)
    by = {f.title: f for f in r.findings}
    assert by["Файл hosts перенаправлен"].severity == Severity.MEDIUM
    assert by["Файл hosts"].severity >= Severity.MEDIUM and by["Файл hosts"].path == str(tmp_path / "hosts")
    assert by["DNS-сервер 5.6.7.8"].severity == Severity.LOW and any("{A} (вручную)" in x for x in by["DNS-сервер 5.6.7.8"].reasons)
    assert "DNS-сервер 5.6.7.9" not in by and "DNS-сервер 8.8.8.8" not in by     # DHCP и Google — не находка
    assert by["Прокси пользователя bob: evil.example:8080"].severity == Severity.HIGH
    assert "Сценарий настройки прокси (PAC) пользователя bob" in by
    assert by["Правило DNS (NRPT): .bank.example"].severity == Severity.LOW
    assert not any(".ts.net" in t for t in by)
    rows = {x["area"] + x["details"]: x for x in r.inventory["net_config"]}
    assert rows["Правило NRPT.ts.net → 100.100.100.100"]["state"].startswith("DNS внутри VPN")
    assert "net_conns" not in r.inventory and "net_conns" not in r.stats and r.stats["net_ioc"] == 6
    assert all(any(x.startswith("Эвристика") for x in f.reasons) for f in r.findings)   # каждая находка объяснена


def test_scan_connections_listeners_proxy(env, tmp_path, monkeypatch):
    """Соединение с адресом из блок-листа, домены из кэша DNS, открытые порты, локальный прокси — на подменённых
    таблицах; файлы процессов настоящие: неподписанная копия лаунчера во временной папке и cmd.exe."""
    db, engine = env
    bad = tmp_path / "remote_tool.exe"
    shutil.copy(UNSIGNED, bad)
    paths = {1001: str(bad), 1002: os.path.join(cmdline.SYSTEM32, "cmd.exe"), 1003: str(bad)}
    conns = [
        {"proto": "TCP", "lip": "192.168.1.5", "lport": 50000, "rip": C2, "rport": 443, "state": "ESTABLISHED", "pid": 1001},
        {"proto": "TCP", "lip": "0.0.0.0", "lport": 4444, "rip": "", "rport": 0, "state": "LISTEN", "pid": 1001},
        {"proto": "TCP", "lip": "0.0.0.0", "lport": 5000, "rip": "", "rport": 0, "state": "LISTEN", "pid": 1002},
        {"proto": "TCP", "lip": "127.0.0.1", "lport": 9000, "rip": "", "rport": 0, "state": "LISTEN", "pid": 1003},
        {"proto": "UDP", "lip": "0.0.0.0", "lport": 5353, "rip": "", "rport": 0, "state": "", "pid": 0},
    ]
    monkeypatch.setattr(N, "connections", lambda: conns)
    monkeypatch.setattr(N, "dns_cache", lambda: {"cdn.evil.example": [C2], "lonely.evil.example": [], "ok.example": []})
    monkeypatch.setattr(N.crossview, "image_path", lambda pid: paths.get(pid, ""))
    (tmp_path / "hosts").write_text("127.0.0.1 localhost\n", encoding="utf-8")
    monkeypatch.setattr(N, "hosts_path", lambda reg: (str(tmp_path), ""))
    reg = FakeRegistry({INET: {"ProxyEnable": 1, "ProxyServer": "127.0.0.1:9000"}}, users=[(SID, "bob", r"C:\Users\bob")])
    r = N.scan(db, engine, max_size=50 * 2**20, workers=2, use_cache=False, reg=reg)
    by = {f.title.split(" — ")[0].split(": ")[0]: f for f in r.findings}

    c2 = by["Соединение с адресом из блок-листа"]
    assert c2.severity == Severity.HIGH and c2.path == str(bad)
    assert any("cdn.evil.example" in x for x in c2.reasons) and any("Cobalt Strike" in x for x in c2.reasons)
    assert by["Домен из блок-листа в кэше DNS"].path == "lonely.evil.example"
    assert sum(f.title.startswith("Домен из блок-листа") for f in r.findings) == 1   # cdn.* уже в находке соединения

    (port,) = [f for f in r.findings if f.title.startswith("Открытый порт")]
    # 15 порт в сеть + 15 неподписанная из папки пользователя + 15 порт 4444 + 10 временная папка + 5 без подписи
    assert port.path == str(bad) and port.severity == Severity.MEDIUM and port.confidence == 60
    assert any("4444" in x for x in port.reasons) and any("папки пользователя" in x for x in port.reasons)
    assert not any("cmd.exe" in f.path.lower() for f in r.findings)            # подписан Microsoft
    proxy = by["Прокси пользователя bob"]
    assert proxy.path == str(bad) and any("перехватчики трафика" in x for x in proxy.reasons)

    rows = r.inventory["net_conns"]
    assert len(rows) == 4 and r.stats["net_listen"] == 2 and r.stats["dns_names"] == 3
    (row,) = [x for x in rows if x["remote"] == f"{C2}:443"]
    assert row["listed"] == "да" and row["public"] and row["names"] == "cdn.evil.example"
    assert [x["exposed"] for x in rows if x["state"] == "LISTEN"] == [True, True, False]


def test_scan_real_system(env):
    """Настоящие таблицы этого компьютера: свой слушающий сокет на 127.0.0.1 виден с процессом и путём."""
    db, engine = env
    srv = socket.create_server(("127.0.0.1", 0))
    cli_sock = socket.create_connection(srv.getsockname())
    try:
        r = N.scan(db, engine, max_size=50 * 2**20, workers=4)
    finally:
        cli_sock.close()
        srv.close()
    mine = [x for x in r.inventory["net_conns"] if x["process"].endswith(f"(PID {os.getpid()})")]
    assert any(x["state"] == "LISTEN" and not x["exposed"] for x in mine)
    assert any(x["state"] == "ESTABLISHED" and x["path"] for x in mine)
    assert r.stats["net_conns"] >= 3
    dns_skipped = any(s.path == "кэш DNS" for s in r.skipped)
    assert dns_skipped == (r.stats["dns_names"] == 0) or is_admin()


def make_feeds(tmp_path):
    zpath = tmp_path / "feed.zip"
    with zipfile.ZipFile(zpath, "w") as zf:
        zf.writestr("full.csv", TF_CSV)
    (tmp_path / "drop.json").write_text("\n".join(DROP), encoding="utf-8")
    return zpath, tmp_path / "drop.json"


def test_not_a_zip_is_update_error(tmp_path, monkeypatch):
    """Страница ошибки вместо архива — «ThreatFox не обновлён», а не необработанный BadZipFile на всё обновление."""
    monkeypatch.setattr(updater, "download", lambda url, dest, label: dest.write_text("<html>503</html>") and dest)
    db = Database(tmp_path / "av.db")
    try:
        with pytest.raises(updater.UpdateError, match="не zip-архив"):
            updater.update_network(db, "key", tmp_path)
    finally:
        db.close()


def test_update_network(tmp_path, monkeypatch):
    zpath, drop = make_feeds(tmp_path)
    calls = []

    def fake_download(url, dest, label):
        calls.append(url)
        shutil.copy(zpath if "threatfox" in url else drop, dest)
        return dest

    monkeypatch.setattr(updater, "download", fake_download)
    db = Database(tmp_path / "av.db")
    try:
        got = updater.update_network(db, "k/ey", tmp_path)
        assert got == {"ThreatFox": 5, "Spamhaus DROP": 1} and "k%2Fey" in calls[0]
        assert db.get_meta("threatfox_at") and db.get_meta("drop_at")
        again = updater.update_network(db, "", tmp_path)
        assert "Auth-Key" in again["ThreatFox"] and "меньше суток" in again["Spamhaus DROP"] and len(calls) == 3
        assert updater.update_network(db, "", tmp_path, force=True)["Spamhaus DROP"] == 1 and db.net_count() == 6
    finally:
        db.close()


def test_update_network_rejects_empty(tmp_path, monkeypatch):
    def empty(url, dest, label):
        dest.write_bytes(b"")
        return dest
    monkeypatch.setattr(updater, "download", empty)
    db = Database(tmp_path / "av.db")
    try:
        with pytest.raises(updater.UpdateError, match="Spamhaus"):
            updater.update_network(db, "", tmp_path)
    finally:
        db.close()


def test_offline_network_settings(target, env):  # noqa: F811
    db, engine = env
    with offline.open_target(str(target), workers=2) as t:
        r = N.scan(db, engine, max_size=50 * 2**20, workers=2, use_cache=False, reg=t.reg, live=False)
    (hosts,) = [x for x in r.inventory["net_config"] if x["area"] == "Файл hosts"]
    assert hosts["details"].lower().startswith(str(target).lower()) and "нет файла" in hosts["details"]
    assert not r.findings and "net_conns" not in r.inventory


def test_cli_network(tmp_path, monkeypatch):
    data = tmp_path / "data"
    monkeypatch.setenv("AV_DATA_DIR", str(data))
    assert cli.main(["--data-dir", str(data), "network", "--workers", "4"]) in (0, 1)
    html = next((data / "reports").glob("*-network.html")).read_text(encoding="utf-8")
    assert "<h2>Сеть</h2>" in html and "Файл hosts" in html and "Сетевых соединений и портов" in html
    zpath, drop = make_feeds(tmp_path)
    monkeypatch.setattr(updater, "download", lambda url, dest, label: Path(shutil.copy(drop, dest)))
    assert cli.main(["--data-dir", str(data), "update", "--only", "network"]) == 0
    assert json.loads(next((data / "reports").glob("*-network.json")).read_text(encoding="utf-8"))
    assert Database(data / "av.db").net_count() == 1
