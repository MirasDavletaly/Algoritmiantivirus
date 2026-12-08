"""Сеть (этап 10): соединения с привязкой к процессу, сверка адресов и доменов с блок-листами, программы,
принимающие подключения из сети, файл hosts, DNS-серверы, прокси и правила NRPT.

Блок-листы (avscan update): ThreatFox — адреса и домены управляющих серверов и раздачи ВПО за 6 месяцев
(abuse.ch, нужен бесплатный ключ), Spamhaus DROP — сети, целиком отданные преступникам. Имена, к которым
обращался компьютер, — из кэша DNS (WMI; в новых сборках Windows 11 его читает только администратор).
Модуль только читает: соединения не разрываются, настройки не меняются. Настройки (hosts, DNS, прокси, NRPT)
читаются и офлайн — из реестра и файлов выключенной системы; соединения и кэш DNS — только у работающей.
"""
import ipaddress
import logging
import os
import re
import socket
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime

import psutil

from . import cmdline, crossview, files, memory, trust
from .i18n import Texts, tr
from .models import SEVERITY_NAME, ScanResult, Skipped
from .registry import LiveRegistry
from .winapi import is_admin

log = logging.getLogger(__name__)

TCPIP = r"HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters"
TCPIP6 = r"HKLM\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters"
ADAPTERS = r"HKLM\SYSTEM\CurrentControlSet\Control\Network\{4D36E972-E325-11CE-BFC1-08002BE10318}"
NRPT = (r"HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig",
        r"HKLM\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig")
INET = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
BACKDOOR_PORTS = frozenset({1337, 4444, 6666, 6667, 12345, 31337, 54321})
DNS_TYPE_A, DNS_TYPE_CNAME, DNS_TYPE_AAAA = 1, 5, 28

# Публичные DNS-сервисы: такие адреса в настройках — норма
KNOWN_DNS = {
    "Google": ("8.8.8.8/32", "8.8.4.4/32", "2001:4860:4860::/48"),
    "Cloudflare": ("1.1.1.0/24", "1.0.0.0/24", "2606:4700:4700::/48"),
    "Quad9": ("9.9.9.0/24", "149.112.112.0/24", "2620:fe::/48"),
    "OpenDNS (Cisco)": ("208.67.216.0/21", "2620:119::/32"),
    "AdGuard": ("94.140.14.0/23", "2a10:50c0::/32"),
    "Yandex": ("77.88.8.0/24", "2a02:6b8::/32"),
    "Comodo": ("8.26.56.26/32", "8.20.247.20/32"),
    "CleanBrowsing": ("185.228.168.0/23",),
    "Control D": ("76.76.2.0/24", "76.76.10.0/24"),
    "NextDNS": ("45.90.28.0/24", "45.90.30.0/24", "2a07:a8c0::/31"),
    "Level3 (Lumen)": ("4.2.2.0/29",),
}
KNOWN_DNS = {name: [ipaddress.ip_network(n) for n in nets] for name, nets in KNOWN_DNS.items()}
DNS_NAME = Texts({"Yandex": ("Яндекс", "Yandex")})      # имя сервиса на языке интерфейса (остальные — как есть)

# Сайты защитных программ и обновлений Windows: вредоносы блокируют их в hosts, чтобы не дать себя вылечить.
# Телеметрию Microsoft (*.data.microsoft.com и т.п.) блокируют и «твикеры» — её здесь нет.
PROTECTED = ("windowsupdate.com", "windowsupdate.microsoft.com", "update.microsoft.com", "download.microsoft.com",
             "definitionupdates.microsoft.com", "wdcp.microsoft.com", "wdcpalt.microsoft.com",
             "smartscreen.microsoft.com", "smartscreen-prod.microsoft.com", "kaspersky.com", "kaspersky.ru",
             "kaspersky-labs.com", "drweb.com", "drweb.ru", "eset.com", "esetnod32.ru", "avast.com", "avg.com",
             "bitdefender.com", "malwarebytes.com", "mcafee.com", "norton.com", "symantec.com", "sophos.com",
             "trendmicro.com", "f-secure.com", "avira.com", "emsisoft.com", "gdata.de", "pandasecurity.com",
             "comodo.com", "webroot.com", "hitmanpro.com", "virustotal.com", "hybrid-analysis.com", "abuse.ch",
             "sysinternals.com", "bleepingcomputer.com")
# Сайты, которые подменяют в hosts ради кражи паролей (фарминг)
POPULAR = ("google.com", "youtube.com", "gmail.com", "facebook.com", "instagram.com", "whatsapp.com", "vk.com",
           "ok.ru", "mail.ru", "yandex.ru", "yandex.kz", "twitter.com", "x.com", "live.com", "outlook.com",
           "microsoftonline.com", "office.com", "apple.com", "icloud.com", "paypal.com", "amazon.com",
           "steamcommunity.com", "steampowered.com", "telegram.org", "github.com", "binance.com", "coinbase.com",
           "kaspi.kz", "homebank.kz", "halykbank.kz", "sberbank.ru", "tinkoff.ru", "gosuslugi.ru", "egov.kz")


def _matches(name: str, domains) -> str:
    return next((d for d in domains if name == d or name.endswith("." + d)), "")


def _addr(text: str):
    """ipaddress из строки (без зоны «%12»; IPv4 внутри IPv6 «::ffff:1.2.3.4» — как IPv4) или None."""
    try:
        a = ipaddress.ip_address(text.split("%")[0].strip().strip("[]"))
    except ValueError:
        return None
    return (a.ipv4_mapped or a) if a.version == 6 else a


def _src(hit: tuple[str, str, str]) -> str:
    return {"threatfox": "ThreatFox (abuse.ch)"}.get(hit[2], tr(f"блок-листе «{hit[2]}»", f'the "{hit[2]}" blocklist'))


class Blocklist:
    """Сверка с блок-листами из базы: [(баллы, почему)]."""

    def __init__(self, db):
        self.db = db
        self.count = db.net_count()
        self.nets = [(ipaddress.ip_network(c), threat) for c, threat, _ in db.net_blocks()]

    def ip(self, ip: str, port: int = 0) -> list[tuple[int, str]]:
        a = _addr(ip)
        if a is None or not a.is_global or not self.count:
            return []
        hits = self.db.lookup_net([f"{a}:{port}", str(a)] if port else [str(a)])
        out = []
        if (h := hits.get(f"{a}:{port}")):
            out.append((90, tr(f"адрес {a}:{port} — в {_src(h)}: {h[1]}", f"address {a}:{port} is in {_src(h)}: {h[1]}")))
        elif (h := hits.get(str(a))):
            out.append((40, tr(f"адрес {a} — в {_src(h)}, но на другом порту: {h[1]}. Облачные адреса переходят к другим "
                               "владельцам — совпадение только по адресу слабее",
                               f"address {a} is in {_src(h)}, but on a different port: {h[1]}. Cloud addresses pass to "
                               "new owners, so a match by address alone is weaker")))
        net = next((f"{n} ({t})" for n, t in self.nets if a in n), "")
        if net:
            out.append((50, tr(f"адрес из сети {net}: Spamhaus DROP — сети, целиком отданные спамерам и преступникам",
                               f"address from network {net}: Spamhaus DROP lists networks handed over entirely to "
                               "spammers and criminals")))
        return out

    def domain(self, name: str) -> list[tuple[int, str]]:
        name = name.lower().rstrip(".")
        if not self.count or "." not in name:
            return []
        parts = name.split(".")
        cands = [".".join(parts[i:]) for i in range(len(parts) - 1)]       # a.b.evil.com → …, b.evil.com, evil.com
        hits = self.db.lookup_net(cands)
        hit = next((c for c in cands if c in hits and hits[c][0] == "domain"), "")
        return [(80, tr(f"домен {hit} — в {_src(hits[hit])}: {hits[hit][1]}",
                        f"domain {hit} is in {_src(hits[hit])}: {hits[hit][1]}"))] if hit else []

    def host(self, host: str, port: int = 0) -> list[tuple[int, str]]:
        return self.ip(host, port) if _addr(host) else self.domain(host)


# ------------------------------ соединения и кэш DNS ------------------------------

def connections() -> list[dict]:
    rows = []
    for c in psutil.net_connections(kind="inet"):
        rows.append({"proto": ("TCP" if c.type == socket.SOCK_STREAM else "UDP") + ("6" if c.family == socket.AF_INET6 else ""),
                     "lip": c.laddr.ip if c.laddr else "", "lport": c.laddr.port if c.laddr else 0,
                     "rip": c.raddr.ip if c.raddr else "", "rport": c.raddr.port if c.raddr else 0,
                     "state": "" if c.status == "NONE" else c.status, "pid": c.pid or 0})
    return rows


def dns_cache() -> dict[str, list[str]]:
    """{имя: [адреса]} из кэша DNS-клиента Windows — к чему недавно обращался компьютер, в том числе имена, которых
    не существует (так ВПО с DGA ищет свой сервер). Источник — WMI MSFT_DNSClientCache (как Get-DnsClientCache):
    DnsGetCacheDataTable в новых сборках Windows 11 пуст даже у администратора. Бросает OSError, если кэш не отдан."""
    import pythoncom
    import pywintypes
    import win32com.client
    pythoncom.CoInitialize()
    try:
        w = win32com.client.GetObject(r"winmgmts:{impersonationLevel=impersonate}!\\.\root\StandardCimv2")
        rows = list(w.ExecQuery("SELECT Entry, Name, Type, Data FROM MSFT_DNSClientCache"))
    except pywintypes.com_error as e:
        raise OSError(tr(f"кэш DNS не прочитан: {e.strerror}", f"DNS cache could not be read: {e.strerror}")) from None
    if not rows and not is_admin():
        raise OSError(tr("кэш DNS не отдан: в новых сборках Windows 11 его читает только администратор "
                         "(как и ipconfig /displaydns)",
                         "DNS cache not available: in recent Windows 11 builds only an administrator can read it "
                         "(same as ipconfig /displaydns)"))
    out: dict[str, list[str]] = {}
    for r in rows:
        typ, data = int(r.Type or 0), str(r.Data or "").strip()
        names = {str(x or "").lower().rstrip(".") for x in (r.Entry, r.Name)}
        if typ == DNS_TYPE_CNAME and data:
            names.add(data.lower().rstrip("."))          # имя, на которое ссылается запись, тоже сверяется
        for name in names - {""}:
            if name.endswith((".arpa", ".local")):
                continue
            ips = out.setdefault(name, [])
            if typ in (DNS_TYPE_A, DNS_TYPE_AAAA) and _addr(data) is not None and data not in ips:
                ips.append(data)
    return out


# ------------------------------ настройки: hosts, DNS, прокси, NRPT ------------------------------

def hosts_path(reg) -> tuple[str, str]:
    """(папка файла hosts, значение DataBasePath, если папка не стандартная)."""
    default = os.path.join(cmdline.SYSTEM32, "drivers", "etc")
    base = reg.value(TCPIP, "DataBasePath")
    if not isinstance(base, str) or not base.strip():
        return default, ""
    folder = cmdline.normalize(cmdline.expand(base.strip()))
    return (default, "") if os.path.normcase(folder.rstrip("\\")) == os.path.normcase(default) else (folder, base)


def parse_hosts(text: str) -> list[tuple[str, str]]:
    """[(адрес, имя)] из текста hosts; строки с неверным адресом пропускаются."""
    out = []
    for line in text.splitlines():
        parts = line.split("#", 1)[0].split()
        if len(parts) >= 2 and _addr(parts[0]) is not None:
            out += [(parts[0], n.lower().rstrip(".")) for n in parts[1:]]
    return out


def hosts_signs(entries: list[tuple[str, str]], bl: Blocklist) -> list[tuple[int, str]]:
    """Признаки содержимого hosts (по одному на вид — у блокировщиков рекламы десятки тысяч строк)."""
    blocked, redirected, pharming, listed = [], [], [], []
    for ip, name in entries:
        a = _addr(ip)
        sink = a.is_loopback or a.is_unspecified
        if name in ("localhost", "localhost.localdomain", "local") or "." not in name:
            continue
        if _matches(name, PROTECTED):
            (blocked if sink else redirected).append(f"{name} → {ip}")
        elif _matches(name, POPULAR) and not sink:
            pharming.append(f"{name} → {ip}")
        hits = [] if sink else bl.ip(ip) + bl.domain(name)       # блокировка вредного домена — это защита
        if hits:
            listed.append(f"{name} → {ip}: {hits[0][1]}")
    signs = []
    show = lambda xs: ", ".join(xs[:8]) + (tr(f" и ещё {len(xs) - 8}", f" and {len(xs) - 8} more") if len(xs) > 8 else "")
    if blocked:
        signs.append((50, tr(f"в hosts заблокированы сайты защитных программ или обновлений Windows ({show(blocked)}) — "
                             "так вредоносы мешают себя удалить и обновить антивирус",
                             f"the hosts file blocks security software or Windows Update websites ({show(blocked)}), "
                             "a way malware stops you from removing it and updating your antivirus")))
    if redirected:
        signs.append((70, tr(f"в hosts сайты защитных программ или обновлений направлены на чужой адрес ({show(redirected)}) "
                             "— подмена обновлений",
                             f"the hosts file sends security software or update websites to a foreign address "
                             f"({show(redirected)}): fake updates")))
    if pharming:
        signs.append((70, tr(f"в hosts популярные сайты направлены на конкретный адрес ({show(pharming)}) — подмена сайтов "
                             "ради кражи паролей (фарминг); у разработчиков бывает и законно",
                             f"the hosts file sends popular websites to a specific address ({show(pharming)}): fake "
                             "websites to steal passwords (pharming); developers may also do this legitimately")))
    if listed:
        signs.append((80, tr(f"в hosts имена направлены на адреса или домены из блок-листов ({show(listed)})",
                             f"the hosts file sends names to blocklisted addresses or domains ({show(listed)})")))
    return signs


def dns_servers(reg) -> list[tuple[str, str, str]]:
    """[(адаптер, static|dhcp|global, адрес)] из реестра (так же и офлайн)."""
    out = []
    for base in (TCPIP, TCPIP6):
        out += [(tr("все адаптеры", "all adapters"), "static", s) for s in re.split(r"[\s,]+", str(reg.value(base, "NameServer") or "")) if s]
        for guid in reg.subkeys(base + r"\Interfaces"):
            key = rf"{base}\Interfaces\{guid}"
            label = reg.value(rf"{ADAPTERS}\{guid}\Connection", "Name") or guid
            for value, kind in (("NameServer", "static"), ("DhcpNameServer", "dhcp")):
                out += [(str(label), kind, s) for s in re.split(r"[\s,]+", str(reg.value(key, value) or "")) if s]
    return out


def known_dns(ip: str) -> str:
    a = _addr(ip)
    if a is None:
        return ""
    if not a.is_global:
        return tr("локальная сеть (роутер или свой DNS-сервер)", "local network (router or your own DNS server)")
    return next((tr(f"публичный DNS {DNS_NAME.get(name, name)}", f"public DNS {name}")
                 for name, nets in KNOWN_DNS.items() if any(a in n for n in nets)), "")


def proxy_hosts(server: str) -> list[tuple[str, int]]:
    """«host:port» или «http=h:p;https=h:p;socks=h:p» → [(host, port)]."""
    out = []
    for part in server.split(";"):
        part = part.split("=", 1)[-1].strip()
        if not part:
            continue
        u = urllib.parse.urlsplit(part if "//" in part else "//" + part)
        try:
            port = u.port or 0
        except ValueError:
            port = 0
        if u.hostname:
            out.append((u.hostname, port))
    return out


# ------------------------------ проверка ------------------------------

def _trust(out) -> dict | None:
    return ((out.analysis or {}).get("pe") or {}).get("trust") if out and out.analysis else None


def _ms(t) -> bool:
    return bool(t and t["status"] == "valid" and t.get("ms"))


def scan(db, yara_engine, *, max_size: int, workers: int, use_cache: bool = True, reg=None,
         live: bool = True) -> ScanResult:
    """live=False — офлайн: только настройки из реестра и файлов цели (reg — её OfflineRegistry)."""
    result = ScanResult(profile="network", started=datetime.now())
    reg = reg or LiveRegistry()
    bl = Blocklist(db)
    if not bl.count:
        result.skipped.append(Skipped(tr("сетевые блок-листы", "network blocklists"),
                                      tr("не загружены — адреса и домены не сверяются: avscan update "
                                         "(ThreatFox — с ключом abuse.ch, Spamhaus DROP — без ключа)",
                                         "not loaded, so addresses and domains are not checked: avscan update "
                                         "(ThreatFox needs an abuse.ch key, Spamhaus DROP does not)")))
    scanner = files.FileScanner(db, yara_engine, quick_filter=False, max_size=max_size, use_cache=use_cache,
                                dedup_links=False)
    inspected: dict[str, tuple] = {}

    def inspect(paths):
        new = {os.path.normcase(p): p for p in paths if p and os.path.isabs(p)}
        new = {k: v for k, v in new.items() if k not in inspected}
        with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="netfiles") as pool:
            inspected.update(zip(new, pool.map(lambda p: files.inspect_file(scanner, p), new.values())))

    out_of = lambda path: inspected.get(os.path.normcase(path), (None, None))[0] if path else None
    findings, conf_rows, conn_rows = [], [], []

    def add(subject, title, head, forced, extra=(), out=None, module="network"):
        f, _ = files.context_verdict(scanner, subject, out, list(extra), list(forced))
        if f:
            f.module, f.title = module, title
            f.reasons[:0] = head
            findings.append(f)
        return f

    # --- соединения, порты, кэш DNS
    conns, names, exes, ip_names, dns = [], {}, {}, {}, {}
    if live:
        try:
            conns = connections()
        except (psutil.Error, OSError) as e:
            result.skipped.append(Skipped(tr("сетевые соединения", "network connections"),
                                          tr(f"список не получен: {e}", f"list not available: {e}")))
        try:
            dns = dns_cache()
        except OSError as e:
            result.skipped.append(Skipped(tr("кэш DNS", "DNS cache"), str(e)))
        for name, ips in dns.items():
            for ip in ips:
                ip_names.setdefault(ip, []).append(name)
        procs = memory.system_processes()
        names = {pid: v[2] for pid, v in procs.items()}
        exes = {pid: crossview.image_path(pid) for pid in {c["pid"] for c in conns} if pid > 4}
        inspect(exes.values())

    def who(pid):
        exe = exes.get(pid, "")
        return exe, f"{names.get(pid) or os.path.basename(exe) or '?'} (PID {pid})"

    by_remote, matched_names = {}, set()
    for c in conns:
        if not c["rip"]:
            continue
        doms = sorted(set(ip_names.get(c["rip"], [])))
        signs = bl.ip(c["rip"], c["rport"])
        for d in doms:
            if (s := bl.domain(d)):
                signs += s
                matched_names.add(d)
        if signs:
            by_remote.setdefault((c["pid"], c["rip"]), (c, doms, []))[2].extend(signs)
    for (pid, rip), (c, doms, signs) in by_remote.items():
        exe, label = who(pid)
        add(exe or label, tr(f"Соединение с адресом из блок-листа: {rip}:{c['rport']} — {label}",
                             f"Connection to a blocklisted address: {rip}:{c['rport']} — {label}"),
            [tr(f"Соединение {c['proto']} {c['lip']}:{c['lport']} → {rip}:{c['rport']} ({c['state'] or 'UDP'}), процесс {label}",
                f"Connection {c['proto']} {c['lip']}:{c['lport']} → {rip}:{c['rport']} ({c['state'] or 'UDP'}), process {label}")
             + (tr(f", имя в кэше DNS: {', '.join(doms)}", f", name in DNS cache: {', '.join(doms)}") if doms else "")],
            list(dict.fromkeys(signs)), out=out_of(exe))

    for name in sorted(set(dns) - matched_names):
        if (signs := bl.domain(name)):
            add(name, tr(f"Домен из блок-листа в кэше DNS: {name}", f"Blocklisted domain in DNS cache: {name}"),
                [tr(f"Имя {name} → {', '.join(dns[name]) or 'адресов нет'} — в кэше DNS: компьютер недавно к нему обращался. "
                    "Какая программа — кэш не хранит; посмотрите соединения в отчёте и проверку процессов",
                    f"Name {name} → {', '.join(dns[name]) or 'no addresses'} is in the DNS cache: the computer contacted "
                    "it recently. The cache does not record which program; see the connections in the report and the "
                    "process scan")], signs)

    listen: dict[int, list[str]] = {}
    for c in conns:
        a = _addr(c["lip"])
        if c["state"] == "LISTEN" and c["pid"] > 4 and a is not None and not a.is_loopback:
            listen.setdefault(c["pid"], []).append(f"{c['lip']}:{c['lport']}")
    for pid, socks in listen.items():
        exe, label = who(pid)
        out = out_of(exe)
        t = _trust(out)
        if _ms(t) or not exe:
            continue
        ports = {int(s.rsplit(":", 1)[1]) for s in socks}
        extra = [(15, tr(f"программа принимает подключения из сети: {', '.join(sorted(set(socks)))}",
                         f"the program accepts connections from the network: {', '.join(sorted(set(socks)))}"))]
        if t and t["status"] not in ("valid", "unchecked"):     # баллы за саму подпись начисляет анализ файла
            low = os.path.normcase(exe)
            if low.startswith(os.path.normcase(cmdline.USERS_DIR + "\\")) or "\\temp\\" in low:
                extra.append((15, tr("неподписанная программа из папки пользователя ждёт подключений из сети — так "
                                     "работают бэкдоры и удалённое управление",
                                     "an unsigned program from a user folder waits for connections from the network, "
                                     "as backdoors and remote-control tools do")))
        forced = [(15, tr(f"порт {p} — типичный для бэкдоров и Metasploit", f"port {p} is typical of backdoors and Metasploit"))
                  for p in sorted(ports & BACKDOOR_PORTS)]
        add(exe, tr(f"Открытый порт: {label}", f"Open port: {label}"),
            [tr(f"Слушает: {', '.join(sorted(set(socks)))}", f"Listening on: {', '.join(sorted(set(socks)))}")],
            forced, extra, out)

    # --- hosts
    folder, redirect = hosts_path(reg)
    path = os.path.join(folder, "hosts")
    if redirect:
        add(f"DataBasePath: {redirect}", tr("Файл hosts перенаправлен", "Hosts file redirected"),
            [rf"{TCPIP}\DataBasePath = {redirect}"],
            [(60, tr(f"Windows берёт hosts не из стандартной папки, а из «{folder}» — так прячут подменённый hosts "
                     "от проверки стандартного файла",
                     f'Windows reads the hosts file not from the standard folder but from "{folder}", a way to hide a '
                     "tampered hosts file from checks of the standard one"))])
    try:
        with open(files.to_long(path), "rb") as fh:
            raw = fh.read(64 << 20)
        entries = parse_hosts(raw.decode("utf-8-sig", "replace"))
        signs = hosts_signs(entries, bl)
        f = add(path, tr("Файл hosts", "Hosts file"),
                [tr(f"Записей в {path}: {len(entries)}", f"Entries in {path}: {len(entries)}")], signs) if signs else None
        conf_rows.append({"area": tr("Файл hosts", "Hosts file"),
                          "details": tr(f"{path}: записей {len(entries)}", f"{path}: {len(entries)} entries"),
                          "state": tr("перенаправлен (DataBasePath)", "redirected (DataBasePath)") if redirect else "",
                          "verdict": SEVERITY_NAME[f.severity] if f else ""})
    except FileNotFoundError:
        conf_rows.append({"area": tr("Файл hosts", "Hosts file"), "details": tr(f"{path}: нет файла", f"{path}: no file"),
                          "state": "", "verdict": ""})
    except OSError as e:
        result.skipped.append(Skipped(path, files.skip_reason(e)))

    # --- DNS-серверы
    seen = {}
    for label, kind, ip in dns_servers(reg):
        seen.setdefault(ip, []).append((label, kind))
    for ip, where in seen.items():
        kinds = {k for _, k in where}
        place = ", ".join(sorted({tr(f"{lab} ({'вручную' if k != 'dhcp' else 'от DHCP'})",
                                     f"{lab} ({'manual' if k != 'dhcp' else 'from DHCP'})") for lab, k in where}))
        known = known_dns(ip)
        signs = bl.ip(ip)
        if signs and "dhcp" in kinds and kinds == {"dhcp"}:
            signs.append((0, tr("адрес раздаёт DHCP — проверьте настройки роутера (DNS в нём могли подменить)",
                                "the address comes from DHCP: check your router settings (its DNS may have been changed)")))
        elif not signs and not known and kinds - {"dhcp"} and _addr(ip) is not None:
            signs = [(30, tr("DNS-сервер указан вручную, но не принадлежит известным публичным сервисам и не из локальной "
                             "сети — так вредоносы (DNSChanger) перенаправляют сайты. Если это DNS провайдера или "
                             "организации — норма",
                             "the DNS server is set manually, but it does not belong to a known public service and is "
                             "not on the local network; malware (DNSChanger) redirects websites this way. If it is your "
                             "provider's or organization's DNS, this is normal"))]
        scored, notes = [s for s in signs if s[0]], [s[1] for s in signs if not s[0]]
        f = add(f"DNS: {ip}", tr(f"DNS-сервер {ip}", f"DNS server {ip}"), [tr(f"Где: {place}", f"Where: {place}")] + notes,
                scored) if scored else None
        conf_rows.append({"area": f"DNS {ip}", "details": place,
                          "state": known or (tr("неизвестный (провайдер?)", "unknown (provider?)") if _addr(ip)
                                             else tr("неверный адрес", "invalid address")),
                          "verdict": SEVERITY_NAME[f.severity] if f else ""})

    # --- прокси
    loop_listen = {}
    for c in conns:
        if c["state"] == "LISTEN" and c["pid"] > 4:
            loop_listen.setdefault(c["lport"], c["pid"])
    for sid, user, _ in reg.users():
        key = rf"HKU\{sid}\{INET}"
        enabled, server, pac = reg.value(key, "ProxyEnable"), reg.value(key, "ProxyServer"), reg.value(key, "AutoConfigURL")
        if isinstance(server, str) and server.strip():
            on = enabled == 1
            for host, port in proxy_hosts(server):
                signs, head, out, subject = list(bl.host(host, port)), [f"{key}: ProxyServer = {server}"], None, \
                    tr(f"Прокси: {host}:{port}", f"Proxy: {host}:{port}")
                a = _addr(host)
                local = host.lower() == "localhost" or (a is not None and a.is_loopback)
                if on and local and live and port in loop_listen:
                    exe, label = who(loop_listen[port])
                    out, subject = out_of(exe), exe or label
                    head.append(tr(f"Порт {port} слушает {label}: {exe or 'путь неизвестен'}",
                                   f"Port {port} is listened on by {label}: {exe or 'path unknown'}"))
                    t = _trust(out)
                    if not _ms(t) and t and (t["status"] != "valid" or os.path.normcase(exe).startswith(
                            os.path.normcase(cmdline.USERS_DIR + "\\"))):
                        signs.append((50, tr("весь трафик браузеров пользователя идёт через эту локальную программу — так "
                                             "работают перехватчики трафика (рекламные модули, банковские трояны); "
                                             "законно — у отладчиков (Fiddler) и веб-защиты антивирусов",
                                             "all of the user's browser traffic goes through this local program, as "
                                             "traffic interceptors do (adware, banking trojans); legitimate for "
                                             "debuggers (Fiddler) and antivirus web protection")))
                f = add(subject, tr(f"Прокси пользователя {user}: {host}:{port}", f"Proxy for user {user}: {host}:{port}"),
                        head, signs, out=out) if signs and on else None
                conf_rows.append({"area": tr(f"Прокси ({user})", f"Proxy ({user})"), "details": f"{host}:{port}",
                                  "state": tr("включён", "enabled") if on else tr("задан, но выключен", "set but disabled"),
                                  "verdict": SEVERITY_NAME[f.severity] if f else ""})
        if isinstance(pac, str) and pac.strip():
            host = urllib.parse.urlsplit(pac.strip()).hostname or ""
            signs = bl.host(host) if host else []
            f = add(f"PAC: {pac}", tr(f"Сценарий настройки прокси (PAC) пользователя {user}",
                                      f"Proxy auto-config script (PAC) for user {user}"),
                    [f"{key}: AutoConfigURL = {pac}"], signs) if signs else None
            conf_rows.append({"area": tr(f"PAC-сценарий прокси ({user})", f"Proxy PAC script ({user})"),
                              "details": pac.strip(), "state": "",
                              "verdict": SEVERITY_NAME[f.severity] if f else ""})

    # --- NRPT: свои DNS-серверы для отдельных доменов
    for base in NRPT:
        for rule in reg.subkeys(base):
            vals = {n.lower(): v for n, v in reg.values(rf"{base}\{rule}")}
            servers = str(vals.get("genericdnsservers") or "").strip()
            ns = vals.get("name")
            ns = ns if isinstance(ns, list) else [str(ns or "")]
            ns = ", ".join(ns[:5]) + (tr(f" и ещё {len(ns) - 5}", f" and {len(ns) - 5} more") if len(ns) > 5 else "")
            if not servers:
                continue
            ips = [_addr(x) for x in re.split(r"[\s;,]+", servers) if x]
            signs = [s for a in ips if a is not None for s in bl.ip(str(a))]
            if any(a is None or a.is_global for a in ips):    # внутренний адрес — DNS внутри VPN (Tailscale и т.п.)
                signs.append((30, tr(f"для имён «{ns}» Windows спрашивает отдельный DNS-сервер {servers} в интернете "
                                     "(правило NRPT) — так можно незаметно подменить отдельные сайты. В организациях так "
                                     "настраивают DirectAccess и VPN — тогда это норма",
                                     f'for the names "{ns}" Windows asks a separate DNS server {servers} on the internet '
                                     "(NRPT rule), which can quietly redirect individual websites. Organizations set "
                                     "this up for DirectAccess and VPN, and then it is normal")))
            f = add(rf"{base}\{rule}", tr(f"Правило DNS (NRPT): {ns or rule}", f"DNS rule (NRPT): {ns or rule}"),
                    [rf"{base}\{rule}"], signs) if signs else None
            conf_rows.append({"area": tr("Правило NRPT", "NRPT rule"), "details": f"{ns} → {servers}",
                              "state": "" if any(a is None or a.is_global for a in ips)
                              else tr("DNS внутри VPN / локальной сети", "DNS inside VPN / local network"),
                              "verdict": SEVERITY_NAME[f.severity] if f else ""})

    # --- инвентарь соединений
    for c in conns:
        if c["pid"] == 0:
            continue
        exe, label = who(c["pid"])
        t = _trust(out_of(exe))
        conn_rows.append({"proto": c["proto"], "local": f"{c['lip']}:{c['lport']}",
                          "remote": f"{c['rip']}:{c['rport']}" if c["rip"] else "", "names": ", ".join(
                              sorted(set(ip_names.get(c["rip"], [])))[:3]), "state": c["state"], "process": label,
                          "path": exe, "signature": trust.signature_text(t) if t else "",
                          "listed": tr("да", "yes") if (c["pid"], c["rip"]) in by_remote else "",
                          "public": bool(c["rip"] and (a := _addr(c["rip"])) and a.is_global),
                          "exposed": c["state"] == "LISTEN" and (a := _addr(c["lip"])) is not None and not a.is_loopback})
    result.findings = findings
    result.inventory["net_config"] = conf_rows
    if live:
        result.inventory["net_conns"] = conn_rows
    result.finished = datetime.now()
    live_stats = {"net_conns": len(conn_rows), "net_listen": sum(len(v) for v in listen.values()),
                  "dns_names": len(dns)} if live else {}
    result.stats = {**live_stats, "net_ioc": bl.count, "findings": len(findings), "skipped": len(result.skipped)}
    result.info = {tr("Сетевые блок-листы", "Network blocklists"):
                   tr(f"записей {bl.count} (ThreatFox — abuse.ch; Spamhaus DROP — © The Spamhaus Project)",
                      f"{bl.count} entries (ThreatFox — abuse.ch; Spamhaus DROP — © The Spamhaus Project)")
                   if bl.count else tr("не загружены", "not loaded")}
    return result
