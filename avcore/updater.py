"""Обновление баз: хеши MalwareBazaar (abuse.ch), правила YARA Forge, список драйверов LOLDrivers, сетевые блок-листы."""
import csv
import io
import json
import logging
import os
import tempfile
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from collections.abc import Iterable, Iterator
from datetime import datetime, timedelta, timezone
from pathlib import Path

import yara

from .db import Database

log = logging.getLogger(__name__)

# Ключ передаётся в пути URL (так требует API v2) — поэтому URL никогда не логируется.
MB_EXPORT = "https://mb-api.abuse.ch/v2/files/exports/{key}/{name}"
YARA_FORGE = "https://github.com/YARAHQ/yara-forge/releases/latest/download/yara-forge-rules-{pkg}.zip"
YARA_PACKAGES = ("core", "extended", "full")
LOLDRIVERS = "https://www.loldrivers.io/api/drivers.json"     # без ключа; ~36 МБ JSON
USER_AGENT = "avcore-updater/0.1"
# Полный дамп abuse.ch отдаёт не больше 4 раз в сутки на аккаунт: качаем его раз в сутки, между — recent.csv (48 ч).
FULL_INTERVAL = timedelta(hours=24)
MB_COLUMNS = ["first_seen_utc", "sha256_hash", "md5_hash", "sha1_hash", "reporter", "file_name",
              "file_type_guess", "mime_type", "signature", "clamav", "vtpercent", "imphash", "ssdeep", "tlsh"]


# Пределы: сервер (или тот, кто его подменил) не должен заполнить диск или память. С запасом к настоящим размерам:
# полный дамп MalwareBazaar — сотни МБ в архиве, правила YARA Forge full — десятки МБ.
MAX_DOWNLOAD = 2 << 30          # ответ сервера
MAX_STREAMED = 8 << 30          # CSV в архиве: читается потоком, предел — от zip-бомбы
MAX_IN_MEMORY = 512 << 20       # файл правил в архиве: читается в память целиком


class UpdateError(Exception):
    pass


class _HttpsOnly(urllib.request.HTTPRedirectHandler):
    """urllib по умолчанию идёт и по перенаправлению https → http, а данные по http подменяются в пути."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        scheme = urllib.parse.urlsplit(newurl).scheme.lower()
        if scheme != "https":                   # адрес не в тексте ошибки: в пути запроса бывает ключ abuse.ch
            raise UpdateError(f"сервер перенаправил загрузку на {scheme}:// — разрешён только https")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


_opener = urllib.request.build_opener(_HttpsOnly)


def download(url: str, dest: Path, label: str) -> Path:
    tmp = dest.with_name(dest.name + ".part")
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with _opener.open(req, timeout=60) as resp, open(tmp, "wb") as out:
            got = 0
            while chunk := resp.read(1 << 20):
                got += len(chunk)
                if got > MAX_DOWNLOAD:
                    raise UpdateError(f"{label}: ответ больше {MAX_DOWNLOAD >> 20} МБ — не загружен")
                out.write(chunk)
    except UpdateError:
        tmp.unlink(missing_ok=True)
        raise
    except urllib.error.HTTPError as e:
        if e.code == 429:
            raise UpdateError(f"{label}: суточный лимит загрузок исчерпан, повторите через "
                              f"{e.headers.get('Retry-After', '?')} с") from None
        if e.code in (401, 403):
            raise UpdateError(f"{label}: доступ запрещён (HTTP {e.code})"
                              + (" — ключ abuse.ch не принят" if "abuse.ch" in url else "")) from None
        raise UpdateError(f"{label}: сервер ответил HTTP {e.code}") from None
    except (urllib.error.URLError, TimeoutError) as e:
        raise UpdateError(f"{label}: сеть недоступна ({getattr(e, 'reason', e)})") from None
    os.replace(tmp, dest)
    return dest


def _lines(path: Path) -> Iterator[str]:
    if path.suffix.lower() != ".zip":
        with open(path, encoding="utf-8", errors="replace", newline="") as fh:
            yield from fh
        return
    try:
        zf = zipfile.ZipFile(path)
    except zipfile.BadZipFile:                     # страница ошибки или обрыв вместо архива — не роняет всё обновление
        raise UpdateError(f"{path.name}: сервер прислал не zip-архив — повторите обновление позже") from None
    with zf:
        member = next((n for n in zf.namelist() if n.lower().endswith((".csv", ".txt"))), None)
        if member is None:
            raise UpdateError(f"в архиве {path.name} нет CSV")
        if zf.getinfo(member).file_size > MAX_STREAMED:   # zipfile не отдаёт больше объявленного размера
            raise UpdateError(f"{member} в {path.name}: больше {MAX_STREAMED >> 30} ГБ — не читается")
        try:
            raw = zf.open(member)
        except RuntimeError:                       # архивы abuse.ch бывают с паролем "infected"
            raw = zf.open(member, pwd=b"infected")
        with io.TextIOWrapper(raw, encoding="utf-8", errors="replace", newline="") as fh:
            yield from fh


def _hex(rec: list[str], i: int | None, length: int) -> bytes | None:
    if i is None or i >= len(rec):
        return None
    v = rec[i].strip().lower()
    if len(v) != length:
        return None
    try:
        return bytes.fromhex(v)
    except ValueError:
        return None


def parse_mb_csv(lines: Iterable[str]) -> Iterator[tuple[bytes | None, bytes | None, str]]:
    """CSV MalwareBazaar → (sha256, md5, семейство). Заголовок берётся из строки-комментария с 'sha256_hash'."""
    columns = MB_COLUMNS

    def data_lines():
        nonlocal columns
        for line in lines:
            if line.startswith("#"):
                if "sha256_hash" in line:
                    columns = [c.strip() for c in next(csv.reader([line.lstrip("# \t")], skipinitialspace=True))]
            elif line.strip():
                yield line

    idx = None
    for rec in csv.reader(data_lines(), skipinitialspace=True):
        if idx is None:
            idx = {c: (columns.index(c) if c in columns else None) for c in ("sha256_hash", "md5_hash", "signature")}
        sha256 = _hex(rec, idx["sha256_hash"], 64)
        md5 = _hex(rec, idx["md5_hash"], 32)
        i = idx["signature"]
        sig = rec[i].strip() if i is not None and i < len(rec) else ""
        if sig.lower() in ("n/a", "null", "none", ""):
            sig = ""
        if sha256 or md5:
            yield sha256, md5, sig


def update_hashes(db: Database, key: str, work_dir: Path, force_full: bool = False) -> dict:
    if not key:
        raise UpdateError("Нужен бесплатный Auth-Key abuse.ch: зарегистрируйтесь на https://auth.abuse.ch/ "
                          "и укажите ключ (в окне: «Настройки», в консоли: avscan update --key ВАШ_КЛЮЧ)")
    now = datetime.now(timezone.utc)
    last_full = db.get_meta("mb_full_at")
    full = force_full or not last_full or now - datetime.fromisoformat(last_full) > FULL_INTERVAL
    name = "full.csv.zip" if full else "recent.csv"
    url = MB_EXPORT.format(key=urllib.parse.quote(key, safe=""), name=name)

    with tempfile.TemporaryDirectory(dir=work_dir) as tmp:
        path = download(url, Path(tmp) / name, f"MalwareBazaar {name}")
        parsed = 0

        def rows():
            nonlocal parsed
            for sha256, md5, sig in parse_mb_csv(_lines(path)):
                parsed += 1
                for h in (sha256, md5):
                    if h:
                        yield h, sig, "MalwareBazaar"

        added = db.add_hashes(rows())
        if parsed == 0:
            head = path.read_bytes()[:300].decode("utf-8", "replace").replace(key, "***")
            raise UpdateError(f"MalwareBazaar вернул не CSV: {head!r}")

    db.set_meta("mb_full_at" if full else "mb_recent_at", now.isoformat())
    return {"file": name, "records": parsed, "added": added, "total": db.hash_count()}


def parse_cscb(lines: Iterable[str]) -> Iterator[tuple[bytes, str, str]]:
    """Code Signing Certificate Blocklist → (отпечаток, имя подписанта, причина). Колонки ищутся по заголовку."""
    columns: list[str] | None = None
    idx: dict[str, int | None] = {}
    for line in lines:
        body = line.lstrip("# \t") if line.startswith("#") else line
        if not body.strip():
            continue
        rec = next(csv.reader([body], skipinitialspace=True))
        lowered = [c.strip().lower() for c in rec]
        if any("thumbprint" in c for c in lowered) and not any(len(c) in (40, 64) and _is_hex(c) for c in lowered):
            columns = lowered
            pick = lambda pred: next((i for i, c in enumerate(columns) if pred(c)), None)
            idx = {"thumb": pick(lambda c: "thumbprint" in c and "algorithm" not in c),
                   "name": pick(lambda c: "subject" in c), "reason": pick(lambda c: "reason" in c)}
            continue
        if line.startswith("#") or columns is None or idx["thumb"] is None or idx["thumb"] >= len(rec):
            continue
        thumb = rec[idx["thumb"]].strip().lower().replace(":", "")
        if len(thumb) not in (40, 64) or not _is_hex(thumb):
            continue
        get = lambda k: rec[idx[k]].strip() if idx[k] is not None and idx[k] < len(rec) else ""
        yield bytes.fromhex(thumb), get("name"), get("reason") or "в блок-листе abuse.ch"


def _is_hex(s: str) -> bool:
    try:
        bytes.fromhex(s)
        return True
    except ValueError:
        return False


def update_certs(db: Database, key: str, work_dir: Path) -> int:
    if not key:
        raise UpdateError("нужен Auth-Key abuse.ch (см. avscan update --key)")
    url = MB_EXPORT.format(key=urllib.parse.quote(key, safe=""), name="cscb.csv")
    with tempfile.TemporaryDirectory(dir=work_dir) as tmp:
        path = download(url, Path(tmp) / "cscb.csv", "MalwareBazaar cscb.csv")
        rows = list(parse_cscb(_lines(path)))
    if not rows:
        raise UpdateError("cscb.csv: не найдено ни одного отпечатка (формат изменился?)")
    db.replace_certs(rows)
    db.set_meta("cscb_at", datetime.now(timezone.utc).isoformat(timespec="seconds"))
    return len(rows)


def parse_loldrivers(entries: list) -> list[tuple[bytes, str, str, str, int]]:
    """drivers.json LOLDrivers → (хеш, имя, malicious|vulnerable, Id записи, подтверждена). Берутся SHA-256 и MD5
    файла и SHA-256 Authentihash (SHA-1 сканер не считает). Вредоносные записи — первыми (см. Database.replace_drivers)."""
    rows = []
    for e in sorted((e for e in entries if isinstance(e, dict)), key=lambda e: e.get("Category") != "malicious"):
        category = "malicious" if e.get("Category") == "malicious" else "vulnerable"
        verified = int(str(e.get("Verified")).lower() == "true")
        tag = next(iter(e.get("Tags") or []), "")
        for s in e.get("KnownVulnerableSamples") or []:
            if not isinstance(s, dict):
                continue
            name = (s.get("ResearchEvidence") or {}).get("Filename") or tag or ""
            auth = s.get("Authentihash") if isinstance(s.get("Authentihash"), dict) else {}
            for v, n in ((s.get("SHA256"), 64), (s.get("MD5"), 32), (auth.get("SHA256"), 64)):
                v = v.strip().lower() if isinstance(v, str) else ""
                if len(v) == n and _is_hex(v):
                    rows.append((bytes.fromhex(v), str(name), category, str(e.get("Id", "")), verified))
    return rows


def update_loldrivers(db: Database, work_dir: Path) -> int:
    with tempfile.TemporaryDirectory(dir=work_dir) as tmp:
        path = download(LOLDRIVERS, Path(tmp) / "drivers.json", "LOLDrivers")
        try:
            entries = json.loads(path.read_bytes())
        except ValueError as e:
            raise UpdateError(f"LOLDrivers: ответ не JSON ({e})") from None
    rows = parse_loldrivers(entries if isinstance(entries, list) else [])
    if not rows:
        raise UpdateError("LOLDrivers: в списке нет ни одного хеша (формат изменился?)")
    db.set_meta("loldrivers_at", datetime.now(timezone.utc).isoformat(timespec="seconds"))
    return db.replace_drivers(rows)


def update_yara(rules_dir: Path, package: str) -> Path:
    if package not in YARA_PACKAGES:
        raise UpdateError(f"неизвестный пакет YARA Forge: {package} (есть {', '.join(YARA_PACKAGES)})")
    rules_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=rules_dir.parent) as tmp:
        z = download(YARA_FORGE.format(pkg=package), Path(tmp) / "yara-forge.zip", "YARA Forge")
        with zipfile.ZipFile(z) as zf:
            member = next((n for n in zf.namelist() if n.lower().endswith(".yar")), None)
            if member is None:
                raise UpdateError("в архиве YARA Forge нет .yar")
            if zf.getinfo(member).file_size > MAX_IN_MEMORY:
                raise UpdateError(f"{member} в архиве YARA Forge больше {MAX_IN_MEMORY >> 20} МБ — не читается")
            data = zf.read(member)
    try:   # не подменяем рабочие правила сломанными
        yara.compile(source=data.decode("utf-8", "replace"), includes=False)
    except yara.Error as e:
        raise UpdateError(f"правила YARA Forge не компилируются: {e}") from None
    dest = rules_dir / f"yara-forge-{package}.yar"
    tmp_dest = dest.with_suffix(".tmp")
    tmp_dest.write_bytes(data)
    os.replace(tmp_dest, dest)
    for old in rules_dir.glob("yara-forge-*.yar"):   # один пакет за раз, иначе правила дублируются
        if old != dest:
            old.unlink()
    return dest


# --- сетевые блок-листы (этап 10)
THREATFOX_EXPORT = "https://threatfox-api.abuse.ch/v2/files/exports/{key}/full.csv.zip"   # IOC за 6 месяцев
SPAMHAUS_DROP = ("https://www.spamhaus.org/drop/drop_v4.json", "https://www.spamhaus.org/drop/drop_v6.json")
DROP_INTERVAL = timedelta(hours=20)      # Spamhaus просит качать DROP не чаще раза в сутки
TF_COLUMNS = ["first_seen_utc", "ioc_id", "ioc_value", "ioc_type", "threat_type", "fk_malware", "malware_alias",
              "malware_printable", "last_seen_utc", "confidence_level", "reference", "tags", "anonymous", "reporter"]


def _ip(text: str) -> str:
    import ipaddress
    a = ipaddress.ip_address(text.strip().strip("[]"))
    return str(a.ipv4_mapped or a) if a.version == 6 else str(a)


def parse_threatfox(lines: Iterable[str]) -> Iterator[tuple[str, str, str]]:
    """CSV-экспорт ThreatFox → (значение, kind, угроза): ip:port → ipport и ip, domain → domain. URL не берутся:
    среди их адресов много взломанных законных сайтов и хостингов (github, discord) — ложные находки."""
    cols, data = TF_COLUMNS, []
    for line in lines:
        s = line.strip()
        if s.startswith("#"):
            if '"ioc_value"' in s:
                cols = next(csv.reader([s.lstrip("# ")], skipinitialspace=True))
            continue
        if s:
            data.append(s)
    for rec in csv.reader(data, skipinitialspace=True):
        r = dict(zip(cols, rec))
        value, kind = r.get("ioc_value", "").strip(), r.get("ioc_type", "").strip()
        threat = f"{r.get('malware_printable') or r.get('fk_malware') or '?'} ({r.get('threat_type', '?')}" + \
                 (f", достоверность {r['confidence_level']}%" if r.get("confidence_level") else "") + ")"
        try:
            if kind == "ip:port":
                host, _, port = value.rpartition(":")
                ip = _ip(host)
                yield f"{ip}:{int(port)}", "ipport", threat
                yield ip, "ip", threat
            elif kind == "domain" and "." in value:
                yield value.lower().rstrip("."), "domain", threat
        except ValueError:
            continue


def parse_drop(lines: Iterable[str]) -> Iterator[tuple[str, str, str]]:
    """Spamhaus DROP (JSON по строке на запись) → (сеть CIDR, "net", номер SBL)."""
    import ipaddress
    for line in lines:
        try:
            obj = json.loads(line)
            yield str(ipaddress.ip_network(obj["cidr"], strict=False)), "net", f"Spamhaus DROP {obj.get('sblid', '')}".strip()
        except (ValueError, KeyError, TypeError):
            continue                                  # строка метаданных или мусор


def update_network(db: Database, key: str, work_dir: Path, force: bool = False) -> dict:
    """ThreatFox (нужен ключ abuse.ch) и Spamhaus DROP (без ключа, не чаще раза в сутки) → {источник: записей | текст}."""
    out = {}
    with tempfile.TemporaryDirectory(dir=work_dir) as tmp:
        if key:
            path = download(THREATFOX_EXPORT.format(key=urllib.parse.quote(key, safe="")), Path(tmp) / "threatfox.zip",
                            "ThreatFox")
            rows = list(parse_threatfox(_lines(path)))
            if not rows:
                raise UpdateError("ThreatFox: в экспорте нет ни одного адреса или домена (формат изменился?)")
            out["ThreatFox"] = db.replace_net("threatfox", rows)
            db.set_meta("threatfox_at", datetime.now(timezone.utc).isoformat(timespec="seconds"))
        else:
            out["ThreatFox"] = "пропущен — нужен Auth-Key abuse.ch (avscan update --key КЛЮЧ)"
        last = db.get_meta("drop_at")
        if not force and last and datetime.now(timezone.utc) - datetime.fromisoformat(last) < DROP_INTERVAL:
            out["Spamhaus DROP"] = "обновлён меньше суток назад — Spamhaus просит не качать чаще"
        else:
            rows = []
            for i, url in enumerate(SPAMHAUS_DROP):
                rows += parse_drop(_lines(download(url, Path(tmp) / f"drop{i}.json", "Spamhaus DROP")))
            if not rows:
                raise UpdateError("Spamhaus DROP: в списке нет ни одной сети (формат изменился?)")
            out["Spamhaus DROP"] = db.replace_net("spamhaus-drop", rows)
            db.set_meta("drop_at", datetime.now(timezone.utc).isoformat(timespec="seconds"))
    return out
