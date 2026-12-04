"""Драйверы ядра (этап 6): что загружено в ядро, чем подписано, есть ли файл на диске, нет ли его в списке
известных уязвимых и вредоносных драйверов (LOLDrivers, атаки BYOVD).

Из пользовательского режима видно: список загруженных модулей ядра (NtQuerySystemInformation — тот же список,
что у EnumDeviceDrivers; без прав — без адресов), файлы драйверов, службы, параметры проверки подписи
(Code Integrity). Не видно: перехваты внутри ядра (SSDT, IRP, inline), зарегистрированные callbacks, драйверы,
удалившие себя из списка, и код, загруженный в ядро вручную (kdmapper) — для этого нужен собственный драйвер
(необязательный этап 15). Модуль только читает.
"""
import ctypes
import logging
import os
import struct
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime

from . import cmdline, files, memory, trust
from .models import SEVERITY_RU, ScanResult, Severity, Skipped
from .registry import LiveRegistry
from .verdict import file_verdict

log = logging.getLogger(__name__)

SystemModuleInformation, SystemCodeIntegrityInformation = 11, 103
CI_ENABLED, CI_TESTSIGN, CI_DEBUGMODE, CI_FLIGHTING, CI_HVCI = 0x01, 0x02, 0x80, 0x200, 0x400
SERVICES = r"HKLM\SYSTEM\CurrentControlSet\Services"
CI_CONFIG = r"HKLM\SYSTEM\CurrentControlSet\Control\CI\Config"
START = {0: "при загрузке (boot)", 1: "системный (system)", 2: "автоматически", 3: "по требованию", 4: "отключён"}
CI_TITLE = "Параметры проверки подписи драйверов (Code Integrity)"


def kernel_modules() -> list[str]:
    """Пути загруженных модулей ядра в порядке загрузки — как их сообщает ядро (\\SystemRoot\\…, \\??\\C:\\…)."""
    raw = memory.system_info(SystemModuleInformation)
    count = struct.unpack_from("<I", raw)[0]
    # RTL_PROCESS_MODULE_INFORMATION (x64): 296 байт, FullPathName — ANSI, 256 байт со смещения 40
    return [raw[8 + 296 * i + 40:8 + 296 * i + 296].split(b"\0")[0].decode("mbcs", "replace") for i in range(count)]


def code_integrity() -> int | None:
    """Флаги CodeIntegrityOptions (CI_*) или None, если не узнать."""
    buf = ctypes.create_string_buffer(struct.pack("<II", 8, 0))
    if memory.ntdll.NtQuerySystemInformation(SystemCodeIntegrityInformation, buf, 8, None) < 0:
        return None
    return struct.unpack_from("<I", buf.raw, 4)[0]


def win32_path(path: str) -> str:
    r"""\SystemRoot\…, \??\C:\…, \Device\HarddiskVolume3\…, \Windows\…, System32\… → обычный путь."""
    if path.lower().startswith("\\device\\"):
        return memory.dos_path(path)
    p = cmdline.normalize(path)
    if p.lower().startswith("\\windows\\"):
        p = os.path.join(cmdline.ROOT, p[1:])
    return p


def dump_original(path: str, loaded: list[str]) -> str:
    """dump_X.sys / hiber_X.sys — копии драйверов дискового стека, которые ядро держит в памяти для аварийного
    дампа и гибернации (crashdmp.sys); своего файла у них не бывает. → путь к исходному драйверу X или ""."""
    base = os.path.basename(path).lower()
    prefix = next((p for p in ("dump_", "hiber_") if base.startswith(p)), "")
    if not prefix:
        return ""
    name = base[len(prefix):]
    cands = [p for p in loaded if os.path.basename(p).lower() == name] + [os.path.join(cmdline.SYSTEM32, "drivers", name)]
    return next((c for c in cands if os.path.isfile(c)), "")


def driver_services(reg) -> dict[str, tuple[str, int | None, str]]:
    """{путь к файлу (normcase): (имя службы, Start, путь)} для служб-драйверов (Type 1, 2, 4, 8)."""
    out = {}
    for svc in reg.subkeys(SERVICES):
        key = f"{SERVICES}\\{svc}"
        typ = reg.value(key, "Type")
        if not isinstance(typ, int) or typ >= 0x10:
            continue
        image = reg.value(key, "ImagePath")
        image = image.strip() if isinstance(image, str) and image.strip() else rf"System32\drivers\{svc}.sys"
        start = reg.value(key, "Start")
        path = win32_path(cmdline.expand(image))
        out.setdefault(os.path.normcase(path), (svc, start if isinstance(start, int) else None, path))
    return out


def ci_findings(opts: int | None, blocklist) -> list:
    """Находка, если проверка подписи драйверов ослаблена. blocklist — VulnerableDriverBlocklistEnable."""
    forced = []
    if opts is not None:
        if not opts & CI_ENABLED:
            forced.append((80, "проверка подписи кода ядра выключена — загрузится любой драйвер, в том числе руткит"))
        if opts & CI_TESTSIGN:
            forced.append((60, "включён тестовый режим подписи (bcdedit /set testsigning on): Windows загружает драйверы, "
                               "подписанные любым самодельным сертификатом. Так ставят руткиты и читы; разработчикам "
                               "драйверов он нужен — тогда это ожидаемо"))
        if opts & CI_DEBUGMODE:
            forced.append((30, "включена отладка ядра (bcdedit /debug on): при подключённом отладчике проверка подписи "
                               "драйверов не мешает загрузке"))
    if blocklist == 0:
        forced.append((30, "список блокировки уязвимых драйверов Microsoft выключен (VulnerableDriverBlocklistEnable = 0) "
                           "— так готовят загрузку уязвимого драйвера; бывает, что его выключают ради старой утилиты"))
    if not forced:
        return []
    f = file_verdict(CI_TITLE, b"", b"", None, {"yara": [], "pe": None}, forced=forced)
    f.module, f.title, f.action = "drivers", "Проверка подписи драйверов ослаблена", "review"
    return [f]


def ci_info(opts: int | None, blocklist) -> dict:
    if opts is None:
        return {"Проверка подписи драйверов": "не удалось узнать"}
    yes = lambda flag: "да" if opts & flag else "нет"
    return {"Проверка подписи драйверов": "включена" if opts & CI_ENABLED else "ВЫКЛЮЧЕНА",
            "Тестовый режим подписи": yes(CI_TESTSIGN), "Отладка ядра": yes(CI_DEBUGMODE),
            "Целостность памяти (HVCI)": yes(CI_HVCI),
            "Подписи тестовых сборок Microsoft (Insider)": yes(CI_FLIGHTING),
            "Список блокировки уязвимых драйверов Microsoft": {0: "выключен", 1: "включён"}.get(
                blocklist, "по умолчанию (в Windows 11 включён)")}


def evaluate(paths: list[str], services: dict, scanner: files.FileScanner, workers: int, loaded: bool = True):
    """Драйверы → (находки, не удалось проверить, инвентарь, записи кэша). loaded=False — офлайн: это файлы
    служб-драйверов выключенной системы, а не загруженные модули."""
    uniq = list(dict.fromkeys(paths))

    def check(path):
        real = (dump_original(path, uniq) or path) if files.missing(path) else path
        out, _ = files.inspect_file(scanner, real)
        auth = b""
        if out is not None and out.analysis is not None:
            try:      # Authentihash — хеш кода без подписи: совпадает и у переподписанной копии драйвера
                auth = trust.authentihash(files.to_long(real))
            except OSError:
                pass
        return real, out, auth

    with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="drivers") as pool:
        checked = list(pool.map(check, uniq))
    findings, skipped, inventory = [], [], []
    users = os.path.normcase(cmdline.USERS_DIR + "\\")
    by_name = {}
    for key, val in services.items():
        by_name.setdefault(os.path.basename(key), val)
    for path, (real, out, auth) in zip(uniq, checked):
        analysis = out.analysis if out else None
        t = ((analysis or {}).get("pe") or {}).get("trust")
        ms = bool(t and t["status"] == "valid" and t.get("ms"))
        # служба ищется по пути, затем по имени файла: бывает, что ядро сообщает один путь, а в службе другой
        svc, start, svc_path = (services.get(os.path.normcase(path))
                                or by_name.get(os.path.basename(os.path.normcase(path))) or ("", None, ""))
        other = svc_path if svc and os.path.normcase(svc_path) != os.path.normcase(path) else ""
        missing = out is None and files.missing(real)
        hit = scanner.db.lookup_driver(out.sha256, out.md5, auth) if out and out.sha256 else None
        forced = []
        if missing and loaded:
            forced.append((60, "драйвер загружен в ядро, а файла на диске нет — его удалили после загрузки, поэтому ни "
                               "подпись, ни содержимое не проверить. Так прячутся руткиты и загрузчики уязвимых "
                               "драйверов, но так же делают и разовые утилиты (антивирусные сканеры вроде Kaspersky "
                               "KVRT, Process Explorer): их драйвер остаётся в памяти до перезагрузки. Перезагрузите "
                               "компьютер: если драйвер после этого снова в списке, а таких утилит вы не запускали — "
                               "это повод для глубокой проверки (офлайн-режим, этап 9)"))
        low = os.path.normcase(real)
        if low.startswith(users) or "\\temp\\" in low:
            forced.append((30, f"драйвер {'загружен' if loaded else 'зарегистрирован'} из профиля пользователя или временной папки — установленные драйверы "
                               "лежат в System32\\drivers или DriverStore"))
        if t and t["status"] in ("unsigned", "bad_digest"):
            forced.append((50, "у загруженного драйвера нет действительной подписи — 64-битная Windows такой не "
                               "загружает, значит проверка подписи драйверов отключена или обойдена") if loaded else
                          (30, "у драйвера нет действительной подписи — 64-битная Windows загрузит его, только если "
                               "проверка подписи драйверов отключена или обойдена"))
        if hit and hit["category"] == "vulnerable" and loaded:
            forced.append((20, "этот уязвимый драйвер сейчас загружен в ядро — воспользоваться им можно немедленно"))
        if out is not None and out.skipped:
            skipped.append(out.skipped)
        finding, allowed = files.context_verdict(scanner, real, out, [], forced, driver_hit=hit)
        if finding:
            finding.module = "drivers"
            finding.title = (f"Драйвер {os.path.basename(path)}" + (f" (служба {svc})" if svc else "") +
                             (f" — {'вредоносный' if hit['category'] == 'malicious' else 'уязвимый'} (LOLDrivers)"
                              if hit else ""))
            head = [f"{'Загружен в ядро' if loaded else 'Файл драйвера'}: {path}" + (" — файл не найден" if missing else "") +
                    (f" (копия {real} для аварийного дампа)" if real != path else ""),
                    f"Служба: {svc}, запуск {START.get(start, start)}" +
                    (f"; в записи службы другой путь: {other}" if other else "") if svc else
                    "Служба: не найдена (драйвер загрузил другой драйвер или запись службы удалена после загрузки)"]
            finding.reasons[:0] = head
            findings.append(finding)
        inventory.append({
            "name": os.path.basename(path), "path": path if real == path else f"{path} → копия {real}",
            "service": svc + (f" ({other})" if other else ""), "start": START.get(start, ""),
            "signature": trust.signature_text(t), "ms": ms and not finding,
            "sha256": out.sha256.hex() if out and out.sha256 else "",
            "status": "файл не найден" if missing else ("не проверен" if out is not None and analysis is None else ""),
            "lol": f"{hit['name']} ({'вредоносный' if hit['category'] == 'malicious' else 'уязвимый'})" if hit else "",
            "verdict": SEVERITY_RU[finding.severity] if finding else ("разрешён" if allowed else ""),
        })
    cache = [out.cache for _, out, _ in checked if out and out.cache]
    return findings, skipped, inventory, cache


def scan(db, yara_engine, *, max_size: int, workers: int, use_cache: bool = True, reg=None) -> ScanResult:
    result = ScanResult(profile="drivers", started=datetime.now())
    reg = reg or LiveRegistry()
    try:
        paths = [win32_path(p) for p in kernel_modules()]
    except OSError as e:
        paths = []
        result.skipped.append(Skipped("список драйверов ядра", f"не получен: {e}"))
    scanner = files.FileScanner(db, yara_engine, quick_filter=False, max_size=max_size, use_cache=use_cache,
                                dedup_links=False)
    result.findings, result.skipped[len(result.skipped):], inventory, cache = \
        evaluate(paths, driver_services(reg), scanner, workers)
    db.cache_put_many(cache)
    opts, blocklist = code_integrity(), reg.value(CI_CONFIG, "VulnerableDriverBlocklistEnable")
    result.findings += ci_findings(opts, blocklist)
    result.info = ci_info(opts, blocklist)
    result.skipped += [Skipped(p, "раздел реестра не прочитан (нет доступа)") for p in dict.fromkeys(reg.denied)]
    result.inventory["drivers"] = inventory
    result.finished = datetime.now()
    result.stats = {"drivers": len(inventory), "drivers_lol": sum(1 for i in inventory if i["lol"]),
                    "findings": len(result.findings), "skipped": len(result.skipped)}
    return result
