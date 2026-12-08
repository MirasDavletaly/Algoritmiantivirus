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
from .i18n import Texts, tr
from .models import SEVERITY_NAME, ScanResult, Skipped
from .registry import LiveRegistry
from .verdict import file_verdict

log = logging.getLogger(__name__)

SystemModuleInformation, SystemCodeIntegrityInformation = 11, 103
CI_ENABLED, CI_TESTSIGN, CI_DEBUGMODE, CI_FLIGHTING, CI_HVCI = 0x01, 0x02, 0x80, 0x200, 0x400
SERVICES = r"HKLM\SYSTEM\CurrentControlSet\Services"
CI_CONFIG = r"HKLM\SYSTEM\CurrentControlSet\Control\CI\Config"
START = Texts({0: ("при загрузке (boot)", "at boot"), 1: ("системный (system)", "system"), 2: ("автоматически", "automatic"),
               3: ("по требованию", "on demand"), 4: ("отключён", "disabled")})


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
            forced.append((80, tr("проверка подписи кода ядра выключена — загрузится любой драйвер, в том числе руткит",
                                  "kernel code signature enforcement is off: any driver will load, including a rootkit")))
        if opts & CI_TESTSIGN:
            forced.append((60, tr("включён тестовый режим подписи (bcdedit /set testsigning on): Windows загружает драйверы, "
                                  "подписанные любым самодельным сертификатом. Так ставят руткиты и читы; разработчикам "
                                  "драйверов он нужен — тогда это ожидаемо",
                                  "test signing mode is on (bcdedit /set testsigning on): Windows loads drivers signed "
                                  "with any home-made certificate. Rootkits and cheats are installed this way; driver "
                                  "developers need it, and then it is expected")))
        if opts & CI_DEBUGMODE:
            forced.append((30, tr("включена отладка ядра (bcdedit /debug on): при подключённом отладчике проверка подписи "
                                  "драйверов не мешает загрузке",
                                  "kernel debugging is on (bcdedit /debug on): with a debugger attached, driver "
                                  "signature enforcement does not block loading")))
    if blocklist == 0:
        forced.append((30, tr("список блокировки уязвимых драйверов Microsoft выключен (VulnerableDriverBlocklistEnable = 0) "
                              "— так готовят загрузку уязвимого драйвера; бывает, что его выключают ради старой утилиты",
                              "the Microsoft vulnerable driver blocklist is off (VulnerableDriverBlocklistEnable = 0), "
                              "a way to prepare loading a vulnerable driver; sometimes it is turned off for an old tool")))
    if not forced:
        return []
    f = file_verdict(tr("Параметры проверки подписи драйверов (Code Integrity)",
                        "Driver signature enforcement settings (Code Integrity)"),
                     b"", b"", None, {"yara": [], "pe": None}, forced=forced)
    f.module, f.title, f.action = "drivers", tr("Проверка подписи драйверов ослаблена",
                                                "Driver signature enforcement weakened"), "review"
    return [f]


def ci_info(opts: int | None, blocklist) -> dict:
    if opts is None:
        return {tr("Проверка подписи драйверов", "Driver signature enforcement"): tr("не удалось узнать",
                                                                                    "could not be determined")}
    yes = lambda flag: tr("да", "yes") if opts & flag else tr("нет", "no")
    return {tr("Проверка подписи драйверов", "Driver signature enforcement"):
            tr("включена", "on") if opts & CI_ENABLED else tr("ВЫКЛЮЧЕНА", "OFF"),
            tr("Тестовый режим подписи", "Test signing mode"): yes(CI_TESTSIGN),
            tr("Отладка ядра", "Kernel debugging"): yes(CI_DEBUGMODE),
            tr("Целостность памяти (HVCI)", "Memory integrity (HVCI)"): yes(CI_HVCI),
            tr("Подписи тестовых сборок Microsoft (Insider)", "Microsoft test build signatures (Insider)"): yes(CI_FLIGHTING),
            tr("Список блокировки уязвимых драйверов Microsoft", "Microsoft vulnerable driver blocklist"):
                {0: tr("выключен", "off"), 1: tr("включён", "on")}.get(
                    blocklist, tr("по умолчанию (в Windows 11 включён)", "default (on in Windows 11)"))}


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
            forced.append((60, tr("драйвер загружен в ядро, а файла на диске нет — его удалили после загрузки, поэтому ни "
                                  "подпись, ни содержимое не проверить. Так прячутся руткиты и загрузчики уязвимых "
                                  "драйверов, но так же делают и разовые утилиты (антивирусные сканеры вроде Kaspersky "
                                  "KVRT, Process Explorer): их драйвер остаётся в памяти до перезагрузки. Перезагрузите "
                                  "компьютер: если драйвер после этого снова в списке, а таких утилит вы не запускали — "
                                  "это повод для глубокой проверки (офлайн-режим, этап 9)",
                                  "the driver is loaded into the kernel, but its file is not on disk: it was deleted "
                                  "after loading, so neither its signature nor its content can be checked. Rootkits and "
                                  "vulnerable driver loaders hide this way, but so do one-off tools (antivirus scanners "
                                  "like Kaspersky KVRT, Process Explorer): their driver stays in memory until a restart. "
                                  "Restart the computer: if the driver is still in the list afterwards and you did not "
                                  "run such tools, it is a reason for a deep scan (offline scan)")))
        low = os.path.normcase(real)
        if low.startswith(users) or "\\temp\\" in low:
            forced.append((30, tr(f"драйвер {'загружен' if loaded else 'зарегистрирован'} из профиля пользователя или временной папки — установленные драйверы "
                                  "лежат в System32\\drivers или DriverStore",
                                  f"driver {'loaded' if loaded else 'registered'} from a user profile or a temporary "
                                  "folder; installed drivers live in System32\\drivers or DriverStore")))
        if t and t["status"] in ("unsigned", "bad_digest"):
            forced.append((50, tr("у загруженного драйвера нет действительной подписи — 64-битная Windows такой не "
                                  "загружает, значит проверка подписи драйверов отключена или обойдена",
                                  "the loaded driver has no valid signature; 64-bit Windows does not load such drivers, "
                                  "so driver signature enforcement is off or bypassed")) if loaded else
                          (30, tr("у драйвера нет действительной подписи — 64-битная Windows загрузит его, только если "
                                  "проверка подписи драйверов отключена или обойдена",
                                  "the driver has no valid signature; 64-bit Windows loads it only if driver signature "
                                  "enforcement is off or bypassed")))
        if out is not None and out.skipped:
            skipped.append(out.skipped)
        finding, allowed = files.context_verdict(scanner, real, out, [], forced, driver_hit=hit)
        if finding:
            finding.module = "drivers"
            bad = hit and hit["category"] == "malicious"
            finding.title = (tr(f"Драйвер {os.path.basename(path)}", f"Driver {os.path.basename(path)}") +
                             (tr(f" (служба {svc})", f" (service {svc})") if svc else "") +
                             (tr(f" — {'вредоносный' if bad else 'уязвимый'} (LOLDrivers)",
                                 f" — {'malicious' if bad else 'vulnerable'} (LOLDrivers)") if hit else ""))
            head = [tr(f"{'Загружен в ядро' if loaded else 'Файл драйвера'}: {path}",
                       f"{'Loaded into the kernel' if loaded else 'Driver file'}: {path}") +
                    (tr(" — файл не найден", " — file not found") if missing else "") +
                    (tr(f" (копия {real} для аварийного дампа)", f" (copy {real} kept for crash dumps)") if real != path else ""),
                    tr(f"Служба: {svc}, запуск {START.get(start, start)}", f"Service: {svc}, start: {START.get(start, start)}") +
                    (tr(f"; в записи службы другой путь: {other}", f"; the service entry has a different path: {other}")
                     if other else "") if svc else
                    tr("Служба: не найдена (драйвер загрузил другой драйвер или запись службы удалена после загрузки)",
                       "Service: not found (another driver loaded this driver, or the service entry was deleted after "
                       "loading)")]
            finding.reasons[:0] = head
            findings.append(finding)
        inventory.append({
            "name": os.path.basename(path), "path": path if real == path else tr(f"{path} → копия {real}", f"{path} → copy {real}"),
            "service": svc + (f" ({other})" if other else ""), "start": START.get(start, ""),
            "signature": trust.signature_text(t), "ms": ms and not finding,
            "sha256": out.sha256.hex() if out and out.sha256 else "",
            "status": tr("файл не найден", "file not found") if missing else (
                tr("не проверен", "not scanned") if out is not None and analysis is None else ""),
            "lol": tr(f"{hit['name']} ({'вредоносный' if hit['category'] == 'malicious' else 'уязвимый'})",
                      f"{hit['name']} ({'malicious' if hit['category'] == 'malicious' else 'vulnerable'})") if hit else "",
            "verdict": SEVERITY_NAME[finding.severity] if finding else (tr("разрешён", "allowed") if allowed else ""),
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
        result.skipped.append(Skipped(tr("список драйверов ядра", "kernel driver list"),
                                      tr(f"не получен: {e}", f"not available: {e}")))
    scanner = files.FileScanner(db, yara_engine, quick_filter=False, max_size=max_size, use_cache=use_cache,
                                dedup_links=False)
    result.findings, result.skipped[len(result.skipped):], inventory, cache = \
        evaluate(paths, driver_services(reg), scanner, workers)
    db.cache_put_many(cache)
    opts, blocklist = code_integrity(), reg.value(CI_CONFIG, "VulnerableDriverBlocklistEnable")
    result.findings += ci_findings(opts, blocklist)
    result.info = ci_info(opts, blocklist)
    result.skipped += [Skipped(p, tr("раздел реестра не прочитан (нет доступа)", "registry key could not be read (access denied)"))
                       for p in dict.fromkeys(reg.denied)]
    result.inventory["drivers"] = inventory
    result.finished = datetime.now()
    result.stats = {"drivers": len(inventory), "drivers_lol": sum(1 for i in inventory if i["lol"]),
                    "findings": len(result.findings), "skipped": len(result.skipped)}
    return result
