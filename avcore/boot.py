"""Загрузочные области (этап 8): то, что выполняется раньше Windows и поэтому не видно ни одному антивирусу
внутри неё, — место буткитов.

  * MBR (сектор 0 диска): код загрузки сравнивается с эталонным кодом Windows, который лежит в её же файлах
    (bootsect.exe, vdsutil.dll…), и с известными загрузчиками; данные в неразмеченной области в начале диска;
  * GPT: контрольные суммы основной и резервной таблиц, их совпадение; разделы на диске ↔ разделы, которые
    показывает Windows (cross-view);
  * VBR (начало тома NTFS, 16 секторов): код загрузки ↔ эталон Windows (untfs.dll, bootsect.exe…);
  * раздел EFI (ESP): каждый файл проверяется сканером; исполняемые — по подписи: посторонний или неподписанный
    загрузчик (ESPecter, FinSpy, BlackLotus) — находка;
  * записи загрузки UEFI (BootOrder/Boot####): какой файл запускает прошивка; Secure Boot и тип прошивки.
Чтение диска и раздела EFI — только от администратора. Модуль только читает: ничего не записывает на диск.
"""
import ctypes
import logging
import os
import struct
import uuid
import zlib
from ctypes import wintypes
from datetime import datetime
from functools import lru_cache

from . import cmdline, files, rawdisk, trust, winapi
from .models import SEVERITY_RU, ScanResult, Skipped
from .registry import LiveRegistry
from .verdict import file_verdict

log = logging.getLogger(__name__)

k32 = ctypes.WinDLL("kernel32", use_last_error=True)
H, DW = wintypes.HANDLE, wintypes.DWORD
k32.CreateFileW.restype = H
k32.CreateFileW.argtypes = [wintypes.LPCWSTR, DW, DW, wintypes.LPVOID, DW, DW, H]
k32.DeviceIoControl.argtypes = [H, DW, wintypes.LPVOID, DW, wintypes.LPVOID, DW, ctypes.POINTER(DW), wintypes.LPVOID]
k32.CloseHandle.argtypes = [H]
k32.FindFirstVolumeW.restype = H
k32.FindFirstVolumeW.argtypes = [wintypes.LPWSTR, DW]
k32.FindNextVolumeW.argtypes = [H, wintypes.LPWSTR, DW]
k32.FindVolumeClose.argtypes = [H]
k32.GetVolumePathNamesForVolumeNameW.argtypes = [wintypes.LPCWSTR, wintypes.LPWSTR, DW, ctypes.POINTER(DW)]
k32.GetFirmwareType.argtypes = [ctypes.POINTER(DW)]
k32.GetFirmwareEnvironmentVariableExW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR, ctypes.c_void_p, DW,
                                                  ctypes.POINTER(DW)]
k32.GetFirmwareEnvironmentVariableExW.restype = DW
INVALID = H(-1).value
IOCTL_DISK_GET_DRIVE_GEOMETRY_EX, IOCTL_DISK_GET_DRIVE_LAYOUT_EX = 0x700A0, 0x70050
IOCTL_STORAGE_GET_DEVICE_NUMBER = 0x2D1080

FIRMWARE = {1: "BIOS (Legacy)", 2: "UEFI"}
EFI_GLOBAL = "{8BE4DF61-93CA-11D2-AA0D-00E098032B8C}"
ESP_TYPE = "C12A7328-F81F-11D2-BA4B-00A0C93EC93B"
GPT_TYPES = {ESP_TYPE: "раздел EFI (ESP)", "E3C9E316-0B5C-4DB8-817D-F92DF00215AE": "служебный Microsoft (MSR)",
             "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7": "основной (данные)",
             "DE94BBA4-06D1-4D40-A16A-BFD50179D6AC": "восстановление Windows (WinRE)",
             "5808C8AA-7E8F-42E0-85D2-E1E90434CFB3": "метаданные динамического диска",
             "AF9B60A0-1431-4F62-BC68-3311714A69AD": "динамический диск",
             "E75CAF8F-F680-4CEE-AFA3-B001E56EFC2D": "дисковые пространства",
             "0FC63DAF-8483-4772-8E79-3D69D8477DE4": "Linux", "0657FD6D-A4AB-43C4-84E5-0933C84B4F4F": "Linux swap",
             "21686148-6449-6E6F-744E-656564454649": "BIOS boot (GRUB)"}
MBR_TYPES = {0x07: "NTFS/exFAT", 0x0B: "FAT32", 0x0C: "FAT32", 0x27: "восстановление (скрытый)", 0xEE: "защитный GPT",
             0xEF: "раздел EFI", 0x83: "Linux", 0x82: "Linux swap", 0x05: "расширенный", 0x0F: "расширенный"}
MBR_START = bytes.fromhex("33c08ed0bc007c8ec08ed8be007cbf0006b90002fcf3a450681c06cb")   # начало кода MBR Windows
VBR_START = b"\xeb\x52\x90NTFS    "
REF_FILES = ("bootsect.exe", "vdsutil.dll", "vssapi.dll", "mispace.dll", "wbengine.exe", "untfs.dll", "autochk.exe",
             "ReAgent.dll", "MBR2GPT.EXE")
KNOWN_LOADERS = ((b"GRUB", "GRUB (Linux)"), (b"SYSLINUX", "SYSLINUX"), (b"ISOLINUX", "ISOLINUX"), (b"LILO", "LILO"),
                 (b"TrueCrypt", "TrueCrypt"), (b"VeraCrypt", "VeraCrypt"), (b"Acronis", "Acronis"),
                 (b"Ventoy", "Ventoy"), (b"Rufus", "Rufus"), (b"rufus", "Rufus"))
WINDOWS_TEXT = (b"Invalid partition table", b"Missing operating system")
THIRD_PARTY_ROOT = "Microsoft Corporation Third Party Marketplace Root"   # сторонний центр UEFI Microsoft (shim и т.п.)
BOOT_PATHS = (r"efi\microsoft\boot\bootmgfw.efi", r"efi\boot\bootx64.efi")
GAP_MAX = 2 * 2**20
ESP_FILES_MAX = 5000
NEED_ADMIN = "не проверено: нужны права администратора"


def guid(b: bytes) -> str:
    return str(uuid.UUID(bytes_le=bytes(b[:16]))).upper()


def _ioctl(h, code: int, size: int) -> bytes | None:
    buf, got = ctypes.create_string_buffer(size), DW()
    return buf.raw[:got.value] if k32.DeviceIoControl(h, code, None, 0, buf, size, ctypes.byref(got), None) else None


def _open_meta(path: str):
    """Устройство без прав чтения данных: для IOCTL с раскладкой и номерами хватает и обычного пользователя."""
    h = k32.CreateFileW(path, 0, 3, None, 3, 0, None)
    return None if h == INVALID else h


# ============================== прошивка ==============================

def firmware_type() -> int:
    t = DW()
    return t.value if k32.GetFirmwareType(ctypes.byref(t)) else 0


def secure_boot(reg) -> bool | None:
    v = reg.value(r"HKLM\SYSTEM\CurrentControlSet\Control\SecureBoot\State", "UEFISecureBootEnabled")
    return None if v is None else bool(v)


def firmware_findings(fw: int, sb: bool | None) -> list:
    if fw != 2 or sb is not False:
        return []
    f = file_verdict("Secure Boot", b"", b"", None, {"yara": [], "pe": None}, forced=[(
        30, "Secure Boot выключен: прошивка запустит любой загрузчик, в том числе буткит (BlackLotus, ESPecter, "
            "FinSpy) — подпись загрузчика никто не проверяет. Его выключают ради Linux без shim, старых видеокарт "
            "и некоторых утилит; если причины нет — включите Secure Boot в настройках UEFI")])
    f.module, f.title, f.action = "boot", "Secure Boot выключен", "review"
    return [f]


def efi_var(name: str, vendor: str = EFI_GLOBAL) -> bytes | None:
    """Переменная прошивки UEFI. Нужны права администратора и SeSystemEnvironmentPrivilege."""
    buf = ctypes.create_string_buffer(8192)
    n = k32.GetFirmwareEnvironmentVariableExW(name, vendor, buf, len(buf), None)
    return buf.raw[:n] if n else None


def parse_load_option(data: bytes) -> dict:
    """EFI_LOAD_OPTION (переменная Boot####): описание, раздел (GUID) и путь к файлу загрузчика."""
    attrs, plen = struct.unpack_from("<IH", data)
    end = 6
    while end + 1 < len(data) and data[end:end + 2] != b"\0\0":
        end += 2
    desc = data[6:end].decode("utf-16-le", "replace")
    dp, i, part, path, other = data[end + 2:end + 2 + plen], 0, "", "", []
    while i + 4 <= len(dp):
        typ, sub, ln = struct.unpack_from("<BBH", dp, i)
        if ln < 4 or (typ, sub) == (0x7F, 0xFF):
            break
        node = dp[i + 4:i + ln]
        if (typ, sub) == (4, 1) and len(node) >= 38 and node[37] == 2:       # раздел жёсткого диска, подпись GUID
            part = guid(node[20:36])
        elif (typ, sub) == (4, 4):                                           # путь к файлу
            path += node.decode("utf-16-le", "replace").split("\0")[0]
        else:
            other.append({1: "устройство", 2: "ACPI", 3: "порт/сеть", 4: "носитель", 5: "BIOS (legacy)"}.get(typ, "?"))
        i += ln
    return {"active": bool(attrs & 1), "desc": desc, "part": part, "path": path, "other": other}


def boot_entries() -> tuple[list[dict], str]:
    """Записи загрузки UEFI по порядку BootOrder (+ текущая, если её нет в порядке). → (записи, почему не прочитаны)."""
    order = efi_var("BootOrder")
    if order is None:
        err = ctypes.get_last_error()
        return [], {1314: "нет привилегии SeSystemEnvironmentPrivilege", 1: "прошивка не UEFI"}.get(
            err, f"переменные прошивки не прочитаны (код {err})")
    cur = efi_var("BootCurrent")
    current = struct.unpack_from("<H", cur)[0] if cur and len(cur) >= 2 else None
    ids = list(struct.unpack(f"<{len(order) // 2}H", order[:len(order) // 2 * 2]))
    out = []
    for pos, n in enumerate(ids + ([current] if current is not None and current not in ids else [])):
        data = efi_var(f"Boot{n:04X}")
        if not data or len(data) < 8:
            continue
        try:
            e = parse_load_option(data)
        except struct.error:
            continue
        e.update(id=f"Boot{n:04X}", current=n == current, order=pos + 1 if pos < len(ids) else None)
        out.append(e)
    return out, ""


# ============================== диски ==============================

def disk_numbers() -> list[int]:
    out = []
    for n in range(64):
        h = _open_meta(rf"\\.\PhysicalDrive{n}")
        if h:
            k32.CloseHandle(h)
            out.append(n)
    return out


def layout(n: int) -> dict | None:
    """Разделы диска так, как их видит Windows (IOCTL, без прав администратора): {style, sector, size, parts}."""
    h = _open_meta(rf"\\.\PhysicalDrive{n}")
    if not h:
        return None
    try:
        geo = _ioctl(h, IOCTL_DISK_GET_DRIVE_GEOMETRY_EX, 256)
        raw = _ioctl(h, IOCTL_DISK_GET_DRIVE_LAYOUT_EX, 1 << 16)
    finally:
        k32.CloseHandle(h)
    if not geo or not raw:
        return None
    style, count = struct.unpack_from("<II", raw)
    parts = []
    for i in range(count):
        o = 48 + 144 * i                                   # DRIVE_LAYOUT_INFORMATION_EX, PARTITION_INFORMATION_EX
        start, length, number = struct.unpack_from("<qqI", raw, o + 8)
        if not length:
            continue
        if style == 1:
            p = {"type": guid(raw[o + 32:o + 48]), "id": guid(raw[o + 48:o + 64]), "active": False,
                 "name": raw[o + 72:o + 144].decode("utf-16-le", "replace").split("\0")[0]}
        else:
            p = {"type": f"0x{raw[o + 32]:02X}", "id": "", "active": bool(raw[o + 33]), "name": ""}
        parts.append({**p, "number": number, "start": start, "length": length})
    return {"style": {0: "MBR", 1: "GPT"}.get(style, "RAW"), "sector": struct.unpack_from("<I", geo, 20)[0],
            "size": struct.unpack_from("<q", geo, 24)[0], "parts": parts}


def volumes() -> dict[tuple[int, int], tuple[str, str]]:
    """{(номер диска, номер раздела): (путь тома \\\\?\\Volume{…}\\, буква или папка подключения)}."""
    buf, out = ctypes.create_unicode_buffer(260), {}
    hf = k32.FindFirstVolumeW(buf, 260)
    if hf == INVALID:
        return out
    try:
        while True:
            vol = buf.value
            h = _open_meta(vol.rstrip("\\"))
            if h:
                num = _ioctl(h, IOCTL_STORAGE_GET_DEVICE_NUMBER, 12)
                k32.CloseHandle(h)
                if num and len(num) >= 12:
                    names, ln = ctypes.create_unicode_buffer(1024), DW()
                    k32.GetVolumePathNamesForVolumeNameW(vol, names, 1024, ctypes.byref(ln))
                    _, disk, part = struct.unpack_from("<III", num)
                    out[(disk, part)] = (vol, names.value)
            if not k32.FindNextVolumeW(hf, buf, 260):
                break
    finally:
        k32.FindVolumeClose(hf)
    return out


@lru_cache(maxsize=1)
def references() -> tuple[frozenset, tuple]:
    """Эталонный загрузочный код из файлов самой Windows: (варианты кода MBR по 440 байт,
    варианты загрузочной области NTFS — (код сектора 0, IPL секторов 1–15))."""
    mbr, vbr = set(), []
    for name in REF_FILES:
        try:
            with open(os.path.join(cmdline.SYSTEM32, name), "rb") as f:
                data = f.read()
        except OSError:
            continue
        i = data.find(MBR_START)
        if i >= 0 and data[i + 510:i + 512] == b"\x55\xaa":
            mbr.add(data[i:i + 440])
        i = data.find(VBR_START)
        while i >= 0:
            blk = data[i:i + 8192]
            if blk[510:512] == b"\x55\xaa" and (blk[0x54:0x1FE], blk[0x200:]) not in vbr:
                vbr.append((blk[0x54:0x1FE], blk[0x200:]))
            i = data.find(VBR_START, i + 1)
    return frozenset(mbr), tuple(vbr)


def classify_mbr(code: bytes, refs) -> tuple[str, str]:
    """Код загрузки MBR (440 байт) → (вид, объяснение): windows, empty, known, other, unknown."""
    if not any(code):
        return "empty", "кода загрузки нет (нули): диск загружается через UEFI или не загрузочный"
    if code in refs:
        return "windows", "стандартный код загрузки Windows (совпадает с эталоном из файлов этой Windows)"
    for sig, name in KNOWN_LOADERS:
        if sig in code:
            return "known", f"загрузчик {name}"
    if any(t in code for t in WINDOWS_TEXT):
        return "other", "код загрузки с сообщениями Windows, но не совпадает с эталоном: другая версия Windows " \
                        "или изменённый код"
    return "unknown", "код загрузки не совпадает ни с эталоном Windows, ни с известными загрузчиками"


def classify_vbr(boot: bytes, refs) -> tuple[str, str]:
    """Начало тома (8 КБ) → (вид, объяснение): windows, ipl, other, empty, unknown, bitlocker, fs."""
    oem = boot[3:11]
    if not any(boot[:512]):
        return "empty", "файловой системы нет (нули в начале раздела)"
    if oem == b"-FVE-FS-":
        return "bitlocker", "том зашифрован BitLocker"
    if oem != b"NTFS    ":
        name = oem.replace(b"\0", b" ").decode("latin-1").strip() or "неизвестная ФС"
        return "fs", f"не NTFS ({name}) — код загрузки не сравнивается"
    code, ipl = boot[0x54:0x1FE], boot[0x200:0x2000]
    if any(code == c and ipl == i for c, i in refs):
        return "windows", "стандартный код загрузки NTFS (совпадает с эталоном из файлов этой Windows)"
    if any(code == c for c, _ in refs):
        return "ipl", "сектор 0 совпадает с эталоном Windows, а продолжение загрузчика (IPL, секторы 1–15) — нет: так " \
                      "меняют код буткиты (Rovnix, Gapz); бывает у томов, отформатированных другой версией Windows"
    if not any(code):
        return "empty", "кода загрузки нет"
    if b"BOOTMGR" in boot[:512] or b"NTLDR" in boot[:512]:
        return "other", "код загрузки NTFS другой версии Windows"
    return "unknown", "код загрузки тома не совпадает с эталоном Windows и не похож на код Windows"


def parse_gpt_header(sector: bytes) -> dict | None:
    if sector[:8] != b"EFI PART":
        return None
    size = struct.unpack_from("<I", sector, 12)[0]
    if not 92 <= size <= len(sector):
        return None
    hdr = bytearray(sector[:size])
    crc = struct.unpack_from("<I", hdr, 16)[0]
    hdr[16:20] = bytes(4)
    my, alt, first, last = struct.unpack_from("<QQQQ", sector, 24)
    entries, count, esize, ecrc = struct.unpack_from("<QIII", sector, 72)
    return {"crc_ok": zlib.crc32(hdr) == crc, "my": my, "alt": alt, "first": first, "last": last,
            "disk": guid(sector[56:72]), "entries": entries, "count": count, "esize": esize, "ecrc": ecrc}


def parse_gpt_entries(data: bytes, count: int, esize: int) -> list[dict]:
    out = []
    if esize < 128:
        return out
    for i in range(min(count, len(data) // esize)):
        e = data[i * esize:(i + 1) * esize]
        if len(e) < 128 or not any(e[:16]):
            continue
        first, last, attrs = struct.unpack_from("<QQQ", e, 32)
        out.append({"index": i + 1, "type": guid(e[:16]), "id": guid(e[16:32]), "first": first, "last": last,
                    "attrs": attrs, "name": e[56:128].decode("utf-16-le", "replace").split("\0")[0]})
    return out


def check_gpt(read, ss: int, disk_size: int) -> tuple[dict | None, list[dict], list[tuple[int, str]]]:
    """Основная и резервная GPT. read(смещение, размер) → bytes. → (заголовок, разделы, [(баллы, проблема)])."""
    hdr = parse_gpt_header(read(ss, ss))
    if hdr is None:
        return None, [], [(40, "защитный MBR говорит, что диск GPT, а заголовка GPT нет — таблица разделов повреждена "
                               "или подменена")]
    length = hdr["count"] * hdr["esize"]
    if not 128 <= length <= 2**20 or hdr["esize"] < 128:
        return hdr, [], [(40, f"заголовок GPT описывает невозможную таблицу ({hdr['count']} записей по {hdr['esize']} "
                              "байт) — таблица повреждена или подменена")]
    raw = read(hdr["entries"] * ss, length)
    entries, problems = parse_gpt_entries(raw, hdr["count"], hdr["esize"]), []
    if not hdr["crc_ok"] or zlib.crc32(raw) != hdr["ecrc"]:
        problems.append((40, "контрольная сумма основной таблицы GPT не сходится — таблицу правили в обход Windows "
                             "или она повреждена"))
    backup = parse_gpt_header(read(hdr["alt"] * ss, ss)) if (hdr["alt"] + 1) * ss <= disk_size else None
    if backup is None or not backup["crc_ok"]:
        problems.append((30, "резервной копии GPT в конце диска нет или она повреждена (бывает после клонирования на "
                             "диск большего размера)"))
    elif read(backup["entries"] * ss, length) != raw or backup["disk"] != hdr["disk"]:
        problems.append((40, "основная и резервная таблицы GPT различаются — одну из них правили в обход Windows "
                             "(так прячут разделы) или диск повреждён"))
    return hdr, entries, problems


def gap_sectors(read, start: int, end: int, ss: int) -> list[int]:
    """Номера ненулевых секторов в неразмеченной области [start, end) (байты, не больше GAP_MAX)."""
    end = min(end, start + GAP_MAX)
    if end <= start:
        return []
    data = read(start, end - start)
    return [(start + i) // ss for i in range(0, len(data), ss) if any(data[i:i + ss])]


def raw_only_partitions(raw: list[tuple[int, int]], api: list[dict]) -> list[tuple[int, int]]:
    """Разделы (начало, длина в байтах) из таблицы на диске, которых Windows не показывает."""
    seen = {(p["start"], p["length"]) for p in api}
    return [r for r in raw if r not in seen]


# ============================== раздел EFI ==============================

@lru_cache(maxsize=1)
def windows_boot_names() -> frozenset:
    """Имена файлов загрузки Windows (эталонные копии в C:\\Windows\\Boot) — то, что Windows кладёт в ESP."""
    names = set()
    for sub in ("EFI", "EFI_EX", "Resources", "Resources_EX", "Fonts", "Fonts_EX"):
        for _, _, fs in os.walk(os.path.join(cmdline.WINDIR, "Boot", sub)):
            names |= {f.lower() for f in fs}
    return frozenset(names)


def esp_signs(rel: str, t: dict | None, ms_names: frozenset, current: bool) -> tuple[list, str]:
    """Признаки исполняемого файла в ESP. rel — путь от корня раздела. → ([(баллы, почему)], заметка о подписи)."""
    low, status = rel.lower(), (t or {}).get("status", "unchecked")
    ms = bool(t and t.get("ms"))
    third = status == "untrusted_root" and (t or {}).get("root") == THIRD_PARTY_ROOT
    note = ("подписан Microsoft" if ms else
            "подписан через сторонний центр UEFI Microsoft (shim, загрузчики Linux, утилиты производителей) — "
            "прошивка с Secure Boot такой код запускает" if third else
            f"подписан {t.get('signer')}: прошивка запустит его, только если ключ производителя есть в базе Secure Boot"
            if status == "valid" else trust.signature_text(t) or "подпись не проверена")
    signs = []
    if not ms and not third and status != "valid":
        signs.append((60, "исполняемый файл в разделе EFI без действительной подписи — при выключенном Secure Boot его "
                          "может запустить прошивка; так ставят буткиты (ESPecter, FinSpy, BlackLotus)"))
    if not ms and low.startswith("efi\\microsoft\\") and os.path.basename(low) not in ms_names:
        signs.append((40, "посторонний исполняемый файл в папке загрузчика Windows (EFI\\Microsoft) — Windows такого "
                          "файла туда не кладёт (так BlackLotus кладёт свой grubx64.efi)"))
    if not ms and not third and low in BOOT_PATHS:
        signs.append((30, "по этому пути прошивка ищет загрузчик Windows, а файл не подписан Microsoft — "
                          "загрузчик подменён"))
    if signs and current:
        signs.append((20, "этим файлом прошивка начала текущую загрузку (BootCurrent)"))
    return signs, note


def check_esp(root: str, part_id: str, entries: list[dict], scanner, outs: list):
    """Файлы раздела EFI. → (находки, строки инвентаря, не удалось проверить)."""
    findings, rows, skipped = [], [], []
    started = {e["path"].lower().lstrip("\\") for e in entries if e["current"] and e["part"] == part_id}
    referenced = {e["path"].lower().lstrip("\\"): e for e in entries if e["part"] == part_id and e["path"]}
    ms_names = windows_boot_names()
    count = 0
    for dirpath, dirs, names in os.walk(root, onerror=lambda e: skipped.append(
            Skipped(e.filename or root, files.skip_reason(e)))):
        dirs[:] = [d for d in dirs if d.lower() != "system volume information"]
        for name in names:
            count += 1
            if count > ESP_FILES_MAX:
                skipped.append(Skipped(root, f"в разделе EFI больше {ESP_FILES_MAX} файлов — остальные не проверены"))
                return findings, rows, skipped
            path = os.path.join(dirpath, name)
            rel = os.path.relpath(path, root)
            out, _ = files.inspect_file(scanner, path)
            if out is None:
                continue
            outs.append(out)
            pe = (out.analysis or {}).get("pe") if out.analysis else None
            t = (pe or {}).get("trust")
            signs, note = esp_signs(rel, t, ms_names, rel.lower() in started) if pe else ([], "")
            entry = referenced.get(rel.lower())
            finding, _ = files.context_verdict(scanner, path, out, [], signs)
            if finding:
                finding.module, finding.title = "boot", f"Файл в разделе EFI: {rel}"
                finding.reasons.insert(0, f"Раздел EFI: {root}" +
                                       (f"; файл указан в записи загрузки {entry['id']} «{entry['desc']}»" if entry else ""))
                findings.append(finding)
            rows.append({"path": "\\" + rel, "kind": "исполняемый" if pe else "данные",
                         "signature": note, "boot": f"{entry['id']} «{entry['desc']}»" if entry else "",
                         "verdict": SEVERITY_RU[finding.severity] if finding else ""})
    return findings, rows, skipped


# ============================== всё вместе ==============================

def check_disk(n: int, read, lay: dict, refs, fw: int, names: dict) -> tuple[list, list, list[dict]]:
    """Сырые структуры одного диска. read(смещение, размер) → bytes; names — {начало раздела: буква тома}.
    → (находки, строки инвентаря, разделы EFI [{start, id, index}])."""
    findings, rows = [], []
    ss, label, dev = lay["sector"], f"Диск {n}", rf"\\.\PhysicalDrive{n}"

    def finding(title, where, signs, head=()):
        f = file_verdict(f"{dev} ({where})", b"", b"", None, {"yara": [], "pe": None}, forced=signs)
        if f:
            f.module, f.title, f.action = "boot", f"{label}: {title}", "review"
            f.reasons[:0] = list(head)
            findings.append(f)
        return f

    def row(area, details, state="", f=None):
        rows.append({"area": f"{label}: {area}", "details": details, "state": state,
                     "verdict": SEVERITY_RU[f.severity] if f else ""})

    mbr = read(0, ss)
    if any(p["start"] == 0 for p in lay["parts"]):       # «суперфлоппи»: том с сектора 0, таблицы разделов нет
        row("сектор 0", "таблицы разделов нет: сектор 0 — загрузочная запись тома (флешка без разметки)", lay["style"])
        return findings, rows, []
    table = [struct.unpack_from("<B3xB3xII", mbr, 446 + 16 * i) for i in range(4)]   # активный, тип, начало, длина
    active = any(b == 0x80 for b, _, _, c in table if c)
    bios_boot = fw == 1 and active
    kind, text = classify_mbr(mbr[:440], refs[0])
    if mbr[510:512] != b"\x55\xaa":
        text += "; нет подписи 55AA в конце сектора"
    pts = {"unknown": (60, 30), "other": (30, 0)}.get(kind, (0, 0))[0 if bios_boot else 1]
    f = finding("код загрузки MBR", "сектор 0", [(pts, text + (
        " — прошивка BIOS выполняет его при каждой загрузке с этого диска (так работают буткиты TDL4, Petya, Mebroot)"
        if bios_boot else " — сейчас он не выполняется (загрузка через UEFI или диск не загрузочный), но кто-то его "
                          "записал"))]) if pts else None
    row("MBR", text, lay["style"] + (", есть активный раздел" if active else ""), f)

    if any(t == 0xEE for _, t, _, c in table if c):
        hdr, entries, problems = check_gpt(read, ss, lay["size"])
        f = finding("таблица разделов GPT", "GPT", problems) if problems else None
        row("GPT", "; ".join(t for _, t in problems) or
            f"основная и резервная таблицы совпадают, контрольные суммы верны, разделов {len(entries)}",
            f"диск {hdr['disk']}" if hdr else "нет заголовка", f)
        parts = [{"start": e["first"] * ss, "length": (e["last"] - e["first"] + 1) * ss, "type": e["type"],
                  "index": e["index"], "active": False, "id": e["id"]} for e in entries]
        table_end = hdr["entries"] * ss + hdr["count"] * hdr["esize"] if hdr and entries else 34 * ss
    else:
        parts = [{"start": lba * ss, "length": cnt * ss, "type": f"0x{t:02X}", "index": i + 1, "active": b == 0x80,
                  "id": ""} for i, (b, t, lba, cnt) in enumerate(table) if cnt and t not in (0x05, 0x0F)]
        table_end = ss

    hidden = raw_only_partitions([(p["start"], p["length"]) for p in parts], lay["parts"])
    for start, length in hidden:
        finding("скрытый раздел", f"смещение {start}", [(60, "раздел есть в таблице разделов на диске, но Windows его "
                "не показывает — так прячут своё хранилище буткиты (TDL4, Rovnix), или таблицу правили в обход Windows")],
                [f"Начало {start} байт, размер {length // 2**20} МБ"])
    first = min([p["start"] for p in parts] or [0])
    dirty = gap_sectors(read, table_end, first, ss) if first > table_end else []
    f = finding("данные перед первым разделом", f"секторы {dirty[0]}…{dirty[-1]}", [(
        40 if bios_boot else 30, f"в неразмеченной области в начале диска есть данные ({len(dirty)} сектор(ов), "
        f"первый — {dirty[0]}): там прячут код буткиты; так же делают GRUB на BIOS-дисках и некоторые программы "
        "шифрования и резервного копирования")]) if dirty else None
    row("начало диска", f"ненулевых секторов до первого раздела: {len(dirty)}" +
        (f"; разделов, скрытых от Windows: {len(hidden)}" if hidden else ""), "", f)

    for p in parts:
        kind, text = classify_vbr(read(p["start"], 8192), refs[1])
        pts = 50 if kind in ("ipl", "unknown") and fw == 1 and p["active"] else 0
        f = finding(f"раздел {p['index']}: код загрузки тома (VBR)", f"раздел {p['index']}", [(
            pts, text + " — прошивка BIOS выполняет его при загрузке с этого раздела")]) if pts else None
        typ = GPT_TYPES.get(p["type"]) or (MBR_TYPES.get(int(p["type"], 16)) if p["type"].startswith("0x") else None)
        vol = names.get(p["start"], "")
        row(f"раздел {p['index']}" + (f" ({vol})" if vol else ""), text, typ or p["type"], f)
    esps = [p for p in parts if p["type"] in (ESP_TYPE, "0xEF")]
    return findings, rows, esps


def scan(db, yara_engine, *, max_size: int, workers: int = 1, use_cache: bool = True, reg=None) -> ScanResult:
    result = ScanResult(profile="boot", started=datetime.now())
    admin = winapi.is_admin()
    if admin:
        winapi.enable_privilege("SeSystemEnvironmentPrivilege")
    fw = firmware_type()
    sb = secure_boot(reg or LiveRegistry()) if fw == 2 else None
    result.info = {"Тип прошивки": FIRMWARE.get(fw, "не определён"),
                   "Secure Boot": "не применяется (BIOS)" if fw == 1 else
                   {True: "включён", False: "ВЫКЛЮЧЕН", None: "не удалось узнать"}[sb]}
    result.findings += firmware_findings(fw, sb)
    scanner = files.FileScanner(db, yara_engine, quick_filter=False, max_size=max_size, use_cache=use_cache,
                                dedup_links=False)
    rows, esp_rows, outs, entries = [], [], [], []
    if fw == 2 and admin:
        entries, why = boot_entries()
        if why:
            result.skipped.append(Skipped("записи загрузки UEFI", why))
    elif fw == 2:
        result.skipped.append(Skipped("записи загрузки UEFI", "переменные прошивки читаются только администратором"))
    for e in entries:
        target = e["path"] or ", ".join(e["other"]) or "?"
        state = [x for x in ("текущая загрузка" if e["current"] else "",
                             f"{e['order']}-я по порядку" if e["order"] else "вне порядка загрузки",
                             "" if e["active"] else "отключена") if x]
        rows.append({"area": f"UEFI {e['id']}", "details": f"«{e['desc']}» → {target}", "state": ", ".join(state),
                     "verdict": ""})
    refs = references() if admin else (frozenset(), ())
    if admin and not (refs[0] and refs[1]):
        result.skipped.append(Skipped("эталонный код загрузки", "не найден в файлах Windows — коды MBR и VBR "
                                                               "сравниваются только с известными загрузчиками"))
    vols = volumes()
    for n in disk_numbers():
        lay = layout(n)
        if lay is None:
            continue
        if not admin:
            rows.append({"area": f"Диск {n}", "details": f"{lay['style']}, разделов {len(lay['parts'])}, "
                         f"{lay['size'] // 2**30} ГБ (по данным Windows)", "state": NEED_ADMIN, "verdict": ""})
            continue
        by_start = {p["start"]: vols[(n, p["number"])] for p in lay["parts"] if (n, p["number"]) in vols}
        try:
            stream = rawdisk.VolumeStream(rf"\\.\PhysicalDrive{n}")
        except OSError as e:
            result.skipped.append(Skipped(rf"\\.\PhysicalDrive{n}", f"диск не открыт на чтение: {e.strerror or e}"))
            continue
        try:
            def read(off, size, s=stream):
                s.seek(off)
                return s.read(size)
            found, disk_rows, esps = check_disk(n, read, lay, refs, fw, {k: v[1] for k, v in by_start.items()})
        except Exception as e:      # повреждённая таблица одного диска не должна прерывать проверку остальных
            log.exception("Загрузочные области диска %d", n)
            result.skipped.append(Skipped(rf"\\.\PhysicalDrive{n}", f"ошибка разбора: {type(e).__name__}: {e}"))
            continue
        finally:
            stream.close()
        result.findings += found
        rows += disk_rows
        for esp in esps:
            if esp["start"] not in by_start:
                result.skipped.append(Skipped(f"Диск {n}, раздел EFI {esp['index']}", "у раздела нет тома в Windows"))
                continue
            f, r, s = check_esp(by_start[esp["start"]][0], esp["id"], entries, scanner, outs)
            result.findings += f
            esp_rows += r
            result.skipped += s
    if not admin:
        result.skipped.append(Skipped("MBR, GPT, VBR и раздел EFI", "чтение диска напрямую — только администратору"))
    db.cache_put_many([o.cache for o in outs if o.cache])
    result.skipped += [o.skipped for o in outs if o.skipped]
    result.inventory["boot"] = rows
    result.inventory["esp"] = esp_rows
    result.finished = datetime.now()
    result.stats = {"boot_areas": len(rows), "esp_files": len(esp_rows),
                    "findings": len(result.findings), "skipped": len(result.skipped)}
    return result
