"""Тесты этапа 8: загрузочные области.

Ничего не пишется на настоящий диск: MBR, GPT и VBR — синтетические образы диска в памяти, раздел EFI —
временная папка (копия подписанного bootmgfw.efi из C:\\Windows\\Boot и безвредный неподписанный лаунчер
pytest.exe в роли «постороннего загрузчика»). Чтение настоящего диска — только в тесте от администратора.
"""
import os
import shutil
import struct
import sys
import uuid
import zlib
from pathlib import Path

import pytest

import cli
from avcore import boot as B, files, rawdisk, report, winapi
from avcore.config import BUNDLED_RULES
from avcore.db import Database
from avcore.models import Severity
from avcore.signatures import YaraEngine

SS = 512
UNSIGNED = Path(sys.executable).parent / "pytest.exe"   # безвредный неподписанный PE
BOOTMGFW = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "Boot" / "EFI" / "bootmgfw.efi"
DATA = "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7"
admin_only = pytest.mark.skipif(not winapi.is_admin(), reason="нужны права администратора")
need_refs = pytest.mark.skipif(not all(B.references()), reason="эталонный код загрузки не найден в System32")


def ntfs_vbr(code: bytes, ipl: bytes) -> bytes:
    return B.VBR_START + bytes(0x54 - len(B.VBR_START)) + code + b"\x55\xaa" + ipl


def gpt_image(parts, size=8 * 2**20, mbr_code=b"") -> bytearray:
    """Диск GPT: защитный MBR, основная и резервная таблицы с верными CRC. parts = [(тип, первый, последний LBA)]."""
    n = size // SS
    img = bytearray(size)
    img[:len(mbr_code)] = mbr_code
    struct.pack_into("<B3xB3xII", img, 446, 0, 0xEE, 1, n - 1)
    img[510:512] = b"\x55\xaa"
    entries = bytearray(128 * 128)
    for i, (typ, first, last) in enumerate(parts):
        entries[i * 128:(i + 1) * 128] = (uuid.UUID(typ).bytes_le + uuid.uuid4().bytes_le +
                                          struct.pack("<QQQ", first, last, 0) + f"part{i}".encode("utf-16-le").ljust(72, b"\0"))
    write_gpt(img, entries)
    return img


def write_gpt(img: bytearray, entries: bytes, primary=True, backup=True):
    n, disk = len(img) // SS, uuid.UUID(int=0x1234).bytes_le

    def header(my, alt, at):
        h = bytearray(92)
        h[:8] = b"EFI PART"
        struct.pack_into("<II", h, 8, 0x10000, 92)
        struct.pack_into("<QQQQ", h, 24, my, alt, 34, n - 34)
        h[56:72] = disk
        struct.pack_into("<QIII", h, 72, at, 128, 128, zlib.crc32(entries))
        struct.pack_into("<I", h, 16, zlib.crc32(h))
        return h
    if primary:
        img[SS:SS + 92], img[2 * SS:2 * SS + len(entries)] = header(1, n - 1, 2), entries
    if backup:
        img[(n - 33) * SS:(n - 33) * SS + len(entries)] = entries
        img[(n - 1) * SS:(n - 1) * SS + 92] = header(n - 1, 1, n - 33)


def reader(img):
    return lambda off, size: bytes(img[off:off + size])


def api_layout(img, parts, style="GPT"):
    """Что «показывает Windows»: разделы в формате boot.layout."""
    return {"style": style, "sector": SS, "size": len(img),
            "parts": [{"start": f * SS, "length": (l - f + 1) * SS, "number": i + 1} for i, (_, f, l) in enumerate(parts)]}


def scanner(tmp_path):
    tmp_path.mkdir(exist_ok=True)
    db = Database(tmp_path / "av.db")
    return files.FileScanner(db, YaraEngine([BUNDLED_RULES], tmp_path / "rules.compiled"), quick_filter=False,
                             max_size=2**20 * 8, use_cache=False, dedup_links=False)


@need_refs
def test_classify_mbr_and_vbr():
    mbr_refs, vbr_refs = B.references()
    ref = next(iter(mbr_refs))
    assert B.classify_mbr(ref, mbr_refs)[0] == "windows"
    assert B.classify_mbr(bytes(440), mbr_refs)[0] == "empty"
    changed = bytearray(ref)
    changed[0x20] ^= 0xFF
    assert B.classify_mbr(bytes(changed), mbr_refs)[0] == "other"           # текст Windows есть, код другой
    assert B.classify_mbr(b"\xfa\xeb\x63GRUB " + bytes(431), mbr_refs)[0] == "known"
    assert B.classify_mbr(os.urandom(440), mbr_refs)[0] == "unknown"

    code, ipl = vbr_refs[0]
    assert B.classify_vbr(ntfs_vbr(code, ipl), vbr_refs)[0] == "windows"
    bad_ipl = bytearray(ipl)
    bad_ipl[100] ^= 0xFF
    assert B.classify_vbr(ntfs_vbr(code, bytes(bad_ipl)), vbr_refs)[0] == "ipl"   # сектор 0 цел, IPL изменён
    assert B.classify_vbr(ntfs_vbr(os.urandom(len(code)), ipl), vbr_refs)[0] == "unknown"
    assert B.classify_vbr(b"\xeb\x58\x90-FVE-FS-" + bytes(8181), vbr_refs)[0] == "bitlocker"
    assert B.classify_vbr(b"\xeb\x58\x90MSDOS5.0" + bytes(8181), vbr_refs)[0] == "fs"
    assert B.classify_vbr(bytes(8192), vbr_refs)[0] == "empty"


def test_gpt_clean_and_tampered():
    parts = [(B.ESP_TYPE, 2048, 4095), (DATA, 4096, 16000)]
    img = gpt_image(parts)
    hdr, entries, problems = B.check_gpt(reader(img), SS, len(img))
    assert problems == [] and len(entries) == 2 and entries[0]["type"] == B.ESP_TYPE
    assert hdr["disk"] == str(uuid.UUID(int=0x1234)).upper()

    hidden = bytearray(img)                       # раздел дописан только в основную таблицу (с верными CRC)
    e = bytearray(hidden[2 * SS:2 * SS + 128 * 128])
    e[256:384] = uuid.UUID(DATA).bytes_le + uuid.uuid4().bytes_le + struct.pack("<QQQ", 16001, 16100, 0) + bytes(72)
    write_gpt(hidden, bytes(e), backup=False)
    assert any("различаются" in t for _, t in B.check_gpt(reader(hidden), SS, len(hidden))[2])

    broken = bytearray(img)
    broken[2 * SS + 60] ^= 1                      # запись изменена, CRC не пересчитан
    assert any("контрольная сумма" in t for _, t in B.check_gpt(reader(broken), SS, len(broken))[2])

    no_backup = bytearray(img)
    no_backup[-SS:] = bytes(SS)
    assert any("резервной копии" in t for _, t in B.check_gpt(reader(no_backup), SS, len(no_backup))[2])

    insane = bytearray(img)
    struct.pack_into("<I", insane, SS + 80, 10**8)                 # 100 млн записей
    assert B.check_gpt(reader(insane), SS, len(insane))[2][0][0] == 40

    assert B.check_gpt(reader(bytearray(len(img))), SS, len(img))[0] is None   # GPT нет совсем


@need_refs
def test_check_disk_gpt():
    mbr_refs, vbr_refs = B.references()
    parts = [(B.ESP_TYPE, 2048, 4095), (DATA, 4096, 16000)]
    img = gpt_image(parts)
    code, ipl = vbr_refs[0]
    img[4096 * SS:4096 * SS + 8192] = ntfs_vbr(code, ipl)
    found, rows, esps = B.check_disk(7, reader(img), api_layout(img, parts), B.references(), 2, {4096 * SS: "C:\\"})
    assert found == [] and [p["start"] for p in esps] == [2048 * SS]
    details = {r["area"]: r["details"] for r in rows}
    assert "совпадают" in details["Диск 7: GPT"] and "стандартный код загрузки NTFS" in details["Диск 7: раздел 2 (C:\\)"]
    assert "нули" in details["Диск 7: MBR"]                       # у GPT-диска код MBR пустой — норма

    img[100 * SS:100 * SS + 4] = b"EVIL"                           # данные в промежутке перед первым разделом
    found, _, _ = B.check_disk(7, reader(img), api_layout(img, parts[:1]), B.references(), 2, {})
    titles = {f.title: f for f in found}
    assert titles["Диск 7: скрытый раздел"].severity == Severity.MEDIUM   # раздел 2 Windows «не показывает»
    gap = titles["Диск 7: данные перед первым разделом"]
    assert gap.severity == Severity.LOW and "секторы 100…100" in gap.path


@need_refs
def test_check_disk_bios_mbr():
    """Диск MBR при загрузке через BIOS: неизвестный код MBR и изменённый IPL активного раздела — находки."""
    mbr_refs, vbr_refs = B.references()
    img = bytearray(4 * 2**20)
    img[:440] = next(iter(mbr_refs))
    struct.pack_into("<B3xB3xII", img, 446, 0x80, 0x07, 2048, 4096)
    img[510:512] = b"\x55\xaa"
    code, ipl = vbr_refs[0]
    img[2048 * SS:2048 * SS + 8192] = ntfs_vbr(code, ipl)
    lay = {"style": "MBR", "sector": SS, "size": len(img), "parts": [{"start": 2048 * SS, "length": 4096 * SS, "number": 1}]}
    assert B.check_disk(1, reader(img), lay, B.references(), 1, {})[0] == []

    img[:440] = os.urandom(440)
    img[2048 * SS + 0x300] ^= 0xFF
    found = {f.title: f for f in B.check_disk(1, reader(img), lay, B.references(), 1, {})[0]}
    assert found["Диск 1: код загрузки MBR"].severity == Severity.MEDIUM
    assert any("BIOS выполняет" in r for r in found["Диск 1: код загрузки MBR"].reasons)
    assert found["Диск 1: раздел 1: код загрузки тома (VBR)"].severity == Severity.LOW
    # тот же диск при загрузке через UEFI: код MBR не выполняется — только низкий уровень, VBR не находка
    found = {f.title: f for f in B.check_disk(1, reader(img), lay, B.references(), 2, {})[0]}
    assert found["Диск 1: код загрузки MBR"].severity == Severity.LOW and len(found) == 1


@need_refs
def test_bootsim_patch(tmp_path):
    """Правка имитатора (testkit/bootsim.py) на образе диска — то же, что он делает с файлом VHD."""
    from testkit import bootsim
    mbr_refs, vbr_refs = B.references()
    img = bytearray(4 * 2**20)
    img[:440] = next(iter(mbr_refs))
    struct.pack_into("<B3xB3xII", img, 446, 0x80, 0x07, 128, 8000)
    img[510:512] = b"\x55\xaa"
    img[128 * SS:128 * SS + 8192] = ntfs_vbr(*vbr_refs[0])
    (tmp_path / "d.img").write_bytes(img)
    assert bootsim.patch(str(tmp_path / "d.img")) == 128
    img = (tmp_path / "d.img").read_bytes()
    lay = {"style": "MBR", "sector": SS, "size": len(img), "parts": [{"start": 128 * SS, "length": 8000 * SS, "number": 1}]}
    found, rows, _ = B.check_disk(3, reader(img), lay, B.references(), 2, {})
    assert {f.title: f.severity for f in found} == {"Диск 3: код загрузки MBR": Severity.LOW,
                                                     "Диск 3: данные перед первым разделом": Severity.LOW}
    assert any("IPL" in r["details"] for r in rows)


def test_superfloppy_is_not_mbr():
    img = bytearray(2**20)
    img[:11] = b"\xeb\x58\x90MSDOS5.0"
    lay = {"style": "MBR", "sector": SS, "size": len(img), "parts": [{"start": 0, "length": len(img), "number": 1}]}
    found, rows, esps = B.check_disk(2, reader(img), lay, (frozenset(), ()), 2, {})
    assert found == [] and esps == [] and "флешка без разметки" in rows[0]["details"]


def test_parse_load_option():
    part = uuid.uuid4()
    hd = struct.pack("<BBH", 4, 1, 42) + struct.pack("<IQQ", 1, 2048, 2048) + part.bytes_le + bytes([2, 2])
    path = "\\EFI\\Microsoft\\Boot\\bootmgfw.efi\0".encode("utf-16-le")
    fp = struct.pack("<BBH", 4, 4, 4 + len(path)) + path
    dp = hd + fp + b"\x7f\xff\x04\x00"
    data = struct.pack("<IH", 1, len(dp)) + "Windows Boot Manager\0".encode("utf-16-le") + dp + b"WINDOWS"
    e = B.parse_load_option(data)
    assert e == {"active": True, "desc": "Windows Boot Manager", "part": str(part).upper(),
                 "path": "\\EFI\\Microsoft\\Boot\\bootmgfw.efi", "other": []}


def test_esp_signs():
    ms_names = frozenset({"bootmgfw.efi", "bootmgr.efi"})
    ms = {"status": "valid", "ms": True, "signer": "Microsoft Windows"}
    unsigned = {"status": "unsigned", "ms": False}
    third = {"status": "untrusted_root", "ms": False, "root": B.THIRD_PARTY_ROOT}
    vendor = {"status": "valid", "ms": False, "signer": "Vendor Ltd"}
    assert B.esp_signs(r"EFI\Microsoft\Boot\bootmgfw.efi", ms, ms_names, True)[0] == []
    assert B.esp_signs(r"EFI\ubuntu\shimx64.efi", third, ms_names, False)[0] == []
    assert B.esp_signs(r"EFI\Vendor\tool.efi", vendor, ms_names, False)[0] == []
    pts = [p for p, _ in B.esp_signs(r"EFI\Boot\bootx64.efi", unsigned, ms_names, True)[0]]
    assert pts == [60, 30, 20]
    pts = [p for p, _ in B.esp_signs(r"EFI\Microsoft\Boot\grubx64.efi", vendor, ms_names, False)[0]]
    assert pts == [40]                                  # подписан, но чужой в папке загрузчика Windows
    assert "сторонний центр" in B.esp_signs(r"EFI\ubuntu\shimx64.efi", third, ms_names, False)[1]


@pytest.mark.skipif(not BOOTMGFW.exists() or not UNSIGNED.exists(), reason="нет bootmgfw.efi или pytest.exe")
def test_check_esp_fake(tmp_path):
    esp = tmp_path / "esp"
    (esp / "EFI" / "Microsoft" / "Boot").mkdir(parents=True)
    (esp / "EFI" / "Boot").mkdir()
    shutil.copy(BOOTMGFW, esp / "EFI" / "Microsoft" / "Boot" / "bootmgfw.efi")
    (esp / "EFI" / "Microsoft" / "Boot" / "BCD").write_bytes(b"regf" + bytes(4092))
    shutil.copy(UNSIGNED, esp / "EFI" / "Boot" / "bootx64.efi")
    shutil.copy(UNSIGNED, esp / "EFI" / "Microsoft" / "Boot" / "evil.efi")
    entries = [{"id": "Boot0003", "desc": "UEFI OS", "part": "P", "path": "\\EFI\\Boot\\bootx64.efi", "current": True},
               {"id": "Boot0000", "desc": "Windows Boot Manager", "part": "P",
                "path": "\\EFI\\Microsoft\\Boot\\bootmgfw.efi", "current": False}]
    outs = []
    found, rows, skipped = B.check_esp(str(esp), "P", entries, scanner(tmp_path / "db"), outs)
    by = {f.title: f for f in found}
    assert set(by) == {r"Файл в разделе EFI: EFI\Boot\bootx64.efi", r"Файл в разделе EFI: EFI\Microsoft\Boot\evil.efi"}
    boot_x64 = by[r"Файл в разделе EFI: EFI\Boot\bootx64.efi"]
    assert boot_x64.severity >= Severity.HIGH and "Boot0003" in boot_x64.reasons[0]
    assert any("BootCurrent" in r for r in boot_x64.reasons)
    assert any("BlackLotus" in r for r in by[r"Файл в разделе EFI: EFI\Microsoft\Boot\evil.efi"].reasons)
    rows = {r["path"]: r for r in rows}
    assert len(rows) == 4 and rows["\\EFI\\Microsoft\\Boot\\bootmgfw.efi"]["signature"] == "подписан Microsoft"
    assert rows["\\EFI\\Microsoft\\Boot\\bootmgfw.efi"]["boot"].startswith("Boot0000")
    assert rows["\\EFI\\Microsoft\\Boot\\BCD"]["kind"] == "данные" and skipped == []


def test_volume_stream_edges(tmp_path):
    """Выровненное чтение у конца устройства не выходит за край (иначе ERROR_SECTOR_NOT_FOUND на настоящем
    диске — так падала проверка от администратора), повторный close не закрывает чужой дескриптор."""
    from dissect.util.stream import AlignedStream
    p = tmp_path / "dev.bin"
    p.write_bytes(bytes(range(256)) * 300)                     # 76 800 байт: не кратно 64 КБ
    s = rawdisk.VolumeStream.__new__(rawdisk.VolumeStream)
    AlignedStream.__init__(s, p.stat().st_size, align=64 * 1024)
    s.fd = os.open(p, os.O_RDONLY | os.O_BINARY)
    assert len(s._read(65536, 65536)) == 76800 - 65536 and s._read(76800, 512) == b""
    s.seek(76800 - 4)
    assert s.read(4) == bytes(range(252, 256))
    s.close()
    other = os.open(p, os.O_RDONLY | os.O_BINARY)              # скорее всего тот же номер дескриптора
    try:
        s.close()
        assert os.read(other, 2) == b"\x00\x01"
    finally:
        os.close(other)


def test_firmware_findings():
    f = B.firmware_findings(2, False)
    assert len(f) == 1 and f[0].severity == Severity.LOW and any("BlackLotus" in r for r in f[0].reasons)
    assert B.firmware_findings(2, True) == [] and B.firmware_findings(1, None) == []


def test_scan_on_this_pc(tmp_path, monkeypatch):
    db = Database(tmp_path / "av.db")
    try:
        r = B.scan(db, YaraEngine([BUNDLED_RULES], tmp_path / "rules.compiled"), max_size=50 * 2**20)
    finally:
        db.close()
    assert r.info["Тип прошивки"] in ("UEFI", "BIOS (Legacy)") and r.inventory["boot"]
    assert not [s for s in r.skipped if "ошибка разбора" in s.reason]
    assert "Загрузочные области" in report.render_html(r)
    if not winapi.is_admin():
        assert all(row["state"] == B.NEED_ADMIN for row in r.inventory["boot"])

    data = tmp_path / "data"
    monkeypatch.setenv("AV_DATA_DIR", str(data))
    assert cli.main(["--data-dir", str(data), "boot"]) in (0, 1)
    assert list((data / "reports").glob("*boot.html"))


@admin_only
def test_real_disks_admin(tmp_path):
    """От администратора: сырые MBR/GPT/VBR и раздел EFI системного диска читаются и на чистой Windows
    не дают находок по коду загрузки; bootmgfw.efi в ESP подписан Microsoft."""
    db = Database(tmp_path / "av.db")
    try:
        r = B.scan(db, YaraEngine([BUNDLED_RULES], tmp_path / "rules.compiled"), max_size=50 * 2**20)
    finally:
        db.close()
    areas = {row["area"]: row for row in r.inventory["boot"]}
    assert any(a.endswith(": MBR") for a in areas) and not [s for s in r.skipped if "PhysicalDrive" in s.path]
    if B.firmware_type() == 2:
        esp = {row["path"].lower(): row for row in r.inventory["esp"]}
        assert esp[r"\efi\microsoft\boot\bootmgfw.efi"]["signature"] == "подписан Microsoft"
        assert any(a.startswith("UEFI Boot") for a in areas)
