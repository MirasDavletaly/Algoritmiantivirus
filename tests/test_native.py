"""Модуль на Rust (native, avnative): результат до бита тот же, что у прежнего кода на Python — значения в кэше и
отчётах не меняются, проверка после обновления не начинается заново."""
import json
import math
import os
import random
import struct
from collections import Counter
from pathlib import Path

import pefile
import pytest

import avnative
from avcore import pe_heuristics
from avcore.i18n import tr

SYS32 = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32"


def py_entropy(data: bytes) -> float:
    """Прежняя реализация (pe_heuristics и realtime до модуля на Rust) — эталон."""
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in Counter(data).values()) if n else 0.0


def same_bits(a: float, b: float) -> bool:
    return struct.pack("<d", a) == struct.pack("<d", b)


def test_entropy_edges():
    assert avnative.entropy(b"") == 0.0
    assert avnative.entropy(bytes(range(256))) == 8.0
    assert same_bits(avnative.entropy(b"aaaa"), -0.0)          # как у Python: -sum([0.0])


def test_entropy_bit_for_bit_synthetic():
    rnd = random.Random(7)
    for _ in range(400):
        k = rnd.choice([1, 2, 3, 16, 100, 256])
        alphabet = rnd.sample(range(256), k)
        weights = [1 / (i + 1) ** (rnd.random() * 3) for i in range(k)]
        data = bytes(rnd.choices(alphabet, weights, k=rnd.choice([1, 3, 255, 4096, rnd.randint(1, 200_000)])))
        assert same_bits(avnative.entropy(data), py_entropy(data)), (k, len(data))


def test_entropy_bit_for_bit_pe_sections():
    checked = 0
    for p in sorted(SYS32.glob("*.dll"))[:60]:
        data = p.read_bytes()
        try:
            pe = pefile.PE(data=data, fast_load=True)
        except pefile.PEFormatError:
            continue
        for s in pe.sections:
            chunk = data[s.PointerToRawData:s.PointerToRawData + min(s.SizeOfRawData, 2 * 2**20)]
            assert same_bits(avnative.entropy(chunk), py_entropy(chunk)), (p.name, s.Name)
            checked += 1
    assert checked > 100


# ---- разбор PE (pe_features): эталон — прежний pe_heuristics.analyze на pefile ----

def pefile_extract(pe, data, size):
    sample = pe_heuristics.ENTROPY_SAMPLE
    sections = []
    for s in pe.sections:
        start = s.PointerToRawData
        raw = min(s.SizeOfRawData, max(0, size - start))
        sections.append({
            "name": s.Name.rstrip(b"\0").decode("latin-1"),
            "entropy": round(avnative.entropy(data[start:start + min(raw, sample)]), 2) if raw else 0.0,
            "exec": bool(s.Characteristics & 0x20000000), "write": bool(s.Characteristics & 0x80000000),
            "va": s.VirtualAddress, "vsize": s.Misc_VirtualSize, "raw": s.SizeOfRawData,
        })
    ep = pe.OPTIONAL_HEADER.AddressOfEntryPoint
    ep_index = next((i for i, s in enumerate(sections) if s["va"] <= ep < s["va"] + max(s["vsize"], s["raw"])), None)
    imports = set()
    for attr in ("DIRECTORY_ENTRY_IMPORT", "DIRECTORY_ENTRY_DELAY_IMPORT"):
        for entry in getattr(pe, attr, []):
            for imp in entry.imports:
                if imp.name:
                    imports.add(imp.name.decode("latin-1").lower())
    dirs = pe.OPTIONAL_HEADER.DATA_DIRECTORY
    security = dirs[4] if len(dirs) > 4 else None
    overlay_start = pe.get_overlay_data_start_offset()
    overlay_size, overlay_entropy = 0, 0.0
    if overlay_start:
        end = size
        if security and security.VirtualAddress >= overlay_start:
            end = min(end, security.VirtualAddress)
        overlay_size = max(0, end - overlay_start)
        if overlay_size:
            overlay_entropy = round(avnative.entropy(data[overlay_start:overlay_start + min(overlay_size, sample)]), 2)
    return {"sections": sections, "ep": ep, "ep_section": ep_index, "imports": sorted(imports), "dll": pe.is_dll(),
            "driver": pe.OPTIONAL_HEADER.Subsystem == 1, "dotnet": len(dirs) > 14 and dirs[14].VirtualAddress != 0,
            "x64": pe.FILE_HEADER.Machine == 0x8664, "overlay_size": overlay_size, "overlay_entropy": overlay_entropy}


def pefile_analyze(data):
    try:
        pe = pefile.PE(data=data, fast_load=True)
        pe.parse_data_directories(directories=[1, 13])        # IMPORT, DELAY_IMPORT
        features = pefile_extract(pe, data, len(data))
    except pefile.PEFormatError as e:
        return {"valid": False, "rules": [[10, tr(f"заголовок MZ есть, но структура PE некорректна ({e})",
                                                  f"the file has an MZ header, but its PE structure is invalid ({e})")]],
                "features": {}}
    except Exception as e:
        return {"valid": False, "rules": [[10, tr(f"структуру PE не удалось разобрать ({type(e).__name__})",
                                                  f"the PE structure could not be parsed ({type(e).__name__})")]],
                "features": {}}
    return {"valid": True, "rules": [list(r) for r in pe_heuristics.content_rules(features)], "features": features}


def same_as_pefile(data) -> dict:
    """Новый analyze == прежний; сравнение через JSON — так видны и -0.0 против 0.0, и порядок ключей."""
    new = pe_heuristics.analyze(data)
    assert json.dumps(new, ensure_ascii=False) == json.dumps(pefile_analyze(data), ensure_ascii=False)
    return new


def build_pe(imports=(), delay=(), *, plus=False, magic=None, machine=None, old_delay=False, extra=(), nrva=16,
             idata=(b".idata", 0xC0000040), ep=0x1000):
    """Небольшой PE: секция импорта (RVA 0x1000, в файле с 0x200), затем секции extra = [(имя, VA, VirtualSize,
    SizeOfRawData, Characteristics)]. imports/delay = [(dll, [имя | ординал])]; old_delay — отложенный импорт
    старого Visual C++ (grAttrs 0, адреса вместо RVA)."""
    base = 0x140000000 if plus and not old_delay else 0x400000      # адреса старого дескриптора — 32-битные
    t, flag = (8, 1 << 63) if plus else (4, 1 << 31)
    blob = bytearray(20 * (len(imports) + 1) + 32 * (len(delay) + 1))

    def put(b, align=2):
        blob.extend(bytes(-len(blob) % align))
        blob.extend(b)
        return 0x1000 + len(blob) - len(b)

    descs, names = [], {}           # одинаковые имена — одна запись hint/name, как у компоновщика

    def name_rva(s):
        if s not in names:
            names[s] = put(b"\0\0" + s + b"\0")
        return names[s]

    for kind, table in (("imp", imports), ("dly", delay)):
        shift = base if kind == "dly" and old_delay else 0
        for dll, syms in table:
            name = put(dll + b"\0")
            thunks = [flag | s if isinstance(s, int) else name_rva(s) + shift for s in syms]
            arr = b"".join(x.to_bytes(t, "little") for x in thunks) + bytes(t)
            descs.append((kind, name + shift, put(arr, t) + shift, put(arr, t) + shift))
    i_off, d_off = 0, 20 * (len(imports) + 1)
    for kind, name, ilt, iat in descs:
        if kind == "imp":
            struct.pack_into("<5I", blob, i_off, ilt, 0, 0, name, iat)
            i_off += 20
        else:
            struct.pack_into("<8I", blob, d_off, 0 if old_delay else 1, name, 0, iat, ilt, 0, 0, 0)
            d_off += 32
    blob.extend(bytes(-len(blob) % 0x200 or 0))
    secs = [(idata[0], 0x1000, 0x1000, len(blob), idata[1])] + list(extra)
    opt_size = 112 if plus else 96
    fh = struct.pack("<HHIIIHH", machine or (0x8664 if plus else 0x14C), len(secs), 0, 0, 0, opt_size + 8 * nrva, 0x102)
    opt = bytearray(opt_size)
    struct.pack_into("<HBBIIIII", opt, 0, magic or (0x20B if plus else 0x10B), 14, 0, 0, 0, 0, ep, 0x1000)
    if plus:
        struct.pack_into("<Q", opt, 24, base)
    else:
        struct.pack_into("<I", opt, 28, base)
    struct.pack_into("<II", opt, 32, 0x1000, 0x200)
    struct.pack_into("<III", opt, 56, 0x1000 * (2 + len(extra) * 2), 0x200, 0)
    struct.pack_into("<H", opt, 68, 2)
    struct.pack_into("<I", opt, 108 if plus else 92, nrva)
    dirs = bytearray(8 * nrva)
    if imports and nrva > 1:
        struct.pack_into("<II", dirs, 8, 0x1000, 20 * (len(imports) + 1))
    if delay and nrva > 13:
        struct.pack_into("<II", dirs, 8 * 13, 0x1000 + 20 * (len(imports) + 1), 32 * (len(delay) + 1))
    table, body, ptr = b"", bytes(blob), 0x200 + len(blob)
    for i, (name, va, vsize, raw, chars) in enumerate(secs):
        table += struct.pack("<8sIIIIIIHHI", name, vsize, va, raw, 0x200 if i == 0 else ptr, 0, 0, 0, 0, chars)
        if i:                       # огромный SizeOfRawData — только в заголовке, в файле не больше 4 КБ
            body += bytes([0x90 + i]) * min(raw, 0x1000)
            ptr += min(raw, 0x1000)
    head = b"MZ" + bytes(58) + struct.pack("<I", 0x40) + b"PE\0\0" + fh + bytes(opt) + bytes(dirs) + table
    return head + bytes(0x200 - len(head)) + body


WS2 = (b"WS2_32.dll", [1, 999, b"WSAStartup"])
OLE = (b"oleaut32.dll", [2, 0, b"SysFreeString"])
K32 = (b"KERNEL32.dll", [b"VirtualAlloc", b"WriteProcessMemory", b"CreateRemoteThread", 5])
TEXT = (b".text", 0x2000, 0x800, 0x200, 0x60000020)


@pytest.mark.parametrize("plus", [False, True])
def test_pe_features_imports_and_ordinals(plus):
    r = same_as_pefile(build_pe([K32, WS2], [OLE], plus=plus, extra=[TEXT]))
    imports = r["features"]["imports"]
    # ординалы ws2_32 и oleaut32 — по таблице ordlookup («ordN» для неизвестных); ординал 0 и ординал прочей DLL —
    # без имени
    assert {"accept", "ord999", "wsastartup", "sysallocstring", "sysfreestring", "virtualalloc"} <= set(imports)
    assert len(imports) == 8 and r["features"]["x64"] is plus


@pytest.mark.parametrize("case", [
    dict(delay=[K32], old_delay=True),                                   # старый отложенный импорт: адреса, не RVA
    dict(delay=[K32], old_delay=True, plus=True, machine=0x14C),
    dict(imports=[K32], delay=[WS2], nrva=13),                           # каталогов меньше 14 — отложенный не виден
    dict(imports=[K32], nrva=1),
    dict(imports=[K32], magic=0x107),                                    # неизвестный Magic: разбор как PE32
    dict(imports=[(b"", [b"Sleep"]), (b"bad name?.dll", [b"Sleep"]), (b"user32.dll", [b"bad name!", b"MessageBoxA"])]),
    dict(imports=[(b"k.dll", [b"A"] * 16)]),                            # адрес повторён 15 раз — таблицу отбрасывают
    dict(imports=[(b"k.dll", [b"A"] * 15)]),
    dict(imports=[K32], extra=[(b".dup", 0x1000, 0x1000, 0x200, 0x60000020)]),        # секции с одним адресом
    dict(imports=[K32], extra=[(b".mis", 0x1800, 0x2000, 0x400, 0x40000040), TEXT]),  # перекрытие и невыровненный VA
    dict(imports=[K32], extra=[(b"PAGE", 0x2000, 0x200, 0x200, 0xE0000020)]),         # W+X PAGE: pefile падает
    dict(extra=[(b"PAGE", 0x2000, 0x200, 0x200, 0xE0000020)]),                        # ...но не без импорта
    dict(imports=[K32], idata=(b"PAGE", 0xE0000040)),
    dict(imports=[K32], extra=[(b".big", 0x2000, 0x2000_0000, 0x7FFF_0000, 0x40000040)]),
])
def test_pe_features_edge_cases(case):
    same_as_pefile(build_pe(**case))


def test_pe_features_truncated_and_broken():
    data = build_pe([K32, WS2], [OLE], extra=[TEXT])
    opt, sections = 0x58, 0x58 + 96 + 128           # OPTIONAL_HEADER, таблица секций
    for n in [0, 2, 63, 64, 0x44, 0x48, 0x57, opt, opt + 68, opt + 69, opt + 95, opt + 96, opt + 96 + 60,
              sections + 10, sections + 40, sections + 79, 0x1F0, 0x200, 0x230, 0x400, len(data) - 1]:
        same_as_pefile(data[:n])
    for off, value in [(0x3C, b"\xff\xff\x00\x00"), (0x40, b"NE\0\0"), (0x40, b"LE\0\0"), (0x40, b"VZ\0\0"),
                       (0x40, b"\0\0\0\0"), (0x40, b"PX\0\0"), (0, b"ZM"), (0, b"MX"), (0x46, b"\xff\xff")]:
        same_as_pefile(data[:off] + value + data[off + len(value):])


def test_pe_features_page_section_matches_pefile_failure():
    r = same_as_pefile(build_pe([K32], extra=[(b"PAGE", 0x2000, 0x200, 0x200, 0xE0000020)]))
    assert not r["valid"] and "AttributeError" in r["rules"][0][1]


def test_pe_features_section_cache_like_pefile():
    """Две секции с одним адресом, вторая длиннее. Точка входа только во второй: pefile запоминает её при поиске
    и импорт читает уже из неё (там не импорт). Без кэша последней секции импорт нашёлся бы в первой."""
    dup = (b".dup", 0x1000, 0x3000, 0x200, 0x60000020)
    assert same_as_pefile(build_pe([K32], ep=0x2500, extra=[dup]))["features"]["imports"] == []
    assert same_as_pefile(build_pe([K32], ep=0x1000, extra=[dup]))["features"]["imports"]


def test_pe_features_mutations():
    """Испорченные копии: правки полей заголовков, каталогов, секций и импорта, случайные байты, обрезка."""
    seeds = [build_pe([K32, WS2], [OLE], extra=[TEXT]), build_pe([K32], [WS2, OLE], plus=True, extra=[TEXT]),
             build_pe(delay=[K32, WS2], old_delay=True, extra=[TEXT])]
    # e_lfanew; FILE_HEADER; OPTIONAL_HEADER (PE32-смещения); каталоги 1, 4, 13, 14; таблица секций; импорт
    fields = [(0x3C, 4), (0x44, 2), (0x46, 2), (0x54, 2), (0x56, 2), (0x58, 2), (0x68, 4), (0x74, 4), (0x78, 4),
              (0x7C, 4), (0x90, 4), (0x9C, 2), (0xB4, 4), (0xC0, 4), (0xC4, 4), (0xD8, 4), (0x120, 4), (0x128, 4)]
    fields += [(0x138 + 4 * i, 4) for i in range(30)] + [(0x200 + 4 * i, 4) for i in range(48)]
    rnd = random.Random(2026)
    for i in range(600):
        b = bytearray(seeds[i % len(seeds)])
        for _ in range(rnd.choice([1, 1, 2, 3])):
            k = rnd.random()
            if k < 0.6:
                off, n = rnd.choice(fields)
                v = rnd.choice([0, 1, 0x200, 0x1000, 0xFFFF, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF, rnd.getrandbits(32),
                                int.from_bytes(b[off:off + n], "little") + rnd.randint(-0x40, 0x40)])
                b[off:off + n] = (v % (1 << 8 * n)).to_bytes(n, "little")
            elif k < 0.9:
                p = rnd.randrange(min(len(b), 0x500))
                b[p] = rnd.getrandbits(8)
            else:
                del b[max(2, rnd.randrange(len(b))):]
        same_as_pefile(bytes(b))


def test_pe_features_system_files():
    files = sorted(SYS32.glob("*.dll"))[::40] + sorted(SYS32.glob("*.exe"))[::40]
    for p in files:
        same_as_pefile(p.read_bytes())
    assert len(files) > 50


def test_pe_features_reads_mmap(tmp_path):
    import mmap
    p = tmp_path / "a.dll"
    p.write_bytes(build_pe([K32], extra=[TEXT]))
    with open(p, "rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as mm:
        assert pe_heuristics.analyze(mm) == pe_heuristics.analyze(p.read_bytes())


def py_marvin32(data: bytes, seed: int = 0x82EF4D887A4E55C5) -> int:
    """Прежняя реализация (hive.marvin32 до модуля на Rust) — эталон."""
    m = 0xFFFFFFFF
    lo, hi = seed & m, seed >> 32
    n = len(data) & ~3
    final = 0x80
    for b in reversed(data[n:]):
        final = (final << 8) | b
    for w in [w for (w,) in struct.iter_unpack("<I", data[:n])] + [final, 0]:
        lo = (lo + w) & m
        hi ^= lo
        lo = ((lo << 20) | (lo >> 12)) & m
        lo = (lo + hi) & m
        hi = ((hi << 9) | (hi >> 23)) & m
        hi ^= lo
        lo = ((lo << 27) | (lo >> 5)) & m
        lo = (lo + hi) & m
        hi = ((hi << 19) | (hi >> 13)) & m
    return (hi << 32) | lo


def test_marvin32_same_as_python():
    """Marvin32 сверяет записи журналов кустов (поиск руткитов): на Python он считал 2,5 МБ/с — 11 из 12 секунд
    проверки реестра. Результат тот же до бита: на всех остатках длины, на больших данных, с любым seed."""
    rnd = random.Random(11)
    for size in [*range(0, 41), 4095, 4096, 4097, 16_383, 65_536 + 3]:
        data = rnd.randbytes(size)
        assert avnative.marvin32(data) == py_marvin32(data), size
    for seed in (0, 1, 0xFFFFFFFF, 1 << 32, 0xFFFFFFFFFFFFFFFF, rnd.getrandbits(64)):
        data = rnd.randbytes(rnd.randint(0, 3000))
        assert avnative.marvin32(data, seed) == py_marvin32(data, seed), seed
    assert avnative.marvin32(b"\xff" * 7, seed=0x1234) == py_marvin32(b"\xff" * 7, 0x1234)
