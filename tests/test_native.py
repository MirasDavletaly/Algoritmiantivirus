"""Модуль на Rust (native, avnative): результат до бита тот же, что у прежнего кода на Python — значения в кэше и
отчётах не меняются, проверка после обновления не начинается заново."""
import math
import os
import random
import struct
from collections import Counter
from pathlib import Path

import pefile

import avnative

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
