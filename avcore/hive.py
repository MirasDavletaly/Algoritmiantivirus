"""Куст реестра из байтов файла (формат regf) — в обход API реестра.

Этап 7 сравнивает прочитанное отсюда с тем, что показывает Windows: раздел, который есть в файле куста,
но не виден через API, кто-то прячет. Офлайн-режим (этап 9) прочитает так кусты выключенной системы.
Читаются имена разделов и параметров и данные (строки, списки строк, числа, двоичные — как их отдаёт winreg).
Журналы (.LOG1/.LOG2, формат HvLE, Windows 8.1+) применяются: свежие изменения Windows сначала пишет в журнал
и лишь позже переносит в сам файл куста.
"""
import struct

from .i18n import tr

BASE = 4096          # базовый блок; смещения ячеек отсчитываются от его конца
M32 = 0xFFFFFFFF
REG_SZ, REG_EXPAND_SZ, REG_DWORD, REG_DWORD_BE, REG_MULTI_SZ, REG_QWORD = 1, 2, 4, 5, 7, 11
DATA_MAX = 2**20     # данные параметра длиннее не читаются (в местах автозапуска таких нет)
SEGMENT = 16344      # «большие данные» (запись db) хранятся кусками по столько байт


class HiveError(ValueError):
    pass


def marvin32(data: bytes, seed: int = 0x82EF4D887A4E55C5) -> int:
    """Хеш Marvin32 (64 бита) — им Windows подписывает записи журнала HvLE."""
    lo, hi = seed & M32, seed >> 32
    n = len(data) & ~3
    words = [w for (w,) in struct.iter_unpack("<I", data[:n])]
    final = 0x80
    for b in reversed(data[n:]):
        final = (final << 8) | b
    for w in words + [final, 0]:
        lo = (lo + w) & M32
        hi ^= lo
        lo = ((lo << 20) | (lo >> 12)) & M32
        lo = (lo + hi) & M32
        hi = ((hi << 9) | (hi >> 23)) & M32
        hi ^= lo
        lo = ((lo << 27) | (lo >> 5)) & M32
        lo = (lo + hi) & M32
        hi = ((hi << 19) | (hi >> 13)) & M32
    return (hi << 32) | lo


def replay(primary: bytes, logs: list[bytes]) -> tuple[bytes | bytearray, int]:
    """Применить к файлу куста записи журналов, которых в нём ещё нет. → (куст, применено записей).

    Вторичный номер последовательности в заголовке куста — номер первой записи, ещё не перенесённой в файл;
    записи применяются подряд с этого номера (из обоих журналов), каждая сверяется по двум хешам Marvin32.
    Старые и недописанные записи пропускаются — по номеру и хешу."""
    if primary[:4] != b"regf" or len(primary) < BASE:
        raise HiveError(tr("нет сигнатуры regf", "no regf signature"))
    seq = struct.unpack_from("<I", primary, 8)[0]
    entries = {}
    for log in logs:
        off = 512
        while off + 40 <= len(log) and log[off:off + 4] == b"HvLE":
            size, _, n, bins, count, h1, h2 = struct.unpack_from("<IIIIIQQ", log, off + 4)
            if size < 40 + 8 * count or size % 512 or off + size > len(log):
                break
            if n >= seq and n not in entries and marvin32(log[off:off + 32]) == h2 \
                    and marvin32(log[off + 40:off + size]) == h1:
                entries[n] = (log, off, size, bins, count)
            off += size
    if seq not in entries:
        return primary, 0
    hive, applied = bytearray(primary), 0
    while seq in entries:
        log, off, size, bins, count = entries.pop(seq)
        if len(hive) < BASE + bins:
            hive.extend(bytes(BASE + bins - len(hive)))
        refs = struct.unpack_from(f"<{2 * count}I", log, off + 40)
        pos = off + 40 + 8 * count
        for page, length in zip(refs[::2], refs[1::2]):
            if pos + length > off + size or BASE + page + length > len(hive):
                raise HiveError(tr(f"запись журнала {seq} ссылается за пределы куста",
                                   f"log record {seq} points outside the hive"))
            hive[BASE + page:BASE + page + length] = log[pos:pos + length]
            pos += length
        seq, applied = seq + 1, applied + 1
    return hive, applied        # без копии в bytes: SOFTWARE — больше 100 МБ


class Hive:
    """Разделы адресуются путём от корня куста: 'Microsoft\\Windows\\CurrentVersion\\Run' (без учёта регистра)."""

    def __init__(self, data: bytes):
        if data[:4] != b"regf" or len(data) < BASE + 8:
            raise HiveError(tr("это не файл куста реестра (нет сигнатуры regf)",
                               "not a registry hive file (no regf signature)"))
        self.data = data
        self.root = struct.unpack_from("<I", data, 0x24)[0]
        self._kids: dict[int, dict[str, tuple[str, int]]] = {}    # кэш подразделов: в Classes\CLSID их десятки тысяч

    def _u(self, fmt: str, pos: int) -> tuple:
        try:
            return struct.unpack_from(fmt, self.data, pos)
        except struct.error as e:                    # счётчик или размер в ячейке больше самого куста
            raise HiveError(tr(f"повреждённая ячейка: {e}", f"damaged cell: {e}")) from None

    def _cell(self, off: int, sig: bytes = b"") -> int:
        pos = BASE + off + 4
        if off == M32 or pos + 4 > len(self.data) or (sig and self.data[pos:pos + 2] != sig):
            raise HiveError(tr(f"повреждённая ссылка 0x{off:x} (ожидалось {sig.decode() or 'ячейка'})",
                               f"damaged reference 0x{off:x} (expected {sig.decode() or 'cell'})"))
        return pos

    def _name(self, pos: int, length: int, ascii_: bool) -> str:
        raw = self.data[pos:pos + length]
        return raw.decode("latin-1") if ascii_ else raw.decode("utf-16-le", "replace")

    def _list(self, off: int, nested: bool = False) -> list[int]:
        pos = self._cell(off)
        sig, n = self.data[pos:pos + 2], self._u("<H", pos + 2)[0]
        if sig in (b"lf", b"lh"):
            return list(self._u(f"<{2 * n}I", pos + 4)[::2])
        if sig == b"li":
            return list(self._u(f"<{n}I", pos + 4))
        if sig == b"ri" and not nested:              # ri ссылается только на lf/lh/li — иначе петля
            return [x for sub in self._u(f"<{n}I", pos + 4) for x in self._list(sub, True)]
        raise HiveError(tr(f"неизвестный список подразделов {sig!r}", f"unknown subkey list {sig!r}"))

    def _children(self, nk: int) -> dict[str, tuple[str, int]]:
        """{имя в нижнем регистре: (имя, смещение nk)} подразделов (хранимых в файле, без временных volatile)."""
        kids = self._kids.get(nk)
        if kids is None:
            count, lst = self._u("<I4xI", self._cell(nk, b"nk") + 20)
            kids = {}
            for off in self._list(lst) if count else []:
                p = self._cell(off, b"nk")
                flags, length = self._u("<H", p + 2)[0], self._u("<H", p + 72)[0]
                name = self._name(p + 76, length, flags & 0x20)
                kids[name.lower()] = (name, off)
            self._kids[nk] = kids
        return kids

    def key(self, path: str) -> int | None:
        """Смещение раздела или None, если такого нет."""
        off = self.root
        for part in filter(None, path.split("\\")):
            hit = self._children(off).get(part.lower())
            if hit is None:
                return None
            off = hit[1]
        return off

    def subkeys(self, path: str) -> list[str] | None:
        off = self.key(path)
        return None if off is None else [name for name, _ in self._children(off).values()]

    def _raw(self, size: int, off: int) -> bytes:
        inline, size = size & 0x80000000, size & 0x7FFFFFFF
        if inline:                                   # до 4 байт — прямо в поле смещения
            return struct.pack("<I", off)[:size]
        if size > DATA_MAX:
            return b""
        pos = self._cell(off)
        if size > SEGMENT and self.data[pos:pos + 2] == b"db":
            n, lst = self._u("<HI", pos + 2)
            parts = self._u(f"<{n}I", self._cell(lst))
            return b"".join(self.data[self._cell(s):self._cell(s) + SEGMENT] for s in parts)[:size]
        return bytes(self.data[pos:pos + size])     # data бывает bytearray (после журнала) — наружу всегда bytes

    def items(self, path: str) -> list[tuple[str, object]] | None:
        """[(имя, данные)] как у winreg.EnumValue: строки — str (REG_EXPAND_SZ не раскрывается), REG_MULTI_SZ —
        список строк, DWORD/QWORD — int, прочее — bytes. None — раздела нет."""
        off = self.key(path)
        if off is None:
            return None
        d = self.data
        count, lst = self._u("<II", self._cell(off, b"nk") + 36)
        out = []
        for vk in self._u(f"<{count}I", self._cell(lst)) if count else ():
            p = self._cell(vk, b"vk")
            length, size, data_off, typ, flags = self._u("<HIIIH", p + 2)
            raw = self._raw(size, data_off)
            if typ in (REG_SZ, REG_EXPAND_SZ):
                data = raw.decode("utf-16-le", "replace").split("\0")[0]
            elif typ == REG_MULTI_SZ:
                data = [s for s in raw.decode("utf-16-le", "replace").split("\0") if s]
            elif typ in (REG_DWORD, REG_DWORD_BE, REG_QWORD) and len(raw) >= (8 if typ == REG_QWORD else 4):
                data = int.from_bytes(raw[:8 if typ == REG_QWORD else 4], "big" if typ == REG_DWORD_BE else "little")
            else:
                data = raw
            out.append((self._name(p + 20, length, flags & 1), data))
        return out

    def values(self, path: str) -> dict[str, str | None] | None:
        """{имя параметра: строка для REG_SZ/REG_EXPAND_SZ, иначе None}; None — раздела нет."""
        got = self.items(path)
        return None if got is None else {n: d if isinstance(d, str) else None for n, d in got}
