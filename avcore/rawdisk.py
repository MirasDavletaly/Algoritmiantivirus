"""Сырое чтение NTFS: том открывается как устройство (\\\\?\\Volume{…}), MFT разбирается dissect.ntfs.

Файловые API Windows при этом не участвуют: читаются файлы, занятые другими процессами (когда теневая
копия недоступна — например, шифровальщик отключил VSS), и видно то, что прячет перехват API (этап 7).
Нужны права администратора. Читается состояние на диске: данные из кэша, ещё не сброшенные на диск, не видны.
"""
from __future__ import annotations      # NTFS в аннотациях — имя, класс грузится только при чтении тома

import os
import threading
from typing import TYPE_CHECKING

from dissect.util.stream import AlignedStream

if TYPE_CHECKING:
    from dissect.ntfs import NTFS

from . import winapi
from .i18n import tr


class RawError(OSError):
    pass


class VolumeStream(AlignedStream):
    """Устройство тома как файл. Читать устройство можно только кусками, кратными сектору, —
    AlignedStream выравнивает чтения, нужно лишь отдать байты по смещению."""

    def __init__(self, device: str):
        handle = winapi.open_handle(device, winapi.GENERIC_READ)
        try:
            size = winapi.device_size(handle)
            import msvcrt
            self.fd = msvcrt.open_osfhandle(handle, os.O_RDONLY | os.O_BINARY)
        except OSError:
            winapi.kernel32.CloseHandle(handle)
            raise
        super().__init__(size, align=64 * 1024)

    def _read(self, offset: int, length: int) -> bytes:
        # выровненный кусок у конца устройства выходит за край — Windows отвечает ERROR_SECTOR_NOT_FOUND
        length = min(length, self.size - offset)
        if length <= 0:
            return b""
        os.lseek(self.fd, offset, os.SEEK_SET)
        return os.read(self.fd, length)

    def close(self) -> None:
        # повторный close (сборщик мусора) не должен закрыть чужой дескриптор с тем же номером
        fd, self.fd = self.fd, None
        if fd is not None:
            os.close(fd)
        super().close()



class RawReader:
    """Чтение файлов по пути в обход файловых API. Потокобезопасно (один разбор MFT на том, под замком)."""

    def __init__(self):
        self._lock = threading.Lock()
        self._vols: dict[str, tuple[NTFS, VolumeStream] | str] = {}   # GUID тома → разбор | текст ошибки

    def _volume(self, root: str) -> NTFS:
        guid = winapi.volume_guid(root)
        fs = self._vols.get(guid)
        if fs is None:
            # разбор NTFS (dissect.ntfs) грузится ≈0,3 с: только когда том правда читается, не при запуске окна.
            # До try: ошибка импорта — поломка сборки, а не «том не NTFS»
            from dissect.ntfs import NTFS
            try:
                stream = VolumeStream(guid.rstrip("\\"))
                fs = (NTFS(stream), stream)
            except OSError as e:
                fs = tr(f"том не открыт: {e.strerror or e}", f"volume could not be opened: {e.strerror or e}")
            except Exception as e:   # не NTFS (FAT32, ReFS) или повреждённая ФС
                fs = tr(f"том не прочитан как NTFS: {e}", f"volume could not be read as NTFS: {e}")
            self._vols[guid] = fs
        if isinstance(fs, str):
            raise RawError(fs)
        return fs[0]

    def read(self, path: str, limit: int) -> bytes:
        """Содержимое файла (или потока 'файл:поток') целиком. Бросает RawError."""
        try:
            root = winapi.volume_root(path)
        except OSError as e:
            raise RawError(tr(f"не удалось определить том: {e}", f"could not determine the volume: {e}")) from None
        rel, stream = winapi.split_stream(path[len(root):])
        with self._lock:
            fs = self._volume(root)
            try:
                rec = fs.mft.get(rel)
                size = rec.size(stream)
                if size > limit:
                    raise RawError(tr(f"размер {size // 2**20} МБ больше лимита {limit // 2**20} МБ",
                                      f"size {size // 2**20} MB is over the {limit // 2**20} MB limit"))
                return rec.open(stream).read()
            except RawError:
                raise
            except (FileNotFoundError, NotADirectoryError):
                name = rel + (":" + stream if stream else "")
                raise RawError(tr(f"в MFT нет записи «{name}»", f'no MFT record "{name}"')) from None
            except Exception as e:
                raise RawError(tr(f"ошибка разбора MFT: {type(e).__name__}: {e}",
                                  f"MFT parsing error: {type(e).__name__}: {e}")) from None

    def listdir(self, path: str) -> dict[str, tuple[int, int]]:
        """{имя: (номер записи MFT, номер последовательности)} по индексу папки $I30 (без коротких имён 8.3).
        Бросает RawError."""
        try:
            root = winapi.volume_root(path)
        except OSError as e:
            raise RawError(tr(f"не удалось определить том: {e}", f"could not determine the volume: {e}")) from None
        with self._lock:
            fs = self._volume(root)
            try:
                return {name: (ref.SegmentNumberLowPart | ref.SegmentNumberHighPart << 32, ref.SequenceNumber)
                        for name, e in fs.mft.get(path[len(root):]).listdir(ignore_dos=True).items()
                        for ref in [e.header.FileReference]}
            except (FileNotFoundError, NotADirectoryError):
                raise RawError(tr(f"в MFT нет папки «{path}»", f'no folder "{path}" in the MFT')) from None
            except Exception as e:
                raise RawError(tr(f"ошибка разбора MFT: {type(e).__name__}: {e}",
                                  f"MFT parsing error: {type(e).__name__}: {e}")) from None

    def alive(self, path: str, ref: tuple[int, int]) -> bool:
        """Запись MFT из listdir занята тем же файлом: индекс папки на диске обновляется с задержкой,
        и в нём может ещё лежать имя только что удалённого файла."""
        with self._lock:
            try:
                rec = self._volume(winapi.volume_root(path)).mft.get(ref[0])
                return bool(rec.header.Flags & 1) and rec.header.SequenceNumber == ref[1]
            except Exception:
                return False

    def close(self) -> None:
        with self._lock:
            for v in self._vols.values():
                if isinstance(v, tuple):
                    v[1].close()
            self._vols.clear()
