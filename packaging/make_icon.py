"""Значок avgui.exe и avscan.exe: щит из gui.shield_icon в нескольких размерах → .ico (записи PNG, Windows Vista+).

python packaging\\make_icon.py ВЫХОД.ico
"""
import os
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")      # окно не нужно, текста на значке нет

from PySide6.QtCore import QBuffer, QIODevice  # noqa: E402
from PySide6.QtWidgets import QApplication  # noqa: E402

import gui  # noqa: E402

SIZES = (16, 20, 24, 32, 40, 48, 64, 256)


def png(size: int) -> bytes:
    buf = QBuffer()
    buf.open(QIODevice.OpenModeFlag.WriteOnly)
    gui.shield_icon("full", size).pixmap(size, size).save(buf, "PNG")
    return bytes(buf.data())


def main(out: str) -> None:
    app = QApplication.instance() or QApplication(sys.argv[:1])  # noqa: F841 — QPixmap без приложения не рисуется
    images = [png(s) for s in SIZES]
    offset = 6 + 16 * len(images)
    head = struct.pack("<HHH", 0, 1, len(images))
    for size, data in zip(SIZES, images):
        head += struct.pack("<BBBBHHII", size % 256, size % 256, 0, 0, 1, 32, len(data), offset)
        offset += len(data)
    Path(out).write_bytes(head + b"".join(images))


if __name__ == "__main__":
    main(sys.argv[1])
