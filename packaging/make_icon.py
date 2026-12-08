"""Значки из логотипа (avcore/logo.png): .ico для avgui.exe, avscan.exe и установщика (записи PNG, Windows Vista+) и
картинки мастера установки рядом с ним — wizard-small-<n>.png (угол страниц, 58×58 при 100 %) и wizard-<n>.png
(слева на последней странице, 164×314); по два размера: Inno берёт подходящий масштабу экрана.

python packaging\\make_icon.py ВЫХОД.ico
"""
import os
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")      # окно не нужно, текста на значке нет

from PySide6.QtCore import QBuffer, QIODevice, Qt  # noqa: E402
from PySide6.QtGui import QPainter, QPixmap  # noqa: E402
from PySide6.QtWidgets import QApplication  # noqa: E402

import design  # noqa: E402


def png(pm: QPixmap) -> bytes:
    buf = QBuffer()
    buf.open(QIODevice.OpenModeFlag.WriteOnly)
    pm.save(buf, "PNG")
    return bytes(buf.data())


def side_image(scale: int) -> QPixmap:
    """Большая картинка мастера: логотип по центру на прозрачном поле 164×314 (× scale)."""
    w, h = 164 * scale, 314 * scale
    pm = QPixmap(w, h)
    pm.fill(Qt.GlobalColor.transparent)
    p = QPainter(pm)
    side = int(w * 0.72)
    p.drawPixmap((w - side) // 2, (h - side) // 2, design.logo_pixmap(side))
    p.end()
    return pm


def main(out: str) -> None:
    app = QApplication.instance() or QApplication(sys.argv[:1])  # noqa: F841 — QPixmap без приложения не рисуется
    images = [png(design.logo_pixmap(s)) for s in design.ICON_SIZES]
    offset = 6 + 16 * len(images)
    head = struct.pack("<HHH", 0, 1, len(images))
    for size, data in zip(design.ICON_SIZES, images):
        head += struct.pack("<BBBBHHII", size % 256, size % 256, 0, 0, 1, 32, len(data), offset)
        offset += len(data)
    Path(out).write_bytes(head + b"".join(images))
    folder = Path(out).parent
    for s in (58, 116):
        design.logo_pixmap(s).save(str(folder / f"wizard-small-{s}.png"))
    for scale in (1, 2):
        side_image(scale).save(str(folder / f"wizard-{164 * scale}.png"))


if __name__ == "__main__":
    main(sys.argv[1])
