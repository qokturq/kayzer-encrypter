"""assets/icon.png ve assets/icon.ico dosyalarını yerleşik SVG'den üretir.

Kullanım: python tools/make_icons.py   (QT_QPA_PLATFORM=offscreen ile başsız çalışır)
"""
import os
import sys
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import struct  # noqa: E402

from PyQt5.QtCore import QBuffer, QByteArray, QIODevice, Qt  # noqa: E402
from PyQt5.QtGui import QImage, QPainter  # noqa: E402
from PyQt5.QtSvg import QSvgRenderer  # noqa: E402
from PyQt5.QtWidgets import QApplication  # noqa: E402

from kayzer.icons import APP_ICON_SVG  # noqa: E402


def render(size: int) -> QImage:
    img = QImage(size, size, QImage.Format_ARGB32)
    img.fill(Qt.transparent)
    p = QPainter(img)
    p.setRenderHint(QPainter.Antialiasing)
    QSvgRenderer(QByteArray(APP_ICON_SVG.encode())).render(p)
    p.end()
    return img


ICO_SIZES = (16, 32, 48, 64, 128, 256)


def png_bytes(size: int) -> bytes:
    buf = QBuffer()
    buf.open(QIODevice.WriteOnly)
    assert render(size).save(buf, "PNG")
    return bytes(buf.data())


def build_ico(sizes=ICO_SIZES) -> bytes:
    """Çok boyutlu .ico: her boyut PNG olarak gömülür (Windows Vista+ destekler)."""
    images = [(s, png_bytes(s)) for s in sizes]
    out = struct.pack("<HHH", 0, 1, len(images))
    offset = 6 + 16 * len(images)
    for size, data in images:
        dim = 0 if size >= 256 else size  # 0 = 256 px
        out += struct.pack("<BBBBHHII", dim, dim, 0, 0, 1, 32, len(data), offset)
        offset += len(data)
    return out + b"".join(data for _, data in images)


if __name__ == "__main__":
    app = QApplication(sys.argv)
    out = ROOT / "assets"
    out.mkdir(exist_ok=True)
    assert render(256).save(str(out / "icon.png"), "PNG")
    (out / "icon.ico").write_bytes(build_ico())
    print("icon.png ve icon.ico (", ", ".join(map(str, ICO_SIZES)), "px) üretildi")
