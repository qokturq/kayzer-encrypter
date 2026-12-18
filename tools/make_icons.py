"""assets/icon.png ve assets/icon.ico dosyalarını yerleşik SVG'den üretir.

Kullanım: python tools/make_icons.py   (QT_QPA_PLATFORM=offscreen ile başsız çalışır)
"""
import os
import sys
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from PyQt5.QtCore import QByteArray, Qt  # noqa: E402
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


if __name__ == "__main__":
    app = QApplication(sys.argv)
    out = ROOT / "assets"
    out.mkdir(exist_ok=True)
    assert render(256).save(str(out / "icon.png"), "PNG")
    # Windows .ico: Qt'nin ICO yazıcısı tek (en büyük) boyutu yazar; 256 px yeterlidir.
    ok = render(256).save(str(out / "icon.ico"), "ICO")
    print("icon.png OK; icon.ico", "OK" if ok else "ÜRETİLEMEDİ")
