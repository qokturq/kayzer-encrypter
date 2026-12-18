"""Yerleşik SVG ikonlar.

Harici .png dosyaları bulunmasa bile arayüz ikonsuz kalmaz; ikonlar koddan
çizilir. ``assets/icons/<ad>.png`` varsa o öncelikli kullanılır.
"""
from __future__ import annotations

from PyQt5.QtCore import QByteArray, Qt
from PyQt5.QtGui import QIcon, QPainter, QPixmap
from PyQt5.QtSvg import QSvgRenderer

from .paths import resource_path

_SVG_HEAD = '<svg viewBox="0 0 24 24" xmlns="http://www.w3.org/2000/svg" fill="none" stroke="{c}" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round">'

_ICON_BODIES = {
    "lock": '<rect x="5" y="11" width="14" height="9" rx="2"/><path d="M8 11V8a4 4 0 0 1 8 0v3"/>',
    "unlock": '<rect x="5" y="11" width="14" height="9" rx="2"/><path d="M8 11V8a4 4 0 0 1 7.6-1.7"/>',
    "folder": '<path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/>',
    "cancel": '<path d="M6 6l12 12M18 6L6 18"/>',
}

# Uygulama (pencere/exe) ikonu
APP_ICON_SVG = """
<svg width="256" height="256" viewBox="0 0 256 256" xmlns="http://www.w3.org/2000/svg">
  <rect width="256" height="256" rx="56" fill="#0B1420"/>
  <rect x="8" y="8" width="240" height="240" rx="50" fill="none" stroke="#22344A" stroke-width="4"/>
  <rect x="68" y="116" width="120" height="86" rx="14" fill="#16324A" stroke="#4FA3E3" stroke-width="8"/>
  <path d="M92 116V88a36 36 0 0 1 72 0v28" fill="none" stroke="#4FA3E3" stroke-width="10" stroke-linecap="round"/>
  <circle cx="128" cy="154" r="10" fill="#2DA3E0"/>
  <path d="M128 160v18" stroke="#2DA3E0" stroke-width="9" stroke-linecap="round"/>
</svg>
"""


def svg_icon_markup(name: str, color: str) -> str:
    return _SVG_HEAD.format(c=color) + _ICON_BODIES[name] + "</svg>"


def _pixmap_from_svg(svg: str, size: int) -> QPixmap:
    renderer = QSvgRenderer(QByteArray(svg.encode("utf-8")))
    pixmap = QPixmap(size, size)
    pixmap.fill(Qt.transparent)
    painter = QPainter(pixmap)
    renderer.render(painter)
    painter.end()
    return pixmap


def get_icon(name: str, color: str = "#FFFFFF") -> QIcon:
    """İkonu döndürür; asla boş (görünmez) ikon vermez."""
    override = resource_path("assets", "icons", f"{name}.png")
    if override.is_file():
        return QIcon(str(override))
    if name not in _ICON_BODIES:
        raise KeyError(f"Bilinmeyen ikon: {name}")
    icon = QIcon()
    for size in (16, 24, 32, 48):
        icon.addPixmap(_pixmap_from_svg(svg_icon_markup(name, color), size))
    return icon


def app_icon() -> QIcon:
    icon = QIcon()
    for size in (16, 32, 48, 64, 128, 256):
        icon.addPixmap(_pixmap_from_svg(APP_ICON_SVG, size))
    return icon
