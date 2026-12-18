"""Platformdan bağımsız yol yardımcıları (PyInstaller uyumlu)."""
from __future__ import annotations

import sys
from pathlib import Path


def resource_path(*parts: str) -> Path:
    """Paketlenmiş (PyInstaller) veya kaynak koddan çalışırken kaynak dosya yolunu verir."""
    base = getattr(sys, "_MEIPASS", None)
    root = Path(base) if base else Path(__file__).resolve().parent.parent
    return root.joinpath(*parts)
