# -*- mode: python ; coding: utf-8 -*-
# Derleme:  python build.py      (veya)  pyinstaller kayzer_encrypter.spec --noconfirm
# Not: PyInstaller çapraz derleme yapmaz; Windows .exe'yi Windows'ta, Linux
# ikilisini Linux'ta derleyin (CI bunu otomatik yapar).
import sys
from pathlib import Path

root = Path(SPECPATH)
icon_ico = root / "assets" / "icon.ico"

a = Analysis(
    [str(root / "kayzer_encrypter.py")],
    pathex=[str(root)],
    binaries=[],
    datas=[(str(root / "assets" / "icon.png"), "assets")],
    hiddenimports=["PyQt5.QtSvg", "PyQt5.sip", "_argon2_cffi_bindings._ffi"],
    excludes=["tkinter", "unittest", "pydoc", "PyQt5.QtNetwork", "PyQt5.QtQml", "PyQt5.QtQuick",
              "PyQt5.QtWebEngineCore", "PyQt5.QtWebEngineWidgets", "PyQt5.QtMultimedia",
              "PyQt5.QtSql", "PyQt5.QtTest", "PyQt5.QtBluetooth", "PyQt5.QtDBus"],
    noarchive=False,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name="KayzerEncrypter",
    debug=False,
    strip=False,
    upx=False,                 # UPX antivirüs yanlış alarmlarını artırır
    console=False,             # GUI uygulaması: konsol penceresi açma
    icon=str(icon_ico) if sys.platform == "win32" and icon_ico.exists() else None,
)
