"""Başsız kendi kendini sınama: `kayzer_encrypter --selftest`.

Paketlenmiş (PyInstaller) uygulamada tüm bağımlılıkların (Qt, QtSvg, Crypto,
argon2) gerçekten pakete girdiğini doğrular. Başarıda çıkış kodu 0 döner.
"""
from __future__ import annotations

import sys
import tempfile
from pathlib import Path


def run() -> int:
    import PyQt5.QtCore  # noqa: F401
    import PyQt5.QtGui  # noqa: F401
    import PyQt5.QtSvg  # noqa: F401
    import PyQt5.QtWidgets  # noqa: F401

    from .crypto import KdfParams, decrypt_file, encrypt_file

    kdf = KdfParams(1, 64, 1)
    with tempfile.TemporaryDirectory() as tmp:
        d = Path(tmp)
        src = d / "ornek.txt"
        payload = "Kayzer selftest ğüşİ".encode("utf-8") * 1000
        src.write_bytes(payload)
        encrypt_file(src, d / "ornek.enc", "Parola-Selftest-1!", kdf=kdf)
        decrypt_file(d / "ornek.enc", d / "geri.txt", "Parola-Selftest-1!")
        ok = (d / "geri.txt").read_bytes() == payload
    msg = "SELFTEST OK" if ok else "SELFTEST FAILED"
    if sys.stdout is not None:  # windowed exe'de stdout None olabilir
        print(msg)
    return 0 if ok else 1
