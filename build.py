"""Tek komutla çalıştırılabilir dosya üretir:  python build.py

Çıktı: dist/KayzerEncrypter(.exe). Önce `pip install -r requirements-dev.txt`.
Derleme sonrası ikili dosya `--selftest` ile otomatik doğrulanır.
"""
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def _utf8_console() -> None:
    """Windows konsolu (cp1252) Türkçe karakterlerde UnicodeEncodeError vermesin."""
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")


def main() -> int:
    _utf8_console()
    subprocess.run([sys.executable, "-m", "PyInstaller", "kayzer_encrypter.spec",
                    "--noconfirm", "--clean"], cwd=ROOT, check=True)
    exe = ROOT / "dist" / ("KayzerEncrypter.exe" if sys.platform == "win32" else "KayzerEncrypter")
    if not exe.is_file():
        print(f"Derleme çıktısı bulunamadı: {exe}", file=sys.stderr)
        return 1
    result = subprocess.run([str(exe), "--selftest"], cwd=ROOT, timeout=120)
    if result.returncode != 0:
        print("Selftest BAŞARISIZ: paketlenmiş uygulama bağımlılıkları eksik.", file=sys.stderr)
        return 1
    print(f"Hazır: {exe}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
