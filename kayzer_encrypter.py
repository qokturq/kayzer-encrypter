"""Kayzer Encrypter başlatıcı: `python kayzer_encrypter.py`"""
import sys

if __name__ == "__main__":
    if "--selftest" in sys.argv[1:]:
        from kayzer.selftest import run
        sys.exit(run())
    from kayzer.gui import main
    sys.exit(main())
