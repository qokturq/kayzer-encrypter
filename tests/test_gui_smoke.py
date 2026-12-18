import re
import sys

import pytest

pytest.importorskip("PyQt5")
from PyQt5.QtCore import QMimeData, QPointF, Qt, QUrl  # noqa: E402
from PyQt5.QtGui import QDropEvent  # noqa: E402
from PyQt5.QtWidgets import QApplication  # noqa: E402

from kayzer import __version__  # noqa: E402
from kayzer.crypto import KdfParams  # noqa: E402
from kayzer.gui import GLOBAL_STYLES, CryptoWorker, EncryptDecryptApp, PasswordDialog  # noqa: E402
from kayzer.icons import app_icon, get_icon  # noqa: E402


@pytest.fixture(scope="module")
def qapp():
    return QApplication.instance() or QApplication(sys.argv)


def test_stylesheet_has_no_invalid_hex_colors():
    assert not re.findall(r"#(?:[0-9A-Fa-f]{4}|[0-9A-Fa-f]{5}|[0-9A-Fa-f]{7}|[0-9A-Fa-f]{8})\b", GLOBAL_STYLES)


@pytest.mark.parametrize("name", ["lock", "unlock", "folder", "cancel"])
def test_icons_are_never_empty(qapp, name):
    ic = get_icon(name)
    assert not ic.isNull() and not ic.pixmap(24, 24).isNull()
    assert not app_icon().isNull()


def test_main_window_builds(qapp):
    w = EncryptDecryptApp()
    assert __version__ in w.windowTitle()
    assert w.selected_file is None


def test_drop_accepts_file_but_not_directory(qapp, tmp_path):
    w = EncryptDecryptApp()

    def drop(path):
        mime = QMimeData()
        mime.setUrls([QUrl.fromLocalFile(str(path))])
        w.dropEvent(QDropEvent(QPointF(1, 1), Qt.CopyAction, mime, Qt.LeftButton, Qt.NoModifier))

    drop(tmp_path)
    assert w.selected_file is None
    f = tmp_path / "a.txt"
    f.write_text("x")
    drop(f)
    assert w.selected_file == f


def test_password_dialog_strength_bar(qapp):
    d = PasswordDialog("t", "p", mode="encrypt")
    d.password_input.setText("Abcdefghij1!")
    assert d.strength_bar.value() == 100
    d.password_input.setText("abc")
    assert d.strength_bar.value() < 60


def _run(action, src, dst, pw, kdf):
    results = []
    w = CryptoWorker(action, src, dst, pw, False, kdf=kdf)
    w.done.connect(lambda ok, msg: results.append((ok, msg)))
    w.run()  # iş parçacığı olmadan senkron çalıştır
    return results[0]


def test_worker_roundtrip_and_errors(qapp, tmp_path):
    kdf = KdfParams(1, 64, 1)
    src = tmp_path / "a.txt"
    src.write_text("selam")
    ok, msg = _run("encrypt", src, tmp_path / "a.enc", "Parola-123456!", kdf)
    assert ok and "a.enc" in msg
    ok, msg = _run("decrypt", tmp_path / "a.enc", tmp_path / "b.txt", "Parola-123456!", kdf)
    assert ok and (tmp_path / "b.txt").read_text() == "selam"
    ok, msg = _run("decrypt", tmp_path / "a.enc", tmp_path / "c.txt", "yanlis", kdf)
    assert not ok and "yanlış" in msg and not (tmp_path / "c.txt").exists()
    ok, msg = _run("encrypt", src, src, "Parola-123456!", kdf)
    assert not ok and "aynı" in msg


def test_qt_translator_loads_turkish(qapp):
    from kayzer.gui import install_turkish_qt_strings
    assert install_turkish_qt_strings(qapp) is True


def test_dialog_buttons_are_turkish(qapp, monkeypatch):
    from PyQt5.QtWidgets import QMessageBox
    from kayzer import gui
    seen = []
    monkeypatch.setattr(QMessageBox, "exec_", lambda self: seen.append([b.text() for b in self.buttons()]) or 0)
    gui.show_box(None, "Hata", "x", "error")
    gui.ask_yes_no(None, "Soru", "x")
    assert seen == [["Tamam"], ["Evet", "Hayır"]]


def test_no_english_ui_strings_left():
    """Kullanıcıya görünen metinlerde (string sabitleri) bilinen İngilizce kalıplar kalmamalı."""
    import ast
    from pathlib import Path
    src = Path(__file__).resolve().parent.parent / "kayzer"
    literals = []
    for name in ("gui.py", "crypto.py"):
        for node in ast.walk(ast.parse((src / name).read_text(encoding="utf-8"))):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                literals.append(node.value)
    for phrase in ("All Files", "Encrypted Files", "Select File", "Warning", "Password", "Cancel", "Yes", "No ", "Error"):
        assert not [t for t in literals if phrase in t and "kayzer" not in t.lower()], phrase
