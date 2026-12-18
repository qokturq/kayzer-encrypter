import sys

import pytest

from kayzer.crypto import suggest_decrypted_name
from kayzer.password import check_password_strength, password_score
from kayzer.paths import resource_path


@pytest.mark.parametrize("name,ext,expected", [
    ("rapor.pdf.enc", ".pdf", "rapor_decrypted.pdf"),
    ("rapor.enc", ".pdf", "rapor_decrypted.pdf"),
    ("notlar.enc", "", "notlar_decrypted"),
    ("Arsiv.TAR.ENC", ".tar", "Arsiv.TAR_decrypted.tar"),
    ("x.bin", ".bin", "x_decrypted.bin"),
    ("a.enc", "/../kotu", "a_decrypted"),  # tehlikeli uzantı yok sayılır
])
def test_suggest_decrypted_name(name, ext, expected):
    assert suggest_decrypted_name(name, ext) == expected


@pytest.mark.parametrize("pw,ok", [
    ("Abcdefghij1!", True), ("kisa1A!", False), ("abcdefghijk1!", False), ("ABCDEFGHIJK1!", False),
    ("Abcdefghijkl!", False), ("Abcdefghijk12", False), ("", False),
])
def test_password_policy(pw, ok):
    assert check_password_strength(pw)[0] is ok


def test_password_score_range():
    assert password_score("") == 0
    assert password_score("Abcdefghij1!") == 100


def test_resource_path_source_and_frozen(monkeypatch, tmp_path):
    assert resource_path("assets", "screenshot.png").is_file()
    monkeypatch.setattr(sys, "_MEIPASS", str(tmp_path), raising=False)
    assert resource_path("assets", "x.png") == tmp_path / "assets" / "x.png"
