"""Eski (v1, "GOKT") dosyaların çözülebildiğini bağımsız bir referans üreticiyle doğrular."""
import struct

import argon2.low_level
import pytest
from Crypto.Cipher import AES

from kayzer.crypto import (CorruptedFileError, KayzerError, WrongPasswordError, decrypt_file,
                           read_header)
from conftest import files_in

# v1 sabit KDF parametreleri (3 / 128 MiB / 4) kullanır; yalnızca bir kez üretilir.
SALT = b"S" * 16
NONCE = b"N" * 12


def build_v1(path, plaintext, password, ext=".txt"):
    key = argon2.low_level.hash_secret_raw(
        secret=password.encode("utf-8"), salt=SALT, time_cost=3, memory_cost=131072,
        parallelism=4, hash_len=32, type=argon2.low_level.Type.ID)
    cipher = AES.new(key, AES.MODE_GCM, nonce=NONCE)
    e = ext.encode()
    blob = b"GOKT" + SALT + NONCE + struct.pack("<H", len(e)) + e
    blob += cipher.encrypt(plaintext) + cipher.digest()
    path.write_bytes(blob)


@pytest.fixture(scope="module")
def v1_file(tmp_path_factory):
    d = tmp_path_factory.mktemp("v1")
    pt = bytes(range(256)) * 1000 + b"son"  # 64 KiB'den büyük: çok bloklu okuma
    p = d / "eski.enc"
    build_v1(p, pt, "Eski-Parola_1234!")
    return p, pt


def test_read_v1_header(v1_file):
    p, _ = v1_file
    h = read_header(p)
    assert (h.version, h.ext, h.salt, h.nonce) == (1, ".txt", SALT, NONCE)


def test_decrypt_v1(v1_file, tmp_path):
    p, pt = v1_file
    out = tmp_path / "o.txt"
    decrypt_file(p, out, "Eski-Parola_1234!")
    assert out.read_bytes() == pt


def test_v1_wrong_password_leaves_no_output(v1_file, tmp_path):
    p, _ = v1_file
    with pytest.raises(WrongPasswordError):
        decrypt_file(p, tmp_path / "o.txt", "yanlis-parola")
    assert files_in(tmp_path) == []


def test_v1_tampered_and_truncated(v1_file, tmp_path):
    p, _ = v1_file
    data = bytearray(p.read_bytes())
    data[100] ^= 1
    bad = tmp_path / "bad.enc"
    bad.write_bytes(bytes(data))
    with pytest.raises(KayzerError):
        decrypt_file(bad, tmp_path / "o", "Eski-Parola_1234!")
    cut = tmp_path / "cut.enc"
    cut.write_bytes(p.read_bytes()[:50])
    with pytest.raises(CorruptedFileError):
        decrypt_file(cut, tmp_path / "o", "Eski-Parola_1234!")
    assert files_in(tmp_path) == ["bad.enc", "cut.enc"]
