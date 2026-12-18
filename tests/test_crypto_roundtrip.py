import os
import tracemalloc
import unicodedata

import pytest

from kayzer.crypto import (DEFAULT_KDF, MIN_CHUNK_SIZE, TAG_SIZE, decrypt_file, encrypt_file,
                           read_header)
from conftest import files_in

CS = MIN_CHUNK_SIZE  # küçük parça: çok parçalı senaryolar hızlı test edilir


@pytest.mark.parametrize("size", [0, 1, 15, 16, CS - 1, CS, CS + 1, 2 * CS, 3 * CS + 7])
def test_roundtrip_sizes(tmp_path, make_file, fast_kdf, password, size):
    content = os.urandom(size)
    src = make_file("a.bin", content)
    enc, dec = tmp_path / "a.enc", tmp_path / "a.out"
    encrypt_file(src, enc, password, kdf=fast_kdf, chunk_size=CS)
    decrypt_file(enc, dec, password)
    assert dec.read_bytes() == content
    n_chunks = max(1, -(-size // CS))
    assert enc.stat().st_size == read_header(enc).size + size + n_chunks * TAG_SIZE


def test_two_encryptions_differ(tmp_path, make_file, fast_kdf, password):
    src = make_file()
    encrypt_file(src, tmp_path / "1.enc", password, kdf=fast_kdf)
    encrypt_file(src, tmp_path / "2.enc", password, kdf=fast_kdf)
    assert (tmp_path / "1.enc").read_bytes() != (tmp_path / "2.enc").read_bytes()


def test_extension_is_stored(tmp_path, make_file, fast_kdf, password):
    src = make_file("rapor.pdf")
    encrypt_file(src, tmp_path / "r.enc", password, kdf=fast_kdf)
    assert read_header(tmp_path / "r.enc").ext == ".pdf"
    src2 = make_file("uzantisiz")
    encrypt_file(src2, tmp_path / "u.enc", password, kdf=fast_kdf)
    assert read_header(tmp_path / "u.enc").ext == ""


def test_unicode_filenames_and_spaces(tmp_path, make_file, fast_kdf, password):
    src = make_file("şifreli dosya ğüİ.tür", b"x")
    enc, dec = tmp_path / "çıktı dosyası.enc", tmp_path / "geri ğ.out"
    encrypt_file(src, enc, password, kdf=fast_kdf)
    decrypt_file(enc, dec, password)
    assert dec.read_bytes() == b"x"


def test_password_unicode_normalization(tmp_path, make_file, fast_kdf):
    """v2: NFC/NFD biçimleri aynı parolayı açar (macOS/Windows farkı)."""
    nfc = unicodedata.normalize("NFC", "Şifre-ÇöĞüş-123!")
    nfd = unicodedata.normalize("NFD", nfc)
    assert nfc != nfd
    src = make_file()
    encrypt_file(src, tmp_path / "e.enc", nfc, kdf=fast_kdf)
    decrypt_file(tmp_path / "e.enc", tmp_path / "e.out", nfd)
    assert (tmp_path / "e.out").read_bytes() == src.read_bytes()


def test_default_kdf_parameters_roundtrip(tmp_path, make_file, password):
    """Üretim Argon2id parametreleriyle (128 MiB) bir tam tur."""
    src = make_file()
    encrypt_file(src, tmp_path / "d.enc", password)
    hdr = read_header(tmp_path / "d.enc")
    assert hdr.kdf == DEFAULT_KDF
    decrypt_file(tmp_path / "d.enc", tmp_path / "d.out", password)
    assert (tmp_path / "d.out").read_bytes() == src.read_bytes()


def test_delete_original(tmp_path, make_file, fast_kdf, password):
    src = make_file()
    res = encrypt_file(src, tmp_path / "x.enc", password, kdf=fast_kdf, delete_original=True)
    assert not src.exists() and res.warning is None
    assert (tmp_path / "x.enc").exists()


def test_delete_original_failure_is_warning_not_error(tmp_path, make_file, fast_kdf, password, monkeypatch):
    src = make_file()
    real_unlink = type(src).unlink

    def fake_unlink(self, *a, **k):
        if self == src:
            raise PermissionError("kilitli")
        return real_unlink(self, *a, **k)

    monkeypatch.setattr(type(src), "unlink", fake_unlink)
    res = encrypt_file(src, tmp_path / "x.enc", password, kdf=fast_kdf, delete_original=True)
    assert res.warning and "silinemedi" in res.warning
    assert (tmp_path / "x.enc").exists() and src.exists()


def test_memory_stays_bounded_for_large_file(tmp_path, fast_kdf, password):
    """24 MiB dosya, 1 MiB parçalar: Python tarafı tepe bellek dosya boyutundan çok küçük kalmalı."""
    src = tmp_path / "big.bin"
    block = os.urandom(1024 * 1024)
    with open(src, "wb") as f:
        for _ in range(24):
            f.write(block)
    tracemalloc.start()
    try:
        encrypt_file(src, tmp_path / "big.enc", password, kdf=fast_kdf)
        decrypt_file(tmp_path / "big.enc", tmp_path / "big.out", password)
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert peak < 10 * 1024 * 1024, f"tepe bellek çok yüksek: {peak / 1e6:.1f} MB"
    assert (tmp_path / "big.out").stat().st_size == src.stat().st_size


def test_progress_reaches_total(tmp_path, make_file, fast_kdf, password):
    src = make_file("p.bin", os.urandom(3 * CS + 1))
    seen = []
    encrypt_file(src, tmp_path / "p.enc", password, kdf=fast_kdf, chunk_size=CS,
                 progress=lambda d, t: seen.append((d, t)))
    assert seen[-1] == (3 * CS + 1, 3 * CS + 1)
    assert [d for d, _ in seen] == sorted(d for d, _ in seen)
    assert files_in(tmp_path) == ["p.bin", "p.enc"]
