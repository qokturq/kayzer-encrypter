import os
import struct

import pytest

from kayzer.crypto import (MIN_CHUNK_SIZE, CorruptedFileError, KayzerError, OperationCancelled,
                           SamePathError, UnsupportedFormatError, WrongPasswordError, decrypt_file,
                           encrypt_file, read_header, sanitize_extension)
from kayzer.crypto import MAGIC_V2
from conftest import files_in

CS = MIN_CHUNK_SIZE


@pytest.fixture
def encrypted(tmp_path, make_file, fast_kdf, password):
    """3 parçalı (+ kuyruk) örnek şifreli dosya."""
    content = os.urandom(3 * CS + 100)
    src = make_file("doc.txt", content)
    enc = tmp_path / "doc.enc"
    encrypt_file(src, enc, password, kdf=fast_kdf, chunk_size=CS)
    return enc, content


def assert_clean(tmp_path, expected):
    """Çıktı yok, geçici (.kztmp) dosya yok."""
    names = files_in(tmp_path)
    assert names == sorted(expected), names
    assert not any(n.endswith(".kztmp") for n in names)


def test_wrong_password(tmp_path, encrypted, password):
    enc, _ = encrypted
    with pytest.raises(WrongPasswordError):
        decrypt_file(enc, tmp_path / "out.txt", password + "x")
    assert_clean(tmp_path, ["doc.enc", "doc.txt"])


def test_wrong_password_fails_before_writing_plaintext(tmp_path, encrypted, password):
    """Doğrulanmamış düz metin hiçbir zaman yazılmaz: callback hiç çağrılmaz."""
    enc, _ = encrypted
    calls = []
    with pytest.raises(WrongPasswordError):
        decrypt_file(enc, tmp_path / "out.txt", "yanlis", progress=lambda *a: calls.append(a))
    assert calls == []


def test_existing_destination_survives_failure(tmp_path, encrypted, password):
    enc, _ = encrypted
    dst = tmp_path / "out.txt"
    dst.write_bytes(b"ESKI")
    with pytest.raises(WrongPasswordError):
        decrypt_file(enc, dst, "yanlis")
    assert dst.read_bytes() == b"ESKI"
    assert_clean(tmp_path, ["doc.enc", "doc.txt", "out.txt"])


def test_not_a_kayzer_file(tmp_path, make_file, password):
    junk = make_file("junk.enc", os.urandom(500))
    with pytest.raises(UnsupportedFormatError):
        decrypt_file(junk, tmp_path / "o", password)
    empty = make_file("empty.enc", b"")
    with pytest.raises(UnsupportedFormatError):
        decrypt_file(empty, tmp_path / "o", password)
    assert_clean(tmp_path, ["junk.enc", "empty.enc"])


def test_unsupported_version(tmp_path, encrypted, password):
    enc, _ = encrypted
    data = bytearray(enc.read_bytes())
    data[4] = 99
    bad = tmp_path / "v99.enc"
    bad.write_bytes(bytes(data))
    with pytest.raises(UnsupportedFormatError):
        decrypt_file(bad, tmp_path / "o", password)


@pytest.mark.parametrize("keep", [3, 20, 39, 41])
def test_truncated_header(tmp_path, encrypted, password, keep):
    enc, _ = encrypted
    cut = tmp_path / "cut.enc"
    cut.write_bytes(enc.read_bytes()[:keep])
    with pytest.raises(KayzerError):
        decrypt_file(cut, tmp_path / "o", password)
    assert not (tmp_path / "o").exists()


def test_every_header_byte_is_authenticated(tmp_path, encrypted, password):
    enc, _ = encrypted
    raw = enc.read_bytes()
    header_size = read_header(enc).size
    for i in range(header_size):
        data = bytearray(raw)
        data[i] ^= 0x01
        bad = tmp_path / "bad.enc"
        bad.write_bytes(bytes(data))
        with pytest.raises(KayzerError):
            decrypt_file(bad, tmp_path / "o.txt", password)
        assert not (tmp_path / "o.txt").exists(), f"bayt {i}"
    assert_clean(tmp_path, ["doc.enc", "doc.txt", "bad.enc"])


def test_corruption_in_later_chunk(tmp_path, encrypted, password):
    enc, _ = encrypted
    data = bytearray(enc.read_bytes())
    data[read_header(enc).size + 2 * (CS + 16) + 5] ^= 0xFF  # 3. parçanın gövdesi
    bad = tmp_path / "bad.enc"
    bad.write_bytes(bytes(data))
    with pytest.raises(CorruptedFileError):
        decrypt_file(bad, tmp_path / "o.txt", password)
    assert_clean(tmp_path, ["doc.enc", "doc.txt", "bad.enc"])  # kısmi çıktı kalmaz


def test_corrupted_tag_and_ciphertext_first_chunk(tmp_path, encrypted, password):
    enc, _ = encrypted
    for offset in (read_header(enc).size, read_header(enc).size + CS):  # gövde, ilk etiket
        data = bytearray(enc.read_bytes())
        data[offset] ^= 0x80
        bad = tmp_path / "bad.enc"
        bad.write_bytes(bytes(data))
        with pytest.raises(KayzerError):
            decrypt_file(bad, tmp_path / "o.txt", password)


@pytest.mark.parametrize("drop", [1, 16, 17, CS + 16, 100])
def test_truncated_body(tmp_path, encrypted, password, drop):
    enc, _ = encrypted
    cut = tmp_path / "cut.enc"
    cut.write_bytes(enc.read_bytes()[:-drop])
    with pytest.raises(KayzerError):
        decrypt_file(cut, tmp_path / "o.txt", password)
    assert_clean(tmp_path, ["doc.enc", "doc.txt", "cut.enc"])


def test_whole_chunk_removed_from_middle_is_detected(tmp_path, encrypted, password):
    enc, _ = encrypted
    raw = enc.read_bytes()
    h = read_header(enc).size
    full = CS + 16
    tampered = raw[:h + full] + raw[h + 2 * full:]  # 2. parçayı sil
    bad = tmp_path / "bad.enc"
    bad.write_bytes(tampered)
    with pytest.raises(KayzerError):
        decrypt_file(bad, tmp_path / "o.txt", password)


def test_chunks_reordered_is_detected(tmp_path, encrypted, password):
    enc, _ = encrypted
    raw = enc.read_bytes()
    h = read_header(enc).size
    full = CS + 16
    c1, c2 = raw[h:h + full], raw[h + full:h + 2 * full]
    bad = tmp_path / "bad.enc"
    bad.write_bytes(raw[:h] + c2 + c1 + raw[h + 2 * full:])
    with pytest.raises(KayzerError):
        decrypt_file(bad, tmp_path / "o.txt", password)


def test_appended_garbage_is_detected(tmp_path, encrypted, password):
    enc, _ = encrypted
    bad = tmp_path / "bad.enc"
    bad.write_bytes(enc.read_bytes() + b"JUNK")
    with pytest.raises(KayzerError):
        decrypt_file(bad, tmp_path / "o.txt", password)


def _craft_header(ext=b".txt", time_cost=1, memory_kib=64, parallelism=1, chunk=CS):
    import struct as st
    fixed = st.Struct("<4sBBIBI16s7sH")
    return fixed.pack(MAGIC_V2, 2, time_cost, memory_kib, parallelism, chunk,
                      b"s" * 16, b"p" * 7, len(ext)) + ext


@pytest.mark.parametrize("kwargs", [
    {"memory_kib": 2 ** 31},        # RAM tüketme saldırısı
    {"time_cost": 200},
    {"parallelism": 200},
    {"parallelism": 0},
    {"chunk": 2 ** 31},
    {"chunk": 1},
])
def test_malicious_kdf_params_are_rejected_without_work(tmp_path, password, kwargs):
    f = tmp_path / "evil.enc"
    f.write_bytes(_craft_header(**kwargs) + b"\0" * 64)
    with pytest.raises(CorruptedFileError):
        decrypt_file(f, tmp_path / "o", password)


@pytest.mark.parametrize("ext", [b"/../etc/passwd", b".a/b", b"..\\x", b".txt:stream", b"\xff\xfe", b"noDot", b".a\x00b"])
def test_malicious_extension_is_rejected(tmp_path, password, ext):
    f = tmp_path / "evil.enc"
    f.write_bytes(_craft_header(ext=ext) + b"\0" * 64)
    with pytest.raises(CorruptedFileError):
        read_header(f)


@pytest.mark.parametrize("ext,ok", [(".txt", True), (".tar", True), ("", True), (".", False), ("txt", False),
                                    (".a/b", False), (".a\\b", False), (".a:b", False), (".x" * 200, False),
                                    (".bad\n", False), (". x", True), (".x ", False)])
def test_sanitize_extension(ext, ok):
    assert sanitize_extension(ext) == (ext if ok else "")


def test_huge_v1_ext_len_is_rejected(tmp_path, password):
    f = tmp_path / "v1.enc"
    f.write_bytes(b"GOKT" + b"s" * 16 + b"n" * 12 + struct.pack("<H", 60000) + b"x" * 100)
    with pytest.raises(CorruptedFileError):
        decrypt_file(f, tmp_path / "o", password)


def test_same_source_and_destination(tmp_path, make_file, fast_kdf, password):
    src = make_file()
    before = src.read_bytes()
    with pytest.raises(SamePathError):
        encrypt_file(src, src, password, kdf=fast_kdf)
    assert src.read_bytes() == before


@pytest.mark.skipif(os.name == "nt", reason="symlink ayrıcalığı gerekir")
def test_same_file_through_symlink(tmp_path, make_file, fast_kdf, password):
    src = make_file()
    link = tmp_path / "link.enc"
    link.symlink_to(src)
    with pytest.raises(SamePathError):
        encrypt_file(src, link, password, kdf=fast_kdf)
    assert src.read_bytes() == b"merhaba d\xc3\xbcnya" * 100


def test_missing_source_and_missing_destination_dir(tmp_path, make_file, fast_kdf, password):
    with pytest.raises(KayzerError):
        encrypt_file(tmp_path / "yok.txt", tmp_path / "o.enc", password, kdf=fast_kdf)
    src = make_file()
    with pytest.raises(KayzerError):
        encrypt_file(src, tmp_path / "yok_klasor" / "o.enc", password, kdf=fast_kdf)
    with pytest.raises(KayzerError):
        encrypt_file(tmp_path, tmp_path / "o.enc", password, kdf=fast_kdf)  # klasör


# --- iptal ve atomiklik ------------------------------------------------------
def test_cancel_before_start_leaves_nothing(tmp_path, make_file, fast_kdf, password):
    src = make_file()
    with pytest.raises(OperationCancelled):
        encrypt_file(src, tmp_path / "o.enc", password, kdf=fast_kdf, should_cancel=lambda: True)
    assert_clean(tmp_path, ["data.bin"])


def test_cancel_midway_encrypt_and_decrypt_cleanup(tmp_path, make_file, fast_kdf, password):
    src = make_file("big.bin", os.urandom(6 * CS))
    state = {"n": 0}

    def cancel_after_two():
        state["n"] += 1
        return state["n"] > 4

    with pytest.raises(OperationCancelled):
        encrypt_file(src, tmp_path / "o.enc", password, kdf=fast_kdf, chunk_size=CS, should_cancel=cancel_after_two)
    assert_clean(tmp_path, ["big.bin"])

    encrypt_file(src, tmp_path / "ok.enc", password, kdf=fast_kdf, chunk_size=CS)
    state["n"] = 0
    with pytest.raises(OperationCancelled):
        decrypt_file(tmp_path / "ok.enc", tmp_path / "o.out", password, should_cancel=cancel_after_two)
    assert_clean(tmp_path, ["big.bin", "ok.enc"])


def test_io_error_midway_cleans_temp_and_keeps_old_destination(tmp_path, make_file, fast_kdf, password):
    """Yazma sırasında disk dolması benzeri hata: temp silinir, eski hedef korunur."""
    src = make_file("big.bin", os.urandom(4 * CS))
    dst = tmp_path / "o.enc"
    dst.write_bytes(b"ESKI")

    def boom(done, total):
        if done >= 2 * CS:
            raise OSError(28, "No space left on device")

    with pytest.raises(OSError):
        encrypt_file(src, dst, password, kdf=fast_kdf, chunk_size=CS, progress=boom)
    assert dst.read_bytes() == b"ESKI"
    assert_clean(tmp_path, ["big.bin", "o.enc"])


def test_source_not_modified_by_operations(tmp_path, make_file, fast_kdf, password):
    src = make_file()
    before = src.read_bytes()
    encrypt_file(src, tmp_path / "o.enc", password, kdf=fast_kdf)
    decrypt_file(tmp_path / "o.enc", tmp_path / "o.out", password)
    assert src.read_bytes() == before
