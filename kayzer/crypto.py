"""Kayzer şifreleme çekirdeği (Qt'den bağımsız, test edilebilir).

Dosya formatları
----------------
v1 ("GOKT")  - eski format, yalnızca ÇÖZME desteklenir.
    magic(4) | salt(16) | nonce(12) | ext_len(u16) | ext | ciphertext | tag(16)
    Tek bir GCM mesajı; etiket en sonda doğrulanır.

v2 ("GOK2")  - yeni format, parçalı (STREAM) AES-256-GCM.
    sabit başlık (40 bayt, little-endian):
        magic(4) version(u8) time_cost(u8) memory_kib(u32) parallelism(u8)
        chunk_size(u32) salt(16) nonce_prefix(7) ext_len(u16)
    ext (ext_len bayt, UTF-8)
    ardından her biri (şifreli parça + 16 bayt GCM etiketi) olan parçalar.
    Parça nonce'u: nonce_prefix(7) | sayaç(u32, big-endian) | son_parça_bayrağı(u8)
    Başlığın tamamı her parçada AAD (ek doğrulanan veri) olarak kullanılır.
    Böylece başlık kurcalaması, parça silme/sıra değiştirme ve dosya kısaltma
    tespit edilir; doğrulanmamış veri diske hiç yazılmaz.
"""
from __future__ import annotations

import os
import struct
import tempfile
import unicodedata
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterator, List, Optional

import argon2.low_level
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes

MAGIC_V1 = b"GOKT"
MAGIC_V2 = b"GOK2"
FORMAT_VERSION = 2
TAG_SIZE = 16
DEFAULT_CHUNK_SIZE = 1024 * 1024  # 1 MiB
LEGACY_READ_SIZE = 64 * 1024

_V2_FIXED = struct.Struct("<4sBBIBI16s7sH")  # 40 bayt
_V1_FIXED = struct.Struct("<4s16s12sH")  # 34 bayt

# Başlıktan okunan değerler için güvenlik sınırları (kötü niyetli dosyalara karşı)
MIN_CHUNK_SIZE = 4 * 1024
MAX_CHUNK_SIZE = 64 * 1024 * 1024
MAX_TIME_COST = 12
MAX_MEMORY_KIB = 1024 * 1024  # 1 GiB
MAX_PARALLELISM = 16
MAX_EXT_BYTES = 255

ProgressCb = Callable[[int, int], None]  # (işlenen_bayt, toplam_bayt)
StatusCb = Callable[[str], None]
CancelCb = Callable[[], bool]


# --------------------------------------------------------------------------- #
# Hatalar
# --------------------------------------------------------------------------- #
class KayzerError(Exception):
    """Tüm Kayzer hatalarının tabanı; mesajı kullanıcıya gösterilebilir."""


class UnsupportedFormatError(KayzerError):
    """Dosya bir Kayzer dosyası değil veya sürümü desteklenmiyor."""


class CorruptedFileError(KayzerError):
    """Dosya bozuk, eksik veya kurcalanmış."""


class WrongPasswordError(KayzerError):
    """Doğrulama başarısız: parola yanlış (veya başlık/ilk veri bozuk)."""


class OperationCancelled(KayzerError):
    """İşlem kullanıcı tarafından iptal edildi."""


class SamePathError(KayzerError):
    """Kaynak ve hedef aynı dosya."""


# --------------------------------------------------------------------------- #
# KDF
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class KdfParams:
    time_cost: int = 3
    memory_kib: int = 131072  # 128 MiB
    parallelism: int = 4


DEFAULT_KDF = KdfParams()
LEGACY_KDF = KdfParams(3, 131072, 4)


def derive_key(password: str, salt: bytes, kdf: KdfParams, *, normalize: bool = True) -> bytes:
    """Argon2id ile paroladan 32 baytlık (AES-256) anahtar türetir."""
    if normalize:  # v2: platformlar arası tutarlılık için NFC
        password = unicodedata.normalize("NFC", password)
    try:
        return argon2.low_level.hash_secret_raw(
            secret=password.encode("utf-8"),
            salt=salt,
            time_cost=kdf.time_cost,
            memory_cost=kdf.memory_kib,
            parallelism=kdf.parallelism,
            hash_len=32,
            type=argon2.low_level.Type.ID,
        )
    except MemoryError as exc:
        raise KayzerError("Anahtar üretmek için yeterli bellek yok. Argon2id yaklaşık 128 MB bellek kullanır; diğer programları kapatıp yeniden deneyin.") from exc


# --------------------------------------------------------------------------- #
# Başlık
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class Header:
    version: int
    salt: bytes
    nonce: bytes  # v1: tam 12 bayt nonce, v2: 7 baytlık önek
    ext: str
    size: int  # başlığın dosyadaki toplam bayt sayısı
    raw: bytes  # AAD olarak kullanılan ham başlık baytları
    kdf: KdfParams = DEFAULT_KDF
    chunk_size: int = LEGACY_READ_SIZE


def sanitize_extension(ext: str) -> str:
    """Geçersiz/tehlikeli uzantıyı boş döndürür (yol ayırıcı, ':' vb. içermez)."""
    if not ext:
        return ""
    if not ext.startswith(".") or len(ext) < 2:
        return ""
    if len(ext.encode("utf-8")) > MAX_EXT_BYTES:
        return ""
    if any(ch in ext for ch in '/\\:*?"<>|') or any(ord(ch) < 32 for ch in ext):
        return ""
    if ext.strip() != ext or ext.endswith("."):
        return ""
    return ext


def _read_exact(f, n: int, what: str) -> bytes:
    data = f.read(n)
    if len(data) != n:
        raise CorruptedFileError(f"Dosya eksik veya yarım kalmış ({what} okunamadı).")
    return data


def _decode_ext(raw_ext: bytes) -> str:
    try:
        ext = raw_ext.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise CorruptedFileError("Dosya başlığı bozuk: dosya uzantısı alanı geçersiz.") from exc
    if ext and not sanitize_extension(ext):
        raise CorruptedFileError("Dosya başlığı bozuk: dosya uzantısı alanı geçersiz.")
    return ext


def read_header(path) -> Header:
    """Şifreli dosyanın başlığını okur ve doğrular (KDF çalıştırmaz)."""
    path = Path(path)
    with open(path, "rb") as f:
        magic = f.read(4)
        if magic not in (MAGIC_V1, MAGIC_V2):
            raise UnsupportedFormatError("Bu dosya geçerli bir Kayzer şifreli dosyası değil veya desteklenmeyen bir sürümle oluşturulmuş.")
        f.seek(0)

        if magic == MAGIC_V1:
            fixed = _read_exact(f, _V1_FIXED.size, "başlık")
            _, salt, nonce, ext_len = _V1_FIXED.unpack(fixed)
            if ext_len > MAX_EXT_BYTES:
                raise CorruptedFileError("Dosya başlığı bozuk: dosya uzantısı alanı çok uzun.")
            raw_ext = _read_exact(f, ext_len, "uzantı")
            return Header(1, salt, nonce, _decode_ext(raw_ext), _V1_FIXED.size + ext_len,
                          fixed + raw_ext, LEGACY_KDF, LEGACY_READ_SIZE)

        fixed = _read_exact(f, _V2_FIXED.size, "başlık")
        _, version, time_cost, memory_kib, parallelism, chunk_size, salt, prefix, ext_len = _V2_FIXED.unpack(fixed)
        if version != FORMAT_VERSION:
            raise UnsupportedFormatError(f"Bu dosyanın biçim sürümü ({version}) desteklenmiyor. Uygulamayı güncelleyin.")
        if not (1 <= time_cost <= MAX_TIME_COST
                and 1 <= parallelism <= MAX_PARALLELISM
                and 8 * parallelism <= memory_kib <= MAX_MEMORY_KIB
                and MIN_CHUNK_SIZE <= chunk_size <= MAX_CHUNK_SIZE
                and ext_len <= MAX_EXT_BYTES):
            raise CorruptedFileError("Dosya başlığı bozuk: geçersiz şifreleme ayarları.")
        raw_ext = _read_exact(f, ext_len, "uzantı")
        return Header(2, salt, prefix, _decode_ext(raw_ext), _V2_FIXED.size + ext_len,
                      fixed + raw_ext, KdfParams(time_cost, memory_kib, parallelism), chunk_size)


def _chunk_nonce(prefix: bytes, counter: int, final: bool) -> bytes:
    return prefix + struct.pack(">IB", counter, 1 if final else 0)


# --------------------------------------------------------------------------- #
# Atomik çıktı
# --------------------------------------------------------------------------- #
def _fsync_dir(directory: Path) -> None:
    if os.name != "posix":
        return
    try:
        fd = os.open(str(directory), os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    except OSError:
        pass


@contextmanager
def atomic_output(dst: Path) -> Iterator:
    """Aynı klasörde rastgele adlı geçici dosyaya yazar; başarıda atomik taşır.

    Hata/iptal dahil her durumda geçici dosya silinir; mevcut hedef dosya
    yalnızca yazma tamamen başarılı olursa değiştirilir.
    """
    fd, tmp_name = tempfile.mkstemp(dir=str(dst.parent), prefix=".kz-", suffix=".kztmp")
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as f:
            yield f
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, dst)
        _fsync_dir(dst.parent)
    except BaseException:
        try:
            tmp.unlink()
        except OSError:
            pass
        raise


# --------------------------------------------------------------------------- #
# Yardımcılar
# --------------------------------------------------------------------------- #
@dataclass
class OperationResult:
    output: Path
    warning: Optional[str] = None


def _check_paths(src: Path, dst: Path) -> None:
    if not src.is_file():
        raise KayzerError("Seçilen kaynak bir dosya değil veya bulunamadı.")
    try:
        same = src.resolve() == dst.resolve() or (dst.exists() and os.path.samefile(src, dst))
    except OSError:
        same = False
    if same:
        raise SamePathError("Kayıt dosyası kaynak dosyayla aynı olamaz! Lütfen farklı bir ad girin.")
    if not dst.parent.is_dir():
        raise KayzerError("Kayıt klasörü bulunamadı.")


def _os_reason(exc: OSError) -> str:
    """İşletim sistemi hatasını Türkçe, anlaşılır bir cümleye çevirir."""
    import errno
    reasons = {
        errno.ENOSPC: "Diskte yeterli boş alan yok.",
        errno.EACCES: "Erişim izni yok.",
        errno.EPERM: "Bu işlem için izin yok.",
        errno.ENOENT: "Dosya veya klasör bulunamadı.",
        errno.EROFS: "Konum salt okunur.",
        errno.ENAMETOOLONG: "Dosya yolu veya adı çok uzun.",
        errno.EISDIR: "Bu bir dosya değil, klasör.",
        errno.EBUSY: "Dosya şu anda başka bir program tarafından kullanılıyor.",
    }
    return reasons.get(exc.errno, exc.strerror or str(exc))


def _delete_original(src: Path, status: Optional[StatusCb]) -> Optional[str]:
    if status:
        status("Orijinal dosya siliniyor...")
    try:
        src.unlink()
    except OSError as exc:
        return f"İşlem başarılı, ancak orijinal dosya silinemedi: {_os_reason(exc)}"
    return None


def _check_cancel(should_cancel: Optional[CancelCb]) -> None:
    if should_cancel and should_cancel():
        raise OperationCancelled("İşlem kullanıcı tarafından iptal edildi.")


# --------------------------------------------------------------------------- #
# Şifreleme (v2)
# --------------------------------------------------------------------------- #
def encrypt_file(src, dst, password: str, *, kdf: KdfParams = DEFAULT_KDF,
                 chunk_size: int = DEFAULT_CHUNK_SIZE, delete_original: bool = False,
                 progress: Optional[ProgressCb] = None, status: Optional[StatusCb] = None,
                 should_cancel: Optional[CancelCb] = None) -> OperationResult:
    src, dst = Path(src), Path(dst)
    if not MIN_CHUNK_SIZE <= chunk_size <= MAX_CHUNK_SIZE:
        raise ValueError("chunk_size sınırların dışında")
    _check_paths(src, dst)
    total = src.stat().st_size

    ext = sanitize_extension(src.suffix).encode("utf-8")
    salt = get_random_bytes(16)
    prefix = get_random_bytes(7)
    header = _V2_FIXED.pack(MAGIC_V2, FORMAT_VERSION, kdf.time_cost, kdf.memory_kib, kdf.parallelism,
                            chunk_size, salt, prefix, len(ext)) + ext

    _check_cancel(should_cancel)
    if status:
        status("Güvenlik anahtarı türetiliyor (Argon2id)...")
    key = derive_key(password, salt, kdf)
    _check_cancel(should_cancel)

    if status:
        status("Dosya şifreleniyor...")
    with open(src, "rb") as f_in, atomic_output(dst) as f_out:
        f_out.write(header)
        processed = 0
        counter = 0
        current = f_in.read(chunk_size)
        while True:
            _check_cancel(should_cancel)
            nxt = f_in.read(chunk_size) if len(current) == chunk_size else b""
            final = not nxt
            cipher = AES.new(key, AES.MODE_GCM, nonce=_chunk_nonce(prefix, counter, final))
            cipher.update(header)
            f_out.write(cipher.encrypt(current))
            f_out.write(cipher.digest())
            processed += len(current)
            if progress:
                progress(processed, total)
            if final:
                break
            counter += 1
            current = nxt

    warning = _delete_original(src, status) if delete_original else None
    return OperationResult(dst, warning)


# --------------------------------------------------------------------------- #
# Çözme
# --------------------------------------------------------------------------- #
def decrypt_file(src, dst, password: str, *, delete_original: bool = False,
                 progress: Optional[ProgressCb] = None, status: Optional[StatusCb] = None,
                 should_cancel: Optional[CancelCb] = None) -> OperationResult:
    src, dst = Path(src), Path(dst)
    _check_paths(src, dst)
    header = read_header(src)
    file_size = src.stat().st_size
    body_size = file_size - header.size
    if body_size < TAG_SIZE:
        raise CorruptedFileError("Dosya bozuk veya eksik.")

    _check_cancel(should_cancel)
    if status:
        status("Güvenlik anahtarı türetiliyor (Argon2id)...")
    key = derive_key(password, header.salt, header.kdf, normalize=header.version >= 2)
    _check_cancel(should_cancel)

    if status:
        status("Dosya çözülüyor...")
    with open(src, "rb") as f_in, atomic_output(dst) as f_out:
        f_in.seek(header.size)
        if header.version == 1:
            _decrypt_v1(f_in, f_out, header, key, body_size, progress, status, should_cancel)
        else:
            _decrypt_v2(f_in, f_out, header, key, body_size, progress, should_cancel)

    warning = _delete_original(src, status) if delete_original else None
    return OperationResult(dst, warning)


def _decrypt_v2(f_in, f_out, header: Header, key: bytes, body_size: int,
                progress, should_cancel) -> None:
    full = header.chunk_size + TAG_SIZE
    remaining = body_size
    counter = 0
    done = 0
    plain_total = max(body_size - TAG_SIZE * -(-body_size // full), 0)
    while remaining > 0:
        _check_cancel(should_cancel)
        final = remaining <= full
        size = remaining if final else full
        if size < TAG_SIZE:
            raise CorruptedFileError("Dosya bozuk veya eksik.")
        block = _read_exact(f_in, size, "veri bloğu")
        cipher = AES.new(key, AES.MODE_GCM, nonce=_chunk_nonce(header.nonce, counter, final))
        cipher.update(header.raw)
        try:
            plain = cipher.decrypt_and_verify(block[:-TAG_SIZE], block[-TAG_SIZE:])
        except ValueError:
            if counter == 0:
                raise WrongPasswordError(
                    "Doğrulama başarısız! Parola yanlış veya dosya başlığı bozulmuş.") from None
            raise CorruptedFileError("Dosya bozulmuş veya değiştirilmiş: bütünlük doğrulaması başarısız oldu.") from None
        f_out.write(plain)
        remaining -= size
        done += len(plain)
        counter += 1
        if progress:
            progress(done, plain_total)


def _decrypt_v1(f_in, f_out, header: Header, key: bytes, body_size: int,
                progress, status, should_cancel) -> None:
    """Eski format: etiket sonda doğrulanır; çıktı geçici dosyada kalır ve hata halinde silinir."""
    cipher = AES.new(key, AES.MODE_GCM, nonce=header.nonce)
    ciphertext_size = body_size - TAG_SIZE
    processed = 0
    while processed < ciphertext_size:
        _check_cancel(should_cancel)
        chunk = f_in.read(min(LEGACY_READ_SIZE, ciphertext_size - processed))
        if not chunk:
            raise CorruptedFileError("Dosya eksik veya yarım kalmış.")
        f_out.write(cipher.decrypt(chunk))
        processed += len(chunk)
        if progress:
            progress(processed, ciphertext_size)
    tag = _read_exact(f_in, TAG_SIZE, "doğrulama etiketi")
    if status:
        status("Dosya bütünlüğü doğrulanıyor...")
    try:
        cipher.verify(tag)
    except ValueError:
        raise WrongPasswordError(
            "Doğrulama başarısız! Parola yanlış veya dosya bozulmuş.") from None


def suggest_decrypted_name(enc_path, ext: str) -> str:
    """Çözülecek dosya için önerilen ad: rapor.pdf.enc -> rapor_decrypted.pdf"""
    ext = sanitize_extension(ext)
    name = Path(enc_path).name
    if name.lower().endswith(".enc"):
        name = name[:-4]
    base = Path(name)
    if ext and base.suffix == ext:
        base = base.with_suffix("")
    return f"{base.name}_decrypted{ext}"
