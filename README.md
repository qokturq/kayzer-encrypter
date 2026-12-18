<div align="center">

# Kayzer Encrypter

[![CI](https://github.com/qokturq/kayzer-encrypter/actions/workflows/ci.yml/badge.svg)](https://github.com/qokturq/kayzer-encrypter/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/Python-3.9%20%E2%80%93%203.13-0377cc?style=flat&logo=python&logoColor=white)](#kaynaktan-çalıştırma)
[![License](https://img.shields.io/badge/License-MIT-4c1?style=flat)](LICENSE)
[![Platform](https://img.shields.io/badge/Platform-Windows%20%7C%20Linux%20%7C%20macOS-lightgray?style=flat)](#kurulum)

*AES-256-GCM ve Argon2id ile yerel dosya şifreleme aracı.*

</div>

## Hakkında

Kayzer Encrypter, yerel cihazınızdaki hassas dosyaları parola ile koruyan bir masaüstü uygulamasıdır. Şifreleme **AES-256-GCM** (kimlik doğrulamalı şifreleme), anahtar türetme **Argon2id** iledir. Program dosyanın türüne bakmaz; veriyi binary seviyede, parça parça işler.

<div align="center">
  <img src="assets/screenshot.png" alt="Kayzer Encrypter Arayüzü" width="600">
</div>

## Özellikler

- **Kimlik doğrulamalı şifreleme** — AES-256-GCM; parola yanlışsa veya dosya değiştirilmişse çözme reddedilir.
- **Parçalı (chunked) v2 formatı** — Dosya 1 MiB'lık parçalara bölünür, her parçanın kendi GCM etiketi vardır. RAM kullanımı dosya boyutundan bağımsız, sabittir; tek-mesaj GCM'in 64 GiB sınırı yoktur.
- **Doğrulanmamış veri diske yazılmaz** — Çözmede her parça yazılmadan önce doğrulanır. Yanlış parola ilk parçada, büyük dosyada bile saniyeler içinde anlaşılır.
- **Başlık kurcalamasına dayanıklı** — Başlığın tamamı her parçada doğrulanır; parça silme, sıra değiştirme, kısaltma ve eklenmiş çöp veri tespit edilir.
- **Atomik yazma** — Çıktı önce aynı klasörde rastgele adlı `.kztmp` dosyasına yazılır, `fsync` sonrası `os.replace` ile yerine konur. Hata veya iptal durumunda geçici dosya silinir, mevcut hedef dosya korunur.
- **Arayüz donmaz** — İşlemler `QThread` içinde çalışır, anında iptal edilebilir.
- **Eski dosyalarla uyumlu** — v1 (`GOKT`) ile şifrelenmiş dosyalar çözülebilir.
- **Katı parola politikası** — En az 12 karakter; büyük/küçük harf, rakam ve sembol zorunlu.
- **Orijinali silme seçeneği** — Bkz. [Güvenlik notları](#güvenlik-notları) (güvenli silme değildir).

## Kurulum

### Hazır çalıştırılabilir dosya (önerilen)

[Releases](https://github.com/qokturq/kayzer-encrypter/releases) sayfasından işletim sisteminize uygun dosyayı indirin; Python kurmanız gerekmez.

| Sistem | Dosya | Not |
|---|---|---|
| Windows 10/11 | `KayzerEncrypter-windows-x64.exe` | Çift tıklayın. İmzasız olduğundan SmartScreen "Bilinmeyen yayıncı" uyarısı verebilir (*Daha fazla bilgi → Yine de çalıştır*). Tek dosyalı paketler bazen antivirüs yanlış alarmı tetikler. |
| Linux x64 | `KayzerEncrypter-linux-x64` | `chmod +x KayzerEncrypter-linux-x64 && ./KayzerEncrypter-linux-x64` — [sistem paketlerine](#linux-sistem-paketleri) bakın. |

### Kaynaktan çalıştırma

Python 3.9 – 3.13 gerekir.

```bash
git clone https://github.com/qokturq/kayzer-encrypter.git
cd kayzer-encrypter
python -m venv venv
```

```bash
# Windows (PowerShell)
venv\Scripts\Activate.ps1
# Linux / macOS
source venv/bin/activate
```

```bash
pip install -r requirements.txt
python kayzer_encrypter.py
```

`python -m kayzer` ile de başlatılabilir.

### Linux sistem paketleri

PyQt5 tekerleği Qt'yi içerir ama bazı sistem kütüphanelerini içermez. Debian/Ubuntu için:

```bash
sudo apt install libgl1 libxkbcommon-x11-0 libxcb-xinerama0 libxcb-icccm4 libxcb-image0 libxcb-keysyms1 libxcb-render-util0 libxcb-shape0
```

Wayland'de pencere açılmazsa `QT_QPA_PLATFORM=xcb` ile başlatın. Başsız ortamlarda (CI) `QT_QPA_PLATFORM=offscreen` kullanılır.

## Kullanım

1. **Dosya Seç**'e tıklayın veya dosyayı pencereye sürükleyip bırakın.
2. **Şifrele**'ye basın, parolayı belirleyin; çıktı varsayılan olarak `dosya.uzanti.enc` olur.
3. Çözmek için `.enc` dosyasını seçip **Çöz**'e basın ve parolayı girin. Önerilen ad `dosya_decrypted.uzanti` biçimindedir.

> ⚠️ **Parolanızı unutursanız dosyanızı kurtarmanın hiçbir yolu yoktur.**

## Geliştirme

```bash
pip install -r requirements-dev.txt
python -m pytest            # testler (Qt için başsız mod otomatik ayarlanır)
python build.py             # dist/ altında tek dosyalı çalıştırılabilir üretir ve --selftest ile doğrular
python tools/make_icons.py  # assets/icon.png ve icon.ico dosyalarını yeniden üretir
```

- PyInstaller **çapraz derleme yapmaz**: Windows `.exe` Windows'ta, Linux ikilisi Linux'ta derlenmelidir. GitHub Actions ikisini de derler (`.github/workflows`); `vX.Y.Z` etiketi gönderildiğinde Release'e eklenir.
- Çıkan ikili `KayzerEncrypter --selftest` ile (GUI açmadan) bağımlılıklarının eksiksiz paketlendiğini doğrulayabilirsiniz.
- Proje yapısı: `kayzer/crypto.py` (Qt'siz şifreleme çekirdeği), `kayzer/gui.py` (arayüz), `kayzer/password.py`, `kayzer/icons.py`, `kayzer/paths.py`, `tests/`.

## Teknik detaylar

| Bileşen | Teknoloji |
|---|---|
| Şifreleme | AES-256-GCM, parçalı STREAM yapısı (1 MiB parça) |
| Anahtar türetme | Argon2id — `time_cost=3`, `memory=128 MiB`, `parallelism=4` (parametreler dosya başlığında saklanır) |
| Parola | Unicode NFC normalizasyonu (v2) |
| Arayüz | PyQt5 |
| Eşzamanlılık | QThread |

### v2 dosya formatı (`GOK2`, little-endian)

```
magic "GOK2" (4) | sürüm (1) | time_cost (1) | memory_kib (4) | parallelism (1)
| chunk_size (4) | salt (16) | nonce_prefix (7) | ext_len (2) | ext (ext_len)
| [ şifreli parça + 16 bayt GCM etiketi ] × N
```

Parça nonce'u: `nonce_prefix (7) ‖ sayaç (u32, big-endian) ‖ son-parça-bayrağı (1)`. Başlığın tamamı her parçada AAD olarak doğrulanır. Başlıktan okunan Argon2/parça değerleri üst sınırlarla doğrulanır; kötü niyetli bir dosya aşırı bellek talep edemez.

## Güvenlik notları

- Parola diske yazılmaz veya loglanmaz. Python'da bellekteki bir `str`'in güvenilir biçimde sıfırlanması mümkün değildir.
- Her şifrelemede benzersiz salt ve nonce öneki üretilir.
- v1 dosyalarının çözülmesinde etiket en sonda doğrulanabildiği için çözülmüş veri geçici dosyaya yazılır; doğrulama başarısız olursa dosya silinir. v2'de bu durum yoktur.
- **"Orijinali sil" güvenli silme değildir.** Dosya yalnızca dosya sisteminden kaldırılır; SSD, günlüklü dosya sistemi veya yedekler nedeniyle veri fiziksel olarak kalabilir. Silme başarısız olursa işlem başarılı sayılır, uyarı gösterilir.
- Argon2id adımı birkaç saniye sürebilir ve bu sırada iptal bir sonraki kontrol noktasında işlenir.
- Çıktı dosyaları işletim sisteminin geçici-dosya izinleriyle (Linux/macOS'ta `0600`) oluşturulur.
- Bu araç bağımsız bir güvenlik denetiminden geçmemiştir; kritik veriler için denetlenmiş araçlar tercih edilmelidir.

## Katkıda bulunma

Pull request ve issue'lar memnuniyetle karşılanır. Büyük değişikliklerden önce bir issue açın; PR'larda `python -m pytest` geçmelidir. Değişiklik geçmişi: [CHANGELOG.md](CHANGELOG.md).

## Lisans

[MIT](LICENSE)

## Geliştirici

**Göktürk Vural**
