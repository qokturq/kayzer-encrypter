# Değişiklik Geçmişi

## 2.0.0

### Eklendi
- v2 dosya formatı (`GOK2`): parçalı AES-256-GCM, başlık AAD ile doğrulanır, Argon2 parametreleri başlıkta.
- Eski v1 (`GOKT`) dosyalarını çözme uyumluluğu.
- `kayzer.crypto`: Qt'den bağımsız, test edilebilir çekirdek ve ayrıntılı hata sınıfları.
- `pytest` test paketi (şifreleme/çözme, hata senaryoları, v1 uyumluluğu, GUI smoke).
- PyInstaller `.spec`, `build.py`, `--selftest`; GitHub Actions CI (Ubuntu/Windows, Python 3.9–3.13) ve Release iş akışı.
- Yerleşik SVG ikonlar ve uygulama ikonu.

### Değişti
- Kod `kayzer/` paketine bölündü; `os.path` yerine `pathlib`.
- Bağımlılıklar uyumlu aralıklarla sabitlendi.
- Çözme artık doğrulanmamış veriyi diske yazmaz (v2).
- Geçici dosyalar rastgele adlı ve her hata durumunda temizlenir; yazma `fsync` ile kalıcılaştırılır.
- Parola v2'de Unicode NFC ile normalize edilir.
- Kalıcı silme hatası artık işlemi başarısız göstermez, uyarı verir.
- Çözülen dosya için önerilen ad düzeltildi (`rapor_decrypted.pdf`).

### Düzeltildi
- Geçersiz QSS rengi (`#13223434`).
- Eksik PNG ikonlar nedeniyle ikonların sessizce boş kalması.
- Kesik dosyada olası sonsuz döngü; başlıktaki uzantı/parametrelerin doğrulanmaması.
- İşlem sürerken pencere kapatılınca temizlenmeyen geçici dosya.
- README'deki yanlış başlatma komutu ve bozuk `git clone` satırı.

## 1.4
- İlk kararlı sürüm (tek dosya, `GOKT` formatı).
