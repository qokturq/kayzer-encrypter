# Kayzer Encrypter

Kayzer Encrypter, dosyalarınızı güçlü şifreleme algoritmalarıyla korumanızı sağlayan dosya şifreleme aracıdır.

## Özellikler

- **AES-256-GCM** ile authenticated encryption
- **Argon2id** ile parola tabanlı anahtar türetimi (brute-force saldırılarına karşı dayanıklı)
- Büyük dosyalar için **chunk tabanlı akış işleme** (RAM dostu, 64 KB bloklar halinde okuma/yazma)
- **Atomik dosya yazma**: Şifre çözme işleminde MAC doğrulaması tamamlanmadan hedef dosya asla oluşturulmaz; doğrulama başarısız olursa hiçbir yarım/güvenilmez veri diskte kalmaz
- İşlem sırasında **iptal edilebilir** görev
- Parola gücü kontrolü (minimum 12 karakter, büyük/küçük harf, rakam, sembol zorunluluğu)
- Sürükle-bırak ile dosya seçimi
- İşlem sonrası orijinal dosyayı isteğe bağlı kalıcı silme (onay diyaloğu ile)

## Ekran Görüntüsü

*`assets/screenshot.png`*


### Gereksinimler

- Python 3.8 veya üzeri
- pip

### Kurulum Adımları

```cmd
git clone https://github.com/qokturq/kayzer-encrypter.git
cd kayzer-encrypter
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
```

## Kullanım

```cmd
python kayzer_encrypter.py
```

1. **Dosya Seç** butonuna tıklayın veya bir dosyayı pencereye sürükleyip bırakın.
2. **Şifrele** butonuna basıp güçlü bir parola belirleyin.
3. Şifreli dosyanız `.enc` uzantısıyla, seçtiğiniz konuma kaydedilir.
4. Şifreyi çözmek için aynı dosyayı seçip **Çöz** butonuna basın ve parolayı girin.

> ⚠️ **Önemli:** Parolanızı unutursanız dosyanızı geri kurtarmanın hiçbir yolu yoktur. Parolalarınızı güvenli bir yerde saklayın.

## Teknik Detaylar

| Bileşen | Teknoloji |
|---|---|
| Şifreleme algoritması | AES-256 (GCM modu) |
| Anahtar türetimi | Argon2id (time_cost=3, memory_cost=128MB, parallelism=4) |
| Dosya formatı | Özel `GOKT` header (magic bytes + salt + nonce + orijinal uzantı) |
| Arayüz | PyQt5 |
| Eşzamanlılık | QThread (arayüz bloklanmaz) |

### Dosya Formatı (`.enc`)

```
[4 byte]  Magic bytes: "GOKT"
[16 byte] Argon2id salt
[12 byte] AES-GCM nonce
[2 byte]  Orijinal dosya uzantısı uzunluğu (little-endian uint16)
[N byte]  Orijinal dosya uzantısı (UTF-8)
[...]     Şifreli veri (chunk'lar halinde)
[16 byte] GCM doğrulama etiketi (tag/MAC)
```

## Güvenlik Notları

- Parola asla diske yazılmaz veya loglanmaz.
- Her şifreleme işleminde benzersiz salt ve nonce üretilir.
- Şifre çözme sırasında MAC doğrulaması geçmeden çıktı dosyası nihai adına taşınmaz (geçici `.kztmp` dosyası kullanılır ve doğrulama sonrası atomik olarak yeniden adlandırılır).
- Bu araç bir güvenlik denetiminden geçmemiştir; kritik/kurumsal veriler için bağımsız bir inceleme önerilir.

## Katkıda Bulunma

Pull request'ler ve issue'lar memnuniyetle karşılanır. Büyük değişiklikler öncesi bir issue açarak neyi değiştirmek istediğinizi tartışmanız önerilir.

## Lisans

Bu proje [MIT Lisansı](LICENSE) ile lisanslanmıştır.

## Geliştirici

**Göktürk Vural**
