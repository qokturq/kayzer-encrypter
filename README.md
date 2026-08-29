<div align="center">

#  Kayzer Encrypter

[![Python](https://img.shields.io/badge/Python-3.9%2B-0377cc?style=flat&logo=python&logoColor=white)]()
[![License](https://img.shields.io/badge/License-MIT-4c1?style=flat)]()
[![Status](https://img.shields.io/badge/Status-Active-4c1?style=flat)]()
[![Platform](https://img.shields.io/badge/Platform-Windows%20%7C%20Linux%20%7C%20macOS-lightgray?style=flat)]()



*Askeri düzey güvenlik standartlarıyla donatılmış yerel dosya şifreleme aracı.*

</div>


## Hakkında

Kayzer Encrypter, yerel cihazınızdaki hassas verileri yetkisiz erişimlere karşı korumak için tasarlanmış modern bir masaüstü uygulamasıdır. AES-256 GCM algoritması ve Argon2id anahtar türetme fonksiyonunu kullanarak, dosyalarınızı brute-force saldırılarına karşı maksimum düzeyde korur. Tüm dosya formatları hiçbir kısıtlama olmaksızın şifrelenebilir. Program dosyaların içeriğine veya türüne bakmaz; veriyi doğrudan binary seviyede işler.

---

<div align="center">
  <img src="assets/screenshot.png" alt="Kayzer Encrypter Arayüzü" width="600">
</div>

## Özellikler

- **Kırılmaz Şifreleme** — GCM modunda AES-256 bit authenticated encryption.
- **RAM Dostu İşlem** — 64 KB'lık bloklar halinde okuma/yazma yaparak devasa dosyaları bile sistemi yormadan işler.
- **Atomik Dosya Yönetimi** — Şifre çözme işlemi sırasında MAC (Message Authentication Code) doğrulaması başarısız olursa, bozuk veri diske yazılmaz. İşlem yalnızca %100 doğrulandığında hedef dosya oluşturulur.
- **Dinamik Threading** — QThread mimarisi sayesinde uzun süren işlemler sırasında arayüz (GUI) donmaz; işlemler anlık olarak iptal edilebilir.
- **Kalıcı Silme Seçeneği** — Şifreleme veya çözme işleminden sonra, riskleri sıfırlamak adına orijinal kaynak dosyayı kalıcı olarak diskten silebilir.
- **Katı Parola Politikası** — Minimum 12 karakter; büyük harf, küçük harf, rakam ve sembol zorunluluğu ile zayıf parolaların önüne geçer.

---

## 🛠 Gereksinimler

- **İşletim Sistemi:** Windows 10/11, macOS, Linux (Başlık çubuğu optimizasyonları Windows'a özeldir).
- **Python:** `v3.9` veya üzeri.
- **Kütüphaneler:** `PyQt5`, `pycryptodome`, `argon2-cffi`

---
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



## Güvenlik Notları

- Parola asla diske yazılmaz veya loglanmaz.
- Her şifreleme işleminde benzersiz salt ve nonce üretilir.
- Şifre çözme sırasında MAC doğrulaması geçmeden çıktı dosyası nihai adına taşınmaz (geçici `.kztmp` dosyası kullanılır ve doğrulama sonrası atomik olarak yeniden adlandırılır).
- Bu araç bir güvenlik denetiminden geçmemiştir; kritik/kurumsal veriler için bağımsız bir inceleme önerilir.

## Kurulum

Projeyi yerel makinenize kurmak için aşağıdaki adımları terminalinizde sırasıyla uygulayın:

```bash
# 1. Depoyu klonlayın
git clone [https://github.com/qokturq/kayzer-encrypter.git](https://github.com/qokturq/kayzer-encrypter.git)

# 2. Proje dizinine girin
cd kayzer-encrypter

# 3. Sanal ortam (venv) oluşturun
python -m venv venv

# 4. Sanal ortamı aktif edin
# Windows için:
venv\Scripts\activate

# Linux/macOS için: 
source venv/bin/activate

# 5. Gerekli paketleri yükleyin
pip install -r requirements.txt

# 6. Uygulamayı başlatın
python kayzer-encrypter.py
```

## Katkıda Bulunma

Pull request'ler ve issue'lar memnuniyetle karşılanır. Büyük değişiklikler öncesi bir issue açarak neyi değiştirmek istediğinizi tartışmanız önerilir.

## Lisans

Bu proje [MIT Lisansı](LICENSE) ile lisanslanmıştır.

## Geliştirici

**Göktürk Vural**

