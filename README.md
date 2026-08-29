<div align="center">

# Kayzer Encrypter

*Askeri düzey güvenlik standartlarıyla donatılmış, PyQt5 tabanlı yerel dosya şifreleme aracı.*

[![Python](https://img.shields.io/badge/Python-3.9%2B-0377cc?style=flat&logo=python&logoColor=white)]()
[![License](https://img.shields.io/badge/License-MIT-4c1?style=flat)]()
[![Status](https://img.shields.io/badge/Status-Active-4c1?style=flat)]()
[![Platform](https://img.shields.io/badge/Platform-Windows%20%7C%20Linux%20%7C%20macOS-lightgray?style=flat)]()

<br>
<img src="assets/screenshot.png" alt="Kayzer Encrypter Arayüzü" width="750">
<br>

</div>



## Hakkında
Kayzer Encrypter, yerel cihazınızdaki hassas verileri yetkisiz erişimlere karşı korumak için tasarlanmış modern bir masaüstü uygulamasıdır. AES-256 GCM algoritması ve Argon2id anahtar türetme fonksiyonunu kullanarak, dosyalarınızı brute-force (kaba kuvvet) saldırılarına karşı maksimum düzeyde korur.

## Özellikler
- **Kırılmaz Şifreleme:** GCM modunda AES-256 bit authenticated encryption (kimlik doğrulamalı şifreleme).
- **RAM Dostu İşlem:** 64 KB'lık bloklar (chunk) halinde okuma/yazma yaparak devasa dosyaları bile sistemi yormadan işler.
- **Atomik Dosya Yönetimi:** Şifre çözme işlemi sırasında MAC (Message Authentication Code) doğrulaması başarısız olursa, bozuk veri diske yazılmaz. İşlem yalnızca %100 doğrulandığında hedef dosya oluşturulur.
- **Dinamik Threading:** QThread mimarisi sayesinde uzun süren işlemler sırasında arayüz (GUI) donmaz; işlemler anlık olarak iptal edilebilir.
- **Kalıcı Silme Seçeneği:** Şifreleme veya çözme işleminden sonra, riskleri sıfırlamak adına orijinal kaynak dosyayı kalıcı olarak diskten silebilir.
- **Katı Parola Politikası:** Minimum 12 karakter; büyük harf, küçük harf, rakam ve sembol zorunluluğu ile zayıf parolaların önüne geçer.

---

## 🛠 Gereksinimler
- **İşletim Sistemi:** Windows 10/11, macOS, Linux (Başlık çubuğu optimizasyonları Windows'a özeldir).
- **Python:** `v3.9` veya üzeri.
- **Kütüphaneler:** `PyQt5`, `pycryptodome`, `argon2-cffi`

---

## Kurulum & Çalıştırma

Projeyi yerel makinenize kurmak için aşağıdaki adımları terminalinizde sırasıyla uygulayın:

```bash
# 1. Depoyu klonlayın
git clone [https://github.com/qokturq/kayzer-encrypter.git](https://github.com/qokturq/kayzer-encrypter.git)

# 2. Proje dizinine girin
cd kayzer-encrypter

# 3. Sanal ortam (venv) oluşturun
python -m venv venv

# 4. Sanal ortamı aktif edin (Windows)
venv\Scripts\activate
# Linux/macOS için: source venv/bin/activate

# 5. Gerekli paketleri yükleyin
pip install -r requirements.txt

# 6. Uygulamayı başlatın
python main.py