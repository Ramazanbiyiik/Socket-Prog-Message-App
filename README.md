# BSM-451 Güvenli Mesajlaşma Uygulaması

TCP soket tabanlı, **X.509 sertifika doğrulamalı**, **RSA-2048 + AES-256-GCM uçtan uca şifreli (E2EE)**, **SHA-256 bütünlük kontrollü** ve çevrimdışı mesaj destekli çok kullanıcılı masaüstü mesajlaşma uygulaması.

## Özellikler

- **1-1 (Tekil), Grup ve Broadcast (Herkese)** gerçek zamanlı mesajlaşma
- **Kök CA & X.509 Sertifika Yönetimi:** İlk girişte istemci yerelinde RSA-2048 anahtar çifti üretir, yalnızca açık anahtarını sunucuya göndererek imzalı X.509 sertifikası alır; sonraki girişlerde sertifika doğrulaması yapılır
- **Uçtan Uca Şifreleme (E2EE):** Her mesaj rastgele AES-256-GCM anahtarıyla şifrelenir, bu anahtar yalnızca hedef alıcıların açık anahtarlarıyla (RSA-OAEP) sarılır ve göndericinin özel anahtarıyla (RSA-PSS) imzalanır
- **Veritabanı & Çevrimdışı Teslim:** Sunucu SQLite veritabanında düz metin saklamaz; yalnızca şifreli zarf ve SHA-256 hash kaydeder. Çevrimdışı kullanıcılara gelen mesajlar (`delivered=0`), kullanıcı tekrar bağlandığında otomatik teslim edilir (`OFFLINE_SYNC`)
- **Modern Masaüstü Arayüzü:** CustomTkinter tabanlı koyu tema, mesaj baloncukları, çevrimiçi/çevrimdışı kullanıcı listesi, okunmamış sayaçları, grup oluşturma penceresi ve yerel sohbet geçmişi

## Gereksinimler

- Python 3.11+ (3.13 ile test edilmiştir)
- Bağımlılıklar: `cryptography`, `customtkinter`

## Kurulum

Proje klasöründe terminal (PowerShell) açın ve bağımlılıkları kurun:

```powershell
pip install -r requirements.txt
```

## Çalıştırma

### 1. Sunucuyu Başlatma

```powershell
python -m server.main
```

Varsayılan olarak `127.0.0.1:5555` adresini dinler. Aynı yerel ağdaki başka bilgisayarlardan bağlanmak için:

```powershell
python -m server.main --host 0.0.0.0 --port 5555
```

### 2. İstemcileri Başlatma

Her kullanıcı için ayrı bir terminal penceresinde çalıştırın:

```powershell
python -m client.main
```

Giriş ekranında sunucu adresi (`127.0.0.1`), port (`5555`) ve benzersiz bir kullanıcı adı girip **Bağlan ve Giriş Yap** butonuna tıklayın.

### 3. Testleri Çalıştırma

Tüm birim ve entegrasyon testlerini çalıştırmak için:

```powershell
python -m unittest discover -s tests -t . -v
```

## Proje Yapısı

```text
├── ca/                  # Kök CA, X.509 sertifika imzalama ve doğrulama (2. Kişi)
├── common/              # 4-byte uzunluk önekli JSON protokolü (1. Kişi)
├── crypto/              # RSA-2048, AES-256-GCM E2EE ve SHA-256 hash (2. Kişi)
├── server/              # Çoklu thread TCP sunucu, router ve SQLite DB (1. & 2. Kişi)
├── client/              # TCP istemci ağ katmanı ve CustomTkinter GUI (3. Kişi)
│   ├── main.py
│   ├── network_client.py
│   └── ui/
├── tests/               # Birim ve uçtan uca entegrasyon testleri
├── docs/                # Rapor bölümleri ve UML sıralama şemaları
└── requirements.txt
```

## Notlar

- Kullanıcı özel anahtarları, sertifikaları ve yerel sohbet geçmişleri `data/client_keys/` altında, sunucu veritabanı ve CA dosyaları `data/` altında otomatik oluşturulur.
- Sıfırdan temiz bir test başlatmak için sunucuyu kapatıp `data/` klasörünü silebilirsiniz.
