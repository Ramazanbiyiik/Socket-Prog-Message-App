# 3. Kişi (İstemci & GUI) İçin Kriptografi (`crypto/`) Entegrasyon Rehberi

Sunucu (`server/`) tarafında 1. Kişi ve 2. Kişinin tüm modülleri (`CAManager` + `Database` + `MessageRouter` + `TCPServer`) birleştirilmiş ve test edilmiştir.  
İstemci tarafında (`client/`) mesaj gönderirken ve alırken yalnızca aşağıdaki 2 modülü çağırman yeterlidir:

---

## 1. İlk Kayıt ve Giriş (`crypto/keys.py`)

Kullanıcı ilk kez giriş yapıyorsa yerelinde RSA-2048 anahtar çifti üretip özel anahtarını kendi bilgisayarına kaydet, sunucuya **yalnızca `public_key_pem`** göndererek X.509 sertifikası iste:

```python
from pathlib import Path
from common.protocol import MsgType, make_packet
from crypto.keys import generate_rsa_keypair, load_private_key, save_private_key

key_file = Path(f"data/client_keys/{username}_key.pem")
cert_file = Path(f"data/client_keys/{username}_cert.pem")

if not key_file.exists() or not cert_file.exists():
    # İlk kayıt: Özel anahtar yerelde kalır, sunucuya sadece açık anahtar gider
    priv_pem, pub_pem = generate_rsa_keypair()
    save_private_key(priv_pem, key_file)
    auth_pkt = make_packet(
        MsgType.AUTH,
        {"username": username, "request_cert": True, "public_key_pem": pub_pem},
    )
    # Sunucudan dönen ACK paketindeki payload["cert_pem"] değerini cert_file'a kaydet:
    # cert_file.write_text(ack_pkt["payload"]["cert_pem"], encoding="utf-8")
else:
    # Sonraki girişler: Kayıtlı özel anahtarı ve X.509 sertifikasını yükle
    priv_pem = load_private_key(key_file)
    cert_pem = cert_file.read_text(encoding="utf-8")
    auth_pkt = make_packet(
        MsgType.AUTH,
        {"username": username, "cert_pem": cert_pem},
    )
```

---

## 2. Mesaj Gönderme — 1-1, Grup ve Broadcast (`crypto/e2ee.py`)

`encrypt_for_recipients` tek fonksiyonla üç mesaj tipini de şifreler:

1. Önce sunucuya `CERT_FETCH` gönderip hedef alıcıların sertifika sözlüğünü (`certs = resp["payload"]["certs"]`) al:
   * **1-1 Mesaj:** `{"scope": "direct", "target_user": "bob"}`
   * **Grup Mesajı:** `{"scope": "group", "group_id": group_id}`
   * **Broadcast Mesajı:** `{"scope": "broadcast"}`
2. Sertifika sözlüğü boş değilse zarfı üretip ilgili paket tipiyle gönder:

```python
from crypto.e2ee import encrypt_for_recipients

envelope = encrypt_for_recipients(
    plaintext="Merhaba ekip!",
    recipient_certs=certs,              # {"bob": "-----BEGIN CERTIFICATE-----...", ...}
    sender_username=my_username,
    sender_private_key_pem=my_priv_pem, # Opsiyonel ama önerilir (gönderici dijital imzası ekler)
)

# 1-1 için:
pkt = make_packet(MsgType.MSG_DIRECT, {"recipient": "bob", "envelope": envelope})
# Grup için:
pkt = make_packet(MsgType.MSG_GROUP, {"group_id": group_id, "envelope": envelope})
# Broadcast için:
pkt = make_packet(MsgType.MSG_BROADCAST, {"envelope": envelope})
```

---

## 3. Gelen Anlık ve Çevrimdışı (`OFFLINE_SYNC`) Mesajları Çözme (`crypto/e2ee.py`)

Sunucudan `MSG_DIRECT`, `MSG_GROUP`, `MSG_BROADCAST` geldiğinde `payload["envelope"]` içinden, `OFFLINE_SYNC` geldiğinde ise `payload["messages"]` listesindeki her öğenin `msg["envelope"]` içinden şifreyi çöz:

```python
from crypto.e2ee import E2EEError, decrypt_envelope

try:
    plaintext = decrypt_envelope(
        envelope=msg_payload["envelope"],
        recipient_username=my_username,
        recipient_private_key_pem=my_priv_pem,
        # Gönderici sertifikasını doğrulamak istersen: sender_cert_pem=sender_cert
    )
except E2EEError as exc:
    # Bozuk zarf, geçersiz imza veya yetkisiz alıcı
    print(f"Mesaj doğrulanamadı / çözülemedi: {exc}")
```
