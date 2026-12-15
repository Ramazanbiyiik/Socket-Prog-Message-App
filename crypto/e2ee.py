"""
Hibrit Uçtan Uca Şifreleme (E2EE) Modülü 
(AES-256-GCM + RSA-2048 OAEP-SHA256 + RSA-PSS Dijital İmza + SHA-256 Zarf Özeti)

Bu modül tek bir JSON zarf yapısıyla üç mesajlaşma senaryosunu birden çözer:
1. Tek kişiye mesaj (MSG_DIRECT -> 1 alıcı sertifikası)
2. Gruba mesaj (MSG_GROUP -> gruptaki N üyenin sertifikası)
3. Tüm bağlı kullanıcılara mesaj (MSG_BROADCAST -> aktif kullanıcıların sertifikaları)

Mesaj gövdesi rastgele üretilen tek kullanımlık 256-bit AES-GCM oturum anahtarıyla
1 kez şifrelenir; yalnızca bu 32 baytlık AES anahtarı her alıcının X.509 sertifikasındaki
RSA-2048 açık anahtarıyla ayrı ayrı şifrelenerek 'encrypted_keys' sözlüğüne konur.
Sunucu hiçbir alıcının RSA özel anahtarına sahip olmadığı için mesaj içeriğini okuyamaz.
"""

from __future__ import annotations

import base64
import binascii
import datetime
import json
import os
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from crypto.hashing import hash_envelope, verify_envelope_hash
from crypto.keys import (
    _load_rsa_private_key,
    _load_rsa_public_key,
    sign_data,
    verify_signature,
)

ENVELOPE_VERSION = 1
ALGORITHM_ID = "AES-256-GCM+RSA-OAEP-SHA256"
AES_KEY_BIT_LENGTH = 256
AES_KEY_BYTE_LENGTH = AES_KEY_BIT_LENGTH // 8
GCM_NONCE_BYTE_LENGTH = 12


class E2EEError(Exception):
    """Tüm uçtan uca şifreleme/çözme hatalarının temel sınıfı."""


class DecryptionError(E2EEError):
    """Şifre çözme işlemi başarısız olduğunda fırlatılır."""


class IntegrityError(DecryptionError):
    """Zarf hash'i, dijital imza veya AES-GCM bütünlük etiketi (tag/AAD) geçersiz olduğunda fırlatılır."""


class UnauthorizedRecipientError(DecryptionError):
    """Mesaj zarfında ilgili kullanıcı için şifrelenmiş bir anahtar bulunmadığında fırlatılır."""


def _oaep_padding() -> padding.OAEP:
    """RSA anahtar sarma (key wrapping) için standart OAEP-SHA256 dolgusu."""
    return padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None,
    )

"""
    AES-256-GCM Associated Authenticated Data (AAD) baytlarını üretir.

    AAD şifrelenmez ancak AES oturum anahtarıyla kriptografik olarak mühürlenir.
    Böylece sunucu veya araya giren bir saldırgan zarftaki 'sender', alıcı listesi
    veya 'timestamp' alanlarını değiştirip dış SHA-256 hash'ini yeniden hesaplasa bile
    AES-GCM şifre çözme adımı (InvalidTag) değişikliği anında yakalar ve reddeder.
    """
def _build_aad_bytes(
    version: int,
    alg: str,
    sender: str | None,
    recipients: list[str],
    timestamp: str,
) -> bytes:
    
    aad_dict = {
        "alg": alg,
        "recipients": sorted(recipients),
        "sender": sender,
        "timestamp": timestamp,
        "version": version,
    }
    return json.dumps(
        aad_dict,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def _unsigned_envelope_bytes(envelope: dict[str, Any]) -> bytes:
    """Gönderici dijital imzası için 'signature' ve 'envelope_hash' hariç kanonik baytları üretir."""
    unsigned_payload = {
        key: value
        for key, value in envelope.items()
        if key not in ("signature", "envelope_hash")
    }
    return json.dumps(
        unsigned_payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")

"""
    Düz metni (plaintext) bir veya birden fazla alıcı için uçtan uca şifreler ve
    ağ üzerinden JSON olarak gönderilmeye / veritabanına kaydedilmeye hazır zarf döndürür.

    Parametreler:
    - plaintext: Gönderilecek mesaj metni (str).
    - recipient_certs: {"kullanici_adi": "<X.509 sertifika PEM veya açık anahtar PEM>"} sözlüğü.
    - sender_username: Göndericinin kullanıcı adı (AAD bütünlük korumasına dahil edilir).
    - sender_private_key_pem: Verilirse zarf göndericinin RSA özel anahtarıyla imzalanır.
    """
def encrypt_for_recipients(
    plaintext: str,
    recipient_certs: dict[str, str],
    sender_username: str | None = None,
    sender_private_key_pem: str | None = None,
) -> dict[str, Any]:
    
    if not isinstance(plaintext, str):
        raise TypeError(
            f"plaintext 'str' tipinde olmalıdır, alınan: {type(plaintext).__name__}"
        )
    if not isinstance(recipient_certs, dict) or not recipient_certs:
        raise ValueError("En az bir alıcı ve sertifikası verilmelidir.")

    normalized_recipients: dict[str, str] = {}
    for raw_user, cert_pem in recipient_certs.items():
        if not isinstance(raw_user, str) or not raw_user.strip():
            raise ValueError("Alıcı kullanıcı adı boş olamaz.")
        clean_user = raw_user.strip()
        if clean_user in normalized_recipients:
            raise ValueError(f"Tekrarlanan alıcı kullanıcı adı: '{clean_user}'")
        normalized_recipients[clean_user] = cert_pem

    clean_sender = sender_username.strip() if isinstance(sender_username, str) and sender_username.strip() else None
    timestamp = datetime.datetime.now(datetime.timezone.utc).isoformat()

    # 1) Bu mesaja özel rastgele 256-bit AES oturum anahtarı ve 96-bit GCM nonce üret
    aes_key = AESGCM.generate_key(bit_length=AES_KEY_BIT_LENGTH)
    nonce = os.urandom(GCM_NONCE_BYTE_LENGTH)

    # 2) Meta veriyi AAD olarak bağlayıp mesajı AES-256-GCM ile 1 kez şifrele
    aad_bytes = _build_aad_bytes(
        version=ENVELOPE_VERSION,
        alg=ALGORITHM_ID,
        sender=clean_sender,
        recipients=list(normalized_recipients.keys()),
        timestamp=timestamp,
    )
    ciphertext_bytes = AESGCM(aes_key).encrypt(
        nonce,
        plaintext.encode("utf-8"),
        aad_bytes,
    )

    # 3) AES oturum anahtarını her alıcının RSA-2048 açık anahtarıyla (OAEP-SHA256) ayrı ayrı şifrele
    encrypted_keys: dict[str, str] = {}
    oaep = _oaep_padding()
    for recipient_user, cert_or_pub_pem in normalized_recipients.items():
        recipient_pub_key = _load_rsa_public_key(cert_or_pub_pem)
        wrapped_key = recipient_pub_key.encrypt(aes_key, oaep)
        encrypted_keys[recipient_user] = base64.b64encode(wrapped_key).decode("ascii")

    envelope: dict[str, Any] = {
        "version": ENVELOPE_VERSION,
        "alg": ALGORITHM_ID,
        "sender": clean_sender,
        "timestamp": timestamp,
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "ciphertext": base64.b64encode(ciphertext_bytes).decode("ascii"),
        "encrypted_keys": encrypted_keys,
        "signature": None,
    }

    # 4) Gönderici özel anahtarı verilmişse zarfı RSA-PSS ile imzala
    if sender_private_key_pem is not None:
        envelope["signature"] = sign_data(
            sender_private_key_pem,
            _unsigned_envelope_bytes(envelope),
        )

    # 5) Tüm zarfın kanonik SHA-256 bütünlük özetini hesaplayıp ekle
    envelope["envelope_hash"] = hash_envelope(envelope)
    return envelope

"""
    Şifreli mesaj zarfını doğrular ve alıcının RSA özel anahtarıyla çözerek düz metni döndürür.

    Adımlar:
    1. Zarf yapısını ve SHA-256 bütünlük özetini (verify_envelope_hash) kontrol eder.
    2. sender_cert_pem verilmişse göndericinin dijital imzasını doğrular.
    3. Alıcıya ait şifreli AES anahtarını RSA-OAEP ile açar.
    4. AES-256-GCM + AAD doğrulamasıyla şifreli metni çözer.
    """

def decrypt_envelope(
    envelope: dict[str, Any],
    recipient_username: str,
    recipient_private_key_pem: str,
    sender_cert_pem: str | None = None,
) -> str:
    
    if not isinstance(envelope, dict):
        raise DecryptionError("Mesaj zarfı geçerli bir sözlük (dict) olmalıdır.")
    if not isinstance(recipient_username, str) or not recipient_username.strip():
        raise ValueError("Alıcı kullanıcı adı boş olamaz.")

    # 1) SHA-256 bütünlük kontrolü
    if not verify_envelope_hash(envelope):
        raise IntegrityError(
            "Zarfın SHA-256 bütünlük doğrulaması başarısız (veri değiştirilmiş veya bozuk)."
        )

    version = envelope.get("version")
    alg = envelope.get("alg")
    encrypted_keys = envelope.get("encrypted_keys")
    nonce_b64 = envelope.get("nonce")
    ciphertext_b64 = envelope.get("ciphertext")
    timestamp = envelope.get("timestamp")
    sender = envelope.get("sender")

    if (
        version != ENVELOPE_VERSION
        or alg != ALGORITHM_ID
        or not isinstance(encrypted_keys, dict)
        or not encrypted_keys
        or not isinstance(nonce_b64, str)
        or not isinstance(ciphertext_b64, str)
        or not isinstance(timestamp, str)
    ):
        raise DecryptionError("Zarf formatı, versiyonu veya zorunlu alanları geçersiz.")

    # 2) İsteğe bağlı gönderici dijital imza kontrolü
    if sender_cert_pem is not None:
        signature_b64 = envelope.get("signature")
        if not isinstance(signature_b64, str) or not signature_b64.strip():
            raise IntegrityError(
                "Gönderici sertifikası doğrulaması istendi ancak zarfta dijital imza yok."
            )
        if not verify_signature(
            sender_cert_pem,
            _unsigned_envelope_bytes(envelope),
            signature_b64,
        ):
            raise IntegrityError("Gönderici dijital imzası geçersiz.")

    # 3) Alıcının şifrelenmiş AES oturum anahtarını bul ve RSA özel anahtarıyla çöz
    clean_recipient = recipient_username.strip()
    if clean_recipient not in encrypted_keys:
        raise UnauthorizedRecipientError(
            f"'{clean_recipient}' bu mesaj zarfının yetkili alıcıları arasında yer almıyor."
        )

    wrapped_key_b64 = encrypted_keys[clean_recipient]
    if not isinstance(wrapped_key_b64, str):
        raise DecryptionError("Alıcı anahtar alanı geçerli bir Base64 metni değil.")

    try:
        wrapped_key_bytes = base64.b64decode(wrapped_key_b64, validate=True)
        nonce_bytes = base64.b64decode(nonce_b64, validate=True)
        ciphertext_bytes = base64.b64decode(ciphertext_b64, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise DecryptionError("Zarftaki Base64 kodlu alanlar bozuk.") from exc

    if len(nonce_bytes) != GCM_NONCE_BYTE_LENGTH:
        raise DecryptionError("AES-GCM nonce uzunluğu geçersiz (12 bayt olmalı).")

    recipient_priv_key = _load_rsa_private_key(recipient_private_key_pem)
    try:
        aes_key = recipient_priv_key.decrypt(wrapped_key_bytes, _oaep_padding())
    except ValueError as exc:
        raise DecryptionError(
            "AES oturum anahtarı bu RSA özel anahtarıyla çözülemedi."
        ) from exc

    if len(aes_key) != AES_KEY_BYTE_LENGTH:
        raise DecryptionError("Çözülen AES oturum anahtarı beklenen uzunlukta (256-bit) değil.")

    # 4) AES-256-GCM + AAD ile şifreli metni ve zarf üst verisini doğrula/çöz
    aad_bytes = _build_aad_bytes(
        version=version,
        alg=alg,
        sender=sender,
        recipients=list(encrypted_keys.keys()),
        timestamp=timestamp,
    )
    try:
        plaintext_bytes = AESGCM(aes_key).decrypt(nonce_bytes, ciphertext_bytes, aad_bytes)
    except InvalidTag as exc:
        raise IntegrityError(
            "AES-256-GCM bütünlük doğrulaması başarısız (şifreli veri veya zarf üst verisi değiştirilmiş)."
        ) from exc

    try:
        return plaintext_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise DecryptionError("Çözülen veri geçerli bir UTF-8 metni değil.") from exc
