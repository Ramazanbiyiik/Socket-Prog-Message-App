"""
SHA-256 Mesaj ve Zarf Özetleme (Hashing) Modülü — crypto/hashing.py
Bu modül iki temel görevi yerine getirir:
1. Sunucunun her mesajı veritabanına düz metin yerine SHA-256 özetiyle kaydetmesi.
2. İstemci ve sunucunun şifreli mesaj zarfının (JSON envelope) iletim sırasında
   değiştirilmediğini (bütünlüğünü) doğrulaması.
"""

from __future__ import annotations

import hashlib #sha256 için gerekli
import hmac #iki hash değerini karşılaştıran compare_digest için kullandım
import json #mesaj zarfını dict->JSON metnine dönüştürmek için kullandım
from typing import Any

#   Verilen metin (str) veya bayt dizisinin (bytes) 64 karakterlik küçük harf onaltılık (hex) SHA-256 özetini döndürür.
def sha256_hex(data: bytes | str) -> str:
   
    if isinstance(data, str):
        raw_bytes = data.encode("utf-8") #utf-8 baytlarına çevrilir
    elif isinstance(data, bytes):
        raw_bytes = data
    else:
        raise TypeError(f"sha256_hex yalnızca 'str' veya 'bytes' kabul eder, alınan: {type(data).__name__}")

    return hashlib.sha256(raw_bytes).hexdigest()

#Hangi bilgisayarda veya hangi sırayla çağrılırsa çağrılsın aynı zarf her zaman tek bir standart (kanonik) bayt dizisi üretir.
def canonical_envelope_bytes(envelope: dict[str, Any]) -> bytes:
    
    if not isinstance(envelope, dict):
        raise TypeError(
            f"canonical_envelope_bytes bir 'dict' bekler, alınan: {type(envelope).__name__}"
        )

    payload_without_hash = {
        key: value for key, value in envelope.items() if key != "envelope_hash"
    }
    canonical_str = json.dumps(
        payload_without_hash,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return canonical_str.encode("utf-8")

#Önce zarfı standart baytlara çevirir, sonra onun 64 karakterlik SHA-256 özetini döndürür.yukarıdaki 2 fonksiyonu birleştirir
def hash_envelope(envelope: dict[str, Any]) -> str:
    
    return sha256_hex(canonical_envelope_bytes(envelope))

# Zarfın üstünde gelen hash ile zarfın içeriğinden yeniden hesapladığı hashle kıyaslar.
def verify_envelope_hash(
    envelope: dict[str, Any],#zarfta envelopehash değeri yer alır(mesajın hashi) 
    expected_hash: str | None = None, #yeni hesaplanan hash ile zarfın içindeki hash kıyaslanır
) -> bool:
    
    if not isinstance(envelope, dict):
        raise TypeError(
            f"verify_envelope_hash bir 'dict' bekler, alınan: {type(envelope).__name__}"
        )

    embedded_hash = envelope.get("envelope_hash")
    target_hash = expected_hash if expected_hash is not None else embedded_hash #zarf içeriğinden üretilen hashle karşılaştırılacak hash değeri belirlenir
    
    if not isinstance(target_hash, str) or not target_hash.strip():
        return False

    actual_hash = hash_envelope(envelope)
    target_bytes = target_hash.strip().lower().encode("utf-8")
    actual_bytes = actual_hash.encode("utf-8")

    if not hmac.compare_digest(actual_bytes, target_bytes):
        return False

    # Hem dışarıdan beklenen hash hem de zarf içi hash mevcutsa ikisi de birbiriyle tutarlı olmalı
    if expected_hash is not None and embedded_hash is not None:
        if not isinstance(embedded_hash, str):
            return False
        embedded_bytes = embedded_hash.strip().lower().encode("utf-8")
        if not hmac.compare_digest(embedded_bytes, target_bytes):
            return False

    return True
