"""
RSA-2048 Anahtar Üretimi, Saklama ve Dijital İmza Modülü
1. İstemciler için güvenli RSA-2048 özel/açık anahtar çifti üretir.
2. İstemcinin özel anahtarını kendi bilgisayarında dosyaya kaydeder ve geri yükler (özel anahtar asla sunucuya gönderilmez).
3. Kimlik doğrulama (AUTH) ve mesaj zarfı imzalama için RSA-PSS (SHA-256) dijital imza oluşturur ve bu imzayı açık anahtar veya X.509 sertifikasıyla doğrular.
"""

from __future__ import annotations

import base64
import binascii
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

MIN_RSA_KEY_SIZE = 2048
RSA_PUBLIC_EXPONENT = 65537


def _to_bytes(data: bytes | str) -> bytes:
    """Metin veya bayt girdisini UTF-8 bayt dizisine dönüştürür."""
    if isinstance(data, str):
        return data.encode("utf-8")
    if isinstance(data, bytes):
        return data
    raise TypeError(f"Veri 'str' veya 'bytes' olmalıdır, alınan: {type(data).__name__}")


def _load_rsa_private_key(
    private_key_pem: str | bytes,
    password: str | None = None,
) -> rsa.RSAPrivateKey:
    
    pem_bytes = _to_bytes(private_key_pem)
    password_bytes = password.encode("utf-8") if password is not None else None
    key = serialization.load_pem_private_key(pem_bytes, password=password_bytes)
    if not isinstance(key, rsa.RSAPrivateKey):
        raise ValueError("Verilen özel anahtar bir RSA özel anahtarı değil.")
    return key


def _load_rsa_public_key(public_key_or_cert_pem: str) -> rsa.RSAPublicKey:

    if not isinstance(public_key_or_cert_pem, str):
        raise TypeError("Açık anahtar veya sertifika PEM formatında 'str' olmalıdır.")

    pem_bytes = public_key_or_cert_pem.encode("utf-8")
    if "BEGIN CERTIFICATE" in public_key_or_cert_pem:
        cert = x509.load_pem_x509_certificate(pem_bytes)
        pub_key = cert.public_key()
    else:
        pub_key = serialization.load_pem_public_key(pem_bytes)

    if not isinstance(pub_key, rsa.RSAPublicKey):
        raise ValueError("Verilen anahtar/sertifika bir RSA açık anahtarı içermiyor.")
    return pub_key

#Kullanıcı uygulamaya ilk kez kayıt olurken Birbirine matematiksel olarak bağlı (private_pem, public_pem) üretir.
def generate_rsa_keypair(key_size: int = MIN_RSA_KEY_SIZE) -> tuple[str, str]:
    #if key_size < 2048
    if key_size < MIN_RSA_KEY_SIZE:
        raise ValueError(
            f"Güvenlik gereği RSA anahtar boyutu en az {MIN_RSA_KEY_SIZE} bit olmalıdır."
        )

    private_key = rsa.generate_private_key(
        public_exponent=RSA_PUBLIC_EXPONENT,
        key_size=key_size,
    )
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("utf-8")

    public_pem = (
        private_key.public_key()
        .public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        .decode("utf-8")
    )
    return private_pem, public_pem

#istemci uygulaması bu anahtarı kullanıcının kendi bilgisayarında bir dosyaya kaydeder.
def save_private_key(
    private_key_pem: str,
    file_path: str | Path,
    password: str | None = None,
) -> None:

    private_key = _load_rsa_private_key(private_key_pem)

    if password is not None:
        if not password:
            raise ValueError("Parola boş olamaz; şifresiz kayıt için password=None kullanın.")
        encryption: serialization.KeySerializationEncryption = (
            serialization.BestAvailableEncryption(password.encode("utf-8"))
        )
    else:
        encryption = serialization.NoEncryption()

    pem_bytes = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=encryption,
    )

    target_path = Path(file_path)
    target_path.parent.mkdir(parents=True, exist_ok=True)
    target_path.write_bytes(pem_bytes)

#Kullanıcı uygulamayı kapatıp ertesi gün tekrar açtığında aynı özel anahtarını kullanabilsin diye diske .pem dosyası olarak yazar ve okur.
def load_private_key(
    file_path: str | Path,
    password: str | None = None,
) -> str:
   
    raw_bytes = Path(file_path).read_bytes()
    private_key = _load_rsa_private_key(raw_bytes, password=password)
    return private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("utf-8")

# X.509 sertifikasının içinden kullanıcının açık anahtarını çekip çıkarır.
def extract_public_key_from_cert(cert_pem: str) -> str:
    if not isinstance(cert_pem, str) or "BEGIN CERTIFICATE" not in cert_pem:
        raise ValueError("Geçerli bir PEM X.509 sertifikası verilmelidir.")

    pub_key = _load_rsa_public_key(cert_pem)
    return pub_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")

# private key ile mühürleme yapar.
def sign_data(private_key_pem: str, data: bytes | str) -> str:
    private_key = _load_rsa_private_key(private_key_pem)
    raw_data = _to_bytes(data)

    signature_bytes = private_key.sign(
        raw_data,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH,
        ),
        hashes.SHA256(),
    )
    return base64.b64encode(signature_bytes).decode("ascii")

# Base64 kodlu RSA-PSS (SHA-256) dijital imzasını doğrular.
def verify_signature(
    public_key_or_cert_pem: str,
    data: bytes | str,
    signature_b64: str,
) -> bool:

    pub_key = _load_rsa_public_key(public_key_or_cert_pem)
    raw_data = _to_bytes(data)

    if not isinstance(signature_b64, str) or not signature_b64.strip():
        return False

    try:
        signature_bytes = base64.b64decode(signature_b64, validate=True)
    except (binascii.Error, ValueError):
        return False

    try:
        pub_key.verify(
            signature_bytes,
            raw_data,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH,
            ),
            hashes.SHA256(),
        )
        return True
    except InvalidSignature:
        return False
