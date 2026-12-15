"""
Kök Sertifika Otoritesi (Root CA) ve X.509 Sertifika Yönetimi 
Bu modül üç temel görevi yerine getirir:
1. Sunucu için 2048-bit RSA tabanlı Kök Sertifika Otoritesini (Root CA) kurmak veya diskte zaten varsa mevcut Root CA'yı yüklemek.
2. İstemcilerin yalnızca açık anahtarını (public key) alarak Root CA imzalı X.509 v3 dijital istemci sertifikası üretmek (issue_client_cert).
3. Bağlanan veya mesajlaşan istemcilerin X.509 sertifikalarının gerçekten bizim Root CA tarafından imzalandığını, süresinin geçerli olduğunu, bir CA sertifikası
   olmadığını (ca=False) ve beklenen kullanıcı adına (CN) ait olduğunu doğrulamak (verify_cert).
"""

from __future__ import annotations

import datetime
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from crypto.keys import MIN_RSA_KEY_SIZE, RSA_PUBLIC_EXPONENT


class CertificateVerificationError(Exception):
    """X.509 sertifikası doğrulamadan geçemediğinde fırlatılan özel hata sınıfı."""



#Root CA anahtar/sertifika yaşam döngüsünü ve istemci sertifikalarını yönetir.
class CAManager:
    
    ROOT_KEY_FILENAME = "root_ca_key.pem"
    ROOT_CERT_FILENAME = "root_ca_cert.pem"
    ROOT_CA_COMMON_NAME = "BSM451 Secure Chat Root CA"

    def __init__(
        self,
        ca_dir: str | Path = "data/ca",
        ca_valid_days: int = 3650,
    ) -> None:
        self.ca_dir = Path(ca_dir)
        self.key_path = self.ca_dir / self.ROOT_KEY_FILENAME
        self.cert_path = self.ca_dir / self.ROOT_CERT_FILENAME

        if self.key_path.exists() and self.cert_path.exists():
            self._ca_key, self._ca_cert = self._load_existing_ca()
        elif not self.key_path.exists() and not self.cert_path.exists():
            self._ca_key, self._ca_cert = self._initialize_new_ca(ca_valid_days)
        else:
            raise RuntimeError(
                f"CA klasörü tutarsız durumda ({self.ca_dir}): "
                "Root CA anahtarı ve sertifikasından yalnızca biri mevcut."
            )

    def _initialize_new_ca(
        self,
        valid_days: int,
    ) -> tuple[rsa.RSAPrivateKey, x509.Certificate]:
        """Yeni bir kendinden imzalı (self-signed) X.509 v3 Root CA oluşturur ve diske yazar."""
        self.ca_dir.mkdir(parents=True, exist_ok=True)

        ca_key = rsa.generate_private_key(
            public_exponent=RSA_PUBLIC_EXPONENT,
            key_size=MIN_RSA_KEY_SIZE,
        )
        subject = issuer = x509.Name(
            [
                x509.NameAttribute(NameOID.COUNTRY_NAME, "TR"),
                x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Sakarya Universitesi BSM-451"),
                x509.NameAttribute(NameOID.COMMON_NAME, self.ROOT_CA_COMMON_NAME),
            ]
        )
        now = datetime.datetime.now(datetime.timezone.utc)

        ca_cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer)
            .public_key(ca_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=1))
            .not_valid_after(now + datetime.timedelta(days=valid_days))
            .add_extension(
                x509.BasicConstraints(ca=True, path_length=0),
                critical=True,
            )
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=True,
                    crl_sign=True,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(
                x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()),
                critical=False,
            )
            .sign(private_key=ca_key, algorithm=hashes.SHA256())
        )

        self.key_path.write_bytes(
            ca_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            )
        )
        self.cert_path.write_bytes(
            ca_cert.public_bytes(encoding=serialization.Encoding.PEM)
        )
        return ca_key, ca_cert

    def _load_existing_ca(self) -> tuple[rsa.RSAPrivateKey, x509.Certificate]:
        """Diskte kayıtlı Root CA özel anahtarını ve sertifikasını yükler."""
        ca_key = serialization.load_pem_private_key(
            self.key_path.read_bytes(),
            password=None,
        )
        if not isinstance(ca_key, rsa.RSAPrivateKey):
            raise TypeError("Yüklenen Root CA anahtarı geçerli bir RSA anahtarı değil.")

        ca_cert = x509.load_pem_x509_certificate(self.cert_path.read_bytes())
        return ca_key, ca_cert

    def get_ca_cert_pem(self) -> str:
        """Root CA sertifikasını UTF-8 PEM metni olarak döndürür."""
        return self._ca_cert.public_bytes(serialization.Encoding.PEM).decode("utf-8")

    
    #İstemcinin açık anahtarına (public key) Root CA imzalı X.509 v3 sertifikası üretir.
    def issue_client_cert(
        self,
        username: str,
        public_key_pem: str,
        valid_days: int = 365,
    ) -> str:
       
        if not isinstance(username, str) or not username.strip():
            raise ValueError("Kullanıcı adı boş olamaz.")
        if valid_days <= 0:
            raise ValueError("Sertifika geçerlilik süresi pozitif bir gün sayısı olmalıdır.")
        if not isinstance(public_key_pem, str):
            raise TypeError("İstemci açık anahtarı PEM formatında 'str' olmalıdır.")

        clean_username = username.strip()
        client_pub_key = serialization.load_pem_public_key(
            public_key_pem.encode("utf-8")
        )
        if not isinstance(client_pub_key, rsa.RSAPublicKey):
            raise ValueError("İstemci açık anahtarı bir RSA açık anahtarı olmalıdır.")
        if client_pub_key.key_size < MIN_RSA_KEY_SIZE:
            raise ValueError(
                f"İstemci RSA anahtarı en az {MIN_RSA_KEY_SIZE} bit olmalıdır."
            )

        subject = x509.Name(
            [
                x509.NameAttribute(NameOID.COUNTRY_NAME, "TR"),
                x509.NameAttribute(NameOID.ORGANIZATION_NAME, "BSM-451 Secure Chat Client"),
                x509.NameAttribute(NameOID.COMMON_NAME, clean_username),
            ]
        )
        now = datetime.datetime.now(datetime.timezone.utc)

        client_cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(self._ca_cert.subject)
            .public_key(client_pub_key)
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=1))
            .not_valid_after(now + datetime.timedelta(days=valid_days))
            .add_extension(
                x509.BasicConstraints(ca=False, path_length=None),
                critical=True,
            )
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    key_encipherment=True,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=False,
                    crl_sign=False,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(
                x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]),
                critical=False,
            )
            .add_extension(
                x509.SubjectKeyIdentifier.from_public_key(client_pub_key),
                critical=False,
            )
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(
                    self._ca_key.public_key()
                ),
                critical=False,
            )
            .sign(private_key=self._ca_key, algorithm=hashes.SHA256())
        )
        return client_cert.public_bytes(serialization.Encoding.PEM).decode("utf-8")

    #4 güvenlik kapısı sırayla kontrol edilir
    def inspect_cert(
        self,
        cert_pem: str,
        expected_username: str | None = None,
    ) -> dict[str, Any]:

        if not isinstance(cert_pem, str) or not cert_pem.strip():
            raise CertificateVerificationError("Sertifika metni boş veya geçersiz tipte.")

        try:
            cert = x509.load_pem_x509_certificate(cert_pem.encode("utf-8"))
        except ValueError as exc:
            raise CertificateVerificationError(
                "Sertifika geçerli bir PEM X.509 formatında değil."
            ) from exc

        # 1) Root CA sertifikasının kendisinin istemci sertifikası gibi sunulmasını engelle
        try:
            basic_constraints = cert.extensions.get_extension_for_class(
                x509.BasicConstraints
            ).value
        except x509.ExtensionNotFound as exc:
            raise CertificateVerificationError(
                "Sertifikada zorunlu BasicConstraints uzantısı bulunamadı."
            ) from exc

        if basic_constraints.ca:
            raise CertificateVerificationError(
                "CA sertifikası istemci sertifikası olarak kullanılamaz (ca=False olmalı)."
            )

        # 2) Root CA imza ve Issuer eşleşme kontrolü
        try:
            cert.verify_directly_issued_by(self._ca_cert)
        except (ValueError, TypeError, InvalidSignature) as exc:
            raise CertificateVerificationError(
                "Sertifika güvenilir Root CA tarafından imzalanmamış veya imzası bozuk."
            ) from exc

        # 3) UTC zaman aralığı kontrolü
        now = datetime.datetime.now(datetime.timezone.utc)
        if now < cert.not_valid_before_utc:
            raise CertificateVerificationError(
                "Sertifikanın geçerlilik süresi henüz başlamamış."
            )
        if now > cert.not_valid_after_utc:
            raise CertificateVerificationError(
                "Sertifikanın geçerlilik süresi dolmuş."
            )

        # 4) Kullanıcı adı (Common Name - CN) kontrolü
        cn_attributes = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        if not cn_attributes or not str(cn_attributes[0].value).strip():
            raise CertificateVerificationError(
                "Sertifikada kullanıcı adı (Common Name - CN) alanı bulunamadı."
            )
        username = str(cn_attributes[0].value).strip()

        if expected_username is not None and username != expected_username.strip():
            raise CertificateVerificationError(
                f"Sertifika sahibi ('{username}') beklenen kullanıcı ('{expected_username.strip()}') ile uyuşmuyor."
            )

        pub_key = cert.public_key()
        if not isinstance(pub_key, rsa.RSAPublicKey):
            raise CertificateVerificationError("Sertifika geçerli bir RSA açık anahtarı içermiyor.")

        public_key_pem = pub_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ).decode("utf-8")

        return {
            "valid": True,
            "username": username,
            "serial_number": format(cert.serial_number, "x"),
            "fingerprint_sha256": cert.fingerprint(hashes.SHA256()).hex(),
            "public_key_pem": public_key_pem,
            "not_valid_before": cert.not_valid_before_utc.isoformat(),
            "not_valid_after": cert.not_valid_after_utc.isoformat(),
        }
    #true false döner
    def verify_cert(
        self,
        cert_pem: str,
        expected_username: str | None = None,
    ) -> bool:
        
        try:
            self.inspect_cert(cert_pem, expected_username=expected_username)
            return True
        except CertificateVerificationError:
            return False

    def is_cert_valid(
        self,
        cert_pem: str,
        expected_username: str | None = None,
    ) -> bool:
       
        return self.verify_cert(cert_pem, expected_username=expected_username)
