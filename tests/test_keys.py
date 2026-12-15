import datetime
import tempfile
import unittest
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from crypto.keys import (
    extract_public_key_from_cert,
    generate_rsa_keypair,
    load_private_key,
    save_private_key,
    sign_data,
    verify_signature,
)


def _build_self_signed_test_cert(private_key_pem: str, common_name: str = "alice") -> str:
    """Test için gerçek bir X.509 sertifikası üretir (mock kullanmadan)."""
    priv_key = serialization.load_pem_private_key(private_key_pem.encode("utf-8"), password=None)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(priv_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=1))
        .not_valid_after(now + datetime.timedelta(days=1))
        .sign(priv_key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM).decode("utf-8")


class TestKeys(unittest.TestCase):
    def test_generate_rsa_keypair_returns_valid_2048_bit_pem_pair_and_rejects_weak_size(self) -> None:
        priv_pem, pub_pem = generate_rsa_keypair()

        self.assertTrue(priv_pem.startswith("-----BEGIN PRIVATE KEY-----"))
        self.assertTrue(pub_pem.startswith("-----BEGIN PUBLIC KEY-----"))

        priv_obj = serialization.load_pem_private_key(priv_pem.encode("utf-8"), password=None)
        self.assertIsInstance(priv_obj, rsa.RSAPrivateKey)
        self.assertEqual(priv_obj.key_size, 2048)

        derived_pub_pem = (
            priv_obj.public_key()
            .public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo,
            )
            .decode("utf-8")
        )
        self.assertEqual(pub_pem, derived_pub_pem)

        with self.assertRaises(ValueError):
            generate_rsa_keypair(key_size=1024)

    def test_save_and_load_private_key_unencrypted_and_password_protected(self) -> None:
        priv_pem, _ = generate_rsa_keypair()

        with tempfile.TemporaryDirectory() as tmp_dir:
            plain_path = Path(tmp_dir) / "sub" / "alice_key.pem"
            save_private_key(priv_pem, plain_path)
            self.assertEqual(load_private_key(plain_path), priv_pem)

            enc_path = Path(tmp_dir) / "alice_encrypted.pem"
            save_private_key(priv_pem, enc_path, password="GucluParola!2026")

            raw_disk_text = enc_path.read_text(encoding="utf-8")
            self.assertIn("BEGIN ENCRYPTED PRIVATE KEY", raw_disk_text)

            # Parolasız veya yanlış parolayla okunamamalı
            with self.assertRaises((TypeError, ValueError)):
                load_private_key(enc_path)
            with self.assertRaises(ValueError):
                load_private_key(enc_path, password="YanlisParola")

            # Doğru parolayla orijinal özel anahtar geri yüklenmeli
            self.assertEqual(load_private_key(enc_path, password="GucluParola!2026"), priv_pem)

    def test_sign_and_verify_signature_with_public_key_and_rejects_tampering(self) -> None:
        alice_priv, alice_pub = generate_rsa_keypair()
        _, bob_pub = generate_rsa_keypair()

        challenge = "AUTH:çağrı:2026-12-14T15:56:00Z"
        signature_b64 = sign_data(alice_priv, challenge)

        # Doğru açık anahtar (hem str hem bytes veri ile) doğrulamalı
        self.assertTrue(verify_signature(alice_pub, challenge, signature_b64))
        self.assertTrue(verify_signature(alice_pub, challenge.encode("utf-8"), signature_b64))

        # Değiştirilmiş veri reddedilmeli
        self.assertFalse(verify_signature(alice_pub, challenge + "!", signature_b64))

        # Başka bir kullanıcının açık anahtarıyla reddedilmeli
        self.assertFalse(verify_signature(bob_pub, challenge, signature_b64))

        # Bozuk Base64 veya boş imza çökmeden False dönmeli
        self.assertFalse(verify_signature(alice_pub, challenge, "bozuk_base64_imza!!!"))
        self.assertFalse(verify_signature(alice_pub, challenge, ""))

    def test_extract_public_key_and_verify_signature_directly_with_x509_cert(self) -> None:
        alice_priv, alice_pub = generate_rsa_keypair()
        alice_cert_pem = _build_self_signed_test_cert(alice_priv, common_name="alice")

        extracted_pub = extract_public_key_from_cert(alice_cert_pem)
        self.assertEqual(extracted_pub, alice_pub)

        payload = b"sifreli-zarf-ozeti"
        sig = sign_data(alice_priv, payload)

        # Doğrudan X.509 sertifika PEM'i verilerek imza doğrulanabilmeli
        self.assertTrue(verify_signature(alice_cert_pem, payload, sig))
        self.assertFalse(verify_signature(alice_cert_pem, b"degistirilmis-ozet", sig))


if __name__ == "__main__":
    unittest.main()
