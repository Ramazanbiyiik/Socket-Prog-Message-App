import base64
import json
import tempfile
import unittest

from ca.ca_manager import CAManager
from crypto.e2ee import (
    DecryptionError,
    E2EEError,
    IntegrityError,
    UnauthorizedRecipientError,
    decrypt_envelope,
    encrypt_for_recipients,
)
from crypto.hashing import hash_envelope, verify_envelope_hash
from crypto.keys import generate_rsa_keypair


class TestE2EE(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._tmp = tempfile.TemporaryDirectory()
        cls.ca = CAManager(ca_dir=cls._tmp.name)

        cls.alice_priv, cls.alice_pub = generate_rsa_keypair()
        cls.alice_cert = cls.ca.issue_client_cert("alice", cls.alice_pub)

        cls.bob_priv, cls.bob_pub = generate_rsa_keypair()
        cls.bob_cert = cls.ca.issue_client_cert("bob", cls.bob_pub)

        cls.charlie_priv, cls.charlie_pub = generate_rsa_keypair()
        cls.charlie_cert = cls.ca.issue_client_cert("charlie", cls.charlie_pub)

        cls.deniz_priv, cls.deniz_pub = generate_rsa_keypair()
        cls.deniz_cert = cls.ca.issue_client_cert("deniz", cls.deniz_pub)

        cls.mallory_priv, cls.mallory_pub = generate_rsa_keypair()
        cls.mallory_cert = cls.ca.issue_client_cert("mallory", cls.mallory_pub)

    @classmethod
    def tearDownClass(cls) -> None:
        cls._tmp.cleanup()

    def test_direct_1_to_1_encrypt_and_decrypt_roundtrip_without_plaintext_leak(self) -> None:
        # 190 baytlık RSA sınırını aşan uzun Türkçe metin (hibrit AES-256-GCM kanıtı)
        secret_msg = "Gizli Mesaj — Ağ Programlama E2EE Testi (ğüşiöç ĞÜŞİÖÇ)! " * 25

        envelope = encrypt_for_recipients(
            plaintext=secret_msg,
            recipient_certs={"bob": self.bob_cert},
            sender_username="alice",
            sender_private_key_pem=self.alice_priv,
        )

        # Ağ protokolünde doğrudan JSON'a çevrilebilmeli ve içinde düz metin sızmamalı
        serialized = json.dumps(envelope, ensure_ascii=False)
        self.assertNotIn("Gizli Mesaj", serialized)
        self.assertTrue(verify_envelope_hash(envelope))

        recovered = decrypt_envelope(
            envelope=envelope,
            recipient_username="bob",
            recipient_private_key_pem=self.bob_priv,
            sender_cert_pem=self.alice_cert,
        )
        self.assertEqual(recovered, secret_msg)

    def test_group_and_broadcast_multi_recipient_envelope_and_outsider_rejection(self) -> None:
        group_msg = "Arkadaşlar Cuma 23:50'den önce Sabis'e yüklüyoruz!"
        envelope = encrypt_for_recipients(
            plaintext=group_msg,
            recipient_certs={
                "bob": self.bob_cert,
                "charlie": self.charlie_cert,
                "deniz": self.deniz_cert,
            },
            sender_username="alice",
            sender_private_key_pem=self.alice_priv,
        )

        self.assertEqual(set(envelope["encrypted_keys"].keys()), {"bob", "charlie", "deniz"})

        # Tüm grup üyeleri kendi özel anahtarıyla aynı zarfı çözebilmeli
        for username, priv_key in [
            ("bob", self.bob_priv),
            ("charlie", self.charlie_priv),
            ("deniz", self.deniz_priv),
        ]:
            self.assertEqual(
                decrypt_envelope(envelope, username, priv_key, sender_cert_pem=self.alice_cert),
                group_msg,
            )

        # Grupta olmayan Mallory kendi adıyla çözmeye çalışırsa reddedilmeli
        with self.assertRaises(UnauthorizedRecipientError):
            decrypt_envelope(envelope, "mallory", self.mallory_priv)

        # Mallory, Bob'un şifreli anahtarını kendi özel anahtarıyla çözmeye çalışırsa reddedilmeli
        with self.assertRaises(DecryptionError):
            decrypt_envelope(envelope, "bob", self.mallory_priv)

    def test_tampering_with_ciphertext_or_rehashed_aad_metadata_is_rejected(self) -> None:
        envelope = encrypt_for_recipients(
            plaintext="Bütünlük testi",
            recipient_certs={"bob": self.bob_cert, "charlie": self.charlie_cert},
            sender_username="alice",
        )

        # 1) Şifreli metin (ciphertext) değiştirilirse SHA-256 kontrolünde yakalanmalı
        raw_ct = bytearray(base64.b64decode(envelope["ciphertext"]))
        raw_ct[0] ^= 0xFF
        tampered_ct = {
            **envelope,
            "ciphertext": base64.b64encode(bytes(raw_ct)).decode("ascii"),
        }
        with self.assertRaises(IntegrityError):
            decrypt_envelope(tampered_ct, "bob", self.bob_priv)

        # 2) Kurnaz saldırgan gönderici adını değiştirip envelope_hash'i yeniden hesaplasa bile
        # AES-256-GCM AAD doğrulaması bunu yakalamalı
        tampered_sender = {**envelope, "sender": "mallory"}
        tampered_sender["envelope_hash"] = hash_envelope(tampered_sender)
        with self.assertRaises(E2EEError):
            decrypt_envelope(tampered_sender, "bob", self.bob_priv)

    def test_sender_signature_verification_blocks_spoofing_and_signature_stripping(self) -> None:
        signed_env = encrypt_for_recipients(
            plaintext="İmzalı mesaj",
            recipient_certs={"bob": self.bob_cert},
            sender_username="alice",
            sender_private_key_pem=self.alice_priv,
        )

        # Yanlış gönderici sertifikasıyla doğrulama reddedilmeli
        with self.assertRaises(IntegrityError):
            decrypt_envelope(
                signed_env,
                "bob",
                self.bob_priv,
                sender_cert_pem=self.mallory_cert,
            )

        # İmzasız zarf gönderilip alıcı gönderici doğrulaması istediğinde reddedilmeli
        unsigned_env = encrypt_for_recipients(
            plaintext="İmzasız mesaj",
            recipient_certs={"bob": self.bob_cert},
            sender_username="alice",
            sender_private_key_pem=None,
        )
        with self.assertRaises(IntegrityError):
            decrypt_envelope(
                unsigned_env,
                "bob",
                self.bob_priv,
                sender_cert_pem=self.alice_cert,
            )

    def test_encrypt_for_recipients_validates_inputs(self) -> None:
        with self.assertRaises(ValueError):
            encrypt_for_recipients("Mesaj", {})
        with self.assertRaises(TypeError):
            encrypt_for_recipients(12345, {"bob": self.bob_cert})  # type: ignore[arg-type]


if __name__ == "__main__":
    unittest.main()
