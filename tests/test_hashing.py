import hashlib
import unittest

from crypto.hashing import (
    canonical_envelope_bytes,
    hash_envelope,
    sha256_hex,
    verify_envelope_hash,
)


class TestHashing(unittest.TestCase):
    def test_sha256_hex_matches_known_nist_vector_for_str_and_bytes(self) -> None:
        expected_abc = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        self.assertEqual(sha256_hex("abc"), expected_abc)
        self.assertEqual(sha256_hex(b"abc"), expected_abc)

    def test_sha256_hex_handles_turkish_utf8_and_rejects_invalid_type(self) -> None:
        text = "Ağ Programlama Şifreleme"
        expected = hashlib.sha256(text.encode("utf-8")).hexdigest()
        self.assertEqual(sha256_hex(text), expected)
        with self.assertRaises(TypeError):
            sha256_hex(12345)  # type: ignore[arg-type]

    def test_canonical_envelope_bytes_sorts_nested_keys_and_excludes_envelope_hash(self) -> None:
        env_a = {
            "version": 1,
            "sender": "alice",
            "encrypted_keys": {"charlie": "k2", "bob": "k1"},
            "ciphertext": "abc",
            "envelope_hash": "should_be_ignored_without_mutating_input",
        }
        env_b = {
            "ciphertext": "abc",
            "encrypted_keys": {"bob": "k1", "charlie": "k2"},
            "sender": "alice",
            "version": 1,
        }

        expected_bytes = (
            b'{"ciphertext":"abc","encrypted_keys":{"bob":"k1","charlie":"k2"},'
            b'"sender":"alice","version":1}'
        )
        self.assertEqual(canonical_envelope_bytes(env_a), expected_bytes)
        self.assertEqual(canonical_envelope_bytes(env_b), expected_bytes)
        # Girdi sözlüğünün orijinali bozulmamalı (mutate edilmemeli)
        self.assertIn("envelope_hash", env_a)

    def test_canonical_envelope_bytes_rejects_non_dict(self) -> None:
        with self.assertRaises(TypeError):
            canonical_envelope_bytes(["not", "a", "dict"])  # type: ignore[arg-type]

    def test_hash_envelope_matches_canonical_sha256_and_changes_on_tampering(self) -> None:
        envelope = {
            "version": 1,
            "sender": "çağrı",
            "nonce": "bm9uY2U=",
            "ciphertext": "Y2lwaGVydGV4dA==",
            "encrypted_keys": {"petek": "ZW5jX2tleQ=="},
        }
        expected_canonical = (
            '{"ciphertext":"Y2lwaGVydGV4dA==","encrypted_keys":{"petek":"ZW5jX2tleQ=="},'
            '"nonce":"bm9uY2U=","sender":"çağrı","version":1}'
        ).encode("utf-8")
        expected_hash = hashlib.sha256(expected_canonical).hexdigest()

        computed = hash_envelope(envelope)
        self.assertEqual(computed, expected_hash)
        self.assertEqual(len(computed), 64)

        tampered = {**envelope, "ciphertext": "Y2lwaGVydGV4dEI="}
        self.assertNotEqual(hash_envelope(tampered), computed)

    def test_verify_envelope_hash_validates_embedded_and_explicit_hashes(self) -> None:
        base_env = {
            "version": 1,
            "sender": "alice",
            "nonce": "bm9uY2U=",
            "ciphertext": "c2VjcmV0",
            "encrypted_keys": {"bob": "a2V5"},
        }
        digest = hash_envelope(base_env)
        signed_env = {**base_env, "envelope_hash": digest}

        # Geçerli zarf
        self.assertTrue(verify_envelope_hash(signed_env))
        self.assertTrue(verify_envelope_hash(base_env, expected_hash=digest))

        # İçerik değiştirilmiş zarf reddedilmeli
        tampered_payload = {**signed_env, "ciphertext": "dGFtcGVyZWQ="}
        self.assertFalse(verify_envelope_hash(tampered_payload))

        # Saldırgan hem içeriği hem zarf içindeki envelope_hash'i güncellese bile
        # veritabanındaki orijinal expected_hash ile kontrol edildiğinde reddedilmeli
        rehashed_tampered = {
            **tampered_payload,
            "envelope_hash": hash_envelope(tampered_payload),
        }
        self.assertFalse(verify_envelope_hash(rehashed_tampered, expected_hash=digest))

        # Hash alanı hiç yoksa False dönmeli
        self.assertFalse(verify_envelope_hash(base_env))
        self.assertFalse(verify_envelope_hash({**base_env, "envelope_hash": ""}))

        # Büyük harf hex ve Türkçe/ASCII-dışı bozuk hash girdilerinde çökmeden çalışmalı
        self.assertTrue(verify_envelope_hash(base_env, expected_hash=digest.upper()))
        self.assertFalse(verify_envelope_hash({**base_env, "envelope_hash": "çğşıöü"}))

        # Gövde sağlam olsa bile zarf içindeki envelope_hash ile dışarıdan verilen expected_hash çelişiyorsa False dönmeli
        mismatched_embedded = {**base_env, "envelope_hash": "0" * 64}
        self.assertFalse(verify_envelope_hash(mismatched_embedded, expected_hash=digest))


if __name__ == "__main__":
    unittest.main()
