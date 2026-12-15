import datetime
import tempfile
import unittest
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.x509.oid import NameOID

from ca.ca_manager import CAManager, CertificateVerificationError
from common.protocol import MsgType, make_packet
from crypto.keys import generate_rsa_keypair
from server.router import ErrorCode, MessageRouter
from tests.mocks import FakeDatabase, FakeSession, FakeSessionRegistry


class TestCAManager(unittest.TestCase):
    def test_ca_manager_creates_and_reloads_persistent_root_ca(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            ca_first = CAManager(ca_dir=tmp_dir)
            self.assertTrue((Path(tmp_dir) / "root_ca_key.pem").exists())
            self.assertTrue((Path(tmp_dir) / "root_ca_cert.pem").exists())

            ca_cert = x509.load_pem_x509_certificate(
                ca_first.get_ca_cert_pem().encode("utf-8")
            )
            bc = ca_cert.extensions.get_extension_for_class(x509.BasicConstraints).value
            self.assertTrue(bc.ca)

            # Sunucu yeniden başlatıldığında aynı Root CA yüklenmeli (yeni üretilmemeli)
            ca_reloaded = CAManager(ca_dir=tmp_dir)
            self.assertEqual(ca_first.get_ca_cert_pem(), ca_reloaded.get_ca_cert_pem())

    def test_issue_verify_bool_and_inspect_valid_client_certificate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            ca = CAManager(ca_dir=tmp_dir)
            _, client_pub_pem = generate_rsa_keypair()

            # CAPort sözleşmesindeki public_key_pem parametre adıyla çağrılabilmeli
            cert_pem = ca.issue_client_cert(username="petek", public_key_pem=client_pub_pem)
            self.assertIn("BEGIN CERTIFICATE", cert_pem)

            # CAPort sözleşmesi: verify_cert doğrudan bool True döndürmeli
            self.assertIs(ca.verify_cert(cert_pem, expected_username="petek"), True)

            # Detaylı sertifika bilgisi inspect_cert ile alınabilmeli
            info = ca.inspect_cert(cert_pem, expected_username="petek")
            self.assertTrue(info["valid"])
            self.assertEqual(info["username"], "petek")
            self.assertEqual(info["public_key_pem"], client_pub_pem)
            self.assertEqual(len(info["fingerprint_sha256"]), 64)
            self.assertTrue(info["serial_number"])

    def test_verify_cert_returns_false_and_inspect_raises_on_forged_certificate(self) -> None:
        with tempfile.TemporaryDirectory() as real_dir, tempfile.TemporaryDirectory() as rogue_dir:
            real_ca = CAManager(ca_dir=real_dir)
            rogue_ca = CAManager(ca_dir=rogue_dir)

            _, attacker_pub = generate_rsa_keypair()
            forged_cert_pem = rogue_ca.issue_client_cert("petek", attacker_pub)

            self.assertIs(real_ca.verify_cert(forged_cert_pem, expected_username="petek"), False)
            with self.assertRaises(CertificateVerificationError):
                real_ca.inspect_cert(forged_cert_pem, expected_username="petek")

    def test_verify_cert_rejects_expired_and_not_yet_valid_certificates(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            ca = CAManager(ca_dir=tmp_dir)
            ca_key = serialization.load_pem_private_key(
                (Path(tmp_dir) / "root_ca_key.pem").read_bytes(),
                password=None,
            )
            ca_cert = x509.load_pem_x509_certificate(
                ca.get_ca_cert_pem().encode("utf-8")
            )
            _, client_pub_pem = generate_rsa_keypair()
            client_pub = serialization.load_pem_public_key(client_pub_pem.encode("utf-8"))
            now = datetime.datetime.now(datetime.timezone.utc)

            expired_cert = (
                x509.CertificateBuilder()
                .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "eski")]))
                .issuer_name(ca_cert.subject)
                .public_key(client_pub)
                .serial_number(x509.random_serial_number())
                .not_valid_before(now - datetime.timedelta(days=10))
                .not_valid_after(now - datetime.timedelta(days=1))
                .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                .sign(ca_key, hashes.SHA256())
                .public_bytes(serialization.Encoding.PEM)
                .decode("utf-8")
            )

            future_cert = (
                x509.CertificateBuilder()
                .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "gelecek")]))
                .issuer_name(ca_cert.subject)
                .public_key(client_pub)
                .serial_number(x509.random_serial_number())
                .not_valid_before(now + datetime.timedelta(days=1))
                .not_valid_after(now + datetime.timedelta(days=10))
                .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                .sign(ca_key, hashes.SHA256())
                .public_bytes(serialization.Encoding.PEM)
                .decode("utf-8")
            )

            self.assertIs(ca.verify_cert(expired_cert), False)
            self.assertIs(ca.verify_cert(future_cert), False)
            with self.assertRaises(CertificateVerificationError):
                ca.inspect_cert(expired_cert)
            with self.assertRaises(CertificateVerificationError):
                ca.inspect_cert(future_cert)

    def test_verify_cert_rejects_username_mismatch_ca_cert_reuse_and_invalid_inputs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            ca = CAManager(ca_dir=tmp_dir)
            _, alice_pub = generate_rsa_keypair()
            alice_cert = ca.issue_client_cert("alice", alice_pub)

            self.assertIs(ca.verify_cert(alice_cert, expected_username="bob"), False)
            self.assertIs(ca.verify_cert(ca.get_ca_cert_pem()), False)
            self.assertIs(ca.verify_cert("gecersiz-sertifika-metni"), False)

            with self.assertRaises(ValueError):
                ca.issue_client_cert("   ", alice_pub)

    def test_router_integration_with_real_ca_manager_issues_verifies_and_rejects_forged(self) -> None:
        with tempfile.TemporaryDirectory() as real_dir, tempfile.TemporaryDirectory() as rogue_dir:
            real_ca = CAManager(ca_dir=real_dir)
            rogue_ca = CAManager(ca_dir=rogue_dir)
            router = MessageRouter(FakeDatabase(), real_ca, FakeSessionRegistry())

            # 1) Yeni kullanıcı request_cert=True ile gerçek X.509 sertifikası alıp giriş yapabilmeli
            _, petek_pub = generate_rsa_keypair()
            s_petek = FakeSession()
            keep = router.handle_packet(
                s_petek,
                make_packet(
                    MsgType.AUTH,
                    {
                        "username": "petek",
                        "request_cert": True,
                        "public_key_pem": petek_pub,
                    },
                ),
            )
            self.assertTrue(keep)
            self.assertEqual(s_petek.sent_packets[0]["type"], MsgType.ACK)
            issued_cert = s_petek.sent_packets[0]["payload"]["cert_pem"]
            self.assertIn("BEGIN CERTIFICATE", issued_cert)

            # 2) Sahte CA imzalı sertifika INTERNAL_ERROR değil doğrudan INVALID_CERT ile reddedilmeli
            _, mallory_pub = generate_rsa_keypair()
            forged_cert = rogue_ca.issue_client_cert("mallory", mallory_pub)
            s_mallory = FakeSession()
            keep_bad = router.handle_packet(
                s_mallory,
                make_packet(
                    MsgType.AUTH,
                    {"username": "mallory", "cert_pem": forged_cert},
                ),
            )
            self.assertFalse(keep_bad)
            self.assertEqual(
                s_mallory.sent_packets[-1]["payload"]["code"],
                ErrorCode.INVALID_CERT,
            )


if __name__ == "__main__":
    unittest.main()
