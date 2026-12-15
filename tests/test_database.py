import socket
import sqlite3
import tempfile
import threading
import unittest
from pathlib import Path

from ca.ca_manager import CAManager
from common.protocol import MsgType, make_packet, recv_packet, send_packet
from crypto.e2ee import decrypt_envelope, encrypt_for_recipients
from crypto.hashing import hash_envelope
from crypto.keys import generate_rsa_keypair
from server.database import Database
from server.main import create_server, load_production_dependencies


class TestDatabase(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._ca_tmp = tempfile.TemporaryDirectory()
        cls.ca = CAManager(ca_dir=cls._ca_tmp.name)

        cls.alice_priv, cls.alice_pub = generate_rsa_keypair()
        cls.alice_cert = cls.ca.issue_client_cert("alice", cls.alice_pub)

        cls.bob_priv, cls.bob_pub = generate_rsa_keypair()
        cls.bob_cert = cls.ca.issue_client_cert("bob", cls.bob_pub)

        cls.charlie_priv, cls.charlie_pub = generate_rsa_keypair()
        cls.charlie_cert = cls.ca.issue_client_cert("charlie", cls.charlie_pub)

    @classmethod
    def tearDownClass(cls) -> None:
        cls._ca_tmp.cleanup()

    def test_schema_creates_required_tables_and_user_crud(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            db_path = Path(tmp_dir) / "sub" / "chat.db"
            db = Database(db_path)
            try:
                conn = sqlite3.connect(db_path)
                try:
                    tables = {
                        row[0]
                        for row in conn.execute(
                            "SELECT name FROM sqlite_master WHERE type='table'"
                        ).fetchall()
                    }
                finally:
                    conn.close()

                self.assertTrue({"users", "groups", "group_members", "messages"}.issubset(tables))

                db.upsert_user("bob", self.bob_cert)
                db.upsert_user("alice", self.alice_cert)
                self.assertEqual(db.list_users(), ["alice", "bob"])
                self.assertEqual(db.get_user_cert("alice"), self.alice_cert)
                self.assertIsNone(db.get_user_cert("olmayan"))
                self.assertEqual(
                    db.get_user_certs(["alice", "bob", "olmayan"]),
                    {"alice": self.alice_cert, "bob": self.bob_cert},
                )

                # Sertifika yenilendiğinde upsert mevcut kaydı güncellemeli
                _, new_alice_pub = generate_rsa_keypair()
                new_alice_cert = self.ca.issue_client_cert("alice", new_alice_pub)
                db.upsert_user("alice", new_alice_cert)
                self.assertEqual(db.get_user_cert("alice"), new_alice_cert)
            finally:
                db.close()

    def test_group_creation_and_membership_queries(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            db = Database(Path(tmp_dir) / "chat.db")
            try:
                db.upsert_user("alice", self.alice_cert)
                db.upsert_user("bob", self.bob_cert)
                db.upsert_user("charlie", self.charlie_cert)

                gid = db.create_group("ProjeEkibi", "alice", ["charlie", "bob"])
                self.assertIsInstance(gid, int)

                group = db.get_group(gid)
                self.assertEqual(
                    group,
                    {
                        "group_id": gid,
                        "group_name": "ProjeEkibi",
                        "members": ["alice", "bob", "charlie"],
                    },
                )
                self.assertIsNone(db.get_group(9999))
                self.assertIsNone(db.get_group(True))  # type: ignore[arg-type]

                self.assertEqual(len(db.list_user_groups("bob")), 1)
                self.assertEqual(db.list_user_groups("bob")[0]["group_name"], "ProjeEkibi")
            finally:
                db.close()

    def test_save_message_stores_only_encrypted_envelope_and_sha256_hash_no_plaintext(self) -> None:
        secret_text = "COK_GIZLI_DÜZ_METİN_SAKARYA_2026"
        envelope = encrypt_for_recipients(
            plaintext=secret_text,
            recipient_certs={"bob": self.bob_cert},
            sender_username="alice",
            sender_private_key_pem=self.alice_priv,
        )

        with tempfile.TemporaryDirectory() as tmp_dir:
            db_file = Path(tmp_dir) / "chat.db"
            db = Database(db_file)
            try:
                db.upsert_user("alice", self.alice_cert)
                db.upsert_user("bob", self.bob_cert)

                db.save_message(
                    message_id="msg-001",
                    sender="alice",
                    recipient="bob",
                    group_id=None,
                    msg_type=str(MsgType.MSG_DIRECT),
                    envelope=envelope,
                    delivered=0,
                    timestamp="2026-12-15T10:00:00Z",
                )

                stored = db.get_stored_message("msg-001")
                self.assertIsNotNone(stored)
                assert stored is not None
                self.assertEqual(stored["message_hash"], hash_envelope(envelope))
                self.assertEqual(len(stored["message_hash"]), 64)
                self.assertEqual(stored["delivered"], 0)

                # Zarfta açık metin alanı varsa veya hash bozuksa veritabanı kaydı reddetmeli
                with self.assertRaises(ValueError):
                    db.save_message(
                        message_id="msg-bad-plain",
                        sender="alice",
                        recipient="bob",
                        group_id=None,
                        msg_type=str(MsgType.MSG_DIRECT),
                        envelope={"plaintext": secret_text},
                        delivered=0,
                        timestamp="2026-12-15T10:00:01Z",
                    )

                tampered_env = {**envelope, "ciphertext": "AAAA"}
                with self.assertRaises(ValueError):
                    db.save_message(
                        message_id="msg-bad-hash",
                        sender="alice",
                        recipient="bob",
                        group_id=None,
                        msg_type=str(MsgType.MSG_DIRECT),
                        envelope=tampered_env,
                        delivered=0,
                        timestamp="2026-12-15T10:00:02Z",
                    )
            finally:
                db.close()

            # Disk üzerindeki ham SQLite veritabanı baytlarında düz metin kesinlikle bulunmamalı
            raw_db_bytes = db_file.read_bytes()
            self.assertNotIn(secret_text.encode("utf-8"), raw_db_bytes)
            self.assertNotIn(b"COK_GIZLI", raw_db_bytes)

    def test_offline_queue_ordering_and_delivered_transition(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            db = Database(Path(tmp_dir) / "chat.db")
            try:
                db.upsert_user("alice", self.alice_cert)
                db.upsert_user("bob", self.bob_cert)

                # Aynı saniye damgasına sahip mesajlar bile eklenme sırasıyla (FIFO) dönmeli
                for idx in range(3):
                    env = encrypt_for_recipients(f"Mesaj-{idx}", {"bob": self.bob_cert}, "alice")
                    db.save_message(
                        message_id=f"uuid-{idx}",
                        sender="alice",
                        recipient="bob",
                        group_id=None,
                        msg_type=str(MsgType.MSG_DIRECT),
                        envelope=env,
                        delivered=0,
                        timestamp="2026-12-15T12:00:00Z",
                    )

                pending = db.get_undelivered_messages("bob")
                self.assertEqual([m["message_id"] for m in pending], ["uuid-0", "uuid-1", "uuid-2"])

                # İlk ikisini teslim edildi işaretle (delivered: 0 -> 1)
                db.mark_messages_delivered(["uuid-0", "uuid-1"])
                remaining = db.get_undelivered_messages("bob")
                self.assertEqual([m["message_id"] for m in remaining], ["uuid-2"])

                stored_0 = db.get_stored_message("uuid-0")
                assert stored_0 is not None
                self.assertEqual(stored_0["delivered"], 1)
            finally:
                db.close()

    def test_multithreaded_concurrent_writes_and_reads(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            db = Database(Path(tmp_dir) / "concurrent.db")
            try:
                db.upsert_user("alice", self.alice_cert)
                db.upsert_user("bob", self.bob_cert)
                errors: list[BaseException] = []

                def worker(t_id: int) -> None:
                    try:
                        for j in range(15):
                            db.save_message(
                                message_id=f"m-{t_id}-{j}",
                                sender="alice",
                                recipient="bob",
                                group_id=None,
                                msg_type=str(MsgType.MSG_DIRECT),
                                envelope={"c": f"{t_id}:{j}"},
                                delivered=0,
                                timestamp="2026-12-15T13:00:00Z",
                            )
                            db.get_undelivered_messages("bob")
                    except BaseException as exc:
                        errors.append(exc)

                threads = [threading.Thread(target=worker, args=(i,)) for i in range(8)]
                for t in threads:
                    t.start()
                for t in threads:
                    t.join()

                self.assertEqual(errors, [])
                self.assertEqual(len(db.get_undelivered_messages("bob")), 8 * 15)
            finally:
                db.close()

    def test_full_live_tcp_server_with_real_database_ca_and_e2ee(self) -> None:
        """1. Kişinin TCPServer + MessageRouter'ı ile 2. Kişinin gerçek Database + CAManager + E2EE entegrasyonu."""
        with tempfile.TemporaryDirectory() as tmp_dir:
            db_path = str(Path(tmp_dir) / "prod.db")
            ca_dir = str(Path(tmp_dir) / "ca")
            db, ca = load_production_dependencies(db_path=db_path, ca_dir=ca_dir)
            server = create_server("127.0.0.1", 0, db, ca, poll_timeout=0.1)
            server.start_background()
            try:
                port = server.bound_port

                def register_client(username: str, pub_pem: str) -> tuple[socket.socket, str]:
                    s = socket.create_connection(("127.0.0.1", port), timeout=3.0)
                    s.settimeout(3.0)
                    send_packet(
                        s,
                        make_packet(
                            MsgType.AUTH,
                            {
                                "username": username,
                                "request_cert": True,
                                "public_key_pem": pub_pem,
                            },
                        ),
                    )
                    ack = recv_packet(s)
                    self.assertIsNotNone(ack)
                    assert ack is not None
                    self.assertEqual(ack["type"], MsgType.ACK)
                    return s, ack["payload"]["cert_pem"]

                a_priv, a_pub = generate_rsa_keypair()
                b_priv, b_pub = generate_rsa_keypair()

                s_alice, a_cert = register_client("alice", a_pub)
                s_bob, b_cert = register_client("bob", b_pub)

                # Bob çevrimdışı olur; Alice USER_LIST bildirimini alır
                s_bob.close()
                while True:
                    pkt = recv_packet(s_alice)
                    assert pkt is not None
                    if pkt["type"] == MsgType.USER_LIST:
                        bob_state = {u["username"]: u["online"] for u in pkt["payload"]["users"]}
                        if bob_state.get("bob") is False:
                            break

                # Alice sunucudan Bob'un X.509 sertifikasını ister (CERT_FETCH)
                send_packet(
                    s_alice,
                    make_packet(MsgType.CERT_FETCH, {"scope": "direct", "target_user": "bob"}),
                )
                while True:
                    cert_resp = recv_packet(s_alice)
                    assert cert_resp is not None
                    if cert_resp["type"] == MsgType.CERT_FETCH:
                        break
                fetched_bob_cert = cert_resp["payload"]["certs"]["bob"]
                self.assertEqual(fetched_bob_cert, b_cert)

                # Alice gerçek E2EE zarfı oluşturup çevrimdışı Bob'a gönderir
                real_text = "Merhaba Bob! Gerçek TCP + X.509 + E2EE + SQLite çevrimdışı mesajı!"
                env = encrypt_for_recipients(
                    real_text,
                    {"bob": fetched_bob_cert},
                    sender_username="alice",
                    sender_private_key_pem=a_priv,
                )
                send_packet(
                    s_alice,
                    make_packet(MsgType.MSG_DIRECT, {"recipient": "bob", "envelope": env}),
                )
                ack_msg = recv_packet(s_alice)
                assert ack_msg is not None
                self.assertEqual(ack_msg["payload"]["status"], "queued_offline")

                # Bob sertifikasıyla tekrar giriş yapar -> OFFLINE_SYNC ile zarfı alır ve çözer!
                s_bob_re = socket.create_connection(("127.0.0.1", port), timeout=3.0)
                s_bob_re.settimeout(3.0)
                try:
                    send_packet(
                        s_bob_re,
                        make_packet(MsgType.AUTH, {"username": "bob", "cert_pem": b_cert}),
                    )
                    re_ack = recv_packet(s_bob_re)
                    assert re_ack is not None
                    self.assertEqual(re_ack["type"], MsgType.ACK)

                    sync_pkt = recv_packet(s_bob_re)
                    assert sync_pkt is not None
                    self.assertEqual(sync_pkt["type"], MsgType.OFFLINE_SYNC)
                    self.assertEqual(sync_pkt["payload"]["count"], 1)

                    delivered_env = sync_pkt["payload"]["messages"][0]["envelope"]
                    decrypted = decrypt_envelope(
                        delivered_env,
                        recipient_username="bob",
                        recipient_private_key_pem=b_priv,
                        sender_cert_pem=a_cert,
                    )
                    self.assertEqual(decrypted, real_text)
                finally:
                    s_bob_re.close()
                    s_alice.close()
            finally:
                server.stop()
                db.close()


if __name__ == "__main__":
    unittest.main()
