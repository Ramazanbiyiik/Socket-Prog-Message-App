"""NetworkClient entegrasyon testi: gerçek sunucu + CA + DB ile uçtan uca.

Çalıştırma: python -m unittest tests.test_client -v
"""

from __future__ import annotations

import tempfile
import threading
import time
import unittest
from pathlib import Path

from ca.ca_manager import CAManager
from client.network_client import ClientError, NetworkClient
from server.database import Database
from server.main import create_server


def wait_for(pred, timeout=5.0):
    end = time.time() + timeout
    while time.time() < end:
        if pred():
            return True
        time.sleep(0.05)
    return False


class ClientIntegrationTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        self.db = Database(str(root / "chat.db"))
        self.server = create_server("127.0.0.1", 0, self.db, CAManager(str(root / "ca")))
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        time.sleep(0.3)
        self.port = self.server.bound_port
        self.root = root
        self.clients: list[NetworkClient] = []
        self.events: dict[str, list] = {}

    def _find_port(self):
        for attr in ("port", "_port"):
            if hasattr(self.server, attr) and getattr(self.server, attr):
                return getattr(self.server, attr)
        sock = getattr(self.server, "_sock", None) or getattr(self.server, "_server_socket", None)
        return sock.getsockname()[1]

    def tearDown(self):
        for c in self.clients:
            c.disconnect()
        self.server.stop()
        try:
            self.db.close()
        except Exception:
            pass
        self.tmp.cleanup()

    def make(self, name):
        log: list = []
        self.events[name] = log
        c = NetworkClient(lambda ev, d: log.append((ev, d)), key_dir=self.root / "keys")
        c.connect("127.0.0.1", self.port, name)
        self.clients.append(c)
        return c

    def msgs(self, name):
        return [d for ev, d in self.events[name] if ev == "message"]

    def test_all_scenarios(self):
        alice, bob, carol = self.make("alice"), self.make("bob"), self.make("carol")

        alice.send_direct("bob", "selam bob")
        self.assertTrue(wait_for(lambda: self.msgs("bob")))
        m = self.msgs("bob")[0]
        self.assertEqual((m["text"], m["sender"], m["kind"], m["verified"]), ("selam bob", "alice", "direct", True))
        self.assertFalse(self.msgs("carol"))

        g = alice.create_group("ekip", ["bob", "carol"])
        alice.send_group(g["group_id"], "grup mesaji")
        self.assertTrue(wait_for(lambda: self.msgs("bob") and len(self.msgs("bob")) >= 2))
        self.assertTrue(wait_for(lambda: self.msgs("carol")))
        self.assertEqual(self.msgs("carol")[0]["kind"], "group")

        bob.send_broadcast("herkese")
        self.assertTrue(wait_for(lambda: any(x["kind"] == "broadcast" for x in self.msgs("alice"))))

        carol.disconnect()
        time.sleep(0.5)
        alice.send_direct("carol", "offline mesaj")
        time.sleep(0.5)
        carol2 = self.make("carol")  # aynı anahtar/sertifika ile tekrar giriş
        self.assertTrue(wait_for(lambda: any(x["offline"] for x in self.msgs("carol"))))
        off = [x for x in self.msgs("carol") if x["offline"]][0]
        self.assertEqual(off["text"], "offline mesaj")

    def test_forged_cert_rejected(self):
        self.make("dave")  # sertifika al
        keys = self.root / "keys"
        (keys / "dave_cert.pem").write_text("FORGED", encoding="utf-8")
        self.clients[-1].disconnect()
        time.sleep(0.3)
        with self.assertRaises(ClientError):
            NetworkClient(lambda *a: None, key_dir=keys).connect("127.0.0.1", self.port, "dave")


if __name__ == "__main__":
    unittest.main()

