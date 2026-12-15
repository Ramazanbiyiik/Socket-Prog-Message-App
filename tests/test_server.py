"""1. kişi temel doğrulama testleri: protokol, yönlendirici, canlı TCP ve CLI."""

from __future__ import annotations

import json
import socket
import struct
import threading
import time
import unittest
from unittest.mock import patch

from common.protocol import (
    HEADER_FORMAT,
    MAX_PACKET_SIZE,
    ConnectionClosedError,
    FrameTooLargeError,
    InvalidPacketError,
    MsgType,
    make_packet,
    recv_packet,
    send_packet,
)
from scripts.demo_client import DemoClient
from scripts.run_mock_server import build_mock_server
from server.main import load_production_dependencies
from server.router import ErrorCode, MessageRouter
from server.tcp_server import ClientConnection, ClientRegistry, TCPServer
from tests.mocks import FakeCA, FakeDatabase, FakeSession, FakeSessionRegistry


class _ScriptedSock:
    def __init__(self, chunks: list[bytes | Exception]) -> None:
        self._chunks = list(chunks)

    def recv(self, n: int) -> bytes:
        if not self._chunks:
            return b""
        item = self._chunks.pop(0)
        if isinstance(item, Exception):
            raise item
        if len(item) > n:
            self._chunks.insert(0, item[n:])
            return item[:n]
        return item


def _recv_until(sock: socket.socket, msg_type: MsgType, ref_type: MsgType | None = None, timeout: float = 3.0) -> dict:
    deadline = time.monotonic() + timeout
    while True:
        rem = deadline - time.monotonic()
        if rem <= 0:
            raise AssertionError(f"Timeout waiting for {msg_type}")
        sock.settimeout(rem)
        pkt = recv_packet(sock)
        if pkt is None:
            raise AssertionError(f"EOF before {msg_type}")
        if pkt["type"] == msg_type and (ref_type is None or pkt["payload"].get("ref_type") == ref_type):
            return pkt


def _wait_presence(sock: socket.socket, username: str, online: bool, timeout: float = 3.0) -> None:
    deadline = time.monotonic() + timeout
    while True:
        rem = deadline - time.monotonic()
        if rem <= 0:
            raise AssertionError(f"Timeout waiting for {username} online={online}")
        pkt = _recv_until(sock, MsgType.USER_LIST, timeout=rem)
        statuses = {u["username"]: u["online"] for u in pkt["payload"]["users"]}
        if statuses.get(username) is online:
            return


class TestProtocol(unittest.TestCase):
    def test_utf8_coalesced_and_one_byte_fragmentation(self) -> None:
        s1, s2 = socket.socketpair()
        try:
            p1 = make_packet(MsgType.MSG_DIRECT, {"text": "Şifre ğüşıöç ĞÜŞİÖÇ"})
            p2 = make_packet(MsgType.USER_LIST, {"users": []})
            send_packet(s1, p1)
            send_packet(s1, p2)
            self.assertEqual(recv_packet(s2), p1)
            self.assertEqual(recv_packet(s2), p2)
        finally:
            s1.close()
            s2.close()

        body = json.dumps(p1, ensure_ascii=False).encode("utf-8")
        wire = struct.pack(HEADER_FORMAT, len(body)) + body
        self.assertEqual(recv_packet(_ScriptedSock([bytes([b]) for b in wire])), p1)

    def test_eof_timeout_and_invalid_frame_guards(self) -> None:
        self.assertIsNone(recv_packet(_ScriptedSock([b""])))
        with self.assertRaises(TimeoutError):
            recv_packet(_ScriptedSock([TimeoutError()]))
        with self.assertRaises(ConnectionClosedError):
            recv_packet(_ScriptedSock([b"\x00\x01", TimeoutError()]))
        with self.assertRaises(ConnectionClosedError):
            recv_packet(_ScriptedSock([struct.pack(HEADER_FORMAT, 8), b"abc"]))
        with self.assertRaises(FrameTooLargeError):
            recv_packet(_ScriptedSock([struct.pack(HEADER_FORMAT, 0)]))
        with self.assertRaises(FrameTooLargeError):
            recv_packet(_ScriptedSock([struct.pack(HEADER_FORMAT, MAX_PACKET_SIZE + 1)]))
        for bad in (b"\xff\xfe", b"{bad", b"[1,2]", b'{"payload":{}}'):
            with self.assertRaises(InvalidPacketError):
                recv_packet(_ScriptedSock([struct.pack(HEADER_FORMAT, len(bad)) + bad]))


class TestRouter(unittest.TestCase):
    def setUp(self) -> None:
        self.db = FakeDatabase()
        self.ca = FakeCA()
        self.reg = FakeSessionRegistry()
        self.router = MessageRouter(self.db, self.ca, self.reg)

    def _auth(self, user: str, cert: str | None = None) -> tuple[FakeSession, bool]:
        s = FakeSession()
        c = cert if cert is not None else self.ca.issue_client_cert(user, f"PUB-{user}")
        ok = self.router.handle_packet(s, make_packet(MsgType.AUTH, {"username": user, "cert_pem": c}))
        return s, ok

    def test_auth_fake_cert_reauth_and_syncing_offline_delivery(self) -> None:
        s_bad, ok = self._auth("mallory", cert="FORGED")
        self.assertFalse(ok)
        self.assertEqual(s_bad.sent_packets[-1]["payload"]["code"], ErrorCode.INVALID_CERT)

        s_alice, ok = self._auth("alice")
        self.assertTrue(ok)
        # Re-auth on already authenticated session rejected without leaking session
        self.assertTrue(self.router.handle_packet(s_alice, make_packet(MsgType.AUTH, {"username": "bob", "cert_pem": "FAKE-CERT:bob:1"})))
        self.assertEqual(s_alice.sent_packets[-1]["payload"]["code"], ErrorCode.BAD_REQUEST)
        self.assertEqual(s_alice.username, "alice")

        # Offline message + mid-auth injection must flush once without duplicates
        self.db.upsert_user("bob", self.ca.issue_client_cert("bob", "P2"))
        self.db.save_message("m1", "alice", "bob", None, MsgType.MSG_DIRECT, {"c": "1"}, 0, "2026-12-15T09:00:00Z")
        s_bob = FakeSession()
        injected = False

        def on_send(pkt: dict) -> None:
            nonlocal injected
            if not injected and pkt["type"] == MsgType.ACK:
                injected = True
                self.assertIsNone(self.reg.get_online("bob"))
                self.db.save_message("m2", "alice", "bob", None, MsgType.MSG_DIRECT, {"c": "2"}, 0, "2026-12-15T09:00:01Z")

        s_bob.on_send = on_send
        self.assertTrue(self.router.handle_packet(s_bob, make_packet(MsgType.AUTH, {"username": "bob", "cert_pem": "FAKE-CERT:bob:1"})))
        sync_ids = [m["message_id"] for p in s_bob.sent_packets if p["type"] == MsgType.OFFLINE_SYNC for m in p["payload"]["messages"]]
        self.assertEqual(sync_ids, ["m1", "m2"])
        self.assertEqual(self.db.get_undelivered_messages("bob"), [])

    def test_direct_group_broadcast_and_mid_send_fallback(self) -> None:
        alice, _ = self._auth("alice")
        bob, _ = self._auth("bob")
        self.db.upsert_user("charlie", self.ca.issue_client_cert("charlie", "P3"))

        # Spoofed sender ignored + mid-send drop falls back to delivered=0
        bob.fail_next_send = True
        self.router.handle_packet(alice, make_packet(MsgType.MSG_DIRECT, {"sender": "admin", "recipient": "bob", "envelope": {"c": "drop"}}))
        self.assertEqual(alice.sent_packets[-1]["payload"]["status"], "queued_offline")
        self.assertEqual(self.db.get_undelivered_messages("bob")[0]["sender"], "alice")

        # Group with online bob + offline charlie + bool group_id guard
        self.router.handle_packet(alice, make_packet(MsgType.GROUP_CREATE, {"group_name": "Ekip", "members": ["bob", "charlie"]}))
        gid = alice.sent_packets[-1]["payload"]["group_id"]
        self.router.handle_packet(alice, make_packet(MsgType.MSG_GROUP, {"group_id": True, "envelope": {"c": "x"}}))
        self.assertEqual(alice.sent_packets[-1]["payload"]["code"], ErrorCode.BAD_REQUEST)

        self.router.handle_packet(alice, make_packet(MsgType.MSG_GROUP, {"group_id": gid, "envelope": {"c": "grp"}}))
        self.assertEqual(bob.sent_packets[-1]["type"], MsgType.MSG_GROUP)
        self.assertEqual(len(self.db.get_undelivered_messages("charlie")), 1)

        # Solo broadcast audit record
        self.reg.unregister("bob", bob)
        self.router.handle_packet(alice, make_packet(MsgType.MSG_BROADCAST, {"envelope": {"c": "solo"}}))
        self.assertEqual(alice.sent_packets[-1]["payload"]["delivered_count"], 0)
        self.assertIsNone(self.db.all_messages[-1]["recipient"])


class TestLiveTCPServer(unittest.TestCase):
    def setUp(self) -> None:
        self.server, self.db = build_mock_server("127.0.0.1", 0, poll_timeout=0.1)
        self.server.start_background()
        self.socks: list[socket.socket] = []

    def tearDown(self) -> None:
        for s in self.socks:
            try:
                s.close()
            except OSError:
                pass
        self.server.stop()
        self.db.close()

    def _connect(self, user: str, cert: str | None = None) -> tuple[socket.socket, dict]:
        s = socket.create_connection(("127.0.0.1", self.server.bound_port), timeout=2.0)
        self.socks.append(s)
        send_packet(s, make_packet(MsgType.AUTH, {"username": user, "cert_pem": cert or f"FAKE-CERT:{user}:1"}))
        s.settimeout(2.0)
        resp = recv_packet(s)
        self.assertIsNotNone(resp)
        return s, resp

    def test_end_to_end_live_chat_offline_sync_and_fake_cert(self) -> None:
        alice, _ = self._connect("alice")
        bob, _ = self._connect("bob")
        charlie, _ = self._connect("charlie")
        charlie.close()
        _wait_presence(alice, "charlie", False)

        # Direct, Group, Broadcast
        send_packet(alice, make_packet(MsgType.MSG_DIRECT, {"recipient": "bob", "envelope": {"m": "hi"}}))
        self.assertEqual(_recv_until(alice, MsgType.ACK, MsgType.MSG_DIRECT)["payload"]["status"], "delivered")
        self.assertEqual(_recv_until(bob, MsgType.MSG_DIRECT)["payload"]["envelope"], {"m": "hi"})

        send_packet(alice, make_packet(MsgType.GROUP_CREATE, {"group_name": "G", "members": ["bob", "charlie"]}))
        gid = _recv_until(alice, MsgType.ACK, MsgType.GROUP_CREATE)["payload"]["group_id"]
        send_packet(alice, make_packet(MsgType.MSG_GROUP, {"group_id": gid, "envelope": {"m": "grp"}}))
        self.assertEqual(_recv_until(bob, MsgType.MSG_GROUP)["payload"]["group_id"], gid)

        send_packet(alice, make_packet(MsgType.MSG_BROADCAST, {"envelope": {"m": "all"}}))
        self.assertEqual(_recv_until(bob, MsgType.MSG_BROADCAST)["payload"]["envelope"], {"m": "all"})

        # Charlie reconnects -> auto OFFLINE_SYNC
        charlie2, ack = self._connect("charlie")
        self.assertEqual(ack["type"], MsgType.ACK)
        sync = _recv_until(charlie2, MsgType.OFFLINE_SYNC)
        self.assertEqual(sync["payload"]["count"], 1)
        self.assertEqual(sync["payload"]["messages"][0]["envelope"], {"m": "grp"})

        # Fake cert rejected & socket closed
        bad, err = self._connect("mallory", cert="FORGED")
        self.assertEqual(err["payload"]["code"], ErrorCode.INVALID_CERT)
        self.assertIsNone(recv_packet(bad))

    def test_concurrent_sends_oserror_close_demo_client_and_prod_loader(self) -> None:
        bob, _ = self._connect("bob")
        senders = [self._connect(f"u{i}")[0] for i in range(4)]

        def spam(s: socket.socket, idx: int) -> None:
            for j in range(10):
                send_packet(s, make_packet(MsgType.MSG_DIRECT, {"recipient": "bob", "envelope": {"s": idx, "n": j}}))

        threads = [threading.Thread(target=spam, args=(s, i)) for i, s in enumerate(senders)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=5.0)

        got = 0
        bob.settimeout(3.0)
        while got < 40:
            pkt = recv_packet(bob)
            self.assertIsNotNone(pkt)
            if pkt["type"] == MsgType.MSG_DIRECT:
                got += 1
        self.assertEqual(got, 40)

        # OSError closes ClientConnection to prevent frame corruption
        s_srv, s_cli = socket.socketpair()
        try:
            conn = ClientConnection(s_srv, ("127.0.0.1", 0))
            with patch("server.tcp_server.send_packet", side_effect=OSError("broken")) as mock_send:
                self.assertFalse(conn.send(make_packet(MsgType.USER_LIST, {})))
                self.assertFalse(conn.send(make_packet(MsgType.USER_LIST, {})))
                self.assertEqual(mock_send.call_count, 1)
        finally:
            s_srv.close()
            s_cli.close()

        # DemoClient + missing Person 2 error guidance
        dc = DemoClient("127.0.0.1", self.server.bound_port, "demo_u", "FAKE-CERT:demo_u:1")
        try:
            self.assertEqual(dc.connect_and_auth()["type"], MsgType.ACK)
        finally:
            dc.close()

        with patch.dict("sys.modules", {"server.database": None}):
            with self.assertRaises(RuntimeError) as ctx:
                load_production_dependencies()
            self.assertIn("scripts.run_mock_server", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
