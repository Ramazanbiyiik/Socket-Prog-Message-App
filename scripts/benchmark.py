"""Gerçek loopback TCP soketleriyle gecikme, throughput ve çevrimdışı teslim deneyi."""

from __future__ import annotations

import socket
import statistics
import threading
import time

from common.protocol import MsgType, make_packet, recv_packet, send_packet
from scripts.run_mock_server import build_mock_server


def _connect(port: int, username: str, cert: str | None = None) -> tuple[socket.socket, dict]:
    sock = socket.create_connection(("127.0.0.1", port), timeout=5.0)
    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    sock.settimeout(5.0)
    send_packet(sock, make_packet(MsgType.AUTH, {"username": username, "cert_pem": cert or f"FAKE-CERT:{username}:1"}))
    resp = recv_packet(sock)
    assert resp is not None
    return sock, resp


def _recv_type(sock: socket.socket, msg_type: MsgType) -> dict:
    while True:
        pkt = recv_packet(sock)
        assert pkt is not None, f"Expected {msg_type}, got EOF"
        if pkt["type"] == msg_type:
            return pkt


def run_benchmarks() -> None:
    server, db = build_mock_server("127.0.0.1", 0, poll_timeout=0.1)
    server.start_background()
    port = server.bound_port
    try:
        # 1) 1-1 Gerçek Zamanlı Gecikme (100 mesaj, RTT / teslim süresi)
        alice, _ = _connect(port, "bench_alice")
        bob, _ = _connect(port, "bench_bob")
        latencies_ms: list[float] = []
        for i in range(100):
            t0 = time.perf_counter()
            send_packet(alice, make_packet(MsgType.MSG_DIRECT, {"recipient": "bench_bob", "envelope": {"i": i}}))
            _recv_type(bob, MsgType.MSG_DIRECT)
            latencies_ms.append((time.perf_counter() - t0) * 1000.0)
            _recv_type(alice, MsgType.ACK)
        alice.close()
        bob.close()

        # 2) Eşzamanlı Çoklu İstemci Throughput (20 gönderici x 25 mesaj = 500 mesaj)
        sink, _ = _connect(port, "bench_sink")
        senders = [_connect(port, f"bench_s{i}")[0] for i in range(20)]
        t_start = time.perf_counter()

        def worker(s: socket.socket, idx: int) -> None:
            for j in range(25):
                send_packet(s, make_packet(MsgType.MSG_DIRECT, {"recipient": "bench_sink", "envelope": {"s": idx, "j": j}}))

        threads = [threading.Thread(target=worker, args=(s, i)) for i, s in enumerate(senders)]
        for t in threads:
            t.start()
        received = 0
        while received < 500:
            pkt = recv_packet(sink)
            assert pkt is not None
            if pkt["type"] == MsgType.MSG_DIRECT:
                received += 1
        throughput_s = time.perf_counter() - t_start
        for t in threads:
            t.join()
        for s in senders:
            s.close()
        sink.close()

        # 3) Broadcast Dağıtım Süresi (20 çevrimiçi alıcı)
        broadcaster, _ = _connect(port, "bench_bcast")
        listeners = [_connect(port, f"bench_l{i}")[0] for i in range(20)]
        t0 = time.perf_counter()
        send_packet(broadcaster, make_packet(MsgType.MSG_BROADCAST, {"envelope": {"notice": "all"}}))
        for listener in listeners:
            _recv_type(listener, MsgType.MSG_BROADCAST)
        broadcast_ms = (time.perf_counter() - t0) * 1000.0
        for s in [broadcaster, *listeners]:
            s.close()

        # 4) Çevrimdışı 100 Mesajın Yeniden Bağlanmada Teslim Süresi
        sender_off, _ = _connect(port, "bench_off_sender")
        offline_user, _ = _connect(port, "bench_offline")
        offline_user.close()
        time.sleep(0.15)
        for i in range(100):
            send_packet(sender_off, make_packet(MsgType.MSG_DIRECT, {"recipient": "bench_offline", "envelope": {"off": i}}))
            _recv_type(sender_off, MsgType.ACK)
        t0 = time.perf_counter()
        reconnected, _ = _connect(port, "bench_offline")
        sync = _recv_type(reconnected, MsgType.OFFLINE_SYNC)
        offline_ms = (time.perf_counter() - t0) * 1000.0
        assert sync["payload"]["count"] == 100
        sender_off.close()
        reconnected.close()

        # 5) Sahte Sertifika Reddi
        t0 = time.perf_counter()
        fake_sock, fake_resp = _connect(port, "bench_mallory", cert="FORGED-CERT")
        assert fake_resp["type"] == MsgType.ERROR and fake_resp["payload"]["code"] == "INVALID_CERT"
        assert recv_packet(fake_sock) is None
        fake_reject_ms = (time.perf_counter() - t0) * 1000.0
        fake_sock.close()

        sorted_lat = sorted(latencies_ms)
        p95 = sorted_lat[int(len(sorted_lat) * 0.95)]
        print("=== BSM-451 TCP Sunucu Basarim Olcum Sonuclari ===")
        print(f"1-1 Gecikme (100 mesaj):     ort = {statistics.mean(latencies_ms):.3f} ms | p95 = {p95:.3f} ms")
        print(f"Eszamanli 20 istemci (500):  sure = {throughput_s * 1000:.1f} ms | hiz = {500 / throughput_s:.0f} msg/s | kayip = 0")
        print(f"Broadcast (20 alici):        sure = {broadcast_ms:.3f} ms | teslim = 20/20")
        print(f"Offline Sync (100 mesaj):    sure = {offline_ms:.3f} ms | teslim = {sync['payload']['count']}/100")
        print(f"Sahte Sertifika Reddi:       sure = {fake_reject_ms:.3f} ms | durum = INVALID_CERT + soket kapatildi")
    finally:
        server.stop()
        db.close()


if __name__ == "__main__":
    run_benchmarks()
