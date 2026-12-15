"""Sunum ve manuel doğrulama için hafif terminal TCP test istemcisi."""

from __future__ import annotations

import argparse
from pathlib import Path
import socket
import sys
import threading
from typing import Any

from common.protocol import DEFAULT_HOST, DEFAULT_PORT, MsgType, ProtocolError, make_packet, recv_packet, send_packet


class DemoClient:
    def __init__(self, host: str, port: int, username: str, cert_pem: str) -> None:
        self.host = host
        self.port = port
        self.username = username
        self.cert_pem = cert_pem
        self.sock: socket.socket | None = None
        self._lock = threading.Lock()

    def connect_and_auth(self, timeout: float = 5.0) -> dict[str, Any]:
        sock = socket.create_connection((self.host, self.port), timeout=timeout)
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        try:
            send_packet(sock, make_packet(MsgType.AUTH, {"username": self.username, "cert_pem": self.cert_pem}))
            sock.settimeout(timeout)
            resp = recv_packet(sock)
            if resp is None:
                raise ConnectionError("Sunucu AUTH yanıtı vermeden kapandı")
            self.sock = sock
            return resp
        except Exception:
            try:
                sock.close()
            except OSError:
                pass
            raise

    def _send(self, msg_type: MsgType, payload: dict[str, Any]) -> None:
        if self.sock is None:
            raise RuntimeError("Bağlantı açık değil")
        with self._lock:
            send_packet(self.sock, make_packet(msg_type, payload))

    def _demo_envelope(self, text: str) -> dict[str, str]:
        return {"demo_plaintext": text, "note": "demo-only-no-e2ee"}

    def send_direct(self, recipient: str, text: str) -> None:
        self._send(MsgType.MSG_DIRECT, {"recipient": recipient, "envelope": self._demo_envelope(text)})

    def create_group(self, name: str, members: list[str]) -> None:
        self._send(MsgType.GROUP_CREATE, {"group_name": name, "members": members})

    def send_group(self, group_id: int, text: str) -> None:
        self._send(MsgType.MSG_GROUP, {"group_id": group_id, "envelope": self._demo_envelope(text)})

    def send_broadcast(self, text: str) -> None:
        self._send(MsgType.MSG_BROADCAST, {"envelope": self._demo_envelope(text)})

    def request_user_list(self) -> None:
        self._send(MsgType.USER_LIST, {})

    def request_group_list(self) -> None:
        self._send(MsgType.GROUP_LIST, {})

    def request_offline_sync(self) -> None:
        self._send(MsgType.OFFLINE_SYNC, {})

    def close(self) -> None:
        with self._lock:
            sock, self.sock = self.sock, None
        if sock is not None:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                sock.close()
            except OSError:
                pass


def _listen_loop(client: DemoClient, stop: threading.Event) -> None:
    assert client.sock is not None
    client.sock.settimeout(0.5)
    while not stop.is_set():
        try:
            pkt = recv_packet(client.sock)
        except TimeoutError:
            continue
        except (OSError, ProtocolError):
            break
        if pkt is None:
            print("\n[Sunucu bağlantıyı kapattı]")
            break
        print(f"\n<< {pkt['type']}: {pkt.get('payload')}")
    stop.set()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Etkileşimli TCP Demo İstemcisi")
    parser.add_argument("--host", default=DEFAULT_HOST)
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    parser.add_argument("--user", required=True)
    parser.add_argument("--cert", default=None, help="PEM sertifika dosyası (opsiyonel)")
    parser.add_argument("--fake-cert", action="store_true", help="Sahte sertifika reddini test et")
    args = parser.parse_args(argv)

    if args.fake_cert:
        cert_pem = "FORGED-INVALID-CERT"
    elif args.cert:
        try:
            cert_pem = Path(args.cert).read_text(encoding="utf-8")
        except OSError as exc:
            print(f"Sertifika dosyası okunamadı: {exc}", file=sys.stderr)
            return 1
    else:
        cert_pem = f"FAKE-CERT:{args.user}:demo"

    client = DemoClient(args.host, args.port, args.user, cert_pem)
    stop = threading.Event()
    try:
        resp = client.connect_and_auth()
        print(f"<< {resp['type']}: {resp.get('payload')}")
        if resp["type"] != MsgType.ACK:
            return 1

        threading.Thread(target=_listen_loop, args=(client, stop), daemon=True).start()
        print("Komutlar: direct <user> <msg> | group-create <ad> <u1,u2> | group <id> <msg> | broadcast <msg> | users | groups | sync | quit")

        while not stop.is_set():
            try:
                line = input("> ").strip()
            except (EOFError, KeyboardInterrupt):
                break
            if not line:
                continue
            parts = line.split(maxsplit=2)
            cmd = parts[0].lower()
            try:
                if cmd == "quit":
                    break
                elif cmd == "direct" and len(parts) == 3:
                    client.send_direct(parts[1], parts[2])
                elif cmd == "group-create" and len(parts) == 3:
                    client.create_group(parts[1], [m.strip() for m in parts[2].split(",") if m.strip()])
                elif cmd == "group" and len(parts) == 3:
                    client.send_group(int(parts[1]), parts[2])
                elif cmd == "broadcast" and len(parts) >= 2:
                    client.send_broadcast(line.split(maxsplit=1)[1])
                elif cmd == "users":
                    client.request_user_list()
                elif cmd == "groups":
                    client.request_group_list()
                elif cmd == "sync":
                    client.request_offline_sync()
                else:
                    print("Geçersiz komut.")
            except (ValueError, OSError, ProtocolError) as exc:
                print(f"Hata: {exc}")
    except (OSError, ConnectionError, ProtocolError) as exc:
        print(f"Bağlantı hatası: {exc}", file=sys.stderr)
        return 1
    finally:
        stop.set()
        client.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
