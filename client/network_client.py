"""İstemci ağ katmanı: TCP bağlantısı, arka plan dinleyici, E2EE gönderme/alma.

GUI bu sınıfı kullanır. Olaylar `on_event(event_name, data)` callback'i ile
bildirilir (NOT: callback, arka plan thread'inden çağrılır; GUI tarafı
kendi ana thread'ine aktarmalıdır).

Olaylar:
  users            {"users": [{"username", "online"}, ...]}
  groups           {"groups": [{"group_id", "group_name", "members"}, ...]}
  message          {"kind": "direct|group|broadcast", "sender", "group_id",
                    "text", "timestamp", "offline": bool, "verified": bool}
  offline_summary  {"count": int}
  group_created    {"group_id", "group_name", "members"}
  error            {"code", "message", "ref_type"}
  disconnected     {}
"""

from __future__ import annotations

import queue
import socket
import threading
import uuid
from pathlib import Path
from typing import Any, Callable

from common.protocol import (
    DEFAULT_HOST,
    DEFAULT_PORT,
    MsgType,
    ProtocolError,
    make_packet,
    recv_packet,
    send_packet,
)
from crypto.e2ee import E2EEError, decrypt_envelope, encrypt_for_recipients
from crypto.keys import generate_rsa_keypair, load_private_key, save_private_key

EventCallback = Callable[[str, dict[str, Any]], None]

KEY_DIR = Path("data/client_keys")
REQUEST_TIMEOUT = 10.0


class ClientError(Exception):
    """Kullanıcıya gösterilebilir istemci/sunucu hatası."""


class NetworkClient:
    def __init__(self, on_event: EventCallback, key_dir: str | Path = KEY_DIR) -> None:
        self._on_event = on_event
        self._key_dir = Path(key_dir)
        self._sock: socket.socket | None = None
        self._send_lock = threading.Lock()
        self._pending: dict[str, queue.Queue] = {}
        self._pending_lock = threading.Lock()
        self._incoming: queue.Queue = queue.Queue()
        self._cert_cache: dict[str, str] = {}
        self._stop = threading.Event()
        self.username: str | None = None
        self._priv_pem: str | None = None
        self.users: list[dict[str, Any]] = []
        self.groups: list[dict[str, Any]] = []

    # ------------------------------------------------------------ bağlantı
    def connect(self, host: str, port: int, username: str) -> None:
        """Bağlanır, gerekirse sertifika alır ve AUTH yapar. Hata → ClientError."""
        self._stop.clear()
        key_file = self._key_dir / f"{username}_key.pem"
        cert_file = self._key_dir / f"{username}_cert.pem"
        self._key_dir.mkdir(parents=True, exist_ok=True)

        first_time = not (key_file.exists() and cert_file.exists())
        if first_time:
            priv_pem, pub_pem = generate_rsa_keypair()
            auth_payload = {"username": username, "request_cert": True, "public_key_pem": pub_pem}
        else:
            priv_pem = load_private_key(key_file)
            auth_payload = {"username": username, "cert_pem": cert_file.read_text(encoding="utf-8")}

        try:
            sock = socket.create_connection((host, port), timeout=5)
        except OSError as exc:
            raise ClientError(f"Sunucuya bağlanılamadı: {exc}") from exc

        try:
            sock.settimeout(REQUEST_TIMEOUT)
            send_packet(sock, make_packet(MsgType.AUTH, auth_payload))
            resp = recv_packet(sock)
        except (OSError, ProtocolError) as exc:
            sock.close()
            raise ClientError(f"Kimlik doğrulama sırasında bağlantı hatası: {exc}") from exc

        if resp is None:
            sock.close()
            raise ClientError("Sunucu bağlantıyı kapattı.")
        if resp["type"] != MsgType.ACK:
            sock.close()
            p = resp.get("payload", {})
            raise ClientError(f"{p.get('code', 'ERROR')}: {p.get('message', 'Giriş reddedildi')}")

        ack = resp["payload"]
        if first_time:
            save_private_key(priv_pem, key_file)
            cert_file.write_text(ack["cert_pem"], encoding="utf-8")

        self._sock = sock
        self.username = username
        self._priv_pem = priv_pem
        self._cert_cache[username] = ack.get("cert_pem", "")
        self.users = ack.get("users", [])
        self.groups = ack.get("groups", [])

        sock.settimeout(0.5)
        threading.Thread(target=self._reader_loop, daemon=True).start()
        threading.Thread(target=self._message_worker, daemon=True).start()

    def disconnect(self) -> None:
        self._stop.set()
        sock, self._sock = self._sock, None
        if sock is not None:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            sock.close()
        self._incoming.put(None)

    @property
    def connected(self) -> bool:
        return self._sock is not None and not self._stop.is_set()

    # --------------------------------------------------------- gönderme
    def send_direct(self, recipient: str, text: str) -> None:
        certs = self._fetch_certs({"scope": "direct", "target_user": recipient})
        env = self._encrypt(text, certs)
        self._request(MsgType.MSG_DIRECT, {"recipient": recipient, "envelope": env})

    def send_group(self, group_id: int, text: str) -> None:
        certs = self._fetch_certs({"scope": "group", "group_id": group_id})
        env = self._encrypt(text, certs)
        self._request(MsgType.MSG_GROUP, {"group_id": group_id, "envelope": env})

    def send_broadcast(self, text: str) -> None:
        certs = self._fetch_certs({"scope": "broadcast"})
        env = self._encrypt(text, certs)
        self._request(MsgType.MSG_BROADCAST, {"envelope": env})

    def create_group(self, name: str, members: list[str]) -> dict[str, Any]:
        ack = self._request(MsgType.GROUP_CREATE, {"group_name": name, "members": members})
        return ack["payload"]

    def refresh_users(self) -> None:
        self._send(MsgType.USER_LIST, {})

    def refresh_groups(self) -> None:
        self._send(MsgType.GROUP_LIST, {})

    # ------------------------------------------------------------ iç yardımcılar
    def _encrypt(self, text: str, certs: dict[str, str]) -> dict[str, Any]:
        if not certs:
            raise ClientError("Mesajı alacak kimse yok (alıcı listesi boş).")
        self._cert_cache.update(certs)
        return encrypt_for_recipients(
            plaintext=text,
            recipient_certs=certs,
            sender_username=self.username,
            sender_private_key_pem=self._priv_pem,
        )

    def _fetch_certs(self, payload: dict[str, Any]) -> dict[str, str]:
        resp = self._request(MsgType.CERT_FETCH, payload)
        return resp["payload"].get("certs", {})

    def _send(self, msg_type: str, payload: dict[str, Any], request_id: str | None = None) -> None:
        sock = self._sock
        if sock is None:
            raise ClientError("Sunucuya bağlı değilsiniz.")
        try:
            with self._send_lock:
                send_packet(sock, make_packet(msg_type, payload, request_id=request_id))
        except (OSError, ProtocolError) as exc:
            raise ClientError(f"Gönderim hatası: {exc}") from exc

    def _request(self, msg_type: str, payload: dict[str, Any]) -> dict[str, Any]:
        """İstek gönderir, aynı request_id'li yanıtı bekler (ACK / CERT_FETCH)."""
        req_id = uuid.uuid4().hex
        q: queue.Queue = queue.Queue(maxsize=1)
        with self._pending_lock:
            self._pending[req_id] = q
        try:
            self._send(msg_type, payload, request_id=req_id)
            try:
                resp = q.get(timeout=REQUEST_TIMEOUT)
            except queue.Empty:
                raise ClientError("Sunucu yanıt vermedi (zaman aşımı).") from None
        finally:
            with self._pending_lock:
                self._pending.pop(req_id, None)
        if resp is None:
            raise ClientError("Bağlantı koptu.")
        if resp["type"] == MsgType.ERROR:
            p = resp["payload"]
            raise ClientError(p.get("message", "Sunucu hatası"))
        return resp

    def _emit(self, name: str, data: dict[str, Any]) -> None:
        try:
            self._on_event(name, data)
        except Exception:  # GUI hatası ağ thread'ini öldürmesin
            pass

    # ------------------------------------------------------------ dinleyici
    def _reader_loop(self) -> None:
        sock = self._sock
        while not self._stop.is_set() and sock is not None:
            try:
                pkt = recv_packet(sock)
            except TimeoutError:
                continue
            except (OSError, ProtocolError):
                break
            if pkt is None:
                break
            self._dispatch(pkt)
        was_stopped = self._stop.is_set()
        self._stop.set()
        self._sock = None
        with self._pending_lock:
            for q in self._pending.values():
                try:
                    q.put_nowait(None)
                except queue.Full:
                    pass
        self._incoming.put(None)
        if not was_stopped:
            self._emit("disconnected", {})

    def _dispatch(self, pkt: dict[str, Any]) -> None:
        ptype = pkt.get("type")
        payload = pkt.get("payload") or {}
        req_id = pkt.get("request_id")

        if req_id:
            with self._pending_lock:
                q = self._pending.get(req_id)
            if q is not None:
                try:
                    q.put_nowait(pkt)
                except queue.Full:
                    pass
                if ptype == MsgType.ACK and payload.get("ref_type") == MsgType.GROUP_CREATE:
                    self._emit("group_created", payload)
                return

        if ptype == MsgType.USER_LIST:
            self.users = payload.get("users", [])
            self._emit("users", {"users": self.users})
        elif ptype == MsgType.GROUP_LIST:
            self.groups = payload.get("groups", [])
            self._emit("groups", {"groups": self.groups})
        elif ptype in (MsgType.MSG_DIRECT, MsgType.MSG_GROUP, MsgType.MSG_BROADCAST):
            self._incoming.put((payload, False))
        elif ptype == MsgType.OFFLINE_SYNC:
            msgs = payload.get("messages", [])
            self._emit("offline_summary", {"count": len(msgs)})
            for m in msgs:
                self._incoming.put((m, True))
        elif ptype == MsgType.ERROR:
            self._emit("error", payload)

    # ------------------------------------------------- şifre çözme işçisi
    def _message_worker(self) -> None:
        """Gelen zarfları çözer (gönderici sertifikası için ağ isteği yapabilir)."""
        while True:
            item = self._incoming.get()
            if item is None or self._stop.is_set():
                return
            msg, offline = item
            sender = msg.get("sender", "?")
            kind = {
                MsgType.MSG_DIRECT: "direct",
                MsgType.MSG_GROUP: "group",
                MsgType.MSG_BROADCAST: "broadcast",
            }.get(msg.get("msg_type"), "direct")

            verified = False
            try:
                sender_cert = self._sender_cert(sender)
                text = decrypt_envelope(
                    envelope=msg["envelope"],
                    recipient_username=self.username,
                    recipient_private_key_pem=self._priv_pem,
                    sender_cert_pem=sender_cert,
                )
                verified = sender_cert is not None
            except (E2EEError, KeyError, ValueError, TypeError) as exc:
                text = f"[Mesaj çözülemedi / doğrulanamadı: {exc}]"
            self._emit(
                "message",
                {
                    "kind": kind,
                    "sender": sender,
                    "group_id": msg.get("group_id"),
                    "text": text,
                    "timestamp": msg.get("timestamp", ""),
                    "offline": offline,
                    "verified": verified,
                },
            )

    def _sender_cert(self, sender: str) -> str | None:
        if sender in self._cert_cache and self._cert_cache[sender]:
            return self._cert_cache[sender]
        try:
            certs = self._fetch_certs({"scope": "direct", "target_user": sender})
        except ClientError:
            return None
        self._cert_cache.update(certs)
        return certs.get(sender)
