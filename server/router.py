"""Soketten bağımsız mesaj yönlendirici ve 2. kişi (DB / CA) arayüz sözleşmeleri."""

from __future__ import annotations

from enum import StrEnum
import logging
import re
from typing import Any, Callable, Protocol, TypedDict
import uuid

from common.protocol import MsgType, make_ack, make_error, make_packet, utc_now_iso

logger = logging.getLogger(__name__)
_USERNAME_RE = re.compile(r"[A-Za-z0-9_.-]{2,32}")


class ErrorCode(StrEnum):
    INVALID_CERT = "INVALID_CERT"
    UNAUTHORIZED = "UNAUTHORIZED"
    ALREADY_ONLINE = "ALREADY_ONLINE"
    USER_ALREADY_EXISTS = "USER_ALREADY_EXISTS"
    USER_NOT_FOUND = "USER_NOT_FOUND"
    GROUP_NOT_FOUND = "GROUP_NOT_FOUND"
    FORBIDDEN = "FORBIDDEN"
    BAD_REQUEST = "BAD_REQUEST"
    UNKNOWN_TYPE = "UNKNOWN_TYPE"
    INTERNAL_ERROR = "INTERNAL_ERROR"


class GroupRecord(TypedDict):
    group_id: int
    group_name: str
    members: list[str]


class MessageRecord(TypedDict):
    message_id: str
    msg_type: str
    sender: str
    recipient: str | None
    group_id: int | None
    envelope: dict[str, Any]
    timestamp: str


class DatabasePort(Protocol):
    """2. kişinin server/database.py (Database) sınıfının karşılayacağı API."""

    def upsert_user(self, username: str, cert_pem: str) -> None: ...
    def get_user_cert(self, username: str) -> str | None: ...
    def get_user_certs(self, usernames: list[str]) -> dict[str, str]: ...
    def list_users(self) -> list[str]: ...
    def create_group(self, group_name: str, creator: str, members: list[str]) -> int: ...
    def get_group(self, group_id: int) -> GroupRecord | None: ...
    def list_user_groups(self, username: str) -> list[GroupRecord]: ...
    def save_message(
        self,
        message_id: str,
        sender: str,
        recipient: str | None,
        group_id: int | None,
        msg_type: str,
        envelope: dict[str, Any],
        delivered: int,
        timestamp: str,
    ) -> None: ...
    def get_undelivered_messages(self, username: str) -> list[MessageRecord]: ...
    def mark_messages_delivered(self, message_ids: list[str]) -> None: ...


class CAPort(Protocol):
    """2. kişinin ca/ca_manager.py (CAManager) sınıfının karşılayacağı API."""

    def issue_client_cert(self, username: str, public_key_pem: str) -> str: ...
    def verify_cert(self, cert_pem: str, expected_username: str | None = None) -> bool: ...


class ClientSession(Protocol):
    username: str | None
    def send(self, packet: dict[str, Any]) -> bool: ...


class SessionRegistry(Protocol):
    def reserve_syncing(self, username: str, session: ClientSession) -> bool: ...
    def mark_online(self, username: str, session: ClientSession) -> bool: ...
    def unregister(self, username: str, session: ClientSession) -> bool: ...
    def get_online(self, username: str) -> ClientSession | None: ...
    def online_usernames(self) -> list[str]: ...
    def snapshot_online(self, exclude: str | None = None) -> list[tuple[str, ClientSession]]: ...


Handler = Callable[[ClientSession, dict[str, Any], str | None], bool]


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


class MessageRouter:
    """Gelen paketleri doğrular, yönlendirir ve çevrimdışı teslimi yönetir."""

    def __init__(self, db: DatabasePort, ca: CAPort, registry: SessionRegistry) -> None:
        self._db = db
        self._ca = ca
        self._registry = registry
        self._handlers: dict[MsgType, Handler] = {
            MsgType.CERT_FETCH: self._on_cert_fetch,
            MsgType.MSG_DIRECT: self._on_msg_direct,
            MsgType.GROUP_CREATE: self._on_group_create,
            MsgType.MSG_GROUP: self._on_msg_group,
            MsgType.MSG_BROADCAST: self._on_msg_broadcast,
            MsgType.OFFLINE_SYNC: self._on_offline_sync,
            MsgType.USER_LIST: self._on_user_list,
            MsgType.GROUP_LIST: self._on_group_list,
        }

    def handle_packet(self, session: ClientSession, packet: dict[str, Any]) -> bool:
        """Paketi işler. False dönerse TCP sunucusu bağlantıyı kapatır."""
        if not isinstance(packet, dict):
            return self._err(session, ErrorCode.BAD_REQUEST, "Packet must be a JSON object")

        raw_type = packet.get("type")
        req_id = packet.get("request_id")
        if req_id is not None and not isinstance(req_id, str):
            return self._err(session, ErrorCode.BAD_REQUEST, "request_id must be a string or null")
        if not isinstance(raw_type, str) or not raw_type.strip():
            return self._err(session, ErrorCode.BAD_REQUEST, "Packet type must be a non-empty string", req_id=req_id)

        payload = packet.get("payload")
        if payload is None:
            payload = {}
        elif not isinstance(payload, dict):
            return self._err(session, ErrorCode.BAD_REQUEST, "payload must be an object", raw_type, req_id)

        if raw_type == MsgType.AUTH:
            if session.username is not None:
                return self._err(session, ErrorCode.BAD_REQUEST, "Already authenticated", MsgType.AUTH, req_id)
            return self._run_safe(self._on_auth, session, payload, req_id, MsgType.AUTH, close_on_err=True)

        if session.username is None:
            return self._err(session, ErrorCode.UNAUTHORIZED, "Authentication required", raw_type, req_id)

        try:
            handler = self._handlers.get(MsgType(raw_type))
        except ValueError:
            handler = None
        if handler is None:
            return self._err(session, ErrorCode.UNKNOWN_TYPE, f"Unknown type: {raw_type}", raw_type, req_id)

        return self._run_safe(handler, session, payload, req_id, raw_type, close_on_err=False)

    def handle_disconnect(self, username: str) -> None:
        self._broadcast_user_list(exclude=username)

    # --- Yardımcılar ---

    def _run_safe(
        self,
        handler: Handler,
        session: ClientSession,
        payload: dict[str, Any],
        req_id: str | None,
        ref_type: str,
        *,
        close_on_err: bool,
    ) -> bool:
        try:
            return handler(session, payload, req_id)
        except Exception:
            logger.exception("Unhandled error while processing %s", ref_type)
            return self._err(
                session, ErrorCode.INTERNAL_ERROR, "Internal server error", ref_type, req_id, keep=not close_on_err
            )

    def _err(
        self,
        session: ClientSession,
        code: ErrorCode,
        msg: str,
        ref_type: str | None = None,
        req_id: str | None = None,
        *,
        keep: bool = True,
    ) -> bool:
        session.send(make_error(code, msg, ref_type=ref_type, request_id=req_id))
        return keep

    def _get_authorized_group(
        self, session: ClientSession, payload: dict[str, Any], ref_type: MsgType, req_id: str | None
    ) -> GroupRecord | None:
        group_id = payload.get("group_id")
        if not _is_int(group_id):
            self._err(session, ErrorCode.BAD_REQUEST, "group_id must be an integer", ref_type, req_id)
            return None
        group = self._db.get_group(group_id)
        if group is None:
            self._err(session, ErrorCode.GROUP_NOT_FOUND, f"Group {group_id} not found", ref_type, req_id)
            return None
        if session.username not in group["members"]:
            self._err(session, ErrorCode.FORBIDDEN, "Not a group member", ref_type, req_id)
            return None
        return group

    def _deliver(
        self, sender: str, recipient: str, group_id: int | None, msg_type: MsgType, envelope: dict[str, Any]
    ) -> tuple[str, bool, str]:
        """Çevrimiçi alıcıya anlık iletir, başarısız/çevrimdışıysa delivered=0 olarak kaydeder."""
        msg_id = str(uuid.uuid4())
        ts = utc_now_iso()
        wire = {
            "message_id": msg_id,
            "msg_type": str(msg_type),
            "sender": sender,
            "recipient": recipient,
            "group_id": group_id,
            "envelope": envelope,
            "timestamp": ts,
        }
        target = self._registry.get_online(recipient)
        delivered = bool(target.send(make_packet(msg_type, wire))) if target is not None else False
        self._db.save_message(
            message_id=msg_id,
            sender=sender,
            recipient=recipient,
            group_id=group_id,
            msg_type=str(msg_type),
            envelope=envelope,
            delivered=1 if delivered else 0,
            timestamp=ts,
        )
        return msg_id, delivered, ts

    def _flush_offline(self, session: ClientSession, *, send_if_empty: bool = False, req_id: str | None = None) -> bool:
        if session.username is None:
            return False
        pending = self._db.get_undelivered_messages(session.username)
        if not pending and not send_if_empty:
            return True
        pkt = make_packet(MsgType.OFFLINE_SYNC, {"count": len(pending), "messages": pending}, request_id=req_id)
        if not session.send(pkt):
            return False
        if pending:
            self._db.mark_messages_delivered([m["message_id"] for m in pending])
        return True

    def _user_list_entries(self, extra_online: set[str] | None = None) -> list[dict[str, Any]]:
        online = set(self._registry.online_usernames()) | (extra_online or set())
        all_users = sorted(set(self._db.list_users()) | online)
        return [{"username": u, "online": u in online} for u in all_users]

    def _broadcast_user_list(self, exclude: str | None = None) -> None:
        pkt = make_packet(MsgType.USER_LIST, {"users": self._user_list_entries()})
        for _, peer in self._registry.snapshot_online(exclude=exclude):
            peer.send(pkt)

    # --- İşleyiciler ---

    def _on_auth(self, session: ClientSession, payload: dict[str, Any], req_id: str | None) -> bool:
        username = payload.get("username")
        if not isinstance(username, str) or _USERNAME_RE.fullmatch(username) is None:
            return self._err(session, ErrorCode.BAD_REQUEST, "Invalid username", MsgType.AUTH, req_id, keep=False)

        request_cert = payload.get("request_cert", False)
        if not isinstance(request_cert, bool):
            return self._err(session, ErrorCode.BAD_REQUEST, "request_cert must be boolean", MsgType.AUTH, req_id, keep=False)

        if request_cert:
            pub_key = payload.get("public_key_pem")
            if not isinstance(pub_key, str) or not pub_key.strip():
                return self._err(session, ErrorCode.BAD_REQUEST, "public_key_pem required", MsgType.AUTH, req_id, keep=False)
            if self._db.get_user_cert(username) is not None:
                return self._err(session, ErrorCode.USER_ALREADY_EXISTS, f"User '{username}' exists", MsgType.AUTH, req_id, keep=False)
            cert_pem = self._ca.issue_client_cert(username, pub_key)
        else:
            cert_pem = payload.get("cert_pem")
            if cert_pem is None:
                return self._err(session, ErrorCode.BAD_REQUEST, "cert_pem required", MsgType.AUTH, req_id, keep=False)

        if not isinstance(cert_pem, str) or not self._ca.verify_cert(cert_pem, expected_username=username):
            return self._err(session, ErrorCode.INVALID_CERT, "Certificate verification failed", MsgType.AUTH, req_id, keep=False)

        if not self._registry.reserve_syncing(username, session):
            return self._err(session, ErrorCode.ALREADY_ONLINE, f"User '{username}' already online", MsgType.AUTH, req_id, keep=False)

        ok = False
        try:
            self._db.upsert_user(username, cert_pem)
            session.username = username
            ack = make_ack(
                MsgType.AUTH,
                {
                    "username": username,
                    "cert_pem": cert_pem,
                    "users": self._user_list_entries(extra_online={username}),
                    "groups": self._db.list_user_groups(username),
                },
                request_id=req_id,
            )
            if not session.send(ack) or not self._flush_offline(session):
                return False
            if not self._registry.mark_online(username, session) or not self._flush_offline(session):
                return False
            ok = True
            self._broadcast_user_list(exclude=username)
            return True
        finally:
            if not ok:
                self._registry.unregister(username, session)
                session.username = None

    def _on_cert_fetch(self, session: ClientSession, payload: dict[str, Any], req_id: str | None) -> bool:
        sender = session.username
        assert sender is not None
        scope = payload.get("scope")

        if scope == "direct":
            target = payload.get("target_user")
            if not isinstance(target, str) or not target.strip():
                return self._err(session, ErrorCode.BAD_REQUEST, "target_user required", MsgType.CERT_FETCH, req_id)
            cert = self._db.get_user_cert(target)
            if cert is None:
                return self._err(session, ErrorCode.USER_NOT_FOUND, f"User '{target}' not found", MsgType.CERT_FETCH, req_id)
            resp = {"scope": "direct", "target": target, "certs": {target: cert}}
        elif scope == "group":
            group = self._get_authorized_group(session, payload, MsgType.CERT_FETCH, req_id)
            if group is None:
                return True
            others = [m for m in group["members"] if m != sender]
            certs = self._db.get_user_certs(others) if others else {}
            resp = {"scope": "group", "target": group["group_id"], "certs": certs, "members": list(group["members"])}
        elif scope == "broadcast":
            targets = [u for u in self._registry.online_usernames() if u != sender]
            certs = self._db.get_user_certs(targets) if targets else {}
            resp = {"scope": "broadcast", "target": None, "certs": certs}
        else:
            return self._err(session, ErrorCode.BAD_REQUEST, "Invalid CERT_FETCH scope", MsgType.CERT_FETCH, req_id)

        session.send(make_packet(MsgType.CERT_FETCH, resp, request_id=req_id))
        return True

    def _on_msg_direct(self, session: ClientSession, payload: dict[str, Any], req_id: str | None) -> bool:
        sender = session.username
        assert sender is not None
        recipient = payload.get("recipient")
        envelope = payload.get("envelope")

        if not isinstance(recipient, str) or not recipient.strip() or recipient == sender:
            return self._err(session, ErrorCode.BAD_REQUEST, "Valid recipient required", MsgType.MSG_DIRECT, req_id)
        if not isinstance(envelope, dict) or not envelope:
            return self._err(session, ErrorCode.BAD_REQUEST, "Non-empty envelope required", MsgType.MSG_DIRECT, req_id)
        if self._db.get_user_cert(recipient) is None:
            return self._err(session, ErrorCode.USER_NOT_FOUND, f"User '{recipient}' not found", MsgType.MSG_DIRECT, req_id)

        msg_id, delivered, ts = self._deliver(sender, recipient, None, MsgType.MSG_DIRECT, envelope)
        session.send(
            make_ack(
                MsgType.MSG_DIRECT,
                {"status": "delivered" if delivered else "queued_offline", "message_id": msg_id, "timestamp": ts},
                request_id=req_id,
            )
        )
        return True

    def _on_group_create(self, session: ClientSession, payload: dict[str, Any], req_id: str | None) -> bool:
        sender = session.username
        assert sender is not None
        raw_name = payload.get("group_name")
        raw_members = payload.get("members")

        if not isinstance(raw_name, str) or not (1 <= len(raw_name.strip()) <= 64):
            return self._err(session, ErrorCode.BAD_REQUEST, "group_name must be 1-64 chars", MsgType.GROUP_CREATE, req_id)
        if not isinstance(raw_members, list) or any(not isinstance(m, str) or not m.strip() for m in raw_members):
            return self._err(session, ErrorCode.BAD_REQUEST, "members must be a list of usernames", MsgType.GROUP_CREATE, req_id)

        group_name = raw_name.strip()
        members = sorted(set(raw_members) | {sender})
        if len(members) < 2:
            return self._err(session, ErrorCode.BAD_REQUEST, "At least 2 distinct members required", MsgType.GROUP_CREATE, req_id)
        for m in members:
            if self._db.get_user_cert(m) is None:
                return self._err(session, ErrorCode.USER_NOT_FOUND, f"User '{m}' not found", MsgType.GROUP_CREATE, req_id)

        group_id = self._db.create_group(group_name, sender, members)
        session.send(
            make_ack(
                MsgType.GROUP_CREATE,
                {"group_id": group_id, "group_name": group_name, "members": members},
                request_id=req_id,
            )
        )
        for m in members:
            if m != sender and (peer := self._registry.get_online(m)) is not None:
                peer.send(make_packet(MsgType.GROUP_LIST, {"groups": self._db.list_user_groups(m)}))
        return True

    def _on_msg_group(self, session: ClientSession, payload: dict[str, Any], req_id: str | None) -> bool:
        sender = session.username
        assert sender is not None
        group = self._get_authorized_group(session, payload, MsgType.MSG_GROUP, req_id)
        if group is None:
            return True
        envelope = payload.get("envelope")
        if not isinstance(envelope, dict) or not envelope:
            return self._err(session, ErrorCode.BAD_REQUEST, "Non-empty envelope required", MsgType.MSG_GROUP, req_id)

        delivered, offline, ids, ts = 0, 0, [], utc_now_iso()
        for member in group["members"]:
            if member == sender:
                continue
            mid, ok, ts = self._deliver(sender, member, group["group_id"], MsgType.MSG_GROUP, envelope)
            ids.append(mid)
            delivered += int(ok)
            offline += int(not ok)

        session.send(
            make_ack(
                MsgType.MSG_GROUP,
                {
                    "group_id": group["group_id"],
                    "status": "processed",
                    "delivered_count": delivered,
                    "offline_count": offline,
                    "message_ids": ids,
                    "timestamp": ts,
                },
                request_id=req_id,
            )
        )
        return True

    def _on_msg_broadcast(self, session: ClientSession, payload: dict[str, Any], req_id: str | None) -> bool:
        sender = session.username
        assert sender is not None
        envelope = payload.get("envelope")
        if not isinstance(envelope, dict) or not envelope:
            return self._err(session, ErrorCode.BAD_REQUEST, "Non-empty envelope required", MsgType.MSG_BROADCAST, req_id)

        targets = [u for u, _ in self._registry.snapshot_online(exclude=sender)]
        if not targets:
            audit_id, ts = str(uuid.uuid4()), utc_now_iso()
            self._db.save_message(audit_id, sender, None, None, str(MsgType.MSG_BROADCAST), envelope, 1, ts)
            delivered, offline, ids = 0, 0, [audit_id]
        else:
            delivered, offline, ids, ts = 0, 0, [], utc_now_iso()
            for u in targets:
                mid, ok, ts = self._deliver(sender, u, None, MsgType.MSG_BROADCAST, envelope)
                ids.append(mid)
                delivered += int(ok)
                offline += int(not ok)

        session.send(
            make_ack(
                MsgType.MSG_BROADCAST,
                {
                    "status": "processed",
                    "delivered_count": delivered,
                    "offline_count": offline,
                    "message_ids": ids,
                    "timestamp": ts,
                },
                request_id=req_id,
            )
        )
        return True

    def _on_offline_sync(self, session: ClientSession, payload: dict[str, Any], req_id: str | None) -> bool:
        self._flush_offline(session, send_if_empty=True, req_id=req_id)
        return True

    def _on_user_list(self, session: ClientSession, payload: dict[str, Any], req_id: str | None) -> bool:
        session.send(make_packet(MsgType.USER_LIST, {"users": self._user_list_entries()}, request_id=req_id))
        return True

    def _on_group_list(self, session: ClientSession, payload: dict[str, Any], req_id: str | None) -> bool:
        assert session.username is not None
        session.send(
            make_packet(MsgType.GROUP_LIST, {"groups": self._db.list_user_groups(session.username)}, request_id=req_id)
        )
        return True
