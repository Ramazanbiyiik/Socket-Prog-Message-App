"""[4-byte big-endian uzunluk (!I)][UTF-8 JSON] çerçeveleme protokolü."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import StrEnum
import json
import socket
import struct
from typing import Any

HEADER_FORMAT = "!I"
HEADER_SIZE = struct.calcsize(HEADER_FORMAT)
MAX_PACKET_SIZE = 4 * 1024 * 1024  # 4 MiB
DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 5555


class MsgType(StrEnum):
    AUTH = "AUTH"
    CERT_FETCH = "CERT_FETCH"
    MSG_DIRECT = "MSG_DIRECT"
    GROUP_CREATE = "GROUP_CREATE"
    MSG_GROUP = "MSG_GROUP"
    MSG_BROADCAST = "MSG_BROADCAST"
    OFFLINE_SYNC = "OFFLINE_SYNC"
    USER_LIST = "USER_LIST"
    GROUP_LIST = "GROUP_LIST"
    ACK = "ACK"
    ERROR = "ERROR"


AUTH = MsgType.AUTH
CERT_FETCH = MsgType.CERT_FETCH
MSG_DIRECT = MsgType.MSG_DIRECT
GROUP_CREATE = MsgType.GROUP_CREATE
MSG_GROUP = MsgType.MSG_GROUP
MSG_BROADCAST = MsgType.MSG_BROADCAST
OFFLINE_SYNC = MsgType.OFFLINE_SYNC
USER_LIST = MsgType.USER_LIST
GROUP_LIST = MsgType.GROUP_LIST
ACK = MsgType.ACK
ERROR = MsgType.ERROR


class ProtocolError(Exception):
    """Temel protokol hatası."""


class ConnectionClosedError(ProtocolError):
    """Çerçeve ortasında bağlantı kopması veya zaman aşımı."""


class FrameTooLargeError(ProtocolError):
    """Çerçeve uzunluğu 0 veya MAX_PACKET_SIZE üzerinde."""


class InvalidPacketError(ProtocolError):
    """Geçersiz UTF-8, bozuk JSON veya eksik 'type' alanı."""


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def make_packet(
    msg_type: str,
    payload: dict[str, Any] | None = None,
    request_id: str | None = None,
) -> dict[str, Any]:
    return {
        "type": str(msg_type),
        "request_id": request_id,
        "timestamp": utc_now_iso(),
        "payload": dict(payload) if payload is not None else {},
    }


def make_ack(
    ref_type: str,
    payload: dict[str, Any] | None = None,
    request_id: str | None = None,
) -> dict[str, Any]:
    data = dict(payload) if payload is not None else {}
    data["ref_type"] = str(ref_type)
    return make_packet(MsgType.ACK, data, request_id=request_id)


def make_error(
    code: str,
    message: str,
    ref_type: str | None = None,
    request_id: str | None = None,
) -> dict[str, Any]:
    return make_packet(
        MsgType.ERROR,
        {
            "code": str(code),
            "message": message,
            "ref_type": str(ref_type) if ref_type is not None else None,
        },
        request_id=request_id,
    )


def _validate_packet(obj: Any) -> dict[str, Any]:
    if not isinstance(obj, dict):
        raise InvalidPacketError("Packet root must be a JSON object")
    msg_type = obj.get("type")
    if not isinstance(msg_type, str) or not msg_type.strip():
        raise InvalidPacketError("Packet must include a non-empty string 'type'")
    return obj


def _recv_exact(sock: socket.socket, n: int, *, allow_clean_eof: bool) -> bytes | None:
    """TCP bayt akışından tam n bayt okur; parçalama ve EOF durumlarını yönetir."""
    buf = bytearray()
    while len(buf) < n:
        try:
            chunk = sock.recv(n - len(buf))
        except TimeoutError:
            if allow_clean_eof and not buf:
                raise
            raise ConnectionClosedError("Socket timed out mid-frame") from None
        if not chunk:
            if allow_clean_eof and not buf:
                return None
            raise ConnectionClosedError("Socket closed mid-frame")
        buf.extend(chunk)
    return bytes(buf)


def send_packet(sock: socket.socket, packet: dict[str, Any]) -> None:
    validated = _validate_packet(packet)
    try:
        body = json.dumps(validated, ensure_ascii=False).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise InvalidPacketError(f"Packet is not JSON-serializable: {exc}") from exc

    if not (0 < len(body) <= MAX_PACKET_SIZE):
        raise FrameTooLargeError(f"Frame size {len(body)} out of range (1..{MAX_PACKET_SIZE})")

    sock.sendall(struct.pack(HEADER_FORMAT, len(body)) + body)


def recv_packet(sock: socket.socket) -> dict[str, Any] | None:
    header = _recv_exact(sock, HEADER_SIZE, allow_clean_eof=True)
    if header is None:
        return None

    (length,) = struct.unpack(HEADER_FORMAT, header)
    if not (0 < length <= MAX_PACKET_SIZE):
        raise FrameTooLargeError(f"Frame size {length} out of range (1..{MAX_PACKET_SIZE})")

    body = _recv_exact(sock, length, allow_clean_eof=False)
    if body is None:
        raise ConnectionClosedError("Socket closed mid-frame")

    try:
        obj = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise InvalidPacketError(f"Malformed UTF-8 or JSON payload: {exc}") from exc

    return _validate_packet(obj)
