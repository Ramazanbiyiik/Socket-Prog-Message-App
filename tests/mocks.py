"""Thread-safe in-memory fakes for socketless unit tests and dev mock server."""

from __future__ import annotations

import copy
import hashlib
import json
import threading
from typing import Any, Callable


class FakeCA:
    """Deterministic in-memory CertificateAuthority test double."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._counter = 0

    def issue_client_cert(self, username: str, public_key_pem: str) -> str:
        """Issue a deterministic test certificate token bound to username."""
        with self._lock:
            self._counter += 1
            token = self._counter
        return f"FAKE-CERT:{username}:{token}"

    def verify_cert(self, cert_pem: str, expected_username: str | None = None) -> bool:
        """Verify FAKE-CERT:<username>:<token> structure and optional owner."""
        if not isinstance(cert_pem, str) or not cert_pem.startswith("FAKE-CERT:"):
            return False
        parts = cert_pem.split(":")
        if len(parts) != 3 or any(not part for part in parts):
            return False
        if expected_username is not None and parts[1] != expected_username:
            return False
        return True


class FakeDatabase:
    """Thread-safe in-memory UserStore, GroupStore, and MessageStore test double."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._users: dict[str, str] = {}
        self._groups: dict[int, dict[str, Any]] = {}
        self._next_group_id = 1
        self.all_messages: list[dict[str, Any]] = []

    def upsert_user(self, username: str, cert_pem: str) -> None:
        with self._lock:
            self._users[username] = cert_pem

    def get_user_cert(self, username: str) -> str | None:
        with self._lock:
            return self._users.get(username)

    def get_user_certs(self, usernames: list[str]) -> dict[str, str]:
        with self._lock:
            return {u: self._users[u] for u in usernames if u in self._users}

    def list_users(self) -> list[str]:
        with self._lock:
            return sorted(self._users.keys())

    def create_group(self, group_name: str, creator: str, members: list[str]) -> int:
        with self._lock:
            group_id = self._next_group_id
            self._next_group_id += 1
            sorted_members = sorted(set(members) | {creator})
            self._groups[group_id] = {
                "group_id": group_id,
                "group_name": group_name,
                "members": sorted_members,
            }
            return group_id

    def get_group(self, group_id: int) -> dict[str, Any] | None:
        with self._lock:
            group = self._groups.get(group_id)
            if group is None:
                return None
            return {
                "group_id": group["group_id"],
                "group_name": group["group_name"],
                "members": list(group["members"]),
            }

    def list_user_groups(self, username: str) -> list[dict[str, Any]]:
        with self._lock:
            return [
                {
                    "group_id": g["group_id"],
                    "group_name": g["group_name"],
                    "members": list(g["members"]),
                }
                for _, g in sorted(self._groups.items())
                if username in g["members"]
            ]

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
    ) -> None:
        envelope_json = json.dumps(envelope, ensure_ascii=False, sort_keys=True)
        msg_hash = hashlib.sha256(envelope_json.encode("utf-8")).hexdigest()
        record = {
            "message_id": message_id,
            "msg_type": msg_type,
            "sender": sender,
            "recipient": recipient,
            "group_id": group_id,
            "envelope": copy.deepcopy(envelope),
            "msg_hash": msg_hash,
            "delivered": delivered,
            "timestamp": timestamp,
        }
        with self._lock:
            self.all_messages.append(record)

    def get_undelivered_messages(self, username: str) -> list[dict[str, Any]]:
        with self._lock:
            return [
                {
                    "message_id": m["message_id"],
                    "msg_type": m["msg_type"],
                    "sender": m["sender"],
                    "recipient": m["recipient"],
                    "group_id": m["group_id"],
                    "envelope": copy.deepcopy(m["envelope"]),
                    "timestamp": m["timestamp"],
                }
                for m in self.all_messages
                if m["recipient"] == username and m["delivered"] == 0
            ]

    def mark_messages_delivered(self, message_ids: list[str]) -> None:
        if not message_ids:
            return
        target_ids = set(message_ids)
        with self._lock:
            for msg in self.all_messages:
                if msg["message_id"] in target_ids:
                    msg["delivered"] = 1

    def close(self) -> None:
        """No-op close matching production Database.close()."""
        return None


class FakeSession:
    """In-memory ClientSession test double recording outbound packets."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.username: str | None = None
        self.sent_packets: list[dict[str, Any]] = []
        self.fail_next_send: bool = False
        self.on_send: Callable[[dict[str, Any]], None] | None = None

    def send(self, packet: dict[str, Any]) -> bool:
        with self._lock:
            if self.fail_next_send:
                self.fail_next_send = False
                return False
            pkt_copy = copy.deepcopy(packet)
            self.sent_packets.append(pkt_copy)
            hook = self.on_send
        if hook is not None:
            hook(pkt_copy)
        return True


class FakeSessionRegistry:
    """Thread-safe in-memory SessionRegistry supporting syncing -> online transitions."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._entries: dict[str, tuple[str, Any]] = {}

    def reserve_syncing(self, username: str, session: Any) -> bool:
        with self._lock:
            if username in self._entries:
                return False
            self._entries[username] = ("syncing", session)
            return True

    def mark_online(self, username: str, session: Any) -> bool:
        with self._lock:
            entry = self._entries.get(username)
            if entry is None or entry[1] is not session:
                return False
            self._entries[username] = ("online", session)
            return True

    def unregister(self, username: str, session: Any) -> bool:
        with self._lock:
            entry = self._entries.get(username)
            if entry is None or entry[1] is not session:
                return False
            del self._entries[username]
            return True

    def get_online(self, username: str) -> Any | None:
        with self._lock:
            entry = self._entries.get(username)
            if entry is not None and entry[0] == "online":
                return entry[1]
            return None

    def online_usernames(self) -> list[str]:
        with self._lock:
            return sorted(
                username
                for username, (state, _) in self._entries.items()
                if state == "online"
            )

    def snapshot_online(self, exclude: str | None = None) -> list[tuple[str, Any]]:
        with self._lock:
            return [
                (username, session)
                for username, (state, session) in sorted(self._entries.items())
                if state == "online" and username != exclude
            ]
