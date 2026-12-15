"""
Thread-Safe SQLite Veritabanı ve Çevrimdışı Mesaj Katmanı — server/database.py
1. Tablolar: users, groups, group_members, messages.
2. Tüm mesajlar düz metinyerine yalnızca şifreli zarf (envelope_json) ve deterministik SHA-256 özeti (message_hash) ile kaydedilir.
3. Çevrimdışı (offline) alıcıların mesajları delivered=0 olarak saklanır; kullanıcı bağlandığında FIFO sırasıyla çekilip delivered=1 olarak güncellenir.
4. Çoklu iş parçacıklı (threading) TCP sunucusu için RLock + SQLite WAL modu ile tam eşzamanlılık güvenliği sağlar.
"""

from __future__ import annotations

import datetime
import json
from pathlib import Path
import sqlite3
import threading
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from crypto.hashing import hash_envelope, verify_envelope_hash


def _utc_now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _extract_cert_metadata(cert_pem: str) -> tuple[str | None, str | None]:
    """
    Gerçek bir PEM X.509 sertifikasından (public_key_pem, hex_serial) çıkarır.
    Test ortamındaki sentetik sertifika dizgelerinde hata fırlatmadan (None, None) döner.
    """
    if "BEGIN CERTIFICATE" not in cert_pem:
        return None, None
    try:
        cert = x509.load_pem_x509_certificate(cert_pem.encode("utf-8"))
        pub_pem = (
            cert.public_key()
            .public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo,
            )
            .decode("utf-8")
        )
        serial_hex = format(cert.serial_number, "x")
        return pub_pem, serial_hex
    except ValueError:
        return None, None

#SQLite tabanlı kullanıcı, grup, şifreli mesaj zarfı ve çevrimdışı kuyruk yöneticisi.
class Database:
    

    FORBIDDEN_PLAINTEXT_KEYS = frozenset({"plaintext", "plain_text", "unencrypted_text"})

    def __init__(self, db_path: str | Path = "data/chat.db") -> None:
        self.db_path = str(db_path)
        if self.db_path != ":memory:":
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)

        self._lock = threading.RLock()
        self._closed = False
        self._conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row

        with self._lock:
            self._conn.execute("PRAGMA foreign_keys = ON;")
            self._conn.execute("PRAGMA busy_timeout = 5000;")
            if self.db_path != ":memory:":
                self._conn.execute("PRAGMA journal_mode = WAL;")
            self._init_schema()
    
    #Görev planındaki 4 temel SQLite tablosunu ve performans indeksini oluşturur.
    def _init_schema(self) -> None:
        
        with self._conn:
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS users (
                    username       TEXT PRIMARY KEY,
                    cert_pem       TEXT NOT NULL,
                    public_key_pem TEXT,
                    cert_serial    TEXT,
                    created_at     TEXT NOT NULL,
                    updated_at     TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS groups (
                    group_id   INTEGER PRIMARY KEY AUTOINCREMENT,
                    group_name TEXT NOT NULL,
                    created_by TEXT NOT NULL REFERENCES users(username),
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS group_members (
                    group_id INTEGER NOT NULL REFERENCES groups(group_id) ON DELETE CASCADE,
                    username TEXT NOT NULL REFERENCES users(username) ON DELETE CASCADE,
                    added_at TEXT NOT NULL,
                    PRIMARY KEY (group_id, username)
                );

                CREATE TABLE IF NOT EXISTS messages (
                    seq           INTEGER PRIMARY KEY AUTOINCREMENT,
                    message_id    TEXT NOT NULL UNIQUE,
                    msg_type      TEXT NOT NULL,
                    sender        TEXT NOT NULL REFERENCES users(username),
                    recipient     TEXT REFERENCES users(username),
                    group_id      INTEGER REFERENCES groups(group_id),
                    envelope_json TEXT NOT NULL,
                    message_hash  TEXT NOT NULL,
                    delivered     INTEGER NOT NULL DEFAULT 0 CHECK (delivered IN (0, 1)),
                    timestamp     TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_messages_recipient_delivered
                    ON messages (recipient, delivered, seq);
                """
            )

    # --- Kullanıcı ve Sertifika İşlemleri ---
    #Yeni kullanıcıysa ekler, önceden varsa sertifikasını günceller
    def upsert_user(self, username: str, cert_pem: str) -> None:
        """Kullanıcıyı ve X.509 sertifikasını kaydeder; zaten varsa sertifikasını günceller."""
        if not isinstance(username, str) or not username.strip():
            raise ValueError("Kullanıcı adı boş olamaz.")
        if not isinstance(cert_pem, str) or not cert_pem.strip():
            raise ValueError("Sertifika PEM metni boş olamaz.")

        clean_user = username.strip()
        pub_pem, serial_hex = _extract_cert_metadata(cert_pem)
        now = _utc_now_iso()

        with self._lock, self._conn:
            self._conn.execute(
                """
                INSERT INTO users (username, cert_pem, public_key_pem, cert_serial, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(username) DO UPDATE SET
                    cert_pem       = excluded.cert_pem,
                    public_key_pem = excluded.public_key_pem,
                    cert_serial    = excluded.cert_serial,
                    updated_at     = excluded.updated_at
                """,
                (clean_user, cert_pem, pub_pem, serial_hex, now, now),
            )

    def get_user_cert(self, username: str) -> str | None:
        """Tek bir kullanıcının kayıtlı X.509 sertifikasını döndürür (yoksa None)."""
        if not isinstance(username, str) or not username.strip():
            return None
        with self._lock:
            row = self._conn.execute(
                "SELECT cert_pem FROM users WHERE username = ?",
                (username.strip(),),
            ).fetchone()
            return str(row["cert_pem"]) if row is not None else None

    def get_user_certs(self, usernames: list[str]) -> dict[str, str]:
        """Verilen kullanıcı listesi için {username: cert_pem} sözlüğü döndürür."""
        clean_names = [u.strip() for u in usernames if isinstance(u, str) and u.strip()]
        if not clean_names:
            return {}
        placeholders = ",".join("?" for _ in clean_names)
        query = f"SELECT username, cert_pem FROM users WHERE username IN ({placeholders})"
        with self._lock:
            rows = self._conn.execute(query, clean_names).fetchall()
            return {str(r["username"]): str(r["cert_pem"]) for r in rows}

    #Kayıtlı tüm kullanıcı adlarını alfabetik sırayla döndürür.
    def list_users(self) -> list[str]:
        with self._lock:
            if self._closed:
                return []
            rows = self._conn.execute(
                "SELECT username FROM users ORDER BY username ASC"
            ).fetchall()
            return [str(r["username"]) for r in rows]

    # --- Grup ve Üyelik İşlemleri ---

    #Grubu groups tablosuna, tüm üyeleri group_members tablosuna yazar ve grup numarasını (int group_id) döndürür.
    def create_group(self, group_name: str, creator: str, members: list[str]) -> int:
        """Yeni bir grup ve grup üyelerini kaydedip oluşturulan tam sayı group_id değerini döndürür."""
        if not isinstance(group_name, str) or not group_name.strip():
            raise ValueError("Grup adı boş olamaz.")
        if not isinstance(creator, str) or not creator.strip():
            raise ValueError("Grup kurucusu boş olamaz.")

        clean_creator = creator.strip()
        clean_name = group_name.strip()
        all_members = sorted(
            {m.strip() for m in members if isinstance(m, str) and m.strip()}
            | {clean_creator}
        )
        now = _utc_now_iso()

        with self._lock, self._conn:
            cursor = self._conn.execute(
                "INSERT INTO groups (group_name, created_by, created_at) VALUES (?, ?, ?)",
                (clean_name, clean_creator, now),
            )
            group_id = int(cursor.lastrowid)  # type: ignore[arg-type]
            self._conn.executemany(
                "INSERT INTO group_members (group_id, username, added_at) VALUES (?, ?, ?)",
                [(group_id, member, now) for member in all_members],
            )
            return group_id
    #Grupta kimlerin olduğunu döndürür.
    def get_group(self, group_id: int) -> dict[str, Any] | None:
        """group_id ile grup bilgisini ve alfabetik üye listesini döndürür (yoksa None)."""
        if isinstance(group_id, bool) or not isinstance(group_id, int):
            return None

        with self._lock:
            group_row = self._conn.execute(
                "SELECT group_id, group_name FROM groups WHERE group_id = ?",
                (group_id,),
            ).fetchone()
            if group_row is None:
                return None

            member_rows = self._conn.execute(
                "SELECT username FROM group_members WHERE group_id = ? ORDER BY username ASC",
                (group_id,),
            ).fetchall()
            return {
                "group_id": int(group_row["group_id"]),
                "group_name": str(group_row["group_name"]),
                "members": [str(r["username"]) for r in member_rows],
            }
    
    #Bir kullanıcının hangi gruplara üye olduğunu döndürür.
    def list_user_groups(self, username: str) -> list[dict[str, Any]]:
        """Kullanıcının üye olduğu tüm grupları group_id sırasıyla döndürür."""
        if not isinstance(username, str) or not username.strip():
            return []

        with self._lock:
            group_rows = self._conn.execute(
                """
                SELECT g.group_id, g.group_name
                FROM groups g
                JOIN group_members gm ON gm.group_id = g.group_id
                WHERE gm.username = ?
                ORDER BY g.group_id ASC
                """,
                (username.strip(),),
            ).fetchall()

            result: list[dict[str, Any]] = []
            for g_row in group_rows:
                gid = int(g_row["group_id"])
                m_rows = self._conn.execute(
                    "SELECT username FROM group_members WHERE group_id = ? ORDER BY username ASC",
                    (gid,),
                ).fetchall()
                result.append(
                    {
                        "group_id": gid,
                        "group_name": str(g_row["group_name"]),
                        "members": [str(r["username"]) for r in m_rows],
                    }
                )
            return result

    # --- Şifreli Mesaj, SHA-256 Hash ve Çevrimdışı Teslim İşlemleri ---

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
        """
        Şifreli mesaj zarfını ve kanonik SHA-256 özetini (message_hash) kaydeder.

        Güvenlik Kuralları:
        - Zarf içinde düz metin alanı (plaintext vb.) bulunmasına izin verilmez.
        - Zarf kendi içinde 'envelope_hash' taşıyorsa bütünlüğü (verify_envelope_hash) doğrulanır.
        """
        if not isinstance(envelope, dict) or not envelope:
            raise ValueError("Mesaj zarfı boş olmayan bir sözlük (dict) olmalıdır.")

        forbidden = self.FORBIDDEN_PLAINTEXT_KEYS.intersection(envelope.keys())
        if forbidden:
            raise ValueError(
                f"Güvenlik ihlali: Veritabanına düz metin alanı kaydedilemez ({sorted(forbidden)})."
            )

        if "envelope_hash" in envelope and not verify_envelope_hash(envelope):
            raise ValueError("Zarfın SHA-256 bütünlük doğrulaması başarısız.")

        msg_hash = hash_envelope(envelope)
        envelope_json = json.dumps(
            envelope,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        )
        delivered_flag = 1 if delivered else 0

        with self._lock, self._conn:
            self._conn.execute(
                """
                INSERT INTO messages (
                    message_id, msg_type, sender, recipient, group_id,
                    envelope_json, message_hash, delivered, timestamp
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    message_id,
                    msg_type,
                    sender,
                    recipient,
                    group_id,
                    envelope_json,
                    msg_hash,
                    delivered_flag,
                    timestamp,
                ),
            )
    
    #Kullanıcının çevrimdışıyken biriken (delivered=0) mesajlarını FIFO sırasıyla döndürür.
    def get_undelivered_messages(self, username: str) -> list[dict[str, Any]]:
       
        if not isinstance(username, str) or not username.strip():
            return []

        with self._lock:
            rows = self._conn.execute(
                """
                SELECT message_id, msg_type, sender, recipient, group_id, envelope_json, timestamp
                FROM messages
                WHERE recipient = ? AND delivered = 0
                ORDER BY timestamp ASC, seq ASC
                """,
                (username.strip(),),
            ).fetchall()

            return [
                {
                    "message_id": str(r["message_id"]),
                    "msg_type": str(r["msg_type"]),
                    "sender": str(r["sender"]),
                    "recipient": str(r["recipient"]) if r["recipient"] is not None else None,
                    "group_id": int(r["group_id"]) if r["group_id"] is not None else None,
                    "envelope": json.loads(str(r["envelope_json"])),
                    "timestamp": str(r["timestamp"]),
                }
                for r in rows
            ]
    
    #Çevrimdışı senkronizasyonla teslim edilen mesajları delivered=1 olarak günceller.
    def mark_messages_delivered(self, message_ids: list[str]) -> None:
        
        clean_ids = [mid for mid in message_ids if isinstance(mid, str) and mid]
        if not clean_ids:
            return
        placeholders = ",".join("?" for _ in clean_ids)
        query = f"UPDATE messages SET delivered = 1 WHERE message_id IN ({placeholders})"
        with self._lock, self._conn:
            self._conn.execute(query, clean_ids)

    #Birim testleri ve denetim için veritabanındaki mesaj kaydını (SHA-256 hash dahil) döndürür.
    def get_stored_message(self, message_id: str) -> dict[str, Any] | None:

        with self._lock:
            row = self._conn.execute(
                """
                SELECT message_id, msg_type, sender, recipient, group_id,
                       envelope_json, message_hash, delivered, timestamp
                FROM messages
                WHERE message_id = ?
                """,
                (message_id,),
            ).fetchone()
            if row is None:
                return None
            return {
                "message_id": str(row["message_id"]),
                "msg_type": str(row["msg_type"]),
                "sender": str(row["sender"]),
                "recipient": str(row["recipient"]) if row["recipient"] is not None else None,
                "group_id": int(row["group_id"]) if row["group_id"] is not None else None,
                "envelope": json.loads(str(row["envelope_json"])),
                "message_hash": str(row["message_hash"]),
                "delivered": int(row["delivered"]),
                "timestamp": str(row["timestamp"]),
            }
    
    #SQLite bağlantısını güvenli biçimde kapatır.
    def close(self) -> None:
      
        with self._lock:
            if not self._closed:
                self._closed = True
                self._conn.close()

    def __enter__(self) -> Database:
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.close()
