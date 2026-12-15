"""Çoklu iş parçacıklı (threading) gerçek zamanlı TCP sunucu ve oturum kayıt defteri."""

from __future__ import annotations

import logging
import socket
import threading
import time
from typing import Any, cast

from common.protocol import ProtocolError, make_error, recv_packet, send_packet
from server.router import ClientSession, ErrorCode, MessageRouter

logger = logging.getLogger(__name__)


def _close_socket(sock: socket.socket) -> None:
    try:
        sock.close()
    except OSError:
        pass


class ClientConnection:
    """Tek bir istemci TCP soketini iş parçacığı güvenli biçimde sarar."""

    def __init__(self, sock: socket.socket, address: tuple[str, int]) -> None:
        self.sock = sock
        self.address = address
        self.username: str | None = None
        self._send_lock = threading.Lock()
        self._state_lock = threading.Lock()
        self._closed = False

    def send(self, packet: dict[str, Any]) -> bool:
        """Çerçeveyi atomik gönderir; soket hatasında yarım çerçeveyi önlemek için kapatır."""
        should_close = False
        with self._send_lock:
            with self._state_lock:
                if self._closed:
                    return False
            try:
                send_packet(self.sock, packet)
                return True
            except ProtocolError as exc:
                logger.debug("ProtocolError sending to %s: %s", self.address, exc)
                return False
            except OSError as exc:
                logger.debug("OSError sending to %s: %s", self.address, exc)
                should_close = True

        if should_close:
            self.close()
        return False

    def close(self) -> None:
        with self._state_lock:
            if self._closed:
                return
            self._closed = True
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        _close_socket(self.sock)


class ClientRegistry:
    """Aktif kullanıcıları (syncing -> online) kilit güvenli biçimde yönetir."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._entries: dict[str, tuple[str, ClientSession]] = {}

    @property
    def online_clients(self) -> dict[str, ClientConnection]:
        with self._lock:
            return cast(
                dict[str, ClientConnection],
                {u: s for u, (st, s) in self._entries.items() if st == "online"},
            )

    def reserve_syncing(self, username: str, session: ClientSession) -> bool:
        with self._lock:
            if username in self._entries:
                return False
            self._entries[username] = ("syncing", session)
            return True

    def mark_online(self, username: str, session: ClientSession) -> bool:
        with self._lock:
            entry = self._entries.get(username)
            if entry is None or entry[1] is not session:
                return False
            self._entries[username] = ("online", session)
            return True

    def unregister(self, username: str, session: ClientSession) -> bool:
        with self._lock:
            entry = self._entries.get(username)
            if entry is None or entry[1] is not session:
                return False
            del self._entries[username]
            return True

    def get_online(self, username: str) -> ClientSession | None:
        with self._lock:
            entry = self._entries.get(username)
            return entry[1] if entry is not None and entry[0] == "online" else None

    def online_usernames(self) -> list[str]:
        with self._lock:
            return sorted(u for u, (st, _) in self._entries.items() if st == "online")

    def snapshot_online(self, exclude: str | None = None) -> list[tuple[str, ClientSession]]:
        with self._lock:
            return [
                (u, s)
                for u, (st, s) in sorted(self._entries.items())
                if st == "online" and u != exclude
            ]


class TCPServer:
    """İstemci başına iş parçacığı açan, düşük gecikmeli (TCP_NODELAY) TCP sunucu."""

    def __init__(
        self,
        host: str,
        port: int,
        router: MessageRouter,
        registry: ClientRegistry,
        poll_timeout: float = 0.5,
    ) -> None:
        if poll_timeout <= 0:
            raise ValueError("poll_timeout must be positive")
        self._host = host
        self._port = port
        self._router = router
        self._registry = registry
        self._poll_timeout = poll_timeout

        self._stop_event = threading.Event()
        self._ready_event = threading.Event()
        self._conn_lock = threading.Lock()
        self._server_sock: socket.socket | None = None
        self._bound_port = port
        self._active_connections: set[ClientConnection] = set()
        self._client_threads: set[threading.Thread] = set()
        self._server_thread: threading.Thread | None = None
        self._startup_error: BaseException | None = None

    @property
    def bound_port(self) -> int:
        with self._conn_lock:
            return self._bound_port

    def serve_forever(self) -> None:
        server_sock: socket.socket | None = None
        try:
            server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            server_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            server_sock.bind((self._host, self._port))
            server_sock.listen(128)
            server_sock.settimeout(self._poll_timeout)
            with self._conn_lock:
                should_run = not self._stop_event.is_set()
                if should_run:
                    self._server_sock = server_sock
                    self._bound_port = server_sock.getsockname()[1]
        except BaseException as exc:
            self._startup_error = exc
            if server_sock is not None:
                _close_socket(server_sock)
            self._ready_event.set()
            raise

        self._ready_event.set()
        try:
            if should_run:
                self._accept_loop(server_sock)
        finally:
            with self._conn_lock:
                if self._server_sock is server_sock:
                    self._server_sock = None
            _close_socket(server_sock)
            self.stop()

    def start_background(self) -> None:
        with self._conn_lock:
            if self._server_thread is not None and self._server_thread.is_alive():
                raise RuntimeError("TCPServer is already running")
            self._stop_event.clear()
            self._ready_event.clear()
            self._startup_error = None
            thread = threading.Thread(target=self._run_bg, name="tcp-accept", daemon=True)
            self._server_thread = thread
            thread.start()

        self._ready_event.wait()
        if self._startup_error is not None:
            thread.join(timeout=1.0)
            raise self._startup_error

    def stop(self) -> None:
        self._stop_event.set()
        with self._conn_lock:
            server_sock = self._server_sock
            self._server_sock = None
            connections = list(self._active_connections)
            client_threads = list(self._client_threads)
            server_thread = self._server_thread

        if server_sock is not None:
            _close_socket(server_sock)
        for conn in connections:
            conn.close()

        deadline = time.monotonic() + max(self._poll_timeout * 4.0, 1.0)
        current = threading.current_thread()
        for thread in [server_thread, *client_threads]:
            if thread is not None and thread is not current and thread.is_alive():
                thread.join(timeout=max(deadline - time.monotonic(), 0.05))

    def __enter__(self) -> TCPServer:
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.stop()

    def _run_bg(self) -> None:
        try:
            self.serve_forever()
        except BaseException:
            if self._startup_error is None:
                logger.exception("Unhandled error in TCPServer thread")
            self._ready_event.set()

    def _accept_loop(self, server_sock: socket.socket) -> None:
        while not self._stop_event.is_set():
            try:
                client_sock, address = server_sock.accept()
            except TimeoutError:
                continue
            except OSError:
                break

            client_sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            client_sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
            client_sock.settimeout(self._poll_timeout)

            conn = ClientConnection(client_sock, address)
            thread = threading.Thread(target=self._handle_client, args=(conn,), daemon=True)
            with self._conn_lock:
                if self._stop_event.is_set():
                    started = False
                else:
                    self._active_connections.add(conn)
                    self._client_threads.add(thread)
                    thread.start()
                    started = True

            if not started:
                conn.close()
                break

    def _handle_client(self, conn: ClientConnection) -> None:
        try:
            while not self._stop_event.is_set():
                try:
                    packet = recv_packet(conn.sock)
                except TimeoutError:
                    continue
                except ProtocolError as exc:
                    conn.send(make_error(ErrorCode.BAD_REQUEST, str(exc)))
                    break
                except OSError:
                    break

                if packet is None or not self._router.handle_packet(conn, packet):
                    break
        finally:
            with self._conn_lock:
                self._active_connections.discard(conn)
                self._client_threads.discard(threading.current_thread())
            conn.close()
            if conn.username is not None and self._registry.unregister(conn.username, conn):
                try:
                    self._router.handle_disconnect(conn.username)
                except Exception:
                    logger.exception("Error handling disconnect for %s", conn.username)
