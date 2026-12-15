"""Üretim giriş noktası: 2. kişinin Database ve CAManager sınıflarını TCP sunucuya bağlar."""

from __future__ import annotations

import argparse
import logging
import sys
from typing import Any

from common.protocol import DEFAULT_HOST, DEFAULT_PORT
from server.router import CAPort, DatabasePort, MessageRouter
from server.tcp_server import ClientRegistry, TCPServer

logger = logging.getLogger(__name__)


def create_server(
    host: str,
    port: int,
    db: DatabasePort,
    ca: CAPort,
    *,
    poll_timeout: float = 0.5,
) -> TCPServer:
    registry = ClientRegistry()
    router = MessageRouter(db, ca, registry)
    return TCPServer(host, port, router, registry, poll_timeout=poll_timeout)


def load_production_dependencies(
    db_path: str = "data/chat.db",
    ca_dir: str = "data/ca",
) -> tuple[Any, Any]:
    try:
        from ca.ca_manager import CAManager
        from server.database import Database
    except ImportError as exc:
        raise RuntimeError(
            "2. kişinin 'server.database' ve 'ca.ca_manager' modülleri henüz projede yok "
            f"({exc}). Bağımsız deneme için: python -m scripts.run_mock_server"
        ) from exc
    return Database(db_path), CAManager(ca_dir)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="BSM-451 E2EE TCP Mesajlaşma Sunucusu")
    parser.add_argument("--host", default=DEFAULT_HOST)
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    parser.add_argument("--db-path", default="data/chat.db")
    parser.add_argument("--ca-dir", default="data/ca")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        db, ca = load_production_dependencies(db_path=args.db_path, ca_dir=args.ca_dir)
    except RuntimeError as exc:
        print(f"Hata: {exc}", file=sys.stderr)
        return 1

    server = create_server(args.host, args.port, db, ca)
    try:
        print(f"TCP sunucu dinliyor: {args.host}:{args.port}")
        server.serve_forever()
    except KeyboardInterrupt:
        logger.info("Sunucu kapatılıyor")
    finally:
        server.stop()
        close_fn = getattr(db, "close", None)
        if callable(close_fn):
            close_fn()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
