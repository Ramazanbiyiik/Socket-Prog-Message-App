"""2. kişinin DB/CA modülleri olmadan sunucuyu bellek-içi mock ile çalıştırır."""

from __future__ import annotations

import argparse

from common.protocol import DEFAULT_HOST, DEFAULT_PORT
from server.main import create_server
from server.tcp_server import TCPServer
from tests.mocks import FakeCA, FakeDatabase


def build_mock_server(
    host: str = DEFAULT_HOST,
    port: int = DEFAULT_PORT,
    *,
    poll_timeout: float = 0.5,
) -> tuple[TCPServer, FakeDatabase]:
    db = FakeDatabase()
    ca = FakeCA()
    return create_server(host, port, db, ca, poll_timeout=poll_timeout), db


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Mock DB/CA ile TCP sunucu başlatıcı")
    parser.add_argument("--host", default=DEFAULT_HOST)
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    args = parser.parse_args(argv)

    server, db = build_mock_server(args.host, args.port)
    try:
        print(f"Mock TCP sunucu çalışıyor: {args.host}:{args.port} (Durdurmak için Ctrl+C)")
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nSunucu kapatılıyor...")
    finally:
        server.stop()
        db.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
