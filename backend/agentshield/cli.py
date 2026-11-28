import argparse
import json
import sys
from dataclasses import asdict
from pathlib import Path

from agentshield.core.config import Settings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="agentshield")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("serve", help="run the API server")
    verify = sub.add_parser("verify-log", help="verify the event hash chain")
    verify.add_argument("--db", type=Path, help="database path (default: data dir)")
    verify.add_argument("--head-seq", type=int, help="anchored head sequence number")
    verify.add_argument("--head-hash", help="anchored head hash")
    args = parser.parse_args(argv)
    settings = Settings.from_env()

    if args.command == "serve":
        import uvicorn

        from agentshield.api.app import create_app

        uvicorn.run(create_app(settings), host=settings.host, port=settings.port)
        return 0

    from agentshield.blackbox.store import ChainHead, EventStore
    from agentshield.core.db import Database

    path = args.db or settings.db_path
    if not Path(path).is_file():
        print(f"database not found: {path}", file=sys.stderr)
        return 2
    if (args.head_seq is None) != (args.head_hash is None):
        print("--head-seq and --head-hash must be given together", file=sys.stderr)
        return 2
    anchor = ChainHead(args.head_seq, args.head_hash) if args.head_seq is not None else None
    db = Database(path)
    try:
        result = EventStore(db).verify(anchor)
    finally:
        db.close()
    print(json.dumps(asdict(result)))
    return 0 if result.ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
