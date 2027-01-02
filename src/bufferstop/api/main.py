"""Command line: bufferstop-api [--host HOST] [--port PORT] [--migrate] [--verify-log]"""

import argparse
import os
import sys
from importlib.metadata import version

import uvicorn
from sqlalchemy.exc import SQLAlchemyError

from bufferstop.api.app import create_app
from bufferstop.api.database import check_tables, migrate
from bufferstop.api.settings import DATABASE_URL, Settings
from bufferstop.api.store import MIN_KEEP_DAYS
from bufferstop.audit.chain import LogChangedError, parse_checkpoint
from bufferstop.audit.export import Exporter, read_headers
from bufferstop.tokens import ConfigError


def _port(value: str) -> int:
    port = int(value)
    if not 0 <= port <= 65535:
        raise argparse.ArgumentTypeError("must be from 0 to 65535")
    return port


def _days(value: str) -> int:
    days = int(value)
    if not MIN_KEEP_DAYS <= days <= 36_500:
        raise argparse.ArgumentTypeError(f"must be from {MIN_KEEP_DAYS} to 36500")
    return days


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="bufferstop-api", description="Run the Bufferstop API and web page."
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {version('bufferstop')}")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=_port, default=8000)
    parser.add_argument(
        "--migrate", action="store_true", help="create or update the database tables first"
    )
    parser.add_argument(
        "--otlp-endpoint",
        metavar="URL",
        help="also send log entries to this OpenTelemetry endpoint, such as http://127.0.0.1:4318",
    )
    parser.add_argument(
        "--keep-days",
        type=_days,
        metavar="DAYS",
        help="once a day, remove log entries and approvals that are older (default: keep all)",
    )
    parser.add_argument(
        "--verify-log",
        action="store_true",
        help="check whether entries of the audit log were changed or removed, then exit",
    )
    parser.add_argument(
        "--checkpoint",
        metavar="NUMBER:HASH",
        help="with --verify-log: what an earlier check printed",
    )
    args = parser.parse_args(argv)
    if args.checkpoint is not None and not args.verify_log:
        parser.error("--checkpoint needs --verify-log")
    try:
        settings = Settings.from_env(os.environ)
        if args.migrate:
            migrate()
        exporter = None
        if args.otlp_endpoint is not None and not args.verify_log:
            exporter = Exporter(args.otlp_endpoint, read_headers(os.environ))
        app = create_app(settings, exporter=exporter, keep_days=args.keep_days)
        check_tables(app.state.engine)
        if args.verify_log:
            checkpoint = parse_checkpoint(args.checkpoint) if args.checkpoint else None
            print(app.state.store.verify_log(checkpoint))
            return 0
        app.state.store.check_newest_event()
    except LogChangedError as exc:
        print(f"bufferstop-api: the log was changed: {exc}", file=sys.stderr)
        return 1
    except ConfigError as exc:
        print(f"bufferstop-api: {exc}", file=sys.stderr)
        return 2
    except SQLAlchemyError:
        print(f"bufferstop-api: cannot use the database in {DATABASE_URL}", file=sys.stderr)
        return 2
    # Nothing here uses the client address, so forwarded headers are not trusted.
    uvicorn.run(app, host=args.host, port=args.port, proxy_headers=False, server_header=False)
    return 0


if __name__ == "__main__":
    sys.exit(main())
