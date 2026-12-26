"""Prove PostgreSQL backups on private disposable clusters, or recheck a pinned proof."""
import argparse
import json
from pathlib import Path
import subprocess
import sys

from ..release_receiver.errors import NeedsHuman, Refused
from .pg import Pg
from .proof import capture, verify_set


def arguments(description):
    parser = argparse.ArgumentParser(description=description, allow_abbrev=False)
    parser.add_argument("--socket", type=Path, required=True)
    parser.add_argument("--user", required=True)
    parser.add_argument("--database", required=True)
    parser.add_argument("--port", type=int, default=5432)
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--json", action="store_true")
    return parser


def execute(args, action):
    try:
        receipt = action(Pg(args.socket, args.user, args.database, args.port), args)
        code = 0
    except (Refused, OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
        code = 4 if isinstance(exc, NeedsHuman) else 1
        receipt = {"action": "refused", "error": exc.code if isinstance(exc, Refused) else type(exc).__name__}
    print(json.dumps({"ok": not code, **receipt}, sort_keys=True) if args.json else receipt.get("error", receipt["action"]))
    return code


def command(pg, args):
    if args.command == "verify":
        if not args.digest:
            raise Refused("expected_digest_required")
        verify_set(pg, args.folder, args.files, args.digest)
        return {"action": "verified", "recovery_set_digest": args.digest}
    if not args.archive or args.candidate_bytes is None or args.wal_backlog_bytes is None:
        raise Refused("archive_and_size_estimates_required")
    return capture(pg, args.folder, args.archive, args.files, candidate=args.candidate_bytes,
                   backlog=args.wal_backlog_bytes, synchronous=args.synchronous,
                   dry_run=args.dry_run or not args.apply)


def main(argv=None):
    parser = arguments(__doc__)
    parser.add_argument("command", choices=("capture", "verify"))
    parser.add_argument("--folder", type=Path, required=True)
    parser.add_argument("--files", type=Path, required=True)
    parser.add_argument("--archive", type=Path)
    parser.add_argument("--digest")
    parser.add_argument("--candidate-bytes", type=int)
    parser.add_argument("--wal-backlog-bytes", type=int)
    parser.add_argument("--synchronous", action="store_true")
    parser.add_argument("--apply", action="store_true", help="capture and replay (default only checks the plan)")
    return execute(parser.parse_args(argv), command)


if __name__ == "__main__":
    sys.exit(main())
