"""agency: take the one signed Agency OS release when this client's ring opens, go back from it, and report faults privately."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sys
from typing import Any, List, Optional

from ..release_receiver.cli import answer
from ..release_receiver.engine import EXIT_OK, utc_now
from ..release_receiver.errors import Refused
from ..release_receiver.trust import strict_json
from . import contract, faults, rings
from .client import Agency


def _parser() -> argparse.ArgumentParser:
    shared = argparse.ArgumentParser(add_help=False, argument_default=argparse.SUPPRESS)
    shared.add_argument("--client", type=Path, help="folder with agency.json (default: this one)")
    shared.add_argument("--root", type=Path, help="install folder (or SISO_RELEASE_ROOT)")
    shared.add_argument("--json", action="store_true", help="print the receipt as one JSON object")
    dry = argparse.ArgumentParser(add_help=False)
    dry.add_argument("--dry-run", action="store_true", help="check everything, change nothing")
    health = argparse.ArgumentParser(add_help=False)
    health.add_argument("--status-code", type=int, default=0, help="the app's HTTP answer, 0 when not measured")

    parser = argparse.ArgumentParser(prog="agency", description=__doc__, parents=[shared], epilog=(
        "Exit codes: 0 done or held back by the rollout, 1 refused and nothing changed, 2 wrong use, 3 went back to the release before, "
        "4 a person must decide (siso-release-receive recover)."))
    commands = parser.add_subparsers(dest="command", required=True, metavar="COMMAND")
    commands.add_parser("check", parents=[shared], help="validate agency.json")
    commands.add_parser("schema", parents=[shared], help="print the JSON Schema of agency.json")
    commands.add_parser("init", parents=[shared], help="first run: trust the key in agency.json, then mount own/ and brand/")
    commands.add_parser("mount", parents=[shared], help="switch the app to own/, brand/ and packs as they are now")
    upgrade = commands.add_parser("upgrade", parents=[shared, dry], help="verify, rehearse, back up, migrate, flip and check, if the ring is open")
    upgrade.add_argument("--from", dest="folder", type=Path, help="folder with the rollout, manifest and artifact, instead of release_url")
    upgrade.add_argument("--allow-breaking-stop", action="store_true", help="accept a release that cannot go back by itself")
    rollback = commands.add_parser("rollback", parents=[shared, dry], help="go back to the release before")
    rollback.add_argument("--keep-live-data", action="store_true", help="old code, today's data: for when people have worked since")
    rollback.add_argument("--operator", help="who decided (needed with --keep-live-data)")
    commands.add_parser("status", parents=[shared], help="what runs, whether it is untouched, and what waits")
    fault = commands.add_parser("fault", parents=[shared, health], help="keep one fault; reads a stack trace or a rule code from stdin")
    fault.add_argument("--code", required=True, choices=sorted(faults.ERROR_CODES - {"NONE"}))
    report = commands.add_parser("report", parents=[shared, health], help="show the waiting reports, or send them with --send")
    report.add_argument("--send", metavar="URL", help="https address that takes one report per POST")
    report.add_argument("--uptime-h", type=int, default=0, help="whole hours the app has been up")
    report.add_argument("--latency-ms", type=int, help="how long the app took to answer")
    advance = commands.add_parser("advance", parents=[shared], help="publisher: count reports and print the next unsigned rollout record")
    advance.add_argument("--rollout", type=Path, required=True, help="the last rollout record, or the first draft")
    advance.add_argument("--reports", type=Path, required=True, help="every report received so far, one per line")
    return parser


def _advance(rollout: Path, reports: Path) -> Any:
    try:
        record = rings.check(strict_json(rollout.read_bytes()))
    except ValueError:
        raise Refused("rollout_unreadable") from None
    good, refused = [], 0
    with open(reports, "rb") as lines:
        for line in lines:
            if not line.strip():
                continue
            try:
                good.append(faults.parse(line.strip(), record["packs"]))
            except Refused:
                refused += 1
    return EXIT_OK, {"ok": True, "action": "advanced", "refused_reports": refused, "rollout": rings.advance(record, good, utc_now())}


def _run(args: argparse.Namespace) -> Any:
    client = getattr(args, "client", Path("."))
    if args.command == "advance":
        return _advance(args.rollout, args.reports)
    if args.command == "check":
        settings = contract.load(client / "agency.json")
        return EXIT_OK, {"ok": True, "action": "valid", "key_id": contract.key_id(settings["public_key"]), "settings": settings}
    root = getattr(args, "root", None) or os.environ.get("SISO_RELEASE_ROOT")
    if not root:
        raise Refused("root_needed", why="give --root or set SISO_RELEASE_ROOT")
    agency = Agency(client, Path(root))
    if args.command == "upgrade":
        return agency.upgrade(folder=args.folder, allow_breaking_stop=args.allow_breaking_stop, dry_run=args.dry_run)
    if args.command == "rollback":
        return agency.rollback(keep_live_data=args.keep_live_data, operator=args.operator, dry_run=args.dry_run)
    if args.command == "fault":
        return agency.fault(args.code, sys.stdin.read(1 << 20), args.status_code)
    if args.command == "report":
        return agency.report(args.send, uptime_h=args.uptime_h, latency_ms=args.latency_ms, status_code=args.status_code)
    return getattr(agency, args.command)()


def main(argv: Optional[List[str]] = None) -> int:
    args = _parser().parse_args(argv)
    if args.command == "schema":
        print(json.dumps(contract.SCHEMA, indent=2))
        return EXIT_OK
    return answer(lambda: _run(args), getattr(args, "json", False))
