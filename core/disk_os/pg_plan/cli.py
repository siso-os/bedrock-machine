"""CLI for read-only PostgreSQL pre-flight planning and out-of-band disk alerts."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import shutil
import subprocess
import sys
from typing import Any, Dict, Optional

from ..pg_recovery.pg import Pg
from ..release_receiver.errors import Refused
from .out_of_band_alert import build_alert, emit_alert, emit_disk_full_alert
from .planner import (
    DEFAULT_MAX_ARCHIVE_LAG_SECONDS,
    build_store_plan,
    collect_facts,
    plan_digest,
    write_plan,
)


def _disk_free_safe(target_dir: Optional[Path]) -> Optional[int]:
    if target_dir is None:
        return None
    try:
        candidate = target_dir.resolve()
        while not candidate.exists():
            parent = candidate.parent
            if parent == candidate:
                return None
            candidate = parent
        return shutil.disk_usage(candidate).free
    except OSError:
        return None


def _cmd_plan(args: argparse.Namespace) -> int:
    alert_result: Optional[Dict[str, Any]] = None
    try:
        pg = Pg(args.socket, args.user, args.database, args.port)
        facts = collect_facts(
            pg,
            target_dir=args.target_dir,
            candidate_bytes=args.candidate_bytes,
            wal_backlog_bytes=args.wal_backlog_bytes,
            restore_bytes=args.restore_bytes,
        )
        plan = build_store_plan(
            facts,
            max_archive_lag_seconds=args.max_archive_lag_seconds,
            max_waiting_locks=args.max_waiting_locks,
            max_exclusive_locks=args.max_exclusive_locks,
            require_archived_wal=not args.allow_no_archived_wal,
        )
        digest = write_plan(args.output, plan) if args.output is not None else plan_digest(plan)
        if not plan["ok"] and "insufficient_capacity" in plan["blocking_reasons"]:
            if args.alert_file is not None or args.alert_socket is not None or args.alert_stderr:
                alert_result = emit_disk_full_alert(
                    free_bytes=plan["capacity"]["free_bytes"],
                    required_bytes=plan["capacity"]["required_bytes"],
                    path=str(args.target_dir),
                    details={"database": plan["database"], "shortfall_bytes": plan["capacity"]["shortfall_bytes"]},
                    file_path=args.alert_file,
                    socket_path=args.alert_socket,
                    stderr=args.alert_stderr,
                )
        payload: Dict[str, Any] = {
            "ok": plan["ok"],
            "store_plan_digest": digest,
            "store_plan": plan,
        }
        if args.output is not None:
            payload["output"] = str(args.output)
        if alert_result is not None:
            payload["alert"] = alert_result
        if args.json:
            print(json.dumps(payload, sort_keys=True))
        else:
            if plan["ok"]:
                print(f"ok {digest}")
            else:
                print(f"blocked {digest} {','.join(plan['blocking_reasons'])}")
        return 0 if plan["ok"] else 1
    except (Refused, OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
        code = exc.code if isinstance(exc, Refused) else type(exc).__name__
        free_b = _disk_free_safe(args.target_dir)
        min_needed = args.candidate_bytes + args.wal_backlog_bytes
        if free_b is not None and free_b < min_needed:
            if args.alert_file is not None or args.alert_socket is not None or args.alert_stderr:
                alert_result = emit_disk_full_alert(
                    free_bytes=free_b,
                    required_bytes=min_needed,
                    path=str(args.target_dir),
                    message="disk capacity low while PostgreSQL pre-flight unavailable",
                    details={"planner_error": code},
                    file_path=args.alert_file,
                    socket_path=args.alert_socket,
                    stderr=args.alert_stderr,
                )
        if args.json:
            err_payload: Dict[str, Any] = {"ok": False, "error": code}
            if alert_result is not None:
                err_payload["alert"] = alert_result
            print(json.dumps(err_payload, sort_keys=True))
        else:
            print(f"error {code}")
        return 1


def _cmd_alert(args: argparse.Namespace) -> int:
    try:
        alert = build_alert(
            args.event,
            severity=args.severity,
            message=args.message,
            free_bytes=args.free_bytes,
            required_bytes=args.required_bytes,
            path=None if args.path is None else str(args.path),
        )
        result = emit_alert(
            alert,
            file_path=args.alert_file,
            socket_path=args.alert_socket,
            stderr=args.alert_stderr,
        )
        if args.json:
            print(json.dumps(result, sort_keys=True))
        else:
            print("ok" if result["ok"] else "failed")
        return 0 if result["ok"] else 1
    except (Refused, OSError, ValueError) as exc:
        code = exc.code if isinstance(exc, Refused) else type(exc).__name__
        if args.json:
            print(json.dumps({"ok": False, "error": code}, sort_keys=True))
        else:
            print(f"error {code}")
        return 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    sub = parser.add_subparsers(dest="command", required=True)

    plan_p = sub.add_parser("plan", help="run read-only pre-flight checks and emit store_plan JSON")
    plan_p.add_argument("--socket", type=Path, required=True)
    plan_p.add_argument("--user", required=True)
    plan_p.add_argument("--database", required=True)
    plan_p.add_argument("--port", type=int, default=5432)
    plan_p.add_argument("--target-dir", type=Path, required=True)
    plan_p.add_argument("--candidate-bytes", type=int, required=True)
    plan_p.add_argument("--wal-backlog-bytes", type=int, required=True)
    plan_p.add_argument("--restore-bytes", type=int)
    plan_p.add_argument("--max-archive-lag-seconds", type=int, default=DEFAULT_MAX_ARCHIVE_LAG_SECONDS)
    plan_p.add_argument("--max-waiting-locks", type=int, default=0)
    plan_p.add_argument("--max-exclusive-locks", type=int, default=0)
    plan_p.add_argument("--allow-no-archived-wal", action="store_true")
    plan_p.add_argument("--output", type=Path)
    plan_p.add_argument("--alert-file", type=Path)
    plan_p.add_argument("--alert-socket", type=Path)
    plan_p.add_argument("--alert-stderr", action="store_true")
    plan_p.add_argument("--json", action="store_true")

    alert_p = sub.add_parser("alert", help="emit an out-of-band alert without contacting PostgreSQL")
    alert_p.add_argument("--event", default="disk_full")
    alert_p.add_argument("--severity", choices=("warning", "critical", "emergency"), default="critical")
    alert_p.add_argument("--message", default="")
    alert_p.add_argument("--free-bytes", type=int)
    alert_p.add_argument("--required-bytes", type=int)
    alert_p.add_argument("--path", type=Path)
    alert_p.add_argument("--alert-file", type=Path)
    alert_p.add_argument("--alert-socket", type=Path)
    alert_p.add_argument("--alert-stderr", action="store_true")
    alert_p.add_argument("--json", action="store_true")

    return parser


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "plan":
        return _cmd_plan(args)
    return _cmd_alert(args)


if __name__ == "__main__":
    sys.exit(main())
