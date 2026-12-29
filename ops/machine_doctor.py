#!/usr/bin/env python3
"""Post-migration and host-readiness verifier CLI for Bedrock Machine.

Emits structured ``siso.machine-doctor/1`` JSON with ``status`` in
``("ok", "warn", "fail")`` and actionable fix commands. Zero runtime
dependencies beyond Python's standard library and ``core/disk_os``.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import platform
import shlex
import shutil
import sqlite3
import subprocess
import sys
import time
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence

_REPO_ROOT = Path(__file__).resolve().parents[1]
_CORE_DIR = str(_REPO_ROOT / "core")
if _CORE_DIR not in sys.path:
    sys.path.insert(0, _CORE_DIR)

from disk_os.fleet import pressure_state  # noqa: E402
from disk_os.restore_drill import DEFAULT_SQLITE_ROWS, run_sqlite_rollback_drill  # noqa: E402

SCHEMA = "siso.machine-doctor/1"
GIB = 1024 ** 3
DEFAULT_DISK_FLOOR_GIB = 5.0
DEFAULT_STALE_DAYS = 7
_SEVERITY = {"ok": 0, "warn": 1, "fail": 2}
_SYSTEMD_BUS_UNAVAILABLE_MARKERS = (
    "failed to connect to bus",
    "system has not been booted with systemd",
    "no medium found",
    "connection refused",
    "operation not permitted",
)


def _worst_status(statuses: Iterable[str]) -> str:
    worst = "ok"
    for item in statuses:
        if _SEVERITY.get(item, 2) > _SEVERITY[worst]:
            worst = item
    return worst


def check_os_runtime(
    *,
    system: Optional[str] = None,
    version_info: Optional[tuple[int, int, int]] = None,
) -> Dict[str, Any]:
    """Verify supported OS, Python runtime version, and functional SQLite."""
    os_name = system if system is not None else platform.system()
    machine = platform.machine()
    py_ver = version_info if version_info is not None else (
        sys.version_info.major,
        sys.version_info.minor,
        sys.version_info.micro,
    )
    py_str = f"{py_ver[0]}.{py_ver[1]}.{py_ver[2]}"

    sqlite_ok = False
    sqlite_ver = sqlite3.sqlite_version
    try:
        conn = sqlite3.connect(":memory:")
        try:
            row = conn.execute("SELECT 1").fetchone()
            sqlite_ok = row == (1,)
        finally:
            conn.close()
    except sqlite3.Error:
        sqlite_ok = False

    status = "ok"
    fixes: List[str] = []
    reasons: List[str] = []

    if not sqlite_ok:
        status = "fail"
        reasons.append("sqlite_probe_failed")
        fixes.append("python3 -c \"import sqlite3; print(sqlite3.sqlite_version)\"")

    if py_ver < (3, 11, 0):
        status = "fail"
        reasons.append("python_below_3_11")
        fixes.append("Install Python 3.12 or newer and re-run bin/siso-machine-doctor --json")
    elif py_ver < (3, 12, 0):
        status = _worst_status((status, "warn"))
        reasons.append("python_below_recommended_3_12")
        fixes.append("Upgrade Python to 3.12+ for full Bedrock Machine parity")

    if os_name not in ("Linux", "Darwin"):
        status = _worst_status((status, "warn"))
        reasons.append("unsupported_os")

    summary = (
        f"{os_name}/{machine}, Python {py_str}, SQLite {sqlite_ver}"
        if not reasons
        else f"{os_name}/{machine}, Python {py_str}, SQLite {sqlite_ver} ({', '.join(reasons)})"
    )
    return {
        "name": "os_runtime",
        "status": status,
        "summary": summary,
        "detail": {
            "os": os_name,
            "machine": machine,
            "python_version": py_str,
            "sqlite_version": sqlite_ver,
            "sqlite_ok": sqlite_ok,
            "reasons": reasons,
        },
        "fix": fixes[0] if fixes else None,
    }


def check_disk_headroom(
    disk_path: Path,
    *,
    floor_gib: float = DEFAULT_DISK_FLOOR_GIB,
    usage_fn: Optional[Callable[[Path], Any]] = None,
) -> Dict[str, Any]:
    """Check free disk headroom using ``core/disk_os/fleet.pressure_state``."""
    target = Path(disk_path)
    if floor_gib < 0:
        return {
            "name": "disk_headroom",
            "status": "fail",
            "summary": "invalid negative disk floor",
            "detail": {"floor_gib": floor_gib},
            "fix": "Pass a non-negative --disk-floor-gib value",
        }
    floor_bytes = int(floor_gib * GIB)
    probe = usage_fn or shutil.disk_usage
    try:
        usage = probe(target)
        free_bytes = int(usage.free)
        total_bytes = int(usage.total)
    except OSError as exc:
        return {
            "name": "disk_headroom",
            "status": "fail",
            "summary": f"unable to read disk headroom ({type(exc).__name__})",
            "detail": {"path": str(target), "error": type(exc).__name__},
            "fix": "bin/siso-disk pressure --json",
        }

    state = pressure_state(free_bytes, floor_bytes)
    free_gib = round(free_bytes / GIB, 2)
    total_gib = round(total_bytes / GIB, 2)

    if state == "healthy":
        status = "ok"
        fix = None
    elif state in ("watch", "constrained"):
        status = "warn"
        fix = "bin/siso-disk fast-audit && bin/siso-disk plan"
    else:
        status = "fail"
        fix = "bin/siso-disk fast-audit && bin/siso-disk doctor --json"

    return {
        "name": "disk_headroom",
        "status": status,
        "summary": f"{free_gib} GiB free of {total_gib} GiB (floor {floor_gib} GiB, state={state})",
        "detail": {
            "free_bytes": free_bytes,
            "total_bytes": total_bytes,
            "free_gib": free_gib,
            "total_gib": total_gib,
            "floor_gib": floor_gib,
            "pressure_state": state,
        },
        "fix": fix,
    }


def check_bin_symlinks(bin_dir: Path) -> Dict[str, Any]:
    """Verify zero broken symlinks exist in the target bin directory."""
    target = Path(bin_dir)
    if not target.exists():
        return {
            "name": "bin_symlinks",
            "status": "ok",
            "summary": "bin directory absent (0 broken symlinks)",
            "detail": {
                "exists": False,
                "checked_symlinks": 0,
                "broken_count": 0,
                "broken": [],
            },
            "fix": None,
        }
    if not target.is_dir():
        return {
            "name": "bin_symlinks",
            "status": "fail",
            "summary": "bin path is not a directory",
            "detail": {"exists": True, "is_dir": False},
            "fix": f"Inspect non-directory path at {shlex.quote(str(target))}",
        }

    checked = 0
    broken: List[Dict[str, str]] = []
    try:
        entries = sorted(os.scandir(target), key=lambda e: e.name)
    except OSError as exc:
        return {
            "name": "bin_symlinks",
            "status": "fail",
            "summary": f"unable to scan bin directory ({type(exc).__name__})",
            "detail": {"exists": True, "error": type(exc).__name__},
            "fix": f"Check permissions on {shlex.quote(str(target))}",
        }

    for entry in entries:
        if not entry.is_symlink():
            continue
        checked += 1
        link_path = Path(entry.path)
        if not os.path.exists(link_path):
            try:
                link_target = os.readlink(link_path)
            except OSError:
                link_target = "<unreadable>"
            broken.append({"name": entry.name, "target": link_target})

    if broken:
        quoted = " ".join(shlex.quote(str(target / item["name"])) for item in broken)
        return {
            "name": "bin_symlinks",
            "status": "fail",
            "summary": f"{len(broken)} broken symlink(s) found out of {checked} checked",
            "detail": {
                "exists": True,
                "checked_symlinks": checked,
                "broken_count": len(broken),
                "broken": broken,
            },
            "fix": f"rm -- {quoted}",
        }

    return {
        "name": "bin_symlinks",
        "status": "ok",
        "summary": f"0 broken symlinks ({checked} symlink(s) verified)",
        "detail": {
            "exists": True,
            "checked_symlinks": checked,
            "broken_count": 0,
            "broken": [],
        },
        "fix": None,
    }


def check_native_overrides(
    native_off_dir: Path,
    *,
    stale_days: int = DEFAULT_STALE_DAYS,
    now: Optional[float] = None,
) -> Dict[str, Any]:
    """Flag override/kill-switch files older than ``stale_days`` days."""
    if stale_days < 0:
        return {
            "name": "native_overrides",
            "status": "fail",
            "summary": "invalid negative stale-days threshold",
            "detail": {"stale_days": stale_days},
            "fix": "Pass a non-negative --stale-days value",
        }
    target = Path(native_off_dir)
    if not target.exists():
        return {
            "name": "native_overrides",
            "status": "ok",
            "summary": "no native override directory present",
            "detail": {
                "exists": False,
                "stale_days": stale_days,
                "active_count": 0,
                "stale_count": 0,
                "stale": [],
            },
            "fix": None,
        }
    if not target.is_dir():
        return {
            "name": "native_overrides",
            "status": "fail",
            "summary": "native override path is not a directory",
            "detail": {"exists": True, "is_dir": False},
            "fix": f"Inspect non-directory path at {shlex.quote(str(target))}",
        }

    current_ts = time.time() if now is None else float(now)
    cutoff_seconds = float(stale_days) * 86400.0
    active_count = 0
    stale: List[Dict[str, Any]] = []

    try:
        entries = sorted(os.scandir(target), key=lambda e: e.name)
    except OSError as exc:
        return {
            "name": "native_overrides",
            "status": "fail",
            "summary": f"unable to scan override directory ({type(exc).__name__})",
            "detail": {"exists": True, "error": type(exc).__name__},
            "fix": f"Check permissions on {shlex.quote(str(target))}",
        }

    for entry in entries:
        try:
            st = os.lstat(entry.path)
        except OSError:
            continue
        if os.path.isdir(entry.path) and not entry.is_symlink():
            continue
        age_seconds = max(0.0, current_ts - st.st_mtime)
        if age_seconds > cutoff_seconds:
            stale.append({
                "name": entry.name,
                "age_days": round(age_seconds / 86400.0, 2),
            })
        else:
            active_count += 1

    if stale:
        quoted = " ".join(shlex.quote(str(target / item["name"])) for item in stale)
        return {
            "name": "native_overrides",
            "status": "warn",
            "summary": f"{len(stale)} stale override file(s) older than {stale_days}d",
            "detail": {
                "exists": True,
                "stale_days": stale_days,
                "active_count": active_count,
                "stale_count": len(stale),
                "stale": stale,
            },
            "fix": f"rm -- {quoted}",
        }

    return {
        "name": "native_overrides",
        "status": "ok",
        "summary": f"0 stale overrides ({active_count} active within {stale_days}d)",
        "detail": {
            "exists": True,
            "stale_days": stale_days,
            "active_count": active_count,
            "stale_count": 0,
            "stale": [],
        },
        "fix": None,
    }


def check_systemd_units(
    *,
    enabled: bool = False,
    units: Sequence[str] = (),
    system: Optional[str] = None,
    which_fn: Optional[Callable[[str], Optional[str]]] = None,
    run_fn: Optional[Callable[..., subprocess.CompletedProcess[str]]] = None,
) -> Dict[str, Any]:
    """Optional systemd user unit health check; gracefully skipped off Linux or without user bus."""
    if not enabled:
        return {
            "name": "systemd_units",
            "status": "ok",
            "summary": "skipped (pass --check-systemd to enable)",
            "detail": {"skipped": True, "reason": "disabled_by_default"},
            "fix": None,
        }

    os_name = system if system is not None else platform.system()
    if os_name != "Linux":
        return {
            "name": "systemd_units",
            "status": "ok",
            "summary": f"skipped on {os_name}",
            "detail": {"skipped": True, "reason": "non_linux_platform", "os": os_name},
            "fix": None,
        }

    locate = which_fn or shutil.which
    systemctl = locate("systemctl")
    if not systemctl:
        return {
            "name": "systemd_units",
            "status": "ok",
            "summary": "skipped (systemctl not found)",
            "detail": {"skipped": True, "reason": "systemctl_unavailable"},
            "fix": None,
        }

    runner = run_fn or subprocess.run
    cmd = [systemctl, "--user", "list-units", "--state=failed", "--no-legend", "--no-pager"]
    if units:
        cmd.extend(units)
    try:
        proc = runner(cmd, capture_output=True, text=True, timeout=5, check=False)
    except (OSError, subprocess.SubprocessError) as exc:
        return {
            "name": "systemd_units",
            "status": "ok",
            "summary": f"skipped (systemctl probe error: {type(exc).__name__})",
            "detail": {"skipped": True, "reason": "systemctl_probe_error"},
            "fix": None,
        }

    stderr_lower = (proc.stderr or "").lower()
    if proc.returncode != 0:
        if any(marker in stderr_lower for marker in _SYSTEMD_BUS_UNAVAILABLE_MARKERS):
            return {
                "name": "systemd_units",
                "status": "ok",
                "summary": "skipped (systemd user bus unavailable)",
                "detail": {"skipped": True, "reason": "systemd_user_bus_unavailable"},
                "fix": None,
            }
        return {
            "name": "systemd_units",
            "status": "warn",
            "summary": f"systemctl --user returned exit {proc.returncode}",
            "detail": {"skipped": False, "returncode": proc.returncode},
            "fix": "systemctl --user status",
        }

    failed_units: List[str] = []
    for raw_line in (proc.stdout or "").splitlines():
        line = raw_line.strip()
        if not line:
            continue
        # Failed lines may start with a bullet glyph such as '●' or '*'.
        parts = line.lstrip("●*• ").split()
        if parts:
            failed_units.append(parts[0])

    if failed_units:
        first = shlex.quote(failed_units[0])
        return {
            "name": "systemd_units",
            "status": "fail",
            "summary": f"{len(failed_units)} failed systemd user unit(s)",
            "detail": {"skipped": False, "failed_units": failed_units},
            "fix": f"systemctl --user status {first} && journalctl --user -u {first} -n 50",
        }

    return {
        "name": "systemd_units",
        "status": "ok",
        "summary": "0 failed systemd user units",
        "detail": {"skipped": False, "failed_units": []},
        "fix": None,
    }


def check_rollback_drill(
    *,
    enabled: bool = False,
    rows: int = DEFAULT_SQLITE_ROWS,
    work_parent: Optional[Path] = None,
) -> Dict[str, Any]:
    """Optional SQLite backup/rollback dry-run drill."""
    if not enabled:
        return {
            "name": "sqlite_rollback_drill",
            "status": "ok",
            "summary": "skipped (pass --run-drill to enable)",
            "detail": {"skipped": True, "reason": "disabled_by_default"},
            "fix": None,
        }

    receipt = run_sqlite_rollback_drill(row_count=rows, work_parent=work_parent)
    if receipt.get("ok") is True:
        return {
            "name": "sqlite_rollback_drill",
            "status": "ok",
            "summary": (
                f"passed in {receipt.get('duration_ms')} ms "
                f"({receipt.get('row_count')} rows, sha256_match={receipt.get('sha256_match')})"
            ),
            "detail": {
                "skipped": False,
                "schema": receipt.get("schema"),
                "duration_ms": receipt.get("duration_ms"),
                "row_count": receipt.get("row_count"),
                "planted_corruption_refused": receipt.get("planted_corruption_refused"),
                "rollback_verified": receipt.get("rollback_verified"),
                "sha256_match": receipt.get("sha256_match"),
            },
            "fix": None,
        }

    return {
        "name": "sqlite_rollback_drill",
        "status": "fail",
        "summary": f"rollback drill failed ({receipt.get('why', 'unknown')})",
        "detail": {
            "skipped": False,
            "why": receipt.get("why"),
            "stage": receipt.get("stage"),
            "planted_corruption_refused": receipt.get("planted_corruption_refused"),
            "rollback_verified": receipt.get("rollback_verified"),
            "sha256_match": receipt.get("sha256_match"),
        },
        "fix": "python3 -B core/disk_os/restore_drill.py --json",
    }


def run_machine_doctor(
    *,
    bin_dir: Optional[Path] = None,
    native_off_dir: Optional[Path] = None,
    stale_days: int = DEFAULT_STALE_DAYS,
    disk_path: Optional[Path] = None,
    disk_floor_gib: float = DEFAULT_DISK_FLOOR_GIB,
    check_systemd: bool = False,
    systemd_units: Sequence[str] = (),
    run_drill: bool = False,
    drill_rows: int = DEFAULT_SQLITE_ROWS,
    work_parent: Optional[Path] = None,
    now: Optional[float] = None,
) -> Dict[str, Any]:
    """Run all host-readiness checks and return a ``siso.machine-doctor/1`` report."""
    home = Path.home()
    resolved_bin = Path(bin_dir) if bin_dir is not None else home / ".local" / "bin"
    resolved_off = Path(native_off_dir) if native_off_dir is not None else home / ".siso" / "native" / "off"
    resolved_disk = Path(disk_path) if disk_path is not None else (home if home.exists() else Path("."))

    checks = [
        check_os_runtime(),
        check_disk_headroom(resolved_disk, floor_gib=disk_floor_gib),
        check_bin_symlinks(resolved_bin),
        check_native_overrides(resolved_off, stale_days=stale_days, now=now),
        check_systemd_units(enabled=check_systemd, units=systemd_units),
        check_rollback_drill(enabled=run_drill, rows=drill_rows, work_parent=work_parent),
    ]

    overall = _worst_status(c["status"] for c in checks)
    fixes: List[str] = []
    for check in checks:
        fix = check.get("fix")
        if fix and fix not in fixes:
            fixes.append(fix)

    return {
        "schema": SCHEMA,
        "ok": overall != "fail",
        "status": overall,
        "checks": checks,
        "fixes": fixes,
    }


def _format_human(report: Dict[str, Any]) -> str:
    lines = [f"siso-machine-doctor: status={report['status']}"]
    for check in report["checks"]:
        lines.append(f"  [{check['status'].upper():4s}] {check['name']}: {check['summary']}")
        if check.get("fix"):
            lines.append(f"         fix: {check['fix']}")
    return "\n".join(lines)


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="siso-machine-doctor",
        description="Post-migration and host-readiness verifier for Bedrock Machine.",
        allow_abbrev=False,
    )
    parser.add_argument("--json", action="store_true", help="Emit siso.machine-doctor/1 JSON to stdout.")
    parser.add_argument("--bin-dir", type=Path, default=None, help="Target bin directory (default: ~/.local/bin).")
    parser.add_argument(
        "--native-off-dir",
        type=Path,
        default=None,
        help="Override/kill-switch directory (default: ~/.siso/native/off).",
    )
    parser.add_argument(
        "--stale-days",
        type=int,
        default=DEFAULT_STALE_DAYS,
        help=f"Maximum age in days for override files before warning (default: {DEFAULT_STALE_DAYS}).",
    )
    parser.add_argument("--disk-path", type=Path, default=None, help="Path for disk headroom probe.")
    parser.add_argument(
        "--disk-floor-gib",
        type=float,
        default=DEFAULT_DISK_FLOOR_GIB,
        help=f"Minimum healthy disk floor in GiB (default: {DEFAULT_DISK_FLOOR_GIB}).",
    )
    parser.add_argument(
        "--check-systemd",
        action="store_true",
        help="Check systemd user units on Linux (gracefully skipped on macOS or without user bus).",
    )
    parser.add_argument(
        "--unit",
        action="append",
        default=[],
        help="Optional systemd user unit filter (repeatable; requires --check-systemd).",
    )
    parser.add_argument(
        "--run-drill",
        action="store_true",
        help="Run the automated SQLite backup/rollback dry-run drill.",
    )
    parser.add_argument(
        "--drill-rows",
        type=int,
        default=DEFAULT_SQLITE_ROWS,
        help=f"Synthetic ledger rows for --run-drill (default: {DEFAULT_SQLITE_ROWS}).",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Return non-zero exit code on warn status as well as fail.",
    )
    args = parser.parse_args(list(argv) if argv is not None else None)

    report = run_machine_doctor(
        bin_dir=args.bin_dir,
        native_off_dir=args.native_off_dir,
        stale_days=args.stale_days,
        disk_path=args.disk_path,
        disk_floor_gib=args.disk_floor_gib,
        check_systemd=args.check_systemd,
        systemd_units=args.unit,
        run_drill=args.run_drill,
        drill_rows=args.drill_rows,
    )
    if args.strict and report["status"] != "ok":
        report["ok"] = False

    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True, allow_nan=False))
    else:
        print(_format_human(report))

    if report["status"] == "fail":
        return 1
    if args.strict and report["status"] == "warn":
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
