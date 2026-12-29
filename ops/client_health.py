#!/usr/bin/env python3
"""Strict integers-only telemetry collector and validator for client machines.

Supports both contracts:
- ``siso.client-health/1`` (default, ``<= 512`` bytes): exactly five non-negative
  integers (``disk_free_mib``, ``disk_total_mib``, ``cpu_percent``,
  ``services_healthy``, ``services_failed``).
- ``siso.client-health/2`` (``--schema 2``, ``<= 1024`` bytes): fixed literal
  ``schema`` tag ``"siso.client-health/2"`` plus twelve non-negative integer
  host metrics (disk, CPU, services, RAM, swap, 1m load x100, uptime, Unix time).

Zero database access, zero hostnames, zero usernames, zero filesystem paths,
zero logs, and zero process arguments ever leave the node.
"""
from __future__ import annotations

import argparse
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import time
from typing import Any

SCHEMA_V1 = "siso.client-health/1"
SCHEMA_V2 = "siso.client-health/2"
MAX_PAYLOAD_BYTES = 512
MAX_PAYLOAD_BYTES_V2 = 1024
REQUIRED_KEYS: frozenset[str] = frozenset(
    (
        "disk_free_mib",
        "disk_total_mib",
        "cpu_percent",
        "services_healthy",
        "services_failed",
    )
)
ORDERED_KEYS: tuple[str, ...] = (
    "disk_free_mib",
    "disk_total_mib",
    "cpu_percent",
    "services_healthy",
    "services_failed",
)
INT_KEYS_V2: tuple[str, ...] = (
    "disk_free_mib",
    "disk_total_mib",
    "cpu_percent",
    "services_healthy",
    "services_failed",
    "mem_avail_mib",
    "mem_total_mib",
    "swap_used_mib",
    "swap_total_mib",
    "load_avg_1m_x100",
    "uptime_seconds",
    "collected_at_unix",
)
REQUIRED_KEYS_V2: frozenset[str] = frozenset(("schema", *INT_KEYS_V2))
ORDERED_KEYS_V2: tuple[str, ...] = ("schema", *INT_KEYS_V2)
SERVICE_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, val in pairs:
        if key in out:
            raise ValueError(f"duplicate key: {key!r}")
        out[key] = val
    return out


def validate_telemetry_bytes(raw: bytes) -> tuple[bool, dict[str, int] | None, list[str]]:
    """Validate raw JSON bytes against the strict 5-integer-only telemetry contract.

    Returns (ok, cleaned_payload_or_none, error_messages).
    Error messages never echo untrusted payload values.
    """
    errors: list[str] = []
    if not isinstance(raw, (bytes, bytearray)):
        return False, None, ["payload must be raw bytes"]
    if len(raw) == 0:
        return False, None, ["payload is empty"]
    if len(raw) > MAX_PAYLOAD_BYTES:
        return False, None, [f"payload exceeds {MAX_PAYLOAD_BYTES} bytes ({len(raw)} bytes)"]

    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return False, None, ["payload is not valid UTF-8"]

    try:
        parsed = json.loads(text, object_pairs_hook=_reject_duplicate_keys)
    except (json.JSONDecodeError, ValueError) as exc:
        return False, None, [f"invalid JSON: {exc}"]

    if not isinstance(parsed, dict):
        return False, None, ["payload must be a JSON object"]

    keys = set(parsed.keys())
    extra = sorted(keys - REQUIRED_KEYS)
    missing = sorted(REQUIRED_KEYS - keys)
    if extra:
        safe_extra = [k[:32] for k in extra[:10]]
        errors.append(f"unexpected keys rejected: {', '.join(safe_extra)}")
    if missing:
        errors.append(f"missing required keys: {', '.join(missing)}")

    cleaned: dict[str, int] = {}
    for key in ORDERED_KEYS:
        if key not in parsed:
            continue
        val = parsed[key]
        # bool is a subclass of int in Python; explicitly reject booleans, floats, strings, etc.
        if type(val) is not int:
            errors.append(f"{key} must be an integer (got {type(val).__name__})")
            continue
        if val < 0:
            errors.append(f"{key} must be non-negative")
            continue
        cleaned[key] = val

    if "cpu_percent" in cleaned and cleaned["cpu_percent"] > 100:
        errors.append("cpu_percent must be <= 100")

    if "disk_free_mib" in cleaned and "disk_total_mib" in cleaned:
        if cleaned["disk_free_mib"] > cleaned["disk_total_mib"]:
            errors.append("disk_free_mib must be <= disk_total_mib")

    if errors:
        return False, None, errors
    return True, cleaned, []


def validate_telemetry_v2_bytes(raw: bytes) -> tuple[bool, dict[str, Any] | None, list[str]]:
    """Validate raw JSON bytes against the strict siso.client-health/2 contract (<= 1024 bytes).

    Only the fixed literal schema tag ``"siso.client-health/2"`` and twelve
    non-negative integers are permitted. Error messages never echo untrusted values.
    """
    errors: list[str] = []
    if not isinstance(raw, (bytes, bytearray)):
        return False, None, ["payload must be raw bytes"]
    if len(raw) == 0:
        return False, None, ["payload is empty"]
    if len(raw) > MAX_PAYLOAD_BYTES_V2:
        return False, None, [f"payload exceeds {MAX_PAYLOAD_BYTES_V2} bytes ({len(raw)} bytes)"]

    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return False, None, ["payload is not valid UTF-8"]

    try:
        parsed = json.loads(text, object_pairs_hook=_reject_duplicate_keys)
    except (json.JSONDecodeError, ValueError) as exc:
        return False, None, [f"invalid JSON: {exc}"]

    if not isinstance(parsed, dict):
        return False, None, ["payload must be a JSON object"]

    keys = set(parsed.keys())
    extra = sorted(keys - REQUIRED_KEYS_V2)
    missing = sorted(REQUIRED_KEYS_V2 - keys)
    if extra:
        safe_extra = [k[:32] for k in extra[:10]]
        errors.append(f"unexpected keys rejected: {', '.join(safe_extra)}")
    if missing:
        errors.append(f"missing required keys: {', '.join(missing)}")

    cleaned: dict[str, Any] = {}
    if "schema" in parsed:
        if parsed["schema"] != SCHEMA_V2:
            errors.append(f"schema must be {SCHEMA_V2!r}")
        else:
            cleaned["schema"] = SCHEMA_V2

    for key in INT_KEYS_V2:
        if key not in parsed:
            continue
        val = parsed[key]
        if type(val) is not int:
            errors.append(f"{key} must be an integer (got {type(val).__name__})")
            continue
        if val < 0:
            errors.append(f"{key} must be non-negative")
            continue
        cleaned[key] = val

    if "cpu_percent" in cleaned and cleaned["cpu_percent"] > 100:
        errors.append("cpu_percent must be <= 100")
    if "disk_free_mib" in cleaned and "disk_total_mib" in cleaned:
        if cleaned["disk_free_mib"] > cleaned["disk_total_mib"]:
            errors.append("disk_free_mib must be <= disk_total_mib")
    if "mem_avail_mib" in cleaned and "mem_total_mib" in cleaned:
        if cleaned["mem_avail_mib"] > cleaned["mem_total_mib"]:
            errors.append("mem_avail_mib must be <= mem_total_mib")
    if "swap_used_mib" in cleaned and "swap_total_mib" in cleaned:
        if cleaned["swap_used_mib"] > cleaned["swap_total_mib"]:
            errors.append("swap_used_mib must be <= swap_total_mib")

    if errors:
        return False, None, errors
    return True, cleaned, []


def _read_proc_stat_cpu() -> tuple[int, int] | None:
    proc_stat = pathlib.Path("/proc/stat")
    if not proc_stat.is_file():
        return None
    try:
        first = proc_stat.read_text(encoding="utf-8").splitlines()[0]
    except (OSError, IndexError):
        return None
    parts = first.split()
    if len(parts) < 5 or parts[0] != "cpu":
        return None
    try:
        nums = [int(x) for x in parts[1:]]
    except ValueError:
        return None
    idle = nums[3] + (nums[4] if len(nums) > 4 else 0)
    total = sum(nums)
    return idle, total


def measure_cpu_percent() -> int:
    """Measure local CPU usage as a clamped integer 0..100 without reading process args."""
    first = _read_proc_stat_cpu()
    if first is not None:
        time.sleep(0.05)
        second = _read_proc_stat_cpu()
        if second is not None:
            delta_total = second[1] - first[1]
            delta_idle = second[0] - first[0]
            if delta_total > 0:
                busy = max(0, delta_total - delta_idle)
                return max(0, min(100, int(round((busy * 100.0) / delta_total))))

    try:
        load1 = os.getloadavg()[0]
        cpus = max(1, os.cpu_count() or 1)
        return max(0, min(100, int(round((load1 / cpus) * 100.0))))
    except (OSError, AttributeError):
        return 0


def measure_disk_mib(probe_path: pathlib.Path) -> tuple[int, int]:
    """Return (disk_free_mib, disk_total_mib) clamped so free <= total."""
    cur = probe_path.resolve()
    while not cur.exists() and cur != cur.parent:
        cur = cur.parent
    usage = shutil.disk_usage(cur)
    total_mib = max(0, int(usage.total // (1024 * 1024)))
    free_mib = max(0, min(total_mib, int(usage.free // (1024 * 1024))))
    return free_mib, total_mib


def measure_memory_mib() -> tuple[int, int, int, int]:
    """Return (mem_avail_mib, mem_total_mib, swap_used_mib, swap_total_mib) with zero PII."""
    meminfo = pathlib.Path("/proc/meminfo")
    if meminfo.is_file():
        vals: dict[str, int] = {}
        try:
            for line in meminfo.read_text(encoding="utf-8").splitlines():
                if ":" not in line:
                    continue
                key, rest = line.split(":", 1)
                parts = rest.split()
                if parts and parts[0].isdigit():
                    vals[key] = int(parts[0])  # KiB
        except OSError:
            vals = {}
        total_mib = max(0, vals.get("MemTotal", 0) // 1024)
        avail_kib = vals.get("MemAvailable", vals.get("MemFree", 0))
        avail_mib = max(0, min(total_mib, avail_kib // 1024))
        swap_total_mib = max(0, vals.get("SwapTotal", 0) // 1024)
        swap_free_mib = max(0, vals.get("SwapFree", 0) // 1024)
        swap_used_mib = max(0, min(swap_total_mib, swap_total_mib - swap_free_mib))
        return avail_mib, total_mib, swap_used_mib, swap_total_mib

    if sys.platform == "darwin":
        total_mib = 0
        avail_mib = 0
        swap_total_mib = 0
        swap_used_mib = 0
        try:
            out = subprocess.check_output(["sysctl", "-n", "hw.memsize"], text=True, timeout=3)
            total_mib = max(0, int(out.strip()) // (1024 * 1024))
        except (OSError, ValueError, subprocess.SubprocessError):
            pass
        try:
            vm = subprocess.check_output(["vm_stat"], text=True, timeout=3)
            page_m = re.search(r"page size of (\d+) bytes", vm)
            page_size = int(page_m.group(1)) if page_m else 4096
            pages = 0
            for label in ("Pages free", "Pages inactive", "Pages speculative"):
                m = re.search(rf"^{label}:\s+(\d+)\.", vm, re.MULTILINE)
                if m:
                    pages += int(m.group(1))
            avail_mib = max(0, min(total_mib, (pages * page_size) // (1024 * 1024)))
        except (OSError, ValueError, subprocess.SubprocessError):
            pass
        try:
            sw = subprocess.check_output(["sysctl", "-n", "vm.swapusage"], text=True, timeout=3)
            tot_m = re.search(r"total\s*=\s*([0-9.]+)M", sw)
            used_m = re.search(r"used\s*=\s*([0-9.]+)M", sw)
            if tot_m:
                swap_total_mib = max(0, int(float(tot_m.group(1))))
            if used_m:
                swap_used_mib = max(0, min(swap_total_mib, int(float(used_m.group(1)))))
        except (OSError, ValueError, subprocess.SubprocessError):
            pass
        return avail_mib, total_mib, swap_used_mib, swap_total_mib

    return 0, 0, 0, 0


def measure_load_1m_x100() -> int:
    """Return 1-minute load average scaled by 100 as a non-negative integer."""
    try:
        return max(0, int(round(os.getloadavg()[0] * 100.0)))
    except (OSError, AttributeError):
        return 0


def measure_uptime_seconds() -> int:
    """Return host uptime in whole non-negative seconds."""
    uptime_file = pathlib.Path("/proc/uptime")
    if uptime_file.is_file():
        try:
            first = uptime_file.read_text(encoding="utf-8").split()[0]
            return max(0, int(float(first)))
        except (OSError, IndexError, ValueError):
            return 0
    if sys.platform == "darwin":
        try:
            out = subprocess.check_output(["sysctl", "-n", "kern.boottime"], text=True, timeout=3)
            m = re.search(r"sec\s*=\s*(\d+)", out)
            if m:
                return max(0, int(time.time()) - int(m.group(1)))
        except (OSError, ValueError, subprocess.SubprocessError):
            return 0
    return 0


def _validate_service_name(name: str) -> str:
    if not SERVICE_NAME_RE.fullmatch(name):
        raise ValueError(f"invalid service name: {name!r}")
    return name


def _load_allowlist(path: pathlib.Path) -> set[str]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, list) or not all(isinstance(x, str) for x in data):
        raise ValueError("allowlist file must contain a JSON list of service names")
    return {_validate_service_name(x) for x in data}


def _probe_os_service(name: str) -> bool:
    """Check whether a single allowlisted OS service is active without reading logs or args."""
    if sys.platform.startswith("linux"):
        systemctl = shutil.which("systemctl")
        if not systemctl:
            return False
        for cmd in (
            [systemctl, "is-active", "--quiet", name],
            [systemctl, "--user", "is-active", "--quiet", name],
        ):
            try:
                proc = subprocess.run(cmd, capture_output=True, timeout=5, shell=False)
                if proc.returncode == 0:
                    return True
            except (OSError, subprocess.SubprocessError):
                continue
        return False

    if sys.platform == "darwin":
        launchctl = shutil.which("launchctl")
        if not launchctl:
            return False
        try:
            proc = subprocess.run([launchctl, "list", name], capture_output=True, timeout=5, shell=False)
            return proc.returncode == 0
        except (OSError, subprocess.SubprocessError):
            return False

    return False


def _probe_status_dir_service(status_dir: pathlib.Path, name: str) -> bool:
    """Check local read-only status marker `<status_dir>/<service>.status` ('healthy' | 'ok')."""
    target = (status_dir / f"{name}.status").resolve()
    if status_dir.resolve() not in target.parents or not target.is_file():
        return False
    try:
        token = target.read_text(encoding="utf-8").strip().lower()
    except OSError:
        return False
    return token in ("healthy", "ok", "active")


def count_services(
    services: list[str],
    allowlist: set[str] | None,
    install_root: pathlib.Path | None,
    status_dir: pathlib.Path | None,
    allow_pending: bool = False,
) -> tuple[int, int]:
    """Count healthy vs failed allowlisted services; zero names or logs ever emitted."""
    healthy = 0
    failed = 0

    if services:
        for raw_name in services:
            name = _validate_service_name(raw_name)
            if allowlist is not None and name not in allowlist:
                raise ValueError(f"service {name!r} is not in allowlist")
            ok = _probe_status_dir_service(status_dir, name) if status_dir is not None else _probe_os_service(name)
            if ok:
                healthy += 1
            else:
                failed += 1
        return healthy, failed

    if install_root is not None:
        root = install_root.resolve()
        current = root / "current"
        pending = root / "PENDING"
        if pending.exists() and not allow_pending:
            return 0, 1
        if current.is_symlink() and current.is_dir():
            return 1, 0
        return 0, 1

    return 0, 0


def collect_telemetry(
    probe_path: pathlib.Path | None = None,
    services: list[str] | None = None,
    allowlist: set[str] | None = None,
    install_root: pathlib.Path | None = None,
    status_dir: pathlib.Path | None = None,
    allow_pending: bool = False,
) -> dict[str, int]:
    """Collect and self-validate the strict 5-integer telemetry payload."""
    disk_target = probe_path or install_root or pathlib.Path("/")
    disk_free_mib, disk_total_mib = measure_disk_mib(disk_target)
    cpu_percent = measure_cpu_percent()
    services_healthy, services_failed = count_services(
        services=services or [],
        allowlist=allowlist,
        install_root=install_root,
        status_dir=status_dir,
        allow_pending=allow_pending,
    )
    payload = {
        "disk_free_mib": int(disk_free_mib),
        "disk_total_mib": int(disk_total_mib),
        "cpu_percent": int(cpu_percent),
        "services_healthy": int(services_healthy),
        "services_failed": int(services_failed),
    }
    encoded = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    ok, cleaned, errors = validate_telemetry_bytes(encoded)
    if not ok or cleaned is None:
        raise RuntimeError(f"collected telemetry failed self-validation: {'; '.join(errors)}")
    return cleaned


def collect_telemetry_v2(
    probe_path: pathlib.Path | None = None,
    services: list[str] | None = None,
    allowlist: set[str] | None = None,
    install_root: pathlib.Path | None = None,
    status_dir: pathlib.Path | None = None,
    allow_pending: bool = False,
) -> dict[str, Any]:
    """Collect and self-validate the strict siso.client-health/2 payload (<= 1024 bytes)."""
    disk_target = probe_path or install_root or pathlib.Path("/")
    disk_free_mib, disk_total_mib = measure_disk_mib(disk_target)
    cpu_percent = measure_cpu_percent()
    services_healthy, services_failed = count_services(
        services=services or [],
        allowlist=allowlist,
        install_root=install_root,
        status_dir=status_dir,
        allow_pending=allow_pending,
    )
    mem_avail_mib, mem_total_mib, swap_used_mib, swap_total_mib = measure_memory_mib()
    payload: dict[str, Any] = {
        "schema": SCHEMA_V2,
        "disk_free_mib": int(disk_free_mib),
        "disk_total_mib": int(disk_total_mib),
        "cpu_percent": int(cpu_percent),
        "services_healthy": int(services_healthy),
        "services_failed": int(services_failed),
        "mem_avail_mib": int(mem_avail_mib),
        "mem_total_mib": int(mem_total_mib),
        "swap_used_mib": int(swap_used_mib),
        "swap_total_mib": int(swap_total_mib),
        "load_avg_1m_x100": int(measure_load_1m_x100()),
        "uptime_seconds": int(measure_uptime_seconds()),
        "collected_at_unix": max(0, int(time.time())),
    }
    encoded = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    ok, cleaned, errors = validate_telemetry_v2_bytes(encoded)
    if not ok or cleaned is None:
        raise RuntimeError(f"collected v2 telemetry failed self-validation: {'; '.join(errors)}")
    return cleaned


def _normalize_schema(raw: str) -> int:
    if raw in ("1", "v1", SCHEMA_V1):
        return 1
    if raw in ("2", "v2", SCHEMA_V2):
        return 2
    raise ValueError(f"unsupported schema: {raw!r}")


def _read_bounded_input(source: str, max_bytes: int = MAX_PAYLOAD_BYTES) -> bytes:
    limit = max_bytes + 1
    if source == "-":
        return sys.stdin.buffer.read(limit)
    p = pathlib.Path(source)
    with p.open("rb") as fh:
        return fh.read(limit)


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="siso-client-health",
        description="Strict 5-integer-only telemetry collector and validator for client machines.",
    )
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument(
        "--collect",
        action="store_true",
        help="Collect local disk, CPU, and allowlisted service counts as strict 5-integer JSON.",
    )
    mode.add_argument(
        "--validate",
        nargs="?",
        const="-",
        metavar="JSON_FILE_OR_STDIN",
        help="Strictly validate a JSON payload from a file path or '-' / stdin (<= 512 bytes, 5 ints only).",
    )
    ap.add_argument(
        "--path",
        default=None,
        help="Optional filesystem path to measure disk space for --collect (never emitted in output).",
    )
    ap.add_argument(
        "--install-root",
        default=None,
        help="Optional client enrollment install root to check active release health during --collect.",
    )
    ap.add_argument(
        "--service",
        action="append",
        default=[],
        help="Allowlisted service name to probe during --collect (repeatable; names never emitted).",
    )
    ap.add_argument(
        "--allowlist",
        default=None,
        help="Optional JSON file containing an array of allowed service names for --service.",
    )
    ap.add_argument(
        "--status-dir",
        default=None,
        help="Optional directory holding read-only <service>.status files for deterministic probes.",
    )
    ap.add_argument(
        "--allow-pending",
        action="store_true",
        help="Allow an active PENDING activation sentinel during enrollment health verification.",
    )
    ap.add_argument(
        "--schema",
        default="1",
        choices=("1", "v1", SCHEMA_V1, "2", "v2", SCHEMA_V2),
        help="Telemetry contract version: 1 (default, <=512B 5-int) or 2 (siso.client-health/2, <=1024B).",
    )
    ap.add_argument(
        "--json",
        action="store_true",
        help="Emit structured JSON output (for --collect, output is always the exact contract JSON object).",
    )
    return ap


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    schema_ver = _normalize_schema(args.schema)

    if args.collect:
        try:
            allowlist = _load_allowlist(pathlib.Path(args.allowlist)) if args.allowlist else None
            collector = collect_telemetry_v2 if schema_ver == 2 else collect_telemetry
            payload = collector(
                probe_path=pathlib.Path(args.path) if args.path else None,
                services=args.service,
                allowlist=allowlist,
                install_root=pathlib.Path(args.install_root) if args.install_root else None,
                status_dir=pathlib.Path(args.status_dir) if args.status_dir else None,
                allow_pending=args.allow_pending,
            )
        except Exception as exc:
            print(json.dumps({"ok": False, "error": str(exc)}), file=sys.stderr)
            return 2
        # Always emit ONLY the exact contract object on stdout so stdout can be piped directly into --validate -
        print(json.dumps(payload, separators=(",", ":"), sort_keys=True))
        return 0

    max_bytes = MAX_PAYLOAD_BYTES_V2 if schema_ver == 2 else MAX_PAYLOAD_BYTES
    try:
        raw = _read_bounded_input(args.validate, max_bytes=max_bytes)
    except OSError as exc:
        err = {"ok": False, "errors": [f"unreadable input: {exc}"]}
        print(json.dumps(err) if args.json else f"INVALID: unreadable input: {exc}", file=sys.stdout if args.json else sys.stderr)
        return 2

    validator = validate_telemetry_v2_bytes if schema_ver == 2 else validate_telemetry_bytes
    ok, cleaned, errors = validator(raw)
    if ok and cleaned is not None:
        if args.json:
            print(json.dumps({"ok": True, "bytes": len(raw), "telemetry": cleaned}, sort_keys=True))
        else:
            print(json.dumps(cleaned, separators=(",", ":"), sort_keys=True))
        return 0

    if args.json:
        print(json.dumps({"ok": False, "bytes": len(raw), "errors": errors}, sort_keys=True))
    else:
        print(f"INVALID: {'; '.join(errors)}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
