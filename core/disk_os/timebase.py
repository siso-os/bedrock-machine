"""Boot-relative durations for local holds and wall-clock ages for remote samples."""
from __future__ import annotations

import functools
from pathlib import Path
import re
import subprocess
import sys
import time
from typing import Any


@functools.lru_cache(maxsize=1)
def current_boot_id() -> str:
    if sys.platform.startswith("linux"):
        try:
            value = Path("/proc/sys/kernel/random/boot_id").read_text(encoding="ascii").strip()
            if value:
                return value
        except (OSError, UnicodeError):
            pass
    if sys.platform != "darwin":
        return "unknown"
    try:
        raw = subprocess.check_output(["sysctl", "-n", "kern.boottime"], text=True)
    except (OSError, subprocess.SubprocessError, UnicodeError):
        return "unknown"
    match = re.search(r"\bsec\s*=\s*(\d+),\s*usec\s*=\s*(\d{1,6})\b", raw)
    if not match:
        return "unknown"
    return f"darwin:{int(match[1])}.{int(match[2]):06d}"


def boot_elapsed_s() -> float:
    for name in ("CLOCK_BOOTTIME", "CLOCK_UPTIME_RAW", "CLOCK_MONOTONIC"):
        clock = getattr(time, name, None)
        if clock is not None:
            try:
                return time.clock_gettime(clock)
            except OSError:
                continue
    return time.monotonic()


def clock_stamp() -> dict[str, Any]:
    return {"boot_id": current_boot_id(), "boot_s": round(boot_elapsed_s(), 3), "wall_s": int(time.time())}


def elapsed_since(
    recorded_boot_id: str | None, recorded_boot_s: float | None, recorded_wall_s: float, *,
    now_wall_s: float | None = None, now_boot_id: str | None = None, now_boot_s: float | None = None,
) -> tuple[float, str]:
    if recorded_boot_id and recorded_boot_id not in ("unknown", "non-linux") and recorded_boot_s is not None:
        if recorded_boot_id == (current_boot_id() if now_boot_id is None else now_boot_id):
            boot_s = boot_elapsed_s() if now_boot_s is None else now_boot_s
            if boot_s >= recorded_boot_s:
                return boot_s - recorded_boot_s, "monotonic"
    wall_s = time.time() if now_wall_s is None else now_wall_s
    return max(0.0, wall_s - recorded_wall_s), "wall"


def heartbeat_age_s(ts: float, now_wall_s: float, *, max_future_skew_s: float = 300.0) -> tuple[int, bool]:
    """A negative age marks an untrustworthy future sample."""
    if ts > now_wall_s + max_future_skew_s:
        return -1, True
    return max(0, int(now_wall_s - ts)), False
