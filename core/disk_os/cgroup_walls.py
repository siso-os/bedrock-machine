"""Pure systemd unit renderer and verifier for single-box cgroup walls.

Enforces:
- ``live.slice``: ``CPUWeight=1000``, positive ``MemoryLow``.
- ``live-browsers.slice``: parented under ``live.slice`` (never ``test.slice``).
- ``test.slice``: ``CPUQuota <= 350%``, positive finite ``MemoryMax``.
- ``watch.service``: ``Nice=-5``, ``OOMScoreAdjust=-500``, ``TimeoutStartSec <= 120``.

Directory verification safely skips ``*.service.d`` drop-in directories and
dangling symlinks without failing on filesystem metadata quirks.
"""
from __future__ import annotations

from decimal import Decimal, InvalidOperation
import os
from pathlib import Path
import re
from typing import Any, Dict, List, Mapping, Optional

from .release_receiver.errors import Refused
from .release_receiver.trust import whole

REQUIRED_UNITS = (
    "live.slice",
    "live-browsers.slice",
    "test.slice",
    "watch.service",
)

LIVE_CPU_WEIGHT = 1000
MAX_TEST_CPU_QUOTA_PERCENT = Decimal("350")
WATCH_NICE = -5
WATCH_OOM_SCORE_ADJUST = -500
MAX_WATCH_TIMEOUT_START_SEC = 120

DEFAULT_PROFILE: Dict[str, Any] = {
    "live_cpu_weight": LIVE_CPU_WEIGHT,
    "live_memory_low": "2G",
    "live_browsers_cpu_weight": 500,
    "live_browsers_memory_low": "1G",
    "live_browsers_parent": "live.slice",
    "test_cpu_quota": "350%",
    "test_memory_max": "4G",
    "watch_nice": WATCH_NICE,
    "watch_oom_score_adjust": WATCH_OOM_SCORE_ADJUST,
    "watch_timeout_start_sec": 60,
    "watch_exec_start": "/usr/local/bin/siso-client-health",
    "watch_slice": "live.slice",
}

_BYTE_UNITS = {
    "": 1,
    "B": 1,
    "K": 1024,
    "M": 1024 ** 2,
    "G": 1024 ** 3,
    "T": 1024 ** 4,
    "P": 1024 ** 5,
}
_BYTE_RE = re.compile(r"^\s*(\d+)\s*([BKMGTP]?)\s*$")
_QUOTA_RE = re.compile(r"^\s*(\d+(?:\.\d+)?)\s*%\s*$")
_DUR_TOKEN_RE = re.compile(r"(\d+)\s*(seconds|second|minutes|minute|hours|hour|sec|min|hr|s|m|h)?")
_DUR_FACTORS = {
    None: 1,
    "s": 1,
    "sec": 1,
    "second": 1,
    "seconds": 1,
    "m": 60,
    "min": 60,
    "minute": 60,
    "minutes": 60,
    "h": 3600,
    "hr": 3600,
    "hour": 3600,
    "hours": 3600,
}


def parse_systemd_bytes(value: Optional[str]) -> Optional[int]:
    """Parse a finite positive systemd memory size (e.g. ``2G``, ``512M``)."""
    if not isinstance(value, str):
        return None
    stripped = value.strip()
    if not stripped or stripped.lower() == "infinity":
        return None
    match = _BYTE_RE.fullmatch(stripped)
    if not match:
        return None
    amount = int(match.group(1))
    factor = _BYTE_UNITS[match.group(2)]
    total = amount * factor
    return total if total > 0 else None


def parse_cpu_quota(value: Optional[str]) -> Optional[Decimal]:
    """Parse a systemd ``CPUQuota=`` percentage as a positive Decimal."""
    if not isinstance(value, str):
        return None
    stripped = value.strip()
    if not stripped or stripped.lower() == "infinity":
        return None
    match = _QUOTA_RE.fullmatch(stripped)
    if not match:
        return None
    try:
        pct = Decimal(match.group(1))
    except InvalidOperation:
        return None
    return pct if pct > 0 else None


def parse_systemd_duration_seconds(value: Optional[str]) -> Optional[int]:
    """Parse a finite positive systemd duration (e.g. ``60``, ``90s``, ``1m30s``, ``2min``)."""
    if not isinstance(value, str):
        return None
    stripped = value.strip().lower()
    if not stripped or stripped == "infinity":
        return None
    if stripped.isdigit():
        secs = int(stripped)
        return secs if secs > 0 else None
    pos = 0
    total = 0
    for match in _DUR_TOKEN_RE.finditer(stripped):
        gap = stripped[pos:match.start()]
        if gap.strip():
            return None
        amount = int(match.group(1))
        unit = match.group(2)
        total += amount * _DUR_FACTORS[unit]
        pos = match.end()
    if pos == 0 or stripped[pos:].strip():
        return None
    return total if total > 0 else None


def parse_unit(text: str) -> Dict[str, Dict[str, List[str]]]:
    """Parse systemd unit file text into ``{section: {key: [values...]}}``."""
    sections: Dict[str, Dict[str, List[str]]] = {}
    current: Optional[str] = None
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or line.startswith(";"):
            continue
        if line.startswith("[") and line.endswith("]"):
            current = line[1:-1].strip()
            sections.setdefault(current, {})
            continue
        if current is None or "=" not in line:
            continue
        key, val = line.split("=", 1)
        sections[current].setdefault(key.strip(), []).append(val.strip())
    return sections


def _last(sections: Mapping[str, Mapping[str, List[str]]], section: str, key: str) -> Optional[str]:
    values = sections.get(section, {}).get(key)
    return values[-1] if values else None


def _all_refs(sections: Mapping[str, Mapping[str, List[str]]]) -> List[str]:
    refs: List[str] = []
    for section, keys in sections.items():
        if section not in ("Unit", "Slice", "Service"):
            continue
        for key in ("Slice", "PartOf", "BindsTo", "Requires"):
            for value in keys.get(key, ()):
                refs.extend(value.split())
    return refs


def render_profile(profile: Optional[Mapping[str, Any]] = None) -> Dict[str, str]:
    """Render deterministic systemd unit files enforcing single-box cgroup walls.

    Raises ``Refused`` if the requested profile violates any wall invariant.
    """
    cfg = dict(DEFAULT_PROFILE)
    if profile:
        cfg.update(profile)

    live_weight = cfg["live_cpu_weight"]
    if not whole(live_weight, LIVE_CPU_WEIGHT, LIVE_CPU_WEIGHT):
        raise Refused("invalid_live_cpu_weight")
    if parse_systemd_bytes(str(cfg["live_memory_low"])) is None:
        raise Refused("invalid_live_memory_low")

    browsers_parent = str(cfg["live_browsers_parent"]).strip()
    if browsers_parent != "live.slice":
        raise Refused("invalid_live_browsers_parent")
    browsers_weight = cfg["live_browsers_cpu_weight"]
    if not whole(browsers_weight, 1, 1000):
        raise Refused("invalid_live_browsers_cpu_weight")
    if parse_systemd_bytes(str(cfg["live_browsers_memory_low"])) is None:
        raise Refused("invalid_live_browsers_memory_low")

    test_quota = parse_cpu_quota(str(cfg["test_cpu_quota"]))
    if test_quota is None or test_quota > MAX_TEST_CPU_QUOTA_PERCENT:
        raise Refused("invalid_test_cpu_quota")
    if parse_systemd_bytes(str(cfg["test_memory_max"])) is None:
        raise Refused("invalid_test_memory_max")

    watch_nice = cfg["watch_nice"]
    if type(watch_nice) is not int or watch_nice != WATCH_NICE:
        raise Refused("invalid_watch_nice")
    watch_oom = cfg["watch_oom_score_adjust"]
    if type(watch_oom) is not int or watch_oom != WATCH_OOM_SCORE_ADJUST:
        raise Refused("invalid_watch_oom_score_adjust")
    watch_timeout = parse_systemd_duration_seconds(str(cfg["watch_timeout_start_sec"]))
    if watch_timeout is None or watch_timeout > MAX_WATCH_TIMEOUT_START_SEC:
        raise Refused("invalid_watch_timeout_start_sec")
    watch_exec = str(cfg["watch_exec_start"]).strip()
    if not watch_exec or "\n" in watch_exec or "\r" in watch_exec:
        raise Refused("invalid_watch_exec_start")
    watch_slice = str(cfg["watch_slice"]).strip()
    if watch_slice != "live.slice":
        raise Refused("invalid_watch_slice")

    units = {
        "live.slice": (
            "[Unit]\n"
            "Description=Protected live production slice\n"
            "\n"
            "[Slice]\n"
            "CPUAccounting=yes\n"
            f"CPUWeight={live_weight}\n"
            "MemoryAccounting=yes\n"
            f"MemoryLow={str(cfg['live_memory_low']).strip()}\n"
        ),
        "live-browsers.slice": (
            "[Unit]\n"
            "Description=Live browser workload slice\n"
            "PartOf=live.slice\n"
            "\n"
            "[Slice]\n"
            f"Slice={browsers_parent}\n"
            "CPUAccounting=yes\n"
            f"CPUWeight={browsers_weight}\n"
            "MemoryAccounting=yes\n"
            f"MemoryLow={str(cfg['live_browsers_memory_low']).strip()}\n"
        ),
        "test.slice": (
            "[Unit]\n"
            "Description=Bounded test and build workload slice\n"
            "\n"
            "[Slice]\n"
            "CPUAccounting=yes\n"
            f"CPUQuota={str(cfg['test_cpu_quota']).strip()}\n"
            "MemoryAccounting=yes\n"
            f"MemoryMax={str(cfg['test_memory_max']).strip()}\n"
        ),
        "watch.service": (
            "[Unit]\n"
            "Description=Protected health watchdog service\n"
            "After=local-fs.target\n"
            "\n"
            "[Service]\n"
            f"Slice={watch_slice}\n"
            f"Nice={watch_nice}\n"
            f"OOMScoreAdjust={watch_oom}\n"
            f"TimeoutStartSec={watch_timeout}\n"
            f"ExecStart={watch_exec}\n"
            "Restart=always\n"
            "\n"
            "[Install]\n"
            "WantedBy=multi-user.target\n"
        ),
    }
    return units


def verify_units(units: Mapping[str, str]) -> Dict[str, Any]:
    """Verify rendered or loaded systemd unit definitions against all wall rules."""
    errors: List[str] = []
    checked: List[str] = []

    for name in REQUIRED_UNITS:
        if name not in units:
            errors.append(f"missing_unit:{name}")

    if "live.slice" in units:
        checked.append("live.slice")
        sec = parse_unit(units["live.slice"])
        weight_raw = _last(sec, "Slice", "CPUWeight")
        if weight_raw != str(LIVE_CPU_WEIGHT):
            errors.append("live.slice:cpu_weight_must_be_1000")
        mem_low = parse_systemd_bytes(_last(sec, "Slice", "MemoryLow"))
        if mem_low is None:
            errors.append("live.slice:memory_low_required")

    if "live-browsers.slice" in units:
        checked.append("live-browsers.slice")
        sec = parse_unit(units["live-browsers.slice"])
        parent = _last(sec, "Slice", "Slice")
        if parent == "test.slice" or (parent is not None and parent.startswith("test")):
            errors.append("live-browsers.slice:parent_must_not_be_test_slice")
        elif parent != "live.slice":
            errors.append("live-browsers.slice:parent_must_be_live_slice")
        for ref in _all_refs(sec):
            if ref == "test.slice" or ref.startswith("test-"):
                errors.append("live-browsers.slice:references_test_slice")
                break

    if "test.slice" in units:
        checked.append("test.slice")
        sec = parse_unit(units["test.slice"])
        quota = parse_cpu_quota(_last(sec, "Slice", "CPUQuota"))
        if quota is None:
            errors.append("test.slice:cpu_quota_required")
        elif quota > MAX_TEST_CPU_QUOTA_PERCENT:
            errors.append("test.slice:cpu_quota_exceeds_350")
        mem_max = parse_systemd_bytes(_last(sec, "Slice", "MemoryMax"))
        if mem_max is None:
            errors.append("test.slice:memory_max_required")

    if "watch.service" in units:
        checked.append("watch.service")
        sec = parse_unit(units["watch.service"])
        nice_raw = _last(sec, "Service", "Nice")
        if nice_raw != str(WATCH_NICE):
            errors.append("watch.service:nice_must_be_minus_5")
        oom_raw = _last(sec, "Service", "OOMScoreAdjust")
        if oom_raw != str(WATCH_OOM_SCORE_ADJUST):
            errors.append("watch.service:oom_score_adjust_must_be_minus_500")
        timeout_sec = parse_systemd_duration_seconds(_last(sec, "Service", "TimeoutStartSec"))
        if timeout_sec is None:
            errors.append("watch.service:timeout_start_sec_required")
        elif timeout_sec > MAX_WATCH_TIMEOUT_START_SEC:
            errors.append("watch.service:timeout_start_sec_exceeds_120")
        watch_slice = _last(sec, "Service", "Slice")
        if watch_slice == "test.slice" or (watch_slice is not None and watch_slice.startswith("test-")):
            errors.append("watch.service:slice_must_not_be_test_slice")

    return {
        "ok": len(errors) == 0,
        "checked": sorted(checked),
        "errors": sorted(errors),
    }


def verify_unit_dir(unit_dir: Path) -> Dict[str, Any]:
    """Scan a systemd unit directory and verify the required cgroup wall units.

    Safely skips ``*.service.d`` (and other ``*.d``) drop-in directories and
    dangling symlinks, recording each skipped entry for auditability.
    """
    root = Path(unit_dir)
    if not root.is_dir():
        return {
            "ok": False,
            "checked": [],
            "errors": ["unit_dir_missing"],
            "skipped": [],
        }

    loaded: Dict[str, str] = {}
    skipped: List[Dict[str, str]] = []
    for entry in sorted(root.iterdir(), key=lambda p: p.name):
        if entry.is_symlink() and not entry.exists():
            skipped.append({"name": entry.name, "reason": "dangling_symlink"})
            continue
        if entry.is_dir():
            reason = "dropin_dir" if entry.name.endswith(".service.d") or entry.name.endswith(".d") else "directory"
            skipped.append({"name": entry.name, "reason": reason})
            continue
        if not entry.is_file():
            skipped.append({"name": entry.name, "reason": "not_regular_file"})
            continue
        if entry.name in REQUIRED_UNITS:
            loaded[entry.name] = entry.read_text(encoding="utf-8")

    result = verify_units(loaded)
    result["skipped"] = skipped
    return result


def write_profile(unit_dir: Path, profile: Optional[Mapping[str, Any]] = None) -> Dict[str, str]:
    """Render and atomically write all required systemd units to ``unit_dir``."""
    target = Path(unit_dir)
    target.mkdir(parents=True, exist_ok=True)
    units = render_profile(profile)
    for name, content in units.items():
        path = target / name
        if path.is_symlink():
            raise Refused("symlink_refused", name=name)
        temp = path.with_name(f".{name}.new")
        fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
        try:
            raw = content.encode("utf-8")
            view = memoryview(raw)
            while view:
                view = view[os.write(fd, view):]
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(temp, path)
    dir_fd = os.open(target, os.O_RDONLY)
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)
    return units
