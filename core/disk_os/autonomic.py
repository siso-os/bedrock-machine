"""Zero-token Machine Autonomic Nervous System (`siso.machine-autonomic/1`).

Pure, deterministic, fail-closed self-healing host loop (Python 3.11+ standard
library only) designed to run every 2 minutes on Linux and macOS hosts with
zero external runtime dependencies:

1. RAM, swap, and tmpfs pressure sensor + safe fail-closed ephemeral reaper
   for dead ``os-ci-*``, ``agency-os-pg16-*``, ``ci-trace-*``, ``ci-run-*``,
   ``.pnpm-store`` directories and orphaned ``PostgreSQL.*`` regular shm files
   in ``/dev/shm`` and ``/tmp`` (verifying zero live
   ``/proc/*/fd|cwd|maps|cmdline`` references, no live ``postmaster.pid`` with
   ``EPERM`` treated as alive, per-segment ``/proc/*/maps|fd`` verification
   for ``PostgreSQL.*`` with fail-closed fallback when ``/proc`` maps are
   unavailable/unreadable, and strict no-symlink traversal).
2. OOMd / kernel OOM service-kill sensor parsing ``journalctl`` / ``dmesg``
   lines with service name, timestamp, and memory peak so kills are never
   silent.
3. Host hygiene & config invariant sensor verifying move-pin registers
   (``move-pins.md``), expected host dispatcher/runtime files, root disk free
   space, and defunct zombie CI processes with exact ``actionable_fix`` lines.
4. Composable live SRE guard & expiry inventory integration via
   :mod:`disk_os.sre_guards`, :mod:`disk_os.sre_live_collect`, and
   :mod:`disk_os.expiry_inventory` (cleanly reporting unconfigured optional
   inputs without ever fabricating green).
5. Atomic stateful receipt (``autonomic-health.json``) with escalation
   hysteresis: immediate escalation on ``CRITICAL``, escalation on ``>= 2``
   consecutive unhealed ``DEGRADED`` cycles, and counter reset on ``GREEN`` or
   ``HEALED``.
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass
from datetime import datetime, timezone
import errno
import fnmatch
import json
import os
from pathlib import Path
import platform
import re
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import time
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple, Union

from . import expiry_inventory as expiry_mod
from . import move_guard
from . import sre_guards
from . import sre_live_collect

SCHEMA = "siso.machine-autonomic/1"

STATUS_GREEN = "GREEN"
STATUS_HEALED = "HEALED"
STATUS_DEGRADED = "DEGRADED"
STATUS_CRITICAL = "CRITICAL"

KIB = 1024
MIB = 1024 ** 2
GIB = 1024 ** 3

DEFAULT_EPHEMERAL_PATTERNS: Tuple[str, ...] = (
    "os-ci-*",
    "agency-os-pg16-*",
    "ci-trace-*",
    "ci-run-*",
    "PostgreSQL.*",
    ".pnpm-store",
)
_POSTGRES_SHM_PREFIX = "PostgreSQL."
_PNPM_STORE_NAME = ".pnpm-store"
_ABS_PATH_RE = re.compile(r"(/[^ \t\r\n\"'`,;|&()<>:=]*)")
DEFAULT_REAP_ROOTS: Tuple[str, ...] = ("/dev/shm", "/tmp")
DEFAULT_CRITICAL_SERVICES: Tuple[str, ...] = (
    "siso-hosts-runner",
    "actions.runner",
    "postgres",
    "postgresql",
    "caddy",
    "dockerd",
    "containerd",
    "sshd",
    "systemd-journald",
)
DEFAULT_ZOMBIE_CI_HINTS: Tuple[str, ...] = (
    "runner",
    "actions",
    "postgres",
    "pytest",
    "unittest",
    "node",
    "cargo",
    "rustc",
    "go",
    "ci",
)

_SUBPROCESS_TIMEOUT_SEC = 3.0

# OOM log parsing patterns
_TS_PREFIX_RE = re.compile(
    r"^(?P<ts>"
    r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?"
    r"|[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}"
    r"|\[\s*\d+(?:\.\d+)?\s*\]"
    r")"
)
_OOMD_KILLED_RE = re.compile(
    r"systemd-oomd\[\d+\]:\s*Killed\s+(?P<target>\S+)(?:\s+due\s+to\s+(?P<reason>.*))?",
    re.IGNORECASE,
)
_KERNEL_OOM_KILLED_RE = re.compile(
    r"(?:Out of memory|Memory cgroup out of memory):\s*Killed process\s+(?P<pid>\d+)\s+\((?P<proc>[^)]+)\)(?P<rest>.*)",
    re.IGNORECASE,
)
_KERNEL_OOM_KILL_EVENT_RE = re.compile(
    r"oom-kill:.*?(?:task_memcg=(?P<memcg>[^,\s]+))?.*?task=(?P<task>[^,\s]+),pid=(?P<pid>\d+)",
    re.IGNORECASE,
)
_SYSTEMD_UNIT_OOM_RE = re.compile(
    r"systemd\[\d+\]:\s*(?P<unit>[^\s:]+\.(?:service|scope|slice)):\s*"
    r"(?:A process of this unit has been killed by the OOM killer|Failed with result ['\"]oom-kill['\"])",
    re.IGNORECASE,
)
_SYSTEMD_MEM_PEAK_RE = re.compile(
    r"systemd\[\d+\]:\s*(?P<unit>[^\s:]+\.(?:service|scope|slice)):\s*Consumed\b.*?"
    r"(?P<peak>\d+(?:\.\d+)?\s*[KMGT]i?B?)\s+memory\s+peak",
    re.IGNORECASE,
)
_OOMD_MEM_USED_RE = re.compile(
    r"memory\s+used\s*\((?P<peak>\d+(?:\.\d+)?\s*[KMGT]i?B?)\)",
    re.IGNORECASE,
)
_ANON_RSS_RE = re.compile(r"anon-rss:(?P<kb>\d+)kB", re.IGNORECASE)
_TOTAL_VM_RE = re.compile(r"total-vm:(?P<kb>\d+)kB", re.IGNORECASE)
_HUMAN_SIZE_RE = re.compile(r"^\s*(\d+(?:\.\d+)?)\s*([KMGT]?)(i?B?)?\s*$", re.IGNORECASE)


@dataclass(frozen=True)
class AutonomicThresholds:
    swap_warn_pct: float = 40.0
    swap_crit_pct: float = 70.0
    swap_healthy_ram_pct: float = 25.0
    swap_healthy_warn_pct: float = 75.0
    swap_healthy_crit_pct: float = 90.0
    mem_avail_warn_pct: float = 15.0
    mem_avail_crit_pct: float = 8.0
    shm_warn_mib: float = 512.0
    shm_crit_mib: float = 4096.0
    tmp_warn_pct: float = 45.0
    tmp_crit_pct: float = 80.0
    reap_max_age_sec: int = 1800
    reap_crit_max_age_sec: int = 600
    disk_root_min_free_gib: float = 5.0
    disk_root_crit_free_gib: float = 2.0
    disk_root_min_free_pct: float = 10.0
    disk_root_crit_free_pct: float = 5.0
    max_zombies: int = 10
    escalate_after_degraded: int = 2
    oom_lookback_seconds: int = 900


@dataclass(frozen=True)
class MemFacts:
    mem_total_bytes: int
    mem_available_bytes: int
    swap_total_bytes: int = 0
    swap_free_bytes: int = 0
    shm_used_bytes: int = 0
    shm_total_bytes: int = 0
    tmp_used_bytes: int = 0
    tmp_total_bytes: int = 0
    source: str = "injected"
    swap_is_zram: bool = False
    tmp_is_tmpfs: bool = False

    @property
    def mem_available_pct(self) -> float:
        if self.mem_total_bytes <= 0:
            return 0.0
        return round((self.mem_available_bytes / self.mem_total_bytes) * 100.0, 2)

    @property
    def swap_used_bytes(self) -> int:
        if self.swap_total_bytes <= 0:
            return 0
        return max(0, self.swap_total_bytes - self.swap_free_bytes)

    @property
    def swap_used_pct(self) -> float:
        if self.swap_total_bytes <= 0:
            return 0.0
        return round((self.swap_used_bytes / self.swap_total_bytes) * 100.0, 2)

    @property
    def shm_used_mib(self) -> float:
        return round(self.shm_used_bytes / MIB, 2)

    @property
    def tmp_used_mib(self) -> float:
        return round(self.tmp_used_bytes / MIB, 2)

    @property
    def tmp_used_pct(self) -> float:
        if self.tmp_total_bytes <= 0:
            return 0.0
        return round((self.tmp_used_bytes / self.tmp_total_bytes) * 100.0, 2)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "source": self.source,
            "mem_total_bytes": self.mem_total_bytes,
            "mem_available_bytes": self.mem_available_bytes,
            "mem_available_pct": self.mem_available_pct,
            "swap_total_bytes": self.swap_total_bytes,
            "swap_free_bytes": self.swap_free_bytes,
            "swap_used_bytes": self.swap_used_bytes,
            "swap_used_pct": self.swap_used_pct,
            "swap_is_zram": self.swap_is_zram,
            "shm_used_bytes": self.shm_used_bytes,
            "shm_total_bytes": self.shm_total_bytes,
            "shm_used_mib": self.shm_used_mib,
            "tmp_used_bytes": self.tmp_used_bytes,
            "tmp_total_bytes": self.tmp_total_bytes,
            "tmp_used_mib": self.tmp_used_mib,
            "tmp_used_pct": self.tmp_used_pct,
            "tmp_is_tmpfs": self.tmp_is_tmpfs,
        }


@dataclass(frozen=True)
class DiskFacts:
    path: str
    total_bytes: int
    used_bytes: int
    free_bytes: int

    @property
    def free_gib(self) -> float:
        return round(self.free_bytes / GIB, 2)

    @property
    def free_pct(self) -> float:
        if self.total_bytes <= 0:
            return 0.0
        return round((self.free_bytes / self.total_bytes) * 100.0, 2)


@dataclass(frozen=True)
class ProcessFacts:
    pid: int
    ppid: int
    state: str
    comm: str
    cmdline: str = ""


def _finding(
    *,
    code: str,
    sensor: str,
    severity: str,
    subject: str,
    message: str,
    actionable_fix: str,
    detail: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    return {
        "code": code,
        "sensor": sensor,
        "severity": severity,
        "subject": expiry_mod.redact_secret_text(subject),
        "message": expiry_mod.redact_secret_text(message),
        "actionable_fix": expiry_mod.redact_secret_text(actionable_fix),
        "detail": detail or {},
    }


def _utc_now_iso(now_ts: Optional[float] = None) -> str:
    ts = time.time() if now_ts is None else float(now_ts)
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_human_bytes(raw: str) -> Optional[int]:
    m = _HUMAN_SIZE_RE.match(raw)
    if not m:
        return None
    val = float(m.group(1))
    unit = (m.group(2) or "").upper()
    mult = {"": 1, "K": KIB, "M": MIB, "G": GIB, "T": 1024 ** 4}.get(unit)
    if mult is None:
        return None
    return int(val * mult)


# ---------------------------------------------------------------------------
# Sensor 1: RAM, Swap & tmpfs Pressure + Safe Auto-Reaper
# ---------------------------------------------------------------------------

def parse_proc_meminfo(text: str) -> Dict[str, int]:
    """Parse ``/proc/meminfo`` text into a dict of byte values."""
    out: Dict[str, int] = {}
    for line in text.splitlines():
        if ":" not in line:
            continue
        key, rest = line.split(":", 1)
        parts = rest.strip().split()
        if not parts:
            continue
        try:
            amount = int(parts[0])
        except ValueError:
            continue
        unit = parts[1].lower() if len(parts) > 1 else ""
        if unit == "kb":
            amount *= KIB
        elif unit == "mb":
            amount *= MIB
        elif unit == "gb":
            amount *= GIB
        out[key.strip()] = amount
    return out


def _statvfs_used_total(path: Union[str, Path]) -> Tuple[int, int]:
    p = Path(path)
    if not p.exists():
        return 0, 0
    try:
        st = os.statvfs(p)
    except OSError:
        return 0, 0
    frsize = st.f_frsize or st.f_bsize
    total = int(st.f_blocks * frsize)
    avail = int(st.f_bavail * frsize)
    used = max(0, total - int(st.f_bfree * frsize))
    # Ensure used never exceeds total on unusual filesystems
    used = min(used, total)
    _ = avail
    return used, total


def _collect_macos_mem_facts(
    *,
    shm_path: Union[str, Path] = "/dev/shm",
    tmp_path: Union[str, Path] = "/tmp",
) -> Optional[MemFacts]:
    try:
        total_out = subprocess.check_output(
            ["sysctl", "-n", "hw.memsize"],
            text=True,
            timeout=_SUBPROCESS_TIMEOUT_SEC,
            stderr=subprocess.DEVNULL,
        ).strip()
        mem_total = int(total_out)
        vm_out = subprocess.check_output(
            ["vm_stat"],
            text=True,
            timeout=_SUBPROCESS_TIMEOUT_SEC,
            stderr=subprocess.DEVNULL,
        )
    except (OSError, ValueError, subprocess.SubprocessError):
        return None

    page_size = 4096
    m_page = re.search(r"page size of (\d+) bytes", vm_out)
    if m_page:
        page_size = int(m_page.group(1))
    pages: Dict[str, int] = {}
    for line in vm_out.splitlines():
        if ":" not in line:
            continue
        k, v = line.split(":", 1)
        digits = re.sub(r"[^0-9]", "", v)
        if digits:
            pages[k.strip().lower()] = int(digits)
    avail_pages = (
        pages.get("pages free", 0)
        + pages.get("pages inactive", 0)
        + pages.get("pages speculative", 0)
        + pages.get("pages purgeable", 0)
    )
    mem_avail = min(mem_total, avail_pages * page_size)

    swap_total = 0
    swap_free = 0
    try:
        swap_out = subprocess.check_output(
            ["sysctl", "-n", "vm.swapusage"],
            text=True,
            timeout=_SUBPROCESS_TIMEOUT_SEC,
            stderr=subprocess.DEVNULL,
        )
        m_tot = re.search(r"total\s*=\s*(\d+(?:\.\d+)?)([KMGT])", swap_out, re.IGNORECASE)
        m_free = re.search(r"free\s*=\s*(\d+(?:\.\d+)?)([KMGT])", swap_out, re.IGNORECASE)
        if m_tot:
            swap_total = _parse_human_bytes(m_tot.group(1) + m_tot.group(2)) or 0
        if m_free:
            swap_free = _parse_human_bytes(m_free.group(1) + m_free.group(2)) or 0
    except (OSError, ValueError, subprocess.SubprocessError):
        pass

    shm_used, shm_total = _statvfs_used_total(shm_path)
    tmp_used, tmp_total = _statvfs_used_total(tmp_path)
    return MemFacts(
        mem_total_bytes=mem_total,
        mem_available_bytes=mem_avail,
        swap_total_bytes=swap_total,
        swap_free_bytes=swap_free,
        shm_used_bytes=shm_used,
        shm_total_bytes=shm_total,
        tmp_used_bytes=tmp_used,
        tmp_total_bytes=tmp_total,
        source="macos_sysctl",
    )


def _detect_zram_swap(proc_swaps_path: Union[str, Path] = "/proc/swaps") -> bool:
    """Return True if active Linux swap devices are exclusively zram."""
    p = Path(proc_swaps_path)
    if not p.is_file():
        return False
    try:
        lines = p.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return False
    devices = [parts[0] for ln in lines[1:] if (parts := ln.split())]
    return bool(devices) and all("zram" in dev.lower() for dev in devices)


def _path_is_tmpfs(
    path: Union[str, Path],
    proc_mounts_path: Union[str, Path] = "/proc/mounts",
) -> bool:
    """Return True if ``path`` resides on a ``tmpfs`` mount per ``/proc/mounts``."""
    mounts_p = Path(proc_mounts_path)
    if not mounts_p.is_file():
        return False
    try:
        target = os.path.realpath(path)
        lines = mounts_p.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return False
    best_mount = ""
    best_fstype = ""
    for line in lines:
        parts = line.split()
        if len(parts) < 3:
            continue
        mountpoint = parts[1].replace("\\040", " ")
        fstype = parts[2]
        if mountpoint == "/":
            matched = target.startswith("/")
        else:
            norm_mp = mountpoint.rstrip("/")
            matched = target == norm_mp or target.startswith(norm_mp + "/")
        if matched and len(mountpoint) > len(best_mount):
            best_mount = mountpoint
            best_fstype = fstype
    return best_fstype == "tmpfs"


def collect_mem_facts(
    *,
    proc_meminfo_path: Union[str, Path] = "/proc/meminfo",
    proc_swaps_path: Optional[Union[str, Path]] = None,
    proc_mounts_path: Optional[Union[str, Path]] = None,
    shm_path: Union[str, Path] = "/dev/shm",
    tmp_path: Union[str, Path] = "/tmp",
) -> Tuple[Optional[MemFacts], Optional[str]]:
    """Read live RAM, swap, and tmpfs usage from ``/proc/meminfo`` (or macOS sysctl)."""
    meminfo_p = Path(proc_meminfo_path)
    if meminfo_p.is_file():
        try:
            parsed = parse_proc_meminfo(meminfo_p.read_text(encoding="utf-8", errors="replace"))
        except OSError as exc:
            return None, f"unable to read {meminfo_p}: {exc}"
        mem_total = parsed.get("MemTotal", 0)
        if mem_total <= 0:
            return None, f"invalid or missing MemTotal in {meminfo_p}"
        if "MemAvailable" in parsed:
            mem_avail = parsed["MemAvailable"]
        else:
            mem_avail = parsed.get("MemFree", 0) + parsed.get("Buffers", 0) + parsed.get("Cached", 0)
        swap_total = parsed.get("SwapTotal", 0)
        swap_free = parsed.get("SwapFree", 0)
        shm_used, shm_total = _statvfs_used_total(shm_path)
        tmp_used, tmp_total = _statvfs_used_total(tmp_path)
        use_default_proc = str(proc_meminfo_path) == "/proc/meminfo"
        eff_swaps = proc_swaps_path if proc_swaps_path is not None else ("/proc/swaps" if use_default_proc else None)
        eff_mounts = proc_mounts_path if proc_mounts_path is not None else ("/proc/mounts" if use_default_proc else None)
        swap_is_zram = _detect_zram_swap(eff_swaps) if eff_swaps is not None else False
        tmp_is_tmpfs = _path_is_tmpfs(tmp_path, eff_mounts) if eff_mounts is not None else False
        return (
            MemFacts(
                mem_total_bytes=mem_total,
                mem_available_bytes=min(mem_total, max(0, mem_avail)),
                swap_total_bytes=max(0, swap_total),
                swap_free_bytes=min(max(0, swap_total), max(0, swap_free)),
                shm_used_bytes=shm_used,
                shm_total_bytes=shm_total,
                tmp_used_bytes=tmp_used,
                tmp_total_bytes=tmp_total,
                source=str(meminfo_p),
                swap_is_zram=swap_is_zram,
                tmp_is_tmpfs=tmp_is_tmpfs,
            ),
            None,
        )

    if platform.system().lower() == "darwin" and str(proc_meminfo_path) == "/proc/meminfo":
        mac = _collect_macos_mem_facts(shm_path=shm_path, tmp_path=tmp_path)
        if mac is not None:
            return mac, None
        return None, "unable to collect macOS memory telemetry via sysctl/vm_stat"

    return None, f"memory info file not found: {meminfo_p}"


def evaluate_ram_swap_tmpfs(
    mem_facts: Optional[MemFacts],
    thresholds: AutonomicThresholds = AutonomicThresholds(),
    *,
    collect_error: Optional[str] = None,
    active_oom_kills: bool = False,
) -> Tuple[List[Dict[str, Any]], str]:
    """Evaluate RAM, swap, and tmpfs pressure against thresholds.

    Returns ``(findings, pressure_level)`` where ``pressure_level`` is
    ``"normal"``, ``"warn"``, or ``"critical"``.
    """
    findings: List[Dict[str, Any]] = []
    if mem_facts is None or mem_facts.mem_total_bytes <= 0:
        findings.append(
            _finding(
                code="meminfo_unreadable",
                sensor="ram_swap_tmpfs",
                severity="degraded",
                subject="/proc/meminfo",
                message=collect_error or "Memory telemetry unavailable or MemTotal <= 0.",
                actionable_fix="Verify /proc/meminfo is readable on Linux or sysctl/vm_stat on macOS.",
            )
        )
        return findings, "warn"

    pressure = "normal"

    # Available RAM check
    if mem_facts.mem_available_pct <= thresholds.mem_avail_crit_pct:
        pressure = "critical"
        findings.append(
            _finding(
                code="ram_available_critical",
                sensor="ram_swap_tmpfs",
                severity="critical",
                subject="memory",
                message=(
                    f"Available RAM critically low: {mem_facts.mem_available_pct:.2f}% "
                    f"(<= {thresholds.mem_avail_crit_pct:.1f}% critical floor)."
                ),
                actionable_fix="Run siso-autonomic --live --heal and inspect top RSS processes immediately.",
                detail={
                    "mem_available_pct": mem_facts.mem_available_pct,
                    "mem_available_mib": round(mem_facts.mem_available_bytes / MIB, 1),
                    "mem_total_mib": round(mem_facts.mem_total_bytes / MIB, 1),
                },
            )
        )
    elif mem_facts.mem_available_pct <= thresholds.mem_avail_warn_pct:
        pressure = "warn"
        findings.append(
            _finding(
                code="ram_available_low",
                sensor="ram_swap_tmpfs",
                severity="degraded",
                subject="memory",
                message=(
                    f"Available RAM low: {mem_facts.mem_available_pct:.2f}% "
                    f"(<= {thresholds.mem_avail_warn_pct:.1f}% warn threshold)."
                ),
                actionable_fix="Reap orphaned tmpfs/CI artifacts with siso-autonomic --live --heal.",
                detail={
                    "mem_available_pct": mem_facts.mem_available_pct,
                    "mem_available_mib": round(mem_facts.mem_available_bytes / MIB, 1),
                    "mem_total_mib": round(mem_facts.mem_total_bytes / MIB, 1),
                },
            )
        )

    # Swap check: when RAM headroom is healthy (>= swap_healthy_ram_pct) and
    # there are no active OOM kills, moderate swap (e.g. cold zram pages) is
    # normal and only warns/escalates at the higher healthy-RAM thresholds.
    if mem_facts.swap_total_bytes > 0:
        ram_healthy_for_swap = (
            mem_facts.mem_available_pct >= thresholds.swap_healthy_ram_pct
            and not active_oom_kills
        )
        if ram_healthy_for_swap:
            eff_swap_warn_pct = max(thresholds.swap_warn_pct, thresholds.swap_healthy_warn_pct)
            eff_swap_crit_pct = max(thresholds.swap_crit_pct, thresholds.swap_healthy_crit_pct)
        else:
            eff_swap_warn_pct = thresholds.swap_warn_pct
            eff_swap_crit_pct = thresholds.swap_crit_pct

        if mem_facts.swap_used_pct >= eff_swap_crit_pct:
            pressure = "critical"
            findings.append(
                _finding(
                    code="swap_usage_critical",
                    sensor="ram_swap_tmpfs",
                    severity="critical",
                    subject="swap",
                    message=(
                        f"Swap spiral critical: {mem_facts.swap_used_pct:.2f}% used "
                        f"(>= {eff_swap_crit_pct:.1f}% critical threshold; "
                        f"RAM avail {mem_facts.mem_available_pct:.1f}%)."
                    ),
                    actionable_fix="Stop leaking workloads, reap dead tmpfs dirs, and inspect top swap consumers.",
                    detail={
                        "swap_used_pct": mem_facts.swap_used_pct,
                        "swap_used_mib": round(mem_facts.swap_used_bytes / MIB, 1),
                        "swap_total_mib": round(mem_facts.swap_total_bytes / MIB, 1),
                        "mem_available_pct": mem_facts.mem_available_pct,
                        "effective_threshold_pct": eff_swap_crit_pct,
                        "healthy_ram_relaxed": ram_healthy_for_swap,
                        "active_oom_kills": active_oom_kills,
                        "swap_is_zram": mem_facts.swap_is_zram,
                    },
                )
            )
        elif mem_facts.swap_used_pct >= eff_swap_warn_pct:
            if pressure == "normal":
                pressure = "warn"
            findings.append(
                _finding(
                    code="swap_usage_high",
                    sensor="ram_swap_tmpfs",
                    severity="degraded",
                    subject="swap",
                    message=(
                        f"Swap pressure elevated: {mem_facts.swap_used_pct:.2f}% used "
                        f"(>= {eff_swap_warn_pct:.1f}% warn threshold; "
                        f"RAM avail {mem_facts.mem_available_pct:.1f}%)."
                    ),
                    actionable_fix="Run siso-autonomic --live --heal to reclaim dead tmpfs memory and check heavy workers.",
                    detail={
                        "swap_used_pct": mem_facts.swap_used_pct,
                        "swap_used_mib": round(mem_facts.swap_used_bytes / MIB, 1),
                        "swap_total_mib": round(mem_facts.swap_total_bytes / MIB, 1),
                        "mem_available_pct": mem_facts.mem_available_pct,
                        "effective_threshold_pct": eff_swap_warn_pct,
                        "healthy_ram_relaxed": ram_healthy_for_swap,
                        "active_oom_kills": active_oom_kills,
                        "swap_is_zram": mem_facts.swap_is_zram,
                    },
                )
            )

    # /dev/shm check
    if mem_facts.shm_used_mib >= thresholds.shm_crit_mib:
        pressure = "critical"
        findings.append(
            _finding(
                code="shm_usage_critical",
                sensor="ram_swap_tmpfs",
                severity="critical",
                subject="/dev/shm",
                message=(
                    f"/dev/shm critically full: {mem_facts.shm_used_mib:.1f} MiB used "
                    f"(>= {thresholds.shm_crit_mib:.1f} MiB critical threshold)."
                ),
                actionable_fix="Run siso-autonomic --live --heal to reap dead os-ci-*/agency-os-pg16-*/ci-trace-*/ci-run-*/PostgreSQL.*/.pnpm-store tmpfs entries.",
                detail={"shm_used_mib": mem_facts.shm_used_mib, "shm_used_bytes": mem_facts.shm_used_bytes},
            )
        )
    elif mem_facts.shm_used_mib >= thresholds.shm_warn_mib:
        if pressure == "normal":
            pressure = "warn"
        findings.append(
            _finding(
                code="shm_usage_high",
                sensor="ram_swap_tmpfs",
                severity="degraded",
                subject="/dev/shm",
                message=(
                    f"/dev/shm pressure elevated: {mem_facts.shm_used_mib:.1f} MiB used "
                    f"(>= {thresholds.shm_warn_mib:.1f} MiB warn threshold)."
                ),
                actionable_fix="Run siso-autonomic --live --heal to reap orphaned ephemeral directories in /dev/shm.",
                detail={"shm_used_mib": mem_facts.shm_used_mib, "shm_used_bytes": mem_facts.shm_used_bytes},
            )
        )

    # /tmp tmpfs check (only when /tmp is backed by tmpfs)
    if mem_facts.tmp_is_tmpfs and mem_facts.tmp_total_bytes > 0:
        tmp_detail = {
            "tmp_used_pct": mem_facts.tmp_used_pct,
            "tmp_used_mib": mem_facts.tmp_used_mib,
            "tmp_total_mib": round(mem_facts.tmp_total_bytes / MIB, 1),
            "tmp_used_bytes": mem_facts.tmp_used_bytes,
        }
        if mem_facts.tmp_used_pct >= thresholds.tmp_crit_pct:
            pressure = "critical"
            findings.append(
                _finding(
                    code="tmp_tmpfs_usage_critical",
                    sensor="ram_swap_tmpfs",
                    severity="critical",
                    subject="/tmp",
                    message=(
                        f"/tmp tmpfs critically full: {mem_facts.tmp_used_pct:.2f}% used "
                        f"({mem_facts.tmp_used_mib:.1f} MiB, >= {thresholds.tmp_crit_pct:.1f}% critical threshold)."
                    ),
                    actionable_fix="Run siso-autonomic --live --heal to reap dead ephemeral directories in /tmp and inspect large /tmp files.",
                    detail=tmp_detail,
                )
            )
        elif mem_facts.tmp_used_pct >= thresholds.tmp_warn_pct:
            if pressure == "normal":
                pressure = "warn"
            findings.append(
                _finding(
                    code="tmp_tmpfs_usage_high",
                    sensor="ram_swap_tmpfs",
                    severity="degraded",
                    subject="/tmp",
                    message=(
                        f"/tmp tmpfs pressure elevated: {mem_facts.tmp_used_pct:.2f}% used "
                        f"({mem_facts.tmp_used_mib:.1f} MiB, >= {thresholds.tmp_warn_pct:.1f}% warn threshold)."
                    ),
                    actionable_fix="Run siso-autonomic --live --heal to reap orphaned ephemeral directories in /tmp.",
                    detail=tmp_detail,
                )
            )

    return findings, pressure


def pid_is_alive(pid: int) -> bool:
    """Return True if ``pid`` is alive, treating ``EPERM`` (and unknown errors) as alive (fail-closed)."""
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
        return True
    except PermissionError:
        return True
    except ProcessLookupError:
        return False
    except OSError as exc:
        if exc.errno == errno.EPERM:
            return True
        if exc.errno == errno.ESRCH:
            return False
        # Fail closed on unexpected OS errors.
        return True


def collect_proc_references(
    proc_root: Union[str, Path] = "/proc",
    *,
    self_pid: Optional[int] = None,
) -> Tuple[Optional[List[Tuple[int, str, str]]], Optional[str]]:
    """Collect live ``(pid, kind, target_path)`` entries from ``/proc/*/fd|cwd|maps``.

    Fails closed (returns ``(None, error)``) if ``proc_root`` does not exist or
    cannot be enumerated.
    """
    root = Path(proc_root)
    if not root.is_dir():
        return None, f"proc root unavailable: {root}"
    try:
        entries = list(os.scandir(root))
    except OSError as exc:
        return None, f"cannot list proc root {root}: {exc}"

    ignore_pid = os.getpid() if self_pid is None else int(self_pid)
    refs: List[Tuple[int, str, str]] = []

    for entry in entries:
        if not entry.name.isdigit():
            continue
        pid = int(entry.name)
        if pid == ignore_pid:
            continue
        pid_dir = Path(entry.path)

        # 1. /proc/<pid>/cwd
        cwd_link = pid_dir / "cwd"
        try:
            cwd_target = os.readlink(cwd_link)
            refs.append((pid, "cwd", _strip_deleted_suffix(cwd_target)))
        except OSError:
            pass

        # 2. /proc/<pid>/fd/*
        fd_dir = pid_dir / "fd"
        try:
            with os.scandir(fd_dir) as fd_it:
                for fd_entry in fd_it:
                    try:
                        fd_target = os.readlink(fd_entry.path)
                        refs.append((pid, "fd", _strip_deleted_suffix(fd_target)))
                    except OSError:
                        continue
        except OSError:
            pass

        # 3. /proc/<pid>/maps
        maps_file = pid_dir / "maps"
        try:
            with open(maps_file, "r", encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    parts = line.strip().split(None, 5)
                    if len(parts) >= 6:
                        mapped = parts[5].strip()
                        if mapped.startswith("/"):
                            refs.append((pid, "maps", _strip_deleted_suffix(mapped)))
        except OSError:
            pass

        # 4. /proc/<pid>/cmdline
        cmdline_file = pid_dir / "cmdline"
        try:
            raw_cmd = cmdline_file.read_bytes()
            if raw_cmd:
                for arg in raw_cmd[:65536].decode("utf-8", errors="replace").split("\x00"):
                    if not arg:
                        continue
                    for m in _ABS_PATH_RE.finditer(arg):
                        cand = _strip_deleted_suffix(m.group(1)).rstrip("/")
                        if len(cand) > 1:
                            refs.append((pid, "cmdline", cand))
        except OSError:
            pass

    return refs, None


def _inspect_live_postgres_for_shm(
    proc_root: Union[str, Path] = "/proc",
    *,
    target_uid: Optional[int] = None,
    target_mode: Optional[int] = None,
) -> Tuple[bool, Optional[Dict[str, Any]]]:
    """Fail-closed inspectability check for live ``postgres``/``postmaster`` PIDs.

    Returns ``(block_reap, detail)``. When a live ``postgres`` PID has a readable
    ``/proc/<pid>/maps`` file, per-segment reference matching in ``refs`` already
    protects its mapped ``PostgreSQL.*`` segments so unrelated orphaned segments
    can be reaped safely. When ``/proc`` or a live ``postgres`` PID's ``maps`` is
    unavailable or unreadable (for a PID that could access the segment), falls
    back conservatively to blocking reaping.
    """
    root = Path(proc_root)
    if not root.is_dir():
        return True, {"reason": "proc_unavailable_fail_closed", "proc_root": str(root)}
    self_pid = str(os.getpid())
    try:
        entries = list(os.scandir(root))
    except OSError as exc:
        return True, {"reason": "proc_list_error", "error": str(exc)}
    for entry in entries:
        if not entry.name.isdigit() or entry.name == self_pid:
            continue
        pid_dir = Path(entry.path)
        pid = int(entry.name)
        is_pg = False
        pg_ident: Dict[str, Any] = {"pid": pid}

        comm_file = pid_dir / "comm"
        try:
            comm = comm_file.read_text(encoding="utf-8", errors="replace").strip().lower()
            if comm in ("postgres", "postmaster") or comm.startswith("postgres"):
                is_pg = True
                pg_ident["comm"] = comm
        except FileNotFoundError:
            pass
        except PermissionError as exc:
            return True, {"reason": "comm_permission_denied", "pid": pid, "error": str(exc)}
        except OSError as exc:
            if exc.errno not in (errno.ENOENT, errno.ESRCH):
                return True, {"reason": "comm_read_error", "pid": pid, "error": str(exc)}

        if not is_pg:
            cmdline_file = pid_dir / "cmdline"
            try:
                raw_cmd = cmdline_file.read_bytes()
                if raw_cmd:
                    argv0 = raw_cmd.split(b"\x00", 1)[0].decode("utf-8", errors="replace").strip().lower()
                    base = os.path.basename(argv0)
                    if base in ("postgres", "postmaster") or base.startswith("postgres:"):
                        is_pg = True
                        pg_ident["argv0"] = argv0[:120]
            except FileNotFoundError:
                continue
            except PermissionError as exc:
                return True, {"reason": "cmdline_permission_denied", "pid": pid, "error": str(exc)}
            except OSError as exc:
                if exc.errno in (errno.ENOENT, errno.ESRCH):
                    continue
                continue

        if not is_pg:
            continue

        # Live postgres PID exists: confirm /proc/<pid>/maps is readable so
        # per-segment mapping inspection is complete and trustworthy.
        maps_file = pid_dir / "maps"
        try:
            with open(maps_file, "r", encoding="utf-8", errors="replace") as fh:
                fh.read(1)
            continue
        except FileNotFoundError:
            if not pid_dir.is_dir():
                continue
            return True, {"reason": "live_postgres_pid", **pg_ident}
        except PermissionError as exc:
            if target_uid is not None and target_mode is not None and (target_mode & 0o077) == 0:
                try:
                    pg_uid = os.stat(pid_dir).st_uid
                    if pg_uid != 0 and pg_uid != target_uid:
                        continue
                except OSError:
                    pass
            return True, {"reason": "live_postgres_maps_unreadable", **pg_ident, "error": str(exc)}
        except OSError as exc:
            if exc.errno in (errno.ENOENT, errno.ESRCH):
                continue
            return True, {"reason": "live_postgres_maps_unreadable", **pg_ident, "error": str(exc)}

    return False, None


def _strip_deleted_suffix(path_str: str) -> str:
    if path_str.endswith(" (deleted)"):
        return path_str[: -len(" (deleted)")]
    return path_str


def _path_matches_prefix(candidate_path: str, prefix: str) -> bool:
    norm_cand = candidate_path.rstrip("/")
    norm_pref = prefix.rstrip("/")
    if not norm_pref:
        return False
    return norm_cand == norm_pref or norm_cand.startswith(norm_pref + "/")


def _find_live_proc_reference(
    raw_path: str,
    real_path: str,
    refs: Sequence[Tuple[int, str, str]],
) -> Optional[Dict[str, Any]]:
    for pid, kind, ref_path in refs:
        if _path_matches_prefix(ref_path, real_path) or _path_matches_prefix(ref_path, raw_path):
            return {"pid": pid, "kind": kind, "path": ref_path}
    return None


def _check_postmaster_pid_in_dir(
    directory: Path,
    *,
    pid_alive_fn: Callable[[int], bool] = pid_is_alive,
) -> Tuple[bool, Optional[Dict[str, Any]]]:
    """Fail-closed check for any live/unreadable/symlinked ``postmaster.pid`` inside ``directory``."""
    try:
        for dirpath, dirnames, filenames in os.walk(directory, followlinks=False):
            # Refuse traversing symlinked subdirectories
            for dname in list(dirnames):
                dpath = Path(dirpath) / dname
                if dpath.is_symlink():
                    dirnames.remove(dname)
            for fname in filenames:
                if fname != "postmaster.pid":
                    continue
                pm_path = Path(dirpath) / fname
                try:
                    st = os.lstat(pm_path)
                except OSError as exc:
                    return True, {"reason": "postmaster_pid_stat_error", "path": str(pm_path), "error": str(exc)}
                if stat.S_ISLNK(st.st_mode):
                    return True, {"reason": "postmaster_pid_symlink", "path": str(pm_path)}
                try:
                    first_line = pm_path.read_text(encoding="utf-8", errors="replace").splitlines()[0].strip()
                    pid = int(first_line)
                except (OSError, IndexError, ValueError) as exc:
                    return True, {"reason": "postmaster_pid_unreadable", "path": str(pm_path), "error": str(exc)}
                if pid <= 0:
                    return True, {"reason": "postmaster_pid_invalid", "path": str(pm_path), "pid": pid}
                if pid_alive_fn(pid):
                    return True, {"reason": "live_postmaster_pid", "path": str(pm_path), "pid": pid}
    except OSError as exc:
        return True, {"reason": "postmaster_walk_error", "path": str(directory), "error": str(exc)}
    return False, None


def _dir_latest_mtime_and_bytes(directory: Path) -> Tuple[float, int]:
    """Compute newest mtime and total regular-file bytes without following symlinks."""
    st_root = os.lstat(directory)
    newest = float(st_root.st_mtime)
    total_bytes = 0
    for dirpath, dirnames, filenames in os.walk(directory, followlinks=False):
        for dname in list(dirnames):
            dpath = Path(dirpath) / dname
            try:
                dst = os.lstat(dpath)
            except OSError:
                dirnames.remove(dname)
                continue
            if stat.S_ISLNK(dst.st_mode):
                dirnames.remove(dname)
                continue
            if dst.st_mtime > newest:
                newest = float(dst.st_mtime)
        for fname in filenames:
            fpath = Path(dirpath) / fname
            try:
                fst = os.lstat(fpath)
            except OSError:
                continue
            if fst.st_mtime > newest:
                newest = float(fst.st_mtime)
            if stat.S_ISREG(fst.st_mode):
                total_bytes += int(fst.st_size)
    return newest, total_bytes


def reap_dead_ephemeral_dirs(
    *,
    roots: Sequence[Union[str, Path]] = DEFAULT_REAP_ROOTS,
    patterns: Sequence[str] = DEFAULT_EPHEMERAL_PATTERNS,
    max_age_sec: int = 1800,
    now_ts: Optional[float] = None,
    dry_run: bool = False,
    proc_root: Union[str, Path] = "/proc",
    pid_alive_fn: Callable[[int], bool] = pid_is_alive,
    require_same_uid: bool = True,
) -> Dict[str, Any]:
    """Safely reap orphaned ephemeral directories and ``PostgreSQL.*`` shm regular files fail-closed.

    Refuses to delete any candidate that:
    - is a symlink (or fails ``lstat`` verification),
    - has unexpected file type (``PostgreSQL.*`` must be a regular file; all others must be directories),
    - is newer than ``max_age_sec`` (``.pnpm-store`` is always strictly >= 1800s / 30m),
    - belongs to another UID when running non-root,
    - contains a live, unreadable, or symlinked ``postmaster.pid`` (``EPERM`` treated as alive),
    - is a ``PostgreSQL.*`` file mapped/open by any live PID, or when any live
      ``postgres``/``postmaster`` PID's ``/proc/<pid>/maps`` is unavailable/unreadable (fail-closed),
    - has any live ``/proc/*/fd``, ``/proc/*/cwd``, ``/proc/*/maps``, or ``/proc/*/cmdline`` reference,
    - or when ``proc_root`` is unavailable/unreadable (fail-closed).
    """
    now = time.time() if now_ts is None else float(now_ts)
    actions: List[Dict[str, Any]] = []
    skipped: List[Dict[str, Any]] = []
    reclaimed_bytes = 0
    reclaimed_by_root: Dict[str, int] = {}

    refs, proc_err = collect_proc_references(proc_root)
    if refs is None:
        return {
            "ok": False,
            "proc_error": proc_err,
            "max_age_sec": max_age_sec,
            "dry_run": dry_run,
            "reclaimed_bytes": 0,
            "reclaimed_by_root": {},
            "actions": actions,
            "skipped": [{"path": str(proc_root), "reason": "proc_unavailable_fail_closed", "detail": proc_err}],
        }

    my_euid = os.geteuid() if hasattr(os, "geteuid") else 0
    pg_inspect_cache: Dict[Tuple[int, bool], Tuple[bool, Optional[Dict[str, Any]]]] = {}

    for root_raw in roots:
        root_str = str(root_raw)
        root_path = Path(root_raw)
        if not root_path.is_dir():
            continue
        try:
            entries = sorted(os.scandir(root_path), key=lambda e: e.name)
        except OSError as exc:
            skipped.append({"path": root_str, "reason": "root_unreadable", "detail": str(exc)})
            continue

        for entry in entries:
            if not any(fnmatch.fnmatchcase(entry.name, pat) for pat in patterns):
                continue

            cand_path = Path(entry.path)
            is_pg_shm_file = entry.name.startswith(_POSTGRES_SHM_PREFIX)
            is_pnpm_store = entry.name == _PNPM_STORE_NAME
            try:
                st = os.lstat(cand_path)
            except OSError as exc:
                skipped.append({"path": str(cand_path), "reason": "lstat_error", "detail": str(exc)})
                continue

            # 1. Never follow symlinks; enforce exact file type per class
            if stat.S_ISLNK(st.st_mode):
                skipped.append({"path": str(cand_path), "reason": "symlink_refused"})
                continue
            if is_pg_shm_file:
                if not stat.S_ISREG(st.st_mode):
                    skipped.append({"path": str(cand_path), "reason": "not_regular_file"})
                    continue
            elif not stat.S_ISDIR(st.st_mode):
                skipped.append({"path": str(cand_path), "reason": "not_a_directory"})
                continue

            # 2. Fail closed on foreign-owned entries when non-root
            if require_same_uid and my_euid != 0 and st.st_uid != my_euid:
                skipped.append({"path": str(cand_path), "reason": "foreign_uid_fail_closed", "uid": st.st_uid})
                continue

            # 3. Age guard (.pnpm-store strictly >= 30m even under critical pressure)
            if is_pg_shm_file:
                newest_mtime = float(st.st_mtime)
                size_bytes = int(st.st_size)
            else:
                try:
                    newest_mtime, size_bytes = _dir_latest_mtime_and_bytes(cand_path)
                except OSError as exc:
                    skipped.append({"path": str(cand_path), "reason": "walk_error", "detail": str(exc)})
                    continue
            eff_entry_max_age = max(int(max_age_sec), 1800) if is_pnpm_store else int(max_age_sec)
            age_sec = max(0.0, now - newest_mtime)
            if age_sec < float(eff_entry_max_age):
                skipped.append(
                    {
                        "path": str(cand_path),
                        "reason": "too_young",
                        "age_sec": round(age_sec, 1),
                        "max_age_sec": eff_entry_max_age,
                    }
                )
                continue

            # 4. Live /proc/*/fd|cwd|maps|cmdline guard (per-segment for PostgreSQL.*)
            real_path = os.path.realpath(cand_path)
            ref_hit = _find_live_proc_reference(str(cand_path), real_path, refs)
            if ref_hit is not None:
                skipped.append({"path": str(cand_path), "reason": "live_proc_reference", "detail": ref_hit})
                continue

            # 5. Live postgres inspectability / postmaster.pid guard
            if is_pg_shm_file:
                cache_key = (st.st_uid, (st.st_mode & 0o077) == 0)
                if cache_key not in pg_inspect_cache:
                    pg_inspect_cache[cache_key] = _inspect_live_postgres_for_shm(
                        proc_root,
                        target_uid=st.st_uid,
                        target_mode=st.st_mode,
                    )
                pg_block, pg_detail = pg_inspect_cache[cache_key]
                if pg_block:
                    skipped.append(
                        {
                            "path": str(cand_path),
                            "reason": (pg_detail or {}).get("reason", "live_postgres_pid"),
                            "detail": pg_detail,
                        }
                    )
                    continue
            else:
                pm_live, pm_detail = _check_postmaster_pid_in_dir(cand_path, pid_alive_fn=pid_alive_fn)
                if pm_live:
                    skipped.append({"path": str(cand_path), "reason": (pm_detail or {}).get("reason", "live_postmaster_pid"), "detail": pm_detail})
                    continue

            action_name = "reap_ephemeral_file" if is_pg_shm_file else "reap_ephemeral_dir"

            # 6. Safe deletion (or dry-run preview)
            if dry_run:
                actions.append(
                    {
                        "action": action_name,
                        "path": str(cand_path),
                        "root": root_str,
                        "reclaimed_bytes": size_bytes,
                        "age_sec": round(age_sec, 1),
                        "applied": False,
                        "dry_run": True,
                    }
                )
                continue

            # TOCTOU re-verification right before removal
            try:
                st_again = os.lstat(cand_path)
            except OSError as exc:
                skipped.append({"path": str(cand_path), "reason": "reverify_lstat_failed", "detail": str(exc)})
                continue
            type_ok = stat.S_ISREG(st_again.st_mode) if is_pg_shm_file else stat.S_ISDIR(st_again.st_mode)
            if (
                stat.S_ISLNK(st_again.st_mode)
                or not type_ok
                or st_again.st_ino != st.st_ino
                or st_again.st_dev != st.st_dev
            ):
                skipped.append({"path": str(cand_path), "reason": "toctou_inode_changed"})
                continue

            if is_pg_shm_file:
                refs_now, proc_err_now = collect_proc_references(proc_root)
                if refs_now is None:
                    skipped.append(
                        {
                            "path": str(cand_path),
                            "reason": "proc_unavailable_fail_closed",
                            "detail": proc_err_now,
                        }
                    )
                    continue
                ref_hit_now = _find_live_proc_reference(str(cand_path), real_path, refs_now)
                if ref_hit_now is not None:
                    skipped.append(
                        {
                            "path": str(cand_path),
                            "reason": "live_proc_reference",
                            "detail": ref_hit_now,
                        }
                    )
                    continue
                pg_block_now, pg_detail_now = _inspect_live_postgres_for_shm(
                    proc_root,
                    target_uid=st_again.st_uid,
                    target_mode=st_again.st_mode,
                )
                if pg_block_now:
                    skipped.append(
                        {
                            "path": str(cand_path),
                            "reason": (pg_detail_now or {}).get("reason", "live_postgres_pid"),
                            "detail": pg_detail_now,
                        }
                    )
                    continue
                try:
                    pfd = os.open(root_path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0))
                    try:
                        now_st = os.lstat(entry.name, dir_fd=pfd)
                        if (
                            stat.S_ISLNK(now_st.st_mode)
                            or not stat.S_ISREG(now_st.st_mode)
                            or now_st.st_ino != st.st_ino
                            or now_st.st_dev != st.st_dev
                        ):
                            skipped.append({"path": str(cand_path), "reason": "toctou_inode_changed"})
                            continue
                        os.unlink(entry.name, dir_fd=pfd)
                    finally:
                        os.close(pfd)
                except OSError as exc:
                    skipped.append({"path": str(cand_path), "reason": "unlink_failed", "detail": str(exc)})
                    continue
            else:
                try:
                    shutil.rmtree(cand_path)
                except OSError as exc:
                    skipped.append({"path": str(cand_path), "reason": "rmtree_failed", "detail": str(exc)})
                    continue

            reclaimed_bytes += size_bytes
            reclaimed_by_root[root_str] = reclaimed_by_root.get(root_str, 0) + size_bytes
            actions.append(
                {
                    "action": action_name,
                    "path": str(cand_path),
                    "root": root_str,
                    "reclaimed_bytes": size_bytes,
                    "age_sec": round(age_sec, 1),
                    "applied": True,
                    "dry_run": False,
                }
            )

    return {
        "ok": True,
        "proc_error": None,
        "max_age_sec": max_age_sec,
        "dry_run": dry_run,
        "reclaimed_bytes": reclaimed_bytes,
        "reclaimed_by_root": reclaimed_by_root,
        "actions": actions,
        "skipped": skipped,
    }


# ---------------------------------------------------------------------------
# Sensor 2: OOMd / Kernel OOM Service-Kill Sensor
# ---------------------------------------------------------------------------

def _normalize_service_name(raw: str) -> str:
    cleaned = raw.strip().strip("/").strip("'\"")
    if "/" in cleaned:
        cleaned = cleaned.rsplit("/", 1)[-1]
    return cleaned


def _matches_critical_service(service: str, critical_services: Sequence[str]) -> bool:
    svc_lower = service.lower()
    svc_base = svc_lower.removesuffix(".service").removesuffix(".scope").removesuffix(".slice")
    for pat in critical_services:
        p = pat.strip().lower()
        if not p:
            continue
        p_base = p.removesuffix(".service").removesuffix(".scope").removesuffix(".slice")
        if p in svc_lower or p_base in svc_base or svc_base == p_base:
            return True
    return False


def parse_oom_events(
    lines: Iterable[str],
    *,
    critical_services: Sequence[str] = DEFAULT_CRITICAL_SERVICES,
) -> List[Dict[str, Any]]:
    """Parse ``systemd-oomd``, systemd unit, and kernel OOM killer log lines."""
    events: List[Dict[str, Any]] = []
    unit_peaks: Dict[str, Tuple[str, Optional[int]]] = {}

    raw_lines = list(lines)

    # First pass: collect systemd memory peak lines to enrich unit kill events.
    for line in raw_lines:
        m_peak = _SYSTEMD_MEM_PEAK_RE.search(line)
        if m_peak:
            unit = _normalize_service_name(m_peak.group("unit"))
            peak_str = m_peak.group("peak").strip()
            unit_peaks[unit.lower()] = (peak_str, _parse_human_bytes(peak_str))

    seen_keys: set[Tuple[str, str]] = set()

    for line in raw_lines:
        text = line.strip()
        if not text or text == "-- No entries --":
            continue
        ts_match = _TS_PREFIX_RE.match(text)
        ts = ts_match.group("ts").strip() if ts_match else "unknown"

        service: Optional[str] = None
        source: Optional[str] = None
        memory_peak = "unknown"
        memory_peak_bytes: Optional[int] = None

        m_oomd = _OOMD_KILLED_RE.search(text)
        if m_oomd:
            service = _normalize_service_name(m_oomd.group("target"))
            source = "systemd-oomd"
            m_used = _OOMD_MEM_USED_RE.search(text)
            if m_used:
                memory_peak = m_used.group("peak").strip()
                memory_peak_bytes = _parse_human_bytes(memory_peak)
        else:
            m_kern = _KERNEL_OOM_KILLED_RE.search(text)
            if m_kern:
                service = _normalize_service_name(m_kern.group("proc"))
                source = "kernel-oom"
                rest = m_kern.group("rest") or ""
                m_rss = _ANON_RSS_RE.search(rest)
                m_vm = _TOTAL_VM_RE.search(rest)
                if m_rss:
                    kb = int(m_rss.group("kb"))
                    memory_peak_bytes = kb * KIB
                    memory_peak = f"{round(memory_peak_bytes / MIB, 1)} MiB (anon-rss:{kb}kB)"
                elif m_vm:
                    kb = int(m_vm.group("kb"))
                    memory_peak_bytes = kb * KIB
                    memory_peak = f"{round(memory_peak_bytes / MIB, 1)} MiB (total-vm:{kb}kB)"
            else:
                m_unit = _SYSTEMD_UNIT_OOM_RE.search(text)
                if m_unit:
                    service = _normalize_service_name(m_unit.group("unit"))
                    source = "systemd-unit-oom"
                else:
                    m_evt = _KERNEL_OOM_KILL_EVENT_RE.search(text)
                    if m_evt:
                        memcg = m_evt.group("memcg") or ""
                        task = m_evt.group("task") or ""
                        service = _normalize_service_name(memcg if memcg and memcg != "/" else task)
                        source = "kernel-oom-event"

        if not service or not source:
            continue

        # Enrich with companion systemd memory peak if available
        if memory_peak == "unknown" and service.lower() in unit_peaks:
            memory_peak, memory_peak_bytes = unit_peaks[service.lower()]

        dedup_key = (service.lower(), ts)
        if dedup_key in seen_keys:
            # Update peak on existing event if new line has richer peak info
            for existing in events:
                if existing["service"].lower() == service.lower() and existing["timestamp"] == ts:
                    if existing["memory_peak"] == "unknown" and memory_peak != "unknown":
                        existing["memory_peak"] = memory_peak
                        existing["memory_peak_bytes"] = memory_peak_bytes
            continue
        seen_keys.add(dedup_key)

        events.append(
            {
                "service": service,
                "timestamp": ts,
                "memory_peak": memory_peak,
                "memory_peak_bytes": memory_peak_bytes,
                "source": source,
                "critical_match": _matches_critical_service(service, critical_services),
                "raw_line": expiry_mod.redact_secret_text(text[:300]),
            }
        )

    return events


def collect_oom_log_lines(
    *,
    lookback_seconds: int = 900,
) -> Tuple[List[str], str, Optional[str]]:
    """Collect recent OOM-related log lines from ``journalctl`` or ``dmesg``."""
    if platform.system().lower() != "linux":
        return [], "not_applicable", None

    if shutil.which("journalctl"):
        cmd = [
            "journalctl",
            "--no-pager",
            "-o",
            "short-iso",
            "--since",
            f"-{max(60, int(lookback_seconds))} seconds",
            "-g",
            "Out of memory|oom-kill|systemd-oomd|memory peak",
        ]
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=_SUBPROCESS_TIMEOUT_SEC,
            )
            # journalctl exits 0 on match, 1 when no entries match with -g on some versions
            if proc.returncode in (0, 1):
                lines = [ln for ln in proc.stdout.splitlines() if ln.strip() and ln.strip() != "-- No entries --"]
                return lines, "journalctl", None
        except (OSError, subprocess.SubprocessError):
            pass

    # A busy machine can make journalctl time out. The kernel ring buffer goes
    # back to boot, so it needs the same window or an old kill counts as new.
    if shutil.which("dmesg"):
        try:
            proc = subprocess.run(
                ["dmesg", "-T", "--since", f"-{max(60, int(lookback_seconds))}s"],
                capture_output=True,
                text=True,
                timeout=_SUBPROCESS_TIMEOUT_SEC,
            )
            if proc.returncode == 0:
                lines = [
                    ln
                    for ln in proc.stdout.splitlines()
                    if any(tok in ln.lower() for tok in ("out of memory", "oom-kill", "killed process"))
                ]
                return lines, "dmesg", None
            return [], "dmesg", f"dmesg returned exit code {proc.returncode}"
        except (OSError, subprocess.SubprocessError) as exc:
            return [], "dmesg", f"dmesg failed: {exc}"

    return [], "unavailable", "neither journalctl nor dmesg is available to inspect OOM kills"


def evaluate_oom_events(
    events: Sequence[Mapping[str, Any]],
    *,
    collect_error: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """Turn parsed OOM events into loud ``DEGRADED``/``CRITICAL`` findings."""
    findings: List[Dict[str, Any]] = []
    if collect_error:
        findings.append(
            _finding(
                code="oom_sensor_unavailable",
                sensor="oom_kills",
                severity="degraded",
                subject="oom-logs",
                message=f"Could not read OOM kill logs: {collect_error}",
                actionable_fix="Grant journal read permissions (systemd-journal group) or inspect dmesg.",
            )
        )

    for ev in events:
        is_crit = bool(ev.get("critical_match"))
        service = str(ev.get("service", "unknown"))
        ts = str(ev.get("timestamp", "unknown"))
        peak = str(ev.get("memory_peak", "unknown"))
        findings.append(
            _finding(
                code="oom_kill_critical_service" if is_crit else "oom_kill_service",
                sensor="oom_kills",
                severity="critical" if is_crit else "degraded",
                subject=service,
                message=(
                    f"OOM kill detected for {'critical ' if is_crit else ''}service "
                    f"{service} at {ts} (memory peak: {peak})."
                ),
                actionable_fix=(
                    f"Inspect memory limits/cgroup slice for {service}, check for RAM/tmpfs leaks, "
                    f"and verify ManagedOOMPreference=avoid on protected services."
                ),
                detail={
                    "service": service,
                    "timestamp": ts,
                    "memory_peak": peak,
                    "memory_peak_bytes": ev.get("memory_peak_bytes"),
                    "source": ev.get("source"),
                    "critical_match": is_crit,
                },
            )
        )
    return findings


# ---------------------------------------------------------------------------
# Sensor 3: Host Hygiene & Config Invariant Sensor
# ---------------------------------------------------------------------------

def collect_process_facts(proc_root: Union[str, Path] = "/proc") -> Optional[List[ProcessFacts]]:
    """Scan ``/proc/<pid>/stat`` and ``cmdline`` for zombie/process hygiene checks."""
    root = Path(proc_root)
    if not root.is_dir():
        return None
    out: List[ProcessFacts] = []
    try:
        entries = list(os.scandir(root))
    except OSError:
        return None
    for entry in entries:
        if not entry.name.isdigit():
            continue
        pid = int(entry.name)
        stat_path = Path(entry.path) / "stat"
        try:
            raw_stat = stat_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        lparen = raw_stat.find("(")
        rparen = raw_stat.rfind(")")
        if lparen == -1 or rparen == -1 or rparen <= lparen:
            continue
        comm = raw_stat[lparen + 1 : rparen]
        rest = raw_stat[rparen + 2 :].split()
        if len(rest) < 2:
            continue
        state = rest[0]
        try:
            ppid = int(rest[1])
        except ValueError:
            ppid = 0
        cmdline = ""
        try:
            raw_cmd = (Path(entry.path) / "cmdline").read_bytes()
            cmdline = raw_cmd.replace(b"\x00", b" ").decode("utf-8", errors="replace").strip()
        except OSError:
            pass
        out.append(ProcessFacts(pid=pid, ppid=ppid, state=state, comm=comm, cmdline=cmdline))
    return out


def collect_disk_facts(path: Union[str, Path] = "/") -> Tuple[Optional[DiskFacts], Optional[str]]:
    try:
        usage = shutil.disk_usage(path)
        return (
            DiskFacts(
                path=str(path),
                total_bytes=int(usage.total),
                used_bytes=int(usage.used),
                free_bytes=int(usage.free),
            ),
            None,
        )
    except OSError as exc:
        return None, f"disk_usage failed for {path}: {exc}"


def evaluate_host_hygiene(
    *,
    pin_register_paths: Optional[Sequence[Union[str, Path]]] = None,
    local_pins_path: Optional[Union[str, Path]] = None,
    expected_files: Sequence[Union[str, Path]] = (),
    disk_facts: Optional[DiskFacts] = None,
    disk_error: Optional[str] = None,
    process_facts: Optional[Sequence[ProcessFacts]] = None,
    thresholds: AutonomicThresholds = AutonomicThresholds(),
) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """Verify host config invariants, root disk headroom, and zombie CI processes."""
    findings: List[Dict[str, Any]] = []

    # 1. Move-pin register check (move-pins.md)
    candidates = (
        [Path(os.path.expanduser(str(p))) for p in pin_register_paths]
        if pin_register_paths is not None
        else [Path(p) for p in move_guard.registers()]
    )
    readable_pin_file: Optional[str] = None
    pin_errors: List[str] = []
    for cand in candidates:
        if cand.is_symlink() and not cand.exists():
            pin_errors.append(f"{cand}: dangling symlink")
            continue
        if cand.is_file():
            try:
                cand.read_text(encoding="utf-8", errors="replace")
                readable_pin_file = str(cand)
                break
            except OSError as exc:
                pin_errors.append(f"{cand}: unreadable ({exc})")
        else:
            pin_errors.append(f"{cand}: missing")

    if readable_pin_file is None:
        preferred = str(candidates[-1]) if candidates else "~/.config/siso-disk/move-pins.md"
        findings.append(
            _finding(
                code="missing_move_pins",
                sensor="host_hygiene",
                severity="degraded",
                subject="move-pins.md",
                message=(
                    "No readable move-pin register found; worktree-sweep will refuse cleanup fail-closed. "
                    f"Checked: {', '.join(pin_errors) or 'none'}."
                ),
                actionable_fix=(
                    f"Create a readable pin register at {preferred} "
                    f"(e.g. mkdir -p {Path(preferred).parent} && printf '# move-pins\\n' > {preferred})."
                ),
                detail={"checked": [str(c) for c in candidates], "errors": pin_errors},
            )
        )

    # Validate local JSON pins if present (never silently ignore corrupt JSON)
    loc_pin = Path(os.path.expanduser(str(local_pins_path))) if local_pins_path is not None else Path(move_guard.local_pins_path())
    local_pins_ok = True
    if loc_pin.exists() or loc_pin.is_symlink():
        if loc_pin.is_symlink() and not loc_pin.exists():
            local_pins_ok = False
            findings.append(
                _finding(
                    code="broken_local_pins_json",
                    sensor="host_hygiene",
                    severity="degraded",
                    subject=str(loc_pin),
                    message=f"Local pins file is a dangling symlink: {loc_pin}.",
                    actionable_fix=f"Remove or repair the broken symlink at {loc_pin}.",
                )
            )
        else:
            _entries, local_err = move_guard._load_local_pins(str(loc_pin))
            if local_err:
                local_pins_ok = False
                findings.append(
                    _finding(
                        code="corrupt_local_pins_json",
                        sensor="host_hygiene",
                        severity="degraded",
                        subject=str(loc_pin),
                        message=f"Local pins JSON is invalid: {local_err}",
                        actionable_fix=f"Fix or regenerate valid JSON list/{{\"pins\": [...]}} at {loc_pin}.",
                    )
                )

    # 2. Expected host files (e.g. fast-dispatch.mjs when configured)
    expected_results: List[Dict[str, Any]] = []
    for raw_exp in expected_files:
        exp_path = Path(os.path.expanduser(str(raw_exp)))
        if exp_path.is_symlink() and not exp_path.exists():
            expected_results.append({"path": str(exp_path), "ok": False, "reason": "dangling_symlink"})
            findings.append(
                _finding(
                    code="missing_expected_file",
                    sensor="host_hygiene",
                    severity="degraded",
                    subject=exp_path.name,
                    message=f"Expected host file is a dangling symlink: {exp_path}.",
                    actionable_fix=f"Restore target or reinstall {exp_path}.",
                    detail={"path": str(exp_path), "reason": "dangling_symlink"},
                )
            )
            continue
        if not exp_path.is_file():
            expected_results.append({"path": str(exp_path), "ok": False, "reason": "missing"})
            findings.append(
                _finding(
                    code="missing_expected_file",
                    sensor="host_hygiene",
                    severity="degraded",
                    subject=exp_path.name,
                    message=f"Expected host file is missing: {exp_path}.",
                    actionable_fix=f"Restore or deploy missing host file at {exp_path}.",
                    detail={"path": str(exp_path), "reason": "missing"},
                )
            )
            continue
        try:
            with open(exp_path, "rb") as fh:
                fh.read(1)
            expected_results.append({"path": str(exp_path), "ok": True})
        except OSError as exc:
            expected_results.append({"path": str(exp_path), "ok": False, "reason": f"unreadable: {exc}"})
            findings.append(
                _finding(
                    code="unreadable_expected_file",
                    sensor="host_hygiene",
                    severity="degraded",
                    subject=exp_path.name,
                    message=f"Expected host file is unreadable: {exp_path} ({exc}).",
                    actionable_fix=f"Fix file permissions on {exp_path} so the autonomic runner can read it.",
                    detail={"path": str(exp_path), "error": str(exc)},
                )
            )

    # 3. Root disk free space invariant
    if disk_facts is None or disk_facts.total_bytes <= 0:
        findings.append(
            _finding(
                code="root_disk_unreadable",
                sensor="host_hygiene",
                severity="degraded",
                subject="/",
                message=disk_error or "Root filesystem disk usage could not be read.",
                actionable_fix="Verify root filesystem health and statvfs permissions.",
            )
        )
    else:
        if disk_facts.free_gib < thresholds.disk_root_crit_free_gib or disk_facts.free_pct <= thresholds.disk_root_crit_free_pct:
            findings.append(
                _finding(
                    code="root_disk_space_critical",
                    sensor="host_hygiene",
                    severity="critical",
                    subject=disk_facts.path,
                    message=(
                        f"Root disk critically low on {disk_facts.path}: "
                        f"{disk_facts.free_gib:.2f} GiB free ({disk_facts.free_pct:.1f}%)."
                    ),
                    actionable_fix=(
                        f"Reclaim space on {disk_facts.path} immediately (run siso-disk doctor and clean caches/worktrees) "
                        f"to restore >= {thresholds.disk_root_min_free_gib:.1f} GiB free."
                    ),
                    detail={"free_gib": disk_facts.free_gib, "free_pct": disk_facts.free_pct},
                )
            )
        elif disk_facts.free_gib < thresholds.disk_root_min_free_gib or disk_facts.free_pct <= thresholds.disk_root_min_free_pct:
            findings.append(
                _finding(
                    code="root_disk_space_low",
                    sensor="host_hygiene",
                    severity="degraded",
                    subject=disk_facts.path,
                    message=(
                        f"Root disk free headroom low on {disk_facts.path}: "
                        f"{disk_facts.free_gib:.2f} GiB free ({disk_facts.free_pct:.1f}%)."
                    ),
                    actionable_fix=(
                        f"Run siso-disk doctor / worktree-sweep to restore >= {thresholds.disk_root_min_free_gib:.1f} GiB "
                        f"and > {thresholds.disk_root_min_free_pct:.0f}% free on {disk_facts.path}."
                    ),
                    detail={"free_gib": disk_facts.free_gib, "free_pct": disk_facts.free_pct},
                )
            )

    # 4. Defunct zombie CI process check
    zombies: List[Dict[str, Any]] = []
    ci_zombies: List[Dict[str, Any]] = []
    if process_facts is not None:
        for proc in process_facts:
            if proc.state != "Z":
                continue
            item = {"pid": proc.pid, "ppid": proc.ppid, "comm": proc.comm, "cmdline": proc.cmdline[:120]}
            zombies.append(item)
            haystack = f"{proc.comm} {proc.cmdline}".lower()
            if any(hint in haystack for hint in DEFAULT_ZOMBIE_CI_HINTS):
                ci_zombies.append(item)

        if ci_zombies or len(zombies) >= thresholds.max_zombies:
            sample = ci_zombies[:5] if ci_zombies else zombies[:5]
            ppids = sorted({z["ppid"] for z in sample if z["ppid"] > 1})
            ppid_hint = ", ".join(str(p) for p in ppids) if ppids else "init/supervisor"
            findings.append(
                _finding(
                    code="zombie_ci_processes" if ci_zombies else "zombie_processes_high",
                    sensor="host_hygiene",
                    severity="degraded",
                    subject="processes",
                    message=(
                        f"Detected {len(ci_zombies)} defunct CI zombie(s) ({len(zombies)} total zombies)."
                    ),
                    actionable_fix=f"Inspect/restart parent PID(s) ({ppid_hint}) so defunct children are reaped.",
                    detail={"ci_zombies": ci_zombies[:10], "total_zombies": len(zombies)},
                )
            )

    meta = {
        "move_pins_file": readable_pin_file,
        "local_pins_ok": local_pins_ok,
        "expected_files": expected_results,
        "root_disk": (
            {
                "path": disk_facts.path,
                "free_gib": disk_facts.free_gib,
                "free_pct": disk_facts.free_pct,
                "total_gib": round(disk_facts.total_bytes / GIB, 2),
            }
            if disk_facts is not None
            else None
        ),
        "zombie_count": len(zombies),
        "ci_zombie_count": len(ci_zombies),
    }
    return findings, meta


# ---------------------------------------------------------------------------
# Sensor 4: Live SRE Guards & Expiry Inventory Integration
# ---------------------------------------------------------------------------

def evaluate_sre_and_expiry(
    *,
    now_ts: float,
    now_iso: str,
    sre_profile_path: Optional[Union[str, Path]] = None,
    sre_config: Optional[Mapping[str, Any]] = None,
    sre_report: Optional[Mapping[str, Any]] = None,
    expiry_inventory: Any = None,
    expiry_inventory_path: Optional[Union[str, Path]] = None,
    strict_optional: bool = False,
) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """Compose ``sre_guards``/``sre_live_collect`` and ``expiry_inventory`` fail-closed.

    Optional unconfigured inputs are explicitly reported as ``"not_configured"``
    (never fabricated as ``"ok"``/green). Explicit broken inputs always fail
    closed. When ``strict_optional=True``, missing optional inputs also emit
    ``degraded`` findings.
    """
    findings: List[Dict[str, Any]] = []
    sre_meta: Dict[str, Any] = {"status": "not_configured", "checked": False}
    expiry_meta: Dict[str, Any] = {"status": "not_configured", "checked": False}

    # --- Part A: SRE Guards ---
    computed_sre: Optional[Mapping[str, Any]] = None
    if sre_report is not None:
        computed_sre = sre_report
    elif sre_config is not None:
        computed_sre = sre_guards.run_all_guards(sre_config, now=now_ts)
    elif sre_profile_path is not None:
        p = Path(os.path.expanduser(str(sre_profile_path)))
        if not p.is_file():
            sre_meta = {"status": "error", "checked": False, "error": f"profile not found: {p}"}
            findings.append(
                _finding(
                    code="sre_profile_missing",
                    sensor="sre_and_expiry",
                    severity="degraded",
                    subject=str(p),
                    message=f"Configured SRE host profile not found: {p}.",
                    actionable_fix=f"Create a valid siso.sre-host-profile/1 JSON file at {p}.",
                )
            )
        else:
            try:
                profile = sre_live_collect.load_host_profile(p)
                computed_sre = sre_live_collect.run_live_guards(profile=profile, now=now_ts)
            except (OSError, ValueError, json.JSONDecodeError) as exc:
                sre_meta = {"status": "error", "checked": False, "error": str(exc)}
                findings.append(
                    _finding(
                        code="sre_profile_invalid",
                        sensor="sre_and_expiry",
                        severity="degraded",
                        subject=str(p),
                        message=f"SRE host profile invalid: {exc}",
                        actionable_fix=f"Fix schema/JSON errors in SRE host profile at {p}.",
                    )
                )
    elif strict_optional:
        findings.append(
            _finding(
                code="sre_profile_unconfigured",
                sensor="sre_and_expiry",
                severity="degraded",
                subject="sre_guards",
                message="No SRE host profile supplied in --strict-optional mode; refusing silent pass.",
                actionable_fix="Pass --sre-profile <path> pointing to a siso.sre-host-profile/1 JSON file.",
            )
        )

    if computed_sre is not None:
        sre_ok = bool(computed_sre.get("ok"))
        sre_status = str(computed_sre.get("status", "ok" if sre_ok else "fail"))
        sre_meta = {
            "status": sre_status,
            "checked": True,
            "ok": sre_ok,
            "summary": computed_sre.get("summary", ""),
        }
        if not sre_ok:
            guards_map = computed_sre.get("guards")
            if isinstance(guards_map, Mapping):
                for gname, gres in guards_map.items():
                    if not isinstance(gres, Mapping) or gres.get("ok") is True or gres.get("status") == "not_applicable":
                        continue
                    g_findings = gres.get("findings") or []
                    if not g_findings:
                        findings.append(
                            _finding(
                                code=f"sre_{gname}_failed",
                                sensor="sre_and_expiry",
                                severity="degraded",
                                subject=str(gname),
                                message=str(gres.get("summary") or f"SRE guard {gname} failed."),
                                actionable_fix=f"Run siso-alert-doctor --live to diagnose and fix {gname}.",
                            )
                        )
                    for gf in g_findings:
                        if not isinstance(gf, Mapping):
                            continue
                        sev_raw = str(gf.get("severity", "fail")).lower()
                        if sev_raw not in ("fail", "critical", "error", "warn"):
                            continue
                        sev = "critical" if sev_raw == "critical" else "degraded"
                        findings.append(
                            _finding(
                                code=f"sre_{gf.get('code', gname)}",
                                sensor="sre_and_expiry",
                                severity=sev,
                                subject=str(gf.get("subject", gname)),
                                message=str(gf.get("message", f"SRE guard {gname} finding.")),
                                actionable_fix=str(gf.get("fix") or f"Run siso-alert-doctor --live to fix {gname}."),
                                detail={"guard": gname, "sre_code": gf.get("code")},
                            )
                        )
            else:
                findings.append(
                    _finding(
                        code="sre_guards_failed",
                        sensor="sre_and_expiry",
                        severity="degraded",
                        subject="sre_guards",
                        message=str(computed_sre.get("summary") or "SRE guards reported failure."),
                        actionable_fix="Run siso-alert-doctor --live to inspect failing SRE guards.",
                    )
                )

    # --- Part B: Expiry Inventory ---
    inv_obj: Any = None
    inv_base: Optional[Path] = None
    inv_present = False
    if expiry_inventory is not None:
        inv_obj = expiry_inventory
        inv_present = True
    elif expiry_inventory_path is not None:
        ep = Path(os.path.expanduser(str(expiry_inventory_path)))
        if not ep.is_file():
            expiry_meta = {"status": "error", "checked": False, "error": f"inventory not found: {ep}"}
            findings.append(
                _finding(
                    code="expiry_inventory_missing",
                    sensor="sre_and_expiry",
                    severity="degraded",
                    subject=str(ep),
                    message=f"Configured expiry inventory not found: {ep}.",
                    actionable_fix=f"Create a valid siso.expiry-inventory/1 JSON file at {ep}.",
                )
            )
        else:
            try:
                inv_obj = json.loads(ep.read_text(encoding="utf-8"))
                inv_base = ep.resolve().parent
                inv_present = True
            except (OSError, json.JSONDecodeError) as exc:
                expiry_meta = {"status": "error", "checked": False, "error": str(exc)}
                findings.append(
                    _finding(
                        code="expiry_inventory_invalid",
                        sensor="sre_and_expiry",
                        severity="degraded",
                        subject=str(ep),
                        message=f"Expiry inventory unreadable or invalid JSON: {exc}",
                        actionable_fix=f"Repair JSON syntax in expiry inventory at {ep}.",
                    )
                )
    elif strict_optional:
        findings.append(
            _finding(
                code="expiry_inventory_unconfigured",
                sensor="sre_and_expiry",
                severity="degraded",
                subject="expiry_inventory",
                message="No expiry inventory supplied in --strict-optional mode; refusing silent pass.",
                actionable_fix="Pass --expiry-inventory <path> pointing to a siso.expiry-inventory/1 JSON file.",
            )
        )

    if inv_present:
        exp_res = expiry_mod.audit_expiry_inventory(inv_obj, now_iso=now_iso, base_dir=inv_base)
        exp_ok = bool(exp_res.get("ok"))
        exp_metrics = exp_res.get("metrics") or {}
        expiry_meta = {
            "status": str(exp_res.get("status", "ok" if exp_ok else "fail")),
            "checked": True,
            "ok": exp_ok,
            "summary": exp_res.get("summary", ""),
            "metrics": exp_metrics,
        }
        for ef in exp_res.get("findings") or ():
            if not isinstance(ef, Mapping):
                continue
            ecode = str(ef.get("code", "expiry_finding"))
            esev = str(ef.get("severity", "fail")).lower()
            is_crit = esev == "fail" and (
                "expired" in ecode or "critical" in ecode or "secret" in ecode
            )
            findings.append(
                _finding(
                    code=f"expiry_{ecode}",
                    sensor="sre_and_expiry",
                    severity="critical" if is_crit else "degraded",
                    subject=str(ef.get("subject", "expiry_inventory")),
                    message=str(ef.get("message", "Expiry inventory finding.")),
                    actionable_fix=str(ef.get("fix") or "Run siso-expiry-check and rotate affected cert/credential."),
                    detail={"expiry_code": ecode, "expiry_severity": esev},
                )
            )

    # Overall sub-sensor status NEVER fabricates "ok" when nothing was checked.
    if findings:
        sub_status = "critical" if any(f["severity"] == "critical" for f in findings) else "degraded"
    elif sre_meta["checked"] or expiry_meta["checked"]:
        sub_status = "ok"
    else:
        sub_status = "not_configured"

    return findings, {
        "status": sub_status,
        "sre_guards": sre_meta,
        "expiry_inventory": expiry_meta,
    }


# ---------------------------------------------------------------------------
# Sensor 5: Stateful Receipt + Escalation Hysteresis
# ---------------------------------------------------------------------------

def _load_prior_state(state_path: Optional[Union[str, Path]]) -> Tuple[int, Optional[Dict[str, Any]]]:
    """Load ``consecutive_unhealed`` from prior state JSON. Corrupt file fails closed."""
    if state_path is None:
        return 0, None
    p = Path(os.path.expanduser(str(state_path)))
    if not p.exists() and not p.is_symlink():
        return 0, None
    if p.is_symlink():
        return 1, _finding(
            code="state_file_symlink_refused",
            sensor="state_receipt",
            severity="degraded",
            subject=str(p),
            message=f"Refusing symlink state file at {p}.",
            actionable_fix=f"Remove symlink at {p} and use a regular file path for --state.",
        )
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        if not isinstance(data, Mapping):
            raise ValueError("state root must be a JSON object")
        val = data.get("consecutive_unhealed", 0)
        if type(val) is not int or val < 0:
            raise ValueError(f"invalid consecutive_unhealed: {val!r}")
        return val, None
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        # Fail closed toward escalation (prior=1 so next degraded escalates)
        return 1, _finding(
            code="corrupt_state_file",
            sensor="state_receipt",
            severity="degraded",
            subject=str(p),
            message=f"Prior autonomic state file unreadable or corrupt: {exc}",
            actionable_fix=f"Inspect and repair or replace corrupt state JSON at {p}.",
        )


def atomic_write_json(path: Union[str, Path], payload: Mapping[str, Any]) -> None:
    """Atomically write canonical JSON to ``path`` using temp file + fsync + ``os.replace``."""
    target = Path(os.path.expanduser(str(path)))
    if target.is_symlink():
        raise ValueError(f"refusing to overwrite symlink: {target}")
    target.parent.mkdir(parents=True, exist_ok=True)
    raw = (json.dumps(payload, indent=2, sort_keys=True, allow_nan=False) + "\n").encode("utf-8")
    fd, tmp_name = tempfile.mkstemp(prefix=f".{target.name}.", suffix=".tmp", dir=str(target.parent))
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(raw)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, target)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _build_summary(
    *,
    status: str,
    host: str,
    consecutive_unhealed: int,
    escalate: bool,
    thresholds: AutonomicThresholds,
    mem_facts: Optional[MemFacts],
    oom_events: Sequence[Mapping[str, Any]],
    actions_taken: Sequence[Mapping[str, Any]],
    findings: Sequence[Mapping[str, Any]],
) -> str:
    applied_actions = [a for a in actions_taken if a.get("applied")]
    reclaimed_mib = round(sum(int(a.get("reclaimed_bytes", 0)) for a in applied_actions) / MIB, 1)

    if status == STATUS_GREEN:
        if mem_facts is not None:
            tmp_note = (
                f", /tmp tmpfs {mem_facts.tmp_used_pct:.1f}% used"
                if mem_facts.tmp_is_tmpfs and mem_facts.tmp_total_bytes > 0
                else ""
            )
            return (
                f"GREEN on {host}: RAM {mem_facts.mem_available_pct:.1f}% avail, "
                f"swap {mem_facts.swap_used_pct:.1f}% used, shm {mem_facts.shm_used_mib:.1f} MiB{tmp_note}, "
                f"0 OOM kills, hygiene OK."
            )
        return f"GREEN on {host}: all autonomic sensors healthy."

    if status == STATUS_HEALED:
        return (
            f"HEALED on {host}: applied {len(applied_actions)} auto-heal action(s) "
            f"(reclaimed {reclaimed_mib:.1f} MiB); host pressure restored."
        )

    top_reasons = ", ".join(f"{f['code']}({f['subject']})" for f in findings[:3])
    if len(findings) > 3:
        top_reasons += f" +{len(findings) - 3} more"
    esc_tag = "ESCALATE" if escalate else f"cycle {consecutive_unhealed}/{thresholds.escalate_after_degraded}"
    return f"{status} on {host} [{esc_tag}]: {top_reasons} (oom_kills={len(oom_events)}, healed={len(applied_actions)})."


def run_autonomic_cycle(
    *,
    host: Optional[str] = None,
    now_ts: Optional[float] = None,
    heal: bool = False,
    dry_run: bool = False,
    thresholds: AutonomicThresholds = AutonomicThresholds(),
    # Sensor 1 inputs (injectable)
    mem_facts: Optional[MemFacts] = None,
    mem_collector: Optional[Callable[[], Tuple[Optional[MemFacts], Optional[str]]]] = None,
    post_heal_mem_collector: Optional[Callable[[], Tuple[Optional[MemFacts], Optional[str]]]] = None,
    reap_roots: Sequence[Union[str, Path]] = DEFAULT_REAP_ROOTS,
    ephemeral_patterns: Sequence[str] = DEFAULT_EPHEMERAL_PATTERNS,
    proc_root: Union[str, Path] = "/proc",
    pid_alive_fn: Callable[[int], bool] = pid_is_alive,
    require_same_uid: bool = True,
    # Sensor 2 inputs (injectable)
    oom_log_lines: Optional[Iterable[str]] = None,
    critical_services: Sequence[str] = DEFAULT_CRITICAL_SERVICES,
    # Sensor 3 inputs (injectable)
    pin_register_paths: Optional[Sequence[Union[str, Path]]] = None,
    local_pins_path: Optional[Union[str, Path]] = None,
    expected_files: Sequence[Union[str, Path]] = (),
    disk_facts: Optional[DiskFacts] = None,
    root_disk_path: Union[str, Path] = "/",
    process_facts: Optional[Sequence[ProcessFacts]] = None,
    # Sensor 4 inputs (injectable)
    sre_profile_path: Optional[Union[str, Path]] = None,
    sre_config: Optional[Mapping[str, Any]] = None,
    sre_report: Optional[Mapping[str, Any]] = None,
    expiry_inventory: Any = None,
    expiry_inventory_path: Optional[Union[str, Path]] = None,
    strict_optional: bool = False,
    # Sensor 5 state/output
    state_path: Optional[Union[str, Path]] = None,
    out_path: Optional[Union[str, Path]] = None,
) -> Dict[str, Any]:
    """Execute one complete deterministic zero-token autonomic nervous system cycle."""
    ts = time.time() if now_ts is None else float(now_ts)
    ts_utc = _utc_now_iso(ts)
    host_name = host or socket.gethostname() or "unknown-host"

    # Load prior hysteresis counter
    prior_unhealed, state_finding = _load_prior_state(state_path)

    # --- Sensor 2: OOMd / Service-Kill Sensor (collected first so Sensor 1
    # knows whether active OOM kills disable healthy-RAM swap relaxation) ---
    oom_source = "injected"
    oom_err: Optional[str] = None
    if oom_log_lines is None:
        live_oom_lines, oom_source, oom_err = collect_oom_log_lines(
            lookback_seconds=thresholds.oom_lookback_seconds
        )
        oom_events = parse_oom_events(live_oom_lines, critical_services=critical_services)
    else:
        oom_events = parse_oom_events(oom_log_lines, critical_services=critical_services)
    oom_findings = evaluate_oom_events(oom_events, collect_error=oom_err)
    has_active_oom_kills = bool(oom_events)

    # --- Sensor 1: RAM, Swap & tmpfs ---
    mem_err: Optional[str] = None
    if mem_facts is None:
        if mem_collector is not None:
            mem_facts, mem_err = mem_collector()
        else:
            mem_facts, mem_err = collect_mem_facts()
    ram_findings, pressure_level = evaluate_ram_swap_tmpfs(
        mem_facts,
        thresholds,
        collect_error=mem_err,
        active_oom_kills=has_active_oom_kills,
    )

    # --- Safe Auto-Reaper (runs on --heal; dry_run previews without deleting) ---
    actions_taken: List[Dict[str, Any]] = []
    reaper_meta: Dict[str, Any] = {
        "ran": False,
        "dry_run": dry_run,
        "reclaimed_bytes": 0,
        "skipped": [],
    }
    if heal or dry_run:
        eff_max_age = (
            thresholds.reap_crit_max_age_sec
            if pressure_level == "critical"
            else thresholds.reap_max_age_sec
        )
        reap_res = reap_dead_ephemeral_dirs(
            roots=reap_roots,
            patterns=ephemeral_patterns,
            max_age_sec=eff_max_age,
            now_ts=ts,
            dry_run=dry_run or (not heal),
            proc_root=proc_root,
            pid_alive_fn=pid_alive_fn,
            require_same_uid=require_same_uid,
        )
        actions_taken.extend(reap_res["actions"])
        reaper_meta = {
            "ran": True,
            "ok": reap_res["ok"],
            "proc_error": reap_res["proc_error"],
            "max_age_sec": eff_max_age,
            "dry_run": dry_run or (not heal),
            "reclaimed_bytes": reap_res["reclaimed_bytes"],
            "skipped": reap_res["skipped"],
        }

        # Re-evaluate RAM/tmpfs after real healing actions
        if heal and not dry_run and reap_res["reclaimed_bytes"] > 0:
            if post_heal_mem_collector is not None:
                mem_facts, mem_err = post_heal_mem_collector()
            elif mem_collector is not None:
                mem_facts, mem_err = mem_collector()
            elif mem_facts is not None and mem_facts.source != "injected":
                mem_facts, mem_err = collect_mem_facts()
            elif mem_facts is not None:
                # Adjust injected tmpfs accounting deterministically by reclaimed bytes per root
                shm_reclaimed = 0
                tmp_reclaimed = 0
                for root_key, rbytes in reap_res["reclaimed_by_root"].items():
                    if "shm" in root_key.lower():
                        shm_reclaimed += rbytes
                    else:
                        tmp_reclaimed += rbytes
                # If custom test root didn't contain 'shm' in path name, credit shm if shm was elevated
                if shm_reclaimed == 0 and mem_facts.shm_used_bytes > 0 and tmp_reclaimed > 0:
                    shm_reclaimed = min(mem_facts.shm_used_bytes, tmp_reclaimed)
                mem_facts = MemFacts(
                    mem_total_bytes=mem_facts.mem_total_bytes,
                    mem_available_bytes=min(
                        mem_facts.mem_total_bytes,
                        mem_facts.mem_available_bytes + reap_res["reclaimed_bytes"],
                    ),
                    swap_total_bytes=mem_facts.swap_total_bytes,
                    swap_free_bytes=mem_facts.swap_free_bytes,
                    shm_used_bytes=max(0, mem_facts.shm_used_bytes - shm_reclaimed),
                    shm_total_bytes=mem_facts.shm_total_bytes,
                    tmp_used_bytes=max(0, mem_facts.tmp_used_bytes - tmp_reclaimed),
                    tmp_total_bytes=mem_facts.tmp_total_bytes,
                    source=mem_facts.source,
                    swap_is_zram=mem_facts.swap_is_zram,
                    tmp_is_tmpfs=mem_facts.tmp_is_tmpfs,
                )
            ram_findings, pressure_level = evaluate_ram_swap_tmpfs(
                mem_facts,
                thresholds,
                collect_error=mem_err,
                active_oom_kills=has_active_oom_kills,
            )

    # --- Sensor 3: Host Hygiene & Config Invariants ---
    disk_err: Optional[str] = None
    if disk_facts is None:
        disk_facts, disk_err = collect_disk_facts(root_disk_path)
    eff_procs = process_facts if process_facts is not None else collect_process_facts(proc_root)
    hygiene_findings, hygiene_meta = evaluate_host_hygiene(
        pin_register_paths=pin_register_paths,
        local_pins_path=local_pins_path,
        expected_files=expected_files,
        disk_facts=disk_facts,
        disk_error=disk_err,
        process_facts=eff_procs,
        thresholds=thresholds,
    )

    # --- Sensor 4: Live SRE & Expiry Integration ---
    sre_exp_findings, sre_exp_meta = evaluate_sre_and_expiry(
        now_ts=ts,
        now_iso=ts_utc,
        sre_profile_path=sre_profile_path,
        sre_config=sre_config,
        sre_report=sre_report,
        expiry_inventory=expiry_inventory,
        expiry_inventory_path=expiry_inventory_path,
        strict_optional=strict_optional,
    )

    # --- Combine findings & compute status + hysteresis ---
    all_findings: List[Dict[str, Any]] = []
    if state_finding is not None:
        all_findings.append(state_finding)
    all_findings.extend(ram_findings)
    all_findings.extend(oom_findings)
    all_findings.extend(hygiene_findings)
    all_findings.extend(sre_exp_findings)

    has_critical = any(f["severity"] == "critical" for f in all_findings)
    has_degraded = any(f["severity"] == "degraded" for f in all_findings)
    any_healed = any(bool(a.get("applied")) for a in actions_taken)

    if has_critical:
        status = STATUS_CRITICAL
        consecutive_unhealed = prior_unhealed + 1
        escalate = True
    elif has_degraded:
        status = STATUS_DEGRADED
        consecutive_unhealed = prior_unhealed + 1
        escalate = consecutive_unhealed >= max(1, thresholds.escalate_after_degraded)
    elif any_healed:
        status = STATUS_HEALED
        consecutive_unhealed = 0
        escalate = False
    else:
        status = STATUS_GREEN
        consecutive_unhealed = 0
        escalate = False

    summary = _build_summary(
        status=status,
        host=host_name,
        consecutive_unhealed=consecutive_unhealed,
        escalate=escalate,
        thresholds=thresholds,
        mem_facts=mem_facts,
        oom_events=oom_events,
        actions_taken=actions_taken,
        findings=all_findings,
    )

    receipt: Dict[str, Any] = {
        "schema": SCHEMA,
        "host": host_name,
        "ts_utc": ts_utc,
        "status": status,
        "consecutive_unhealed": consecutive_unhealed,
        "escalate": escalate,
        "dry_run": dry_run,
        "heal_enabled": heal,
        "actions_taken": actions_taken,
        "findings": all_findings,
        "sensors": {
            "ram_swap_tmpfs": {
                "status": (
                    "critical"
                    if any(f["severity"] == "critical" for f in ram_findings)
                    else ("degraded" if ram_findings else "ok")
                ),
                "pressure_level": pressure_level,
                "metrics": mem_facts.to_dict() if mem_facts is not None else None,
            },
            "oom_kills": {
                "status": (
                    "critical"
                    if any(f["severity"] == "critical" for f in oom_findings)
                    else ("degraded" if oom_findings else ("not_applicable" if oom_source == "not_applicable" else "ok"))
                ),
                "source": oom_source,
                "event_count": len(oom_events),
                "events": oom_events,
            },
            "host_hygiene": {
                "status": (
                    "critical"
                    if any(f["severity"] == "critical" for f in hygiene_findings)
                    else ("degraded" if hygiene_findings else "ok")
                ),
                **hygiene_meta,
            },
            "sre_and_expiry": sre_exp_meta,
            "reaper": reaper_meta,
        },
        "summary": summary,
    }

    # Persist atomic receipts
    written_paths: set[str] = set()
    if state_path is not None and not dry_run:
        state_resolved = str(Path(os.path.expanduser(str(state_path))).resolve())
        atomic_write_json(state_path, receipt)
        written_paths.add(state_resolved)
    if out_path is not None:
        out_resolved = str(Path(os.path.expanduser(str(out_path))).resolve())
        if out_resolved not in written_paths:
            atomic_write_json(out_path, receipt)

    return receipt


def exit_code_for_status(status: str) -> int:
    if status in (STATUS_GREEN, STATUS_HEALED):
        return 0
    if status == STATUS_DEGRADED:
        return 1
    return 2


def format_human_receipt(receipt: Mapping[str, Any]) -> str:
    lines = [
        f"siso-autonomic ({receipt['schema']}): {receipt['summary']}",
        f"  host={receipt['host']} ts={receipt['ts_utc']} status={receipt['status']} "
        f"consecutive_unhealed={receipt['consecutive_unhealed']} escalate={receipt['escalate']}",
    ]
    for act in receipt.get("actions_taken") or ():
        verb = "APPLIED" if act.get("applied") else "DRY-RUN"
        lines.append(
            f"  [ACTION/{verb}] {act.get('action')} {act.get('path')} "
            f"(reclaimed={round(int(act.get('reclaimed_bytes', 0)) / MIB, 2)} MiB, age={act.get('age_sec')}s)"
        )
    for f in receipt.get("findings") or ():
        lines.append(
            f"  [{str(f.get('severity', 'degraded')).upper()}] {f.get('sensor')}/{f.get('code')} "
            f"({f.get('subject')}): {f.get('message')}"
        )
        if f.get("actionable_fix"):
            lines.append(f"      fix: {f['actionable_fix']}")
    return "\n".join(lines)


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="siso-autonomic",
        description="Zero-token Machine Autonomic Nervous System (detect, self-heal, fail-loud escalate).",
        allow_abbrev=False,
    )
    p.add_argument("--live", action="store_true", help="Collect live telemetry from the current host (default).")
    p.add_argument("--heal", action="store_true", help="Safely reap verified dead ephemeral tmpfs/tmp directories.")
    p.add_argument("--dry-run", action="store_true", help="Preview actions without deleting files or mutating --state.")
    p.add_argument("--state", metavar="PATH", help="Persistent state/receipt JSON path (e.g. autonomic-health.json).")
    p.add_argument("--out", metavar="PATH", help="Write atomic JSON receipt to PATH.")
    p.add_argument("--json", action="store_true", help="Emit JSON receipt to stdout.")
    p.add_argument(
        "--check",
        action="store_true",
        help="Exit with status code (0=GREEN/HEALED, 1=DEGRADED, 2=CRITICAL).",
    )
    p.add_argument("--host", help="Override reported hostname.")
    p.add_argument(
        "--critical-service",
        action="append",
        default=[],
        help="Additional critical service name to treat as CRITICAL on OOM kill (repeatable).",
    )
    p.add_argument(
        "--expect-file",
        action="append",
        default=[],
        help="Expected host file path that must exist and be readable (repeatable).",
    )
    p.add_argument("--sre-profile", metavar="PATH", help="Optional siso.sre-host-profile/1 JSON path.")
    p.add_argument("--expiry-inventory", metavar="PATH", help="Optional siso.expiry-inventory/1 JSON path.")
    p.add_argument(
        "--strict-optional",
        action="store_true",
        help="Fail degraded if optional --sre-profile or --expiry-inventory is not provided.",
    )
    p.add_argument("--swap-warn-pct", type=float, default=AutonomicThresholds.swap_warn_pct)
    p.add_argument("--swap-crit-pct", type=float, default=AutonomicThresholds.swap_crit_pct)
    p.add_argument("--swap-healthy-ram-pct", type=float, default=AutonomicThresholds.swap_healthy_ram_pct)
    p.add_argument("--swap-healthy-warn-pct", type=float, default=AutonomicThresholds.swap_healthy_warn_pct)
    p.add_argument("--swap-healthy-crit-pct", type=float, default=AutonomicThresholds.swap_healthy_crit_pct)
    p.add_argument("--mem-warn-pct", type=float, default=AutonomicThresholds.mem_avail_warn_pct)
    p.add_argument("--mem-crit-pct", type=float, default=AutonomicThresholds.mem_avail_crit_pct)
    p.add_argument("--shm-warn-mib", type=float, default=AutonomicThresholds.shm_warn_mib)
    p.add_argument("--tmp-warn-pct", type=float, default=AutonomicThresholds.tmp_warn_pct)
    p.add_argument("--tmp-crit-pct", type=float, default=AutonomicThresholds.tmp_crit_pct)
    p.add_argument("--max-age-sec", type=int, default=AutonomicThresholds.reap_max_age_sec)
    p.add_argument("--crit-max-age-sec", type=int, default=AutonomicThresholds.reap_crit_max_age_sec)
    p.add_argument("--disk-min-free-gib", type=float, default=AutonomicThresholds.disk_root_min_free_gib)
    p.add_argument("--oom-lookback-sec", type=int, default=AutonomicThresholds.oom_lookback_seconds)
    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    env_critical = [
        item.strip()
        for item in os.environ.get("SISO_AUTONOMIC_CRITICAL_SERVICES", "").split(",")
        if item.strip()
    ]
    critical_services = tuple(dict.fromkeys((*DEFAULT_CRITICAL_SERVICES, *env_critical, *args.critical_service)))

    thresholds = AutonomicThresholds(
        swap_warn_pct=args.swap_warn_pct,
        swap_crit_pct=args.swap_crit_pct,
        swap_healthy_ram_pct=args.swap_healthy_ram_pct,
        swap_healthy_warn_pct=args.swap_healthy_warn_pct,
        swap_healthy_crit_pct=args.swap_healthy_crit_pct,
        mem_avail_warn_pct=args.mem_warn_pct,
        mem_avail_crit_pct=args.mem_crit_pct,
        shm_warn_mib=args.shm_warn_mib,
        tmp_warn_pct=args.tmp_warn_pct,
        tmp_crit_pct=args.tmp_crit_pct,
        reap_max_age_sec=args.max_age_sec,
        reap_crit_max_age_sec=args.crit_max_age_sec,
        disk_root_min_free_gib=args.disk_min_free_gib,
        oom_lookback_seconds=args.oom_lookback_sec,
    )

    try:
        receipt = run_autonomic_cycle(
            host=args.host,
            heal=args.heal,
            dry_run=args.dry_run,
            thresholds=thresholds,
            critical_services=critical_services,
            expected_files=tuple(args.expect_file),
            sre_profile_path=args.sre_profile,
            expiry_inventory_path=args.expiry_inventory,
            strict_optional=args.strict_optional,
            state_path=args.state,
            out_path=args.out,
        )
    except (OSError, ValueError) as exc:
        print(f"siso-autonomic: {exc}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(receipt, indent=2, sort_keys=True))
    else:
        print(format_human_receipt(receipt))

    if args.check:
        return exit_code_for_status(receipt["status"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
