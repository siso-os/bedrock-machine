"""Zero-dependency OS patching and headless edge-device auditor (`siso.machine-patch-edge/1`).

Pure, deterministic, fail-closed checks (Python 3.11+ standard library only)
completing the two remaining Machine OS pillars:

1. **OS & Security Patching (`audit_patching`, `collect_patch_facts`)**:
   - Linux Arch (``pacman`` / ``checkupdates``)
   - Debian/Ubuntu (``apt`` / ``unattended-upgrades``, ``/var/run/reboot-required``)
   - macOS (``softwareupdate``)
   - Fails closed when security updates exceed ``max_security_patch_age_days``
     (default 7d) or count > 0 past grace period, when running kernel differs
     from installed kernel (missing ``/usr/lib/modules/$(uname -r)`` or
     ``/var/run/reboot-required`` pending > ``max_reboot_pending_days``), or
     when automatic security patching / package-index refresh is stale (> 14d).

2. **Headless Appliance & Edge-Device Health (`audit_edge_devices`, `collect_edge_facts`)**:
   - Thermal throttling and CPU temperature thresholds
     (warn >= 80.0 C, critical >= 92.0 C)
   - Power / UPS / battery state (on battery < 30% charge, or missing AC on
     always-on appliances)
   - Required local peripherals (USB thermal printers ``/dev/usb/lp*``, serial
     scanners, etc.), LAN interface link carrier (``operstate == "up"``), and
     offline-spool queue depth & oldest unsynced item age
   - Watchdog / auto-restart readiness, SSH/LAN reachability self-check, and
     headless boot target verification

Design invariants:
- Zero external runtime dependencies (Python 3.11+ stdlib only).
- Deterministic UTC clock via explicit ``now_iso``.
- All OS probes are injectable and cross-platform safe (never assume ``/proc``
  or Linux sysfs paths exist; degrade explicitly when unavailable).
- Exit codes: ``0`` = ok, ``1`` = warn, ``2`` = fail / critical / input error.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import glob as glob_mod
import json
import math
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import time
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple, Union

SCHEMA = "siso.machine-patch-edge/1"

SECONDS_PER_HOUR = 3600.0
SECONDS_PER_DAY = 86400.0

DEFAULT_MAX_SECURITY_PATCH_AGE_DAYS = 7.0
DEFAULT_SECURITY_GRACE_HOURS = 0.0
DEFAULT_MAX_REBOOT_PENDING_DAYS = 7.0
DEFAULT_MAX_INDEX_STALE_DAYS = 14.0
DEFAULT_MAX_AUTO_PATCH_AGE_DAYS = 14.0

DEFAULT_WARN_TEMP_C = 80.0
DEFAULT_CRIT_TEMP_C = 92.0
DEFAULT_MIN_BATTERY_PCT = 30.0
DEFAULT_MAX_SPOOL_DEPTH = 100
DEFAULT_MAX_SPOOL_AGE_SECONDS = 3600.0
DEFAULT_HEADLESS_TARGETS: Tuple[str, ...] = ("multi-user.target",)
DEFAULT_PROBE_TIMEOUT_SECONDS = 5.0
THROTTLE_SAMPLE_SECONDS = 1.0

_UPS_FAULT_TOKENS = frozenset({"LB", "RB", "OVER", "FAULT", "REPLACE", "ALARM", "TRIM", "BOOST"})
_PACMAN_TS_RE = re.compile(r"^\[([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}[^\]]*)\]\s+(.*)$")
_PMSET_PCT_RE = re.compile(r"(\d{1,3})%")
_SW_HISTORY_DATE_RE = re.compile(r"(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\s*[+-]\d{4}|\d{2}/\d{2}/\d{4},\s*\d{2}:\d{2}:\d{2})")

RunnerFn = Callable[[Sequence[str], float], Tuple[int, str, str]]


def _default_runner(cmd: Sequence[str], timeout: float = DEFAULT_PROBE_TIMEOUT_SECONDS) -> Tuple[int, str, str]:
    """Run a local read-only command with bounded timeout; never raise on missing binary."""
    exe = cmd[0] if cmd else ""
    if not exe or shutil.which(exe) is None:
        return 127, "", f"command not found: {exe}"
    try:
        proc = subprocess.run(
            list(cmd),
            capture_output=True,
            text=True,
            timeout=max(0.5, float(timeout)),
            check=False,
        )
        return proc.returncode, proc.stdout or "", proc.stderr or ""
    except subprocess.TimeoutExpired:
        return 124, "", f"command timed out after {timeout}s: {exe}"
    except OSError as exc:
        return 126, "", str(exc)


def parse_utc_datetime(value: Union[str, datetime, int, float, None]) -> Optional[datetime]:
    """Parse an ISO-8601 string, datetime, or epoch seconds into a timezone-aware UTC datetime."""
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, datetime):
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)
    if isinstance(value, (int, float)):
        if not math.isfinite(float(value)):
            return None
        try:
            return datetime.fromtimestamp(float(value), tz=timezone.utc)
        except (OSError, OverflowError, ValueError):
            return None
    if not isinstance(value, str):
        return None
    raw = value.strip()
    if not raw:
        return None
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(raw)
    except ValueError:
        # Handle pacman-style "+0000" without colon or date-only fallback
        m = re.match(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})([+-]\d{2})(\d{2})$", raw)
        if m:
            try:
                dt = datetime.fromisoformat(f"{m.group(1)}{m.group(2)}:{m.group(3)}")
            except ValueError:
                return None
        else:
            return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _age_days_from_value(
    age_days: Any,
    timestamp: Any,
    now_dt: datetime,
) -> Tuple[Optional[float], bool]:
    """Return ``(age_days, parse_error)`` preferring explicit numeric age or ISO timestamp."""
    if age_days is not None:
        if isinstance(age_days, bool):
            return None, True
        try:
            val = float(age_days)
        except (TypeError, ValueError):
            return None, True
        if not math.isfinite(val) or val < 0:
            return None, True
        return round(val, 4), False
    if timestamp is not None:
        dt = parse_utc_datetime(timestamp)
        if dt is None:
            return None, True
        delta = (now_dt - dt).total_seconds() / SECONDS_PER_DAY
        return round(max(0.0, delta), 4), False
    return None, False


def _finding(
    code: str,
    subject: str,
    message: str,
    *,
    severity: str = "fail",
    detail: Optional[Dict[str, Any]] = None,
    fix: Optional[str] = None,
) -> Dict[str, Any]:
    if severity not in ("info", "warn", "fail"):
        raise ValueError(f"invalid severity: {severity}")
    return {
        "code": code,
        "severity": severity,
        "subject": str(subject),
        "message": str(message),
        "detail": dict(detail or {}),
        "fix": str(fix) if fix is not None else None,
    }


def _summarize_check(
    guard: str,
    findings: List[Dict[str, Any]],
    metrics: Dict[str, Any],
    *,
    ok_summary: str,
) -> Dict[str, Any]:
    failures = [f for f in findings if f["severity"] == "fail"]
    warnings = [f for f in findings if f["severity"] == "warn"]
    if failures:
        status = "fail"
        exit_code = 2
        ok = False
        summary = f"FAIL ({len(failures)} failure(s), {len(warnings)} warning(s))"
    elif warnings:
        status = "warn"
        exit_code = 1
        ok = True
        summary = f"WARN ({len(warnings)} warning(s))"
    else:
        status = "ok"
        exit_code = 0
        ok = True
        summary = ok_summary
    return {
        "schema": SCHEMA,
        "guard": guard,
        "ok": ok,
        "status": status,
        "exit_code": exit_code,
        "findings": findings,
        "warnings": warnings,
        "failures": failures,
        "metrics": metrics,
        "summary": summary,
    }


def _parse_os_release(text: str) -> Dict[str, str]:
    info: Dict[str, str] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        info[k.strip().upper()] = v.strip().strip('"').strip("'")
    return info


def _detect_os_family(
    *,
    platform_system: Optional[str],
    os_release_text: str,
    root: Path,
) -> str:
    sys_name = (platform_system or platform.system()).strip().lower()
    if sys_name == "darwin":
        return "macos"
    os_rel = _parse_os_release(os_release_text)
    os_id = os_rel.get("ID", "").lower()
    id_like = os_rel.get("ID_LIKE", "").lower().split()
    if os_id == "arch" or "arch" in id_like or (root / "var/lib/pacman/sync").is_dir():
        return "arch"
    if os_id in ("debian", "ubuntu") or "debian" in id_like or "ubuntu" in id_like or (root / "var/lib/apt/lists").is_dir():
        return "debian"
    if sys_name == "linux":
        return "linux"
    return sys_name or "unknown"


def _read_text_safe(path: Path) -> Optional[str]:
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def _newest_mtime_iso(paths: Sequence[Path]) -> Optional[str]:
    newest: Optional[float] = None
    for p in paths:
        try:
            st = p.stat()
            if newest is None or st.st_mtime > newest:
                newest = st.st_mtime
        except OSError:
            continue
    if newest is None:
        return None
    return datetime.fromtimestamp(newest, tz=timezone.utc).isoformat()


def _parse_arch_last_upgrade(log_text: str) -> Optional[str]:
    last_ts: Optional[str] = None
    for line in log_text.splitlines():
        m = _PACMAN_TS_RE.match(line)
        if not m:
            continue
        ts_raw, body = m.group(1), m.group(2)
        if "starting full system upgrade" in body or "[ALPM] upgraded " in body:
            dt = parse_utc_datetime(ts_raw)
            if dt is not None:
                last_ts = dt.isoformat()
    return last_ts


def _parse_debian_auto_upgrades(conf_texts: Sequence[str]) -> Optional[bool]:
    found = False
    enabled = False
    for text in conf_texts:
        for line in text.splitlines():
            clean = line.split("//", 1)[0].split("#", 1)[0].strip()
            m = re.search(r'APT::Periodic::Unattended-Upgrade\s+"?(\w+)"?', clean)
            if m:
                found = True
                val = m.group(1).lower()
                if val in ("1", "true", "yes"):
                    enabled = True
                elif val in ("0", "false", "no"):
                    enabled = False
    return enabled if found else None


def _parse_debian_last_auto_patch(log_text: str) -> Optional[str]:
    last_ts: Optional[str] = None
    for line in log_text.splitlines():
        m = re.match(r"^(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})", line.strip())
        if m:
            dt = parse_utc_datetime(m.group(1).replace(" ", "T") + "Z")
            if dt is not None:
                last_ts = dt.isoformat()
    return last_ts


def _parse_pacman_qu(stdout: str) -> List[str]:
    pkgs: List[str] = []
    for line in stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        pkgs.append(line.split()[0])
    return pkgs


def _parse_apt_upgradable(stdout: str) -> Tuple[int, int]:
    """Return ``(total_updates, security_updates)`` from ``apt-get -s upgrade`` or ``apt list --upgradable``."""
    total = 0
    security = 0
    for line in stdout.splitlines():
        s = line.strip()
        if s.startswith("Inst "):
            total += 1
            if "security" in s.lower():
                security += 1
        elif "[upgradable from:" in s:
            total += 1
            if "security" in s.lower():
                security += 1
    return total, security


def _parse_softwareupdate_list(stdout: str) -> Tuple[int, int]:
    """Return ``(total_updates, security_updates)`` from ``softwareupdate -l`` output."""
    total = 0
    security = 0
    current_label = ""
    for line in stdout.splitlines():
        stripped = line.strip()
        if stripped.startswith("*") or stripped.startswith("-"):
            current_label = stripped
            total += 1
            low = stripped.lower()
            if "security" in low or "recommended" in low or "rapid" in low:
                security += 1
        elif current_label and ("security" in stripped.lower()):
            if "security" not in current_label.lower():
                security += 1
                current_label += " security"
    return total, security


def _parse_softwareupdate_history_latest(stdout: str) -> Optional[str]:
    best: Optional[datetime] = None
    for m in _SW_HISTORY_DATE_RE.finditer(stdout):
        raw = m.group(1)
        dt: Optional[datetime] = None
        for fmt in ("%Y-%m-%d %H:%M:%S %z", "%m/%d/%Y, %H:%M:%S"):
            try:
                parsed = datetime.strptime(raw, fmt)
                if parsed.tzinfo is None:
                    parsed = parsed.replace(tzinfo=timezone.utc)
                dt = parsed.astimezone(timezone.utc)
                break
            except ValueError:
                continue
        if dt is not None and (best is None or dt > best):
            best = dt
    return best.isoformat() if best is not None else None


def _detect_kernel_from_modules_dir(modules_dir: Path, running_kernel: Optional[str]) -> Tuple[Optional[bool], Optional[str]]:
    if not modules_dir.is_dir():
        return None, None
    try:
        entries = sorted(p.name for p in modules_dir.iterdir() if p.is_dir())
    except OSError:
        return None, None
    if not entries:
        return None, None
    modules_present = (running_kernel in entries) if running_kernel else None
    installed = entries[-1] if entries else None
    return modules_present, installed


def collect_patch_facts(
    *,
    fs_root: Union[str, Path] = "/",
    platform_system: Optional[str] = None,
    uname_release: Optional[str] = None,
    os_release_text: Optional[str] = None,
    runner: Optional[RunnerFn] = None,
    allow_network: bool = False,
    now_iso: Optional[Union[str, datetime]] = None,
    timeout_seconds: float = DEFAULT_PROBE_TIMEOUT_SECONDS,
) -> Dict[str, Any]:
    """Collect OS & security patching facts across Arch, Debian/Ubuntu, and macOS.

    Pure stdlib, injectable ``fs_root`` and ``runner`` for deterministic tests.
    Never assumes ``/proc`` exists and never performs network calls unless
    ``allow_network=True``.
    """
    root = Path(fs_root)
    run = runner or _default_runner
    now_dt = parse_utc_datetime(now_iso) or datetime.now(timezone.utc)
    sys_name = (platform_system or platform.system()).strip().lower()
    if os_release_text is None:
        os_release_text = _read_text_safe(root / "etc/os-release") or ""
    os_family = _detect_os_family(
        platform_system=sys_name,
        os_release_text=os_release_text,
        root=root,
    )
    os_rel = _parse_os_release(os_release_text)
    running_kernel = uname_release if uname_release is not None else platform.release()

    facts: Dict[str, Any] = {
        "os_family": os_family,
        "os_name": os_rel.get("PRETTY_NAME") or os_rel.get("NAME") or sys_name,
        "running_kernel": running_kernel or None,
        "installed_kernel": None,
        "running_kernel_modules_present": None,
        "reboot_required": False,
        "reboot_required_since": None,
        "reboot_required_pkgs": [],
        "security_updates_count": None,
        "security_updates_verified": False,
        "total_updates_count": None,
        "oldest_security_update_at": None,
        "auto_security_updates_enabled": None,
        "last_auto_patch_at": None,
        "package_index_refreshed_at": None,
        "sources": [],
        "collected_at": now_dt.isoformat(),
    }

    if os_family == "arch":
        sync_dir = root / "var/lib/pacman/sync"
        if sync_dir.is_dir():
            dbs = sorted(sync_dir.glob("*.db"))
            facts["package_index_refreshed_at"] = _newest_mtime_iso(dbs)
            facts["sources"].append("pacman_sync_db")

        log_text = _read_text_safe(root / "var/log/pacman.log")
        if log_text is not None:
            last_up = _parse_arch_last_upgrade(log_text)
            if last_up:
                facts["last_auto_patch_at"] = last_up
            facts["sources"].append("pacman_log")

        modules_dir = root / "usr/lib/modules"
        mod_present, installed_k = _detect_kernel_from_modules_dir(modules_dir, running_kernel)
        facts["running_kernel_modules_present"] = mod_present
        facts["installed_kernel"] = installed_k
        if mod_present is False:
            facts["reboot_required"] = True
            facts["reboot_required_since"] = _newest_mtime_iso([modules_dir])
            facts["sources"].append("usr_lib_modules")

        # Check local upgrade DB (zero network) or checkupdates when allowed.
        cmd_pending: Sequence[str] = ("checkupdates",) if allow_network else ("pacman", "-Qu")
        rc, out, _err = run(cmd_pending, timeout_seconds)
        if rc in (0, 1) and (out.strip() or rc == 1):
            pkgs = _parse_pacman_qu(out) if rc == 0 else []
            facts["total_updates_count"] = len(pkgs)
            facts["sources"].append("checkupdates" if allow_network else "pacman_qu")

        # Optional arch-audit for security-tagged updates.
        rc_sec, out_sec, _ = run(("arch-audit", "--json"), timeout_seconds)
        if rc_sec == 0 and out_sec.strip():
            try:
                sec_items = json.loads(out_sec)
                if isinstance(sec_items, list):
                    facts["security_updates_count"] = len(sec_items)
                    facts["security_updates_verified"] = True
                    facts["sources"].append("arch_audit")
            except json.JSONDecodeError:
                pass

    elif os_family == "debian":
        reboot_flag = root / "var/run/reboot-required"
        if reboot_flag.exists():
            facts["reboot_required"] = True
            facts["reboot_required_since"] = _newest_mtime_iso([reboot_flag])
            pkgs_text = _read_text_safe(root / "var/run/reboot-required.pkgs")
            if pkgs_text:
                facts["reboot_required_pkgs"] = [l.strip() for l in pkgs_text.splitlines() if l.strip()]
            facts["sources"].append("var_run_reboot_required")

        lists_dir = root / "var/lib/apt/lists"
        update_stamp = root / "var/lib/apt/periodic/update-stamp"
        stamp_candidates: List[Path] = []
        if update_stamp.is_file():
            stamp_candidates.append(update_stamp)
        if lists_dir.is_dir():
            stamp_candidates.extend(p for p in lists_dir.iterdir() if p.is_file())
        if stamp_candidates:
            facts["package_index_refreshed_at"] = _newest_mtime_iso(stamp_candidates)
            facts["sources"].append("apt_lists")

        conf_dir = root / "etc/apt/apt.conf.d"
        if conf_dir.is_dir():
            conf_texts = [
                t for p in sorted(conf_dir.glob("*auto-upgrades*"))
                if (t := _read_text_safe(p)) is not None
            ]
            unattended_flag = _parse_debian_auto_upgrades(conf_texts)
            if unattended_flag is not None:
                facts["auto_security_updates_enabled"] = unattended_flag
                facts["sources"].append("apt_auto_upgrades_conf")

        uu_stamp = root / "var/lib/apt/periodic/unattended-upgrades-stamp"
        uu_log = root / "var/log/unattended-upgrades/unattended-upgrades.log"
        if uu_stamp.is_file():
            facts["last_auto_patch_at"] = _newest_mtime_iso([uu_stamp])
            facts["sources"].append("unattended_upgrades_stamp")
        else:
            uu_text = _read_text_safe(uu_log)
            if uu_text:
                facts["last_auto_patch_at"] = _parse_debian_last_auto_patch(uu_text)
                facts["sources"].append("unattended_upgrades_log")

        for mod_rel in ("usr/lib/modules", "lib/modules"):
            mod_dir = root / mod_rel
            if mod_dir.is_dir():
                mod_present, installed_k = _detect_kernel_from_modules_dir(mod_dir, running_kernel)
                facts["running_kernel_modules_present"] = mod_present
                facts["installed_kernel"] = installed_k
                facts["sources"].append(mod_rel.replace("/", "_"))
                break

        rc_apt, out_apt, _ = run(("apt-get", "-s", "upgrade"), timeout_seconds)
        if rc_apt == 0 and out_apt:
            total, sec = _parse_apt_upgradable(out_apt)
            facts["total_updates_count"] = total
            facts["security_updates_count"] = sec
            facts["security_updates_verified"] = True
            facts["sources"].append("apt_get_simulate")

    elif os_family == "macos":
        rc_hist, out_hist, _ = run(("softwareupdate", "--history"), timeout_seconds)
        if rc_hist == 0 and out_hist.strip():
            latest = _parse_softwareupdate_history_latest(out_hist)
            if latest:
                facts["last_auto_patch_at"] = latest
            facts["sources"].append("softwareupdate_history")

        install_log = root / "var/log/install.log"
        if install_log.is_file() and not facts["package_index_refreshed_at"]:
            facts["package_index_refreshed_at"] = _newest_mtime_iso([install_log])
            facts["sources"].append("macos_install_log")

        if allow_network or runner is not None:
            rc_sw, out_sw, _ = run(("softwareupdate", "-l"), timeout_seconds)
            if rc_sw == 0 and out_sw:
                total, sec = _parse_softwareupdate_list(out_sw)
                facts["total_updates_count"] = total
                facts["security_updates_count"] = sec
                facts["security_updates_verified"] = True
                facts["sources"].append("softwareupdate_list")

        facts["running_kernel_modules_present"] = True

    return facts


def audit_patching(
    facts: Mapping[str, Any],
    *,
    now_iso: Optional[Union[str, datetime]] = None,
    max_security_patch_age_days: float = DEFAULT_MAX_SECURITY_PATCH_AGE_DAYS,
    security_grace_hours: float = DEFAULT_SECURITY_GRACE_HOURS,
    max_reboot_pending_days: float = DEFAULT_MAX_REBOOT_PENDING_DAYS,
    max_index_stale_days: float = DEFAULT_MAX_INDEX_STALE_DAYS,
    max_auto_patch_age_days: float = DEFAULT_MAX_AUTO_PATCH_AGE_DAYS,
    require_auto_updates: bool = False,
) -> Dict[str, Any]:
    """Fail-closed audit of OS & security patching state."""
    findings: List[Dict[str, Any]] = []
    if not isinstance(facts, Mapping):
        findings.append(_finding(
            "invalid_patch_facts",
            "patching",
            "Patch facts payload must be a JSON object.",
            severity="fail",
            fix="Provide a valid patching facts object from collect_patch_facts() or --input.",
        ))
        return _summarize_check("patching", findings, {}, ok_summary="Patching checks passed.")

    now_dt = parse_utc_datetime(now_iso) or parse_utc_datetime(facts.get("collected_at")) or datetime.now(timezone.utc)
    os_family = str(facts.get("os_family") or "unknown")
    subject = f"host:{os_family}"

    # 1. Security updates count & age
    sec_count_raw = facts.get("security_updates_count")
    sec_count: Optional[int] = None
    if sec_count_raw is not None:
        if isinstance(sec_count_raw, bool):
            findings.append(_finding(
                "invalid_security_update_count",
                subject,
                "security_updates_count must be an integer >= 0.",
                severity="fail",
            ))
        else:
            try:
                sec_count = int(sec_count_raw)
                if sec_count < 0:
                    raise ValueError("negative")
            except (TypeError, ValueError):
                findings.append(_finding(
                    "invalid_security_update_count",
                    subject,
                    f"Unparseable security_updates_count: {sec_count_raw!r}",
                    severity="fail",
                ))
                sec_count = None

    sec_age_days, sec_age_err = _age_days_from_value(
        facts.get("oldest_security_age_days"),
        facts.get("oldest_security_update_at"),
        now_dt,
    )
    if sec_age_err:
        findings.append(_finding(
            "invalid_security_update_age",
            subject,
            "Unparseable oldest security update timestamp/age (failing closed).",
            severity="fail",
        ))
    elif sec_count is not None and sec_count > 0:
        grace_days = max(0.0, float(security_grace_hours)) / 24.0
        if sec_age_days is None:
            # Missing age on pending security updates fails closed when grace is 0.
            findings.append(_finding(
                "security_updates_pending_age_unknown",
                subject,
                f"{sec_count} pending security update(s) with unknown age (failing closed).",
                severity="fail",
                detail={"security_updates_count": sec_count, "max_security_patch_age_days": max_security_patch_age_days},
                fix="Apply pending security updates or record oldest_security_update_at.",
            ))
        elif sec_age_days > max_security_patch_age_days:
            findings.append(_finding(
                "security_patch_overdue",
                subject,
                f"{sec_count} security update(s) pending for {sec_age_days:.2f}d (> max {max_security_patch_age_days:.1f}d).",
                severity="fail",
                detail={
                    "security_updates_count": sec_count,
                    "oldest_security_age_days": sec_age_days,
                    "max_security_patch_age_days": max_security_patch_age_days,
                },
                fix="Apply security patches immediately and verify package index refresh.",
            ))
        elif security_grace_hours > 0 and sec_age_days > grace_days:
            findings.append(_finding(
                "security_updates_past_grace",
                subject,
                f"{sec_count} security update(s) pending for {sec_age_days:.2f}d (past {security_grace_hours:.1f}h grace).",
                severity="fail",
                detail={
                    "security_updates_count": sec_count,
                    "oldest_security_age_days": sec_age_days,
                    "security_grace_hours": security_grace_hours,
                },
                fix="Apply pending security updates immediately.",
            ))
        else:
            findings.append(_finding(
                "security_updates_pending",
                subject,
                f"{sec_count} security update(s) pending for {sec_age_days:.2f}d (within {max_security_patch_age_days:.1f}d SLA).",
                severity="warn",
                detail={
                    "security_updates_count": sec_count,
                    "oldest_security_age_days": sec_age_days,
                    "max_security_patch_age_days": max_security_patch_age_days,
                },
                fix="Schedule security patch application before the SLA window expires.",
            ))
    elif sec_age_days is not None and sec_age_days > max_security_patch_age_days:
        findings.append(_finding(
            "security_patch_overdue",
            subject,
            f"Oldest security update age is {sec_age_days:.2f}d (> max {max_security_patch_age_days:.1f}d).",
            severity="fail",
            detail={"oldest_security_age_days": sec_age_days, "max_security_patch_age_days": max_security_patch_age_days},
            fix="Apply security patches immediately.",
        ))

    # 2. Running kernel vs installed kernel & reboot-required drift
    running_kernel = facts.get("running_kernel")
    installed_kernel = facts.get("installed_kernel")
    modules_present = facts.get("running_kernel_modules_present")
    reboot_required = bool(facts.get("reboot_required", False))
    reboot_age_days, reboot_age_err = _age_days_from_value(
        facts.get("reboot_pending_days"),
        facts.get("reboot_required_since"),
        now_dt,
    )

    if modules_present is False:
        findings.append(_finding(
            "kernel_modules_missing",
            subject,
            f"Running kernel modules directory is missing for {running_kernel or 'unknown'}.",
            severity="fail",
            detail={"running_kernel": running_kernel, "installed_kernel": installed_kernel},
            fix="Reboot the host into the installed kernel to restore kernel module availability.",
        ))

    if reboot_required:
        if reboot_age_err:
            findings.append(_finding(
                "reboot_required_age_invalid",
                subject,
                "Host requires reboot, and reboot_required_since is unparseable (failing closed).",
                severity="fail",
            ))
        elif reboot_age_days is None:
            findings.append(_finding(
                "reboot_required_overdue",
                subject,
                "Host requires reboot with unknown pending duration (failing closed).",
                severity="fail",
                detail={"running_kernel": running_kernel, "installed_kernel": installed_kernel},
                fix="Schedule a reboot and verify the running kernel matches installed kernel.",
            ))
        elif reboot_age_days > max_reboot_pending_days:
            findings.append(_finding(
                "reboot_required_overdue",
                subject,
                f"Reboot required for {reboot_age_days:.2f}d (> max {max_reboot_pending_days:.1f}d).",
                severity="fail",
                detail={
                    "reboot_pending_days": reboot_age_days,
                    "max_reboot_pending_days": max_reboot_pending_days,
                    "reboot_required_pkgs": list(facts.get("reboot_required_pkgs") or []),
                },
                fix="Reboot the host to activate patched kernel/libraries.",
            ))
        else:
            findings.append(_finding(
                "reboot_required_pending",
                subject,
                f"Reboot required ({reboot_age_days:.2f}d pending <= {max_reboot_pending_days:.1f}d SLA).",
                severity="warn",
                detail={"reboot_pending_days": reboot_age_days, "max_reboot_pending_days": max_reboot_pending_days},
                fix="Plan a maintenance reboot before the SLA expires.",
            ))

    if running_kernel and installed_kernel and str(running_kernel) != str(installed_kernel):
        # Avoid duplicate failure if modules_present is already False, unless reboot_required wasn't set.
        if not reboot_required and modules_present is not False:
            if reboot_age_days is not None and reboot_age_days <= max_reboot_pending_days:
                findings.append(_finding(
                    "kernel_version_drift",
                    subject,
                    f"Running kernel ({running_kernel}) differs from installed kernel ({installed_kernel}).",
                    severity="warn",
                    detail={
                        "running_kernel": running_kernel,
                        "installed_kernel": installed_kernel,
                        "reboot_pending_days": reboot_age_days,
                    },
                    fix="Reboot into the newly installed kernel.",
                ))
            else:
                findings.append(_finding(
                    "kernel_version_drift",
                    subject,
                    f"Running kernel ({running_kernel}) differs from installed kernel ({installed_kernel}).",
                    severity="fail",
                    detail={
                        "running_kernel": running_kernel,
                        "installed_kernel": installed_kernel,
                        "reboot_pending_days": reboot_age_days,
                    },
                    fix="Reboot into the newly installed kernel immediately.",
                ))

    # 3. Automatic security patching & package-index freshness
    index_age_days, index_age_err = _age_days_from_value(
        facts.get("package_index_age_days"),
        facts.get("package_index_refreshed_at"),
        now_dt,
    )
    if index_age_err:
        findings.append(_finding(
            "invalid_package_index_age",
            subject,
            "Unparseable package_index_refreshed_at/age (failing closed).",
            severity="fail",
        ))
    elif index_age_days is not None and index_age_days > max_index_stale_days:
        findings.append(_finding(
            "package_index_stale",
            subject,
            f"Package index last refreshed {index_age_days:.2f}d ago (> max {max_index_stale_days:.1f}d).",
            severity="fail",
            detail={"package_index_age_days": index_age_days, "max_index_stale_days": max_index_stale_days},
            fix="Refresh the OS package index (apt update / pacman -Sy / softwareupdate).",
        ))

    auto_age_days, auto_age_err = _age_days_from_value(
        facts.get("last_auto_patch_age_days"),
        facts.get("last_auto_patch_at"),
        now_dt,
    )
    if auto_age_err:
        findings.append(_finding(
            "invalid_auto_patch_age",
            subject,
            "Unparseable last_auto_patch_at/age (failing closed).",
            severity="fail",
        ))
    elif auto_age_days is not None and auto_age_days > max_auto_patch_age_days:
        findings.append(_finding(
            "auto_patch_stale",
            subject,
            f"Automatic/last patch run was {auto_age_days:.2f}d ago (> max {max_auto_patch_age_days:.1f}d).",
            severity="fail",
            detail={"last_auto_patch_age_days": auto_age_days, "max_auto_patch_age_days": max_auto_patch_age_days},
            fix="Verify unattended-upgrades / patch timer is enabled and succeeding.",
        ))

    auto_enabled = facts.get("auto_security_updates_enabled")
    if auto_enabled is False:
        findings.append(_finding(
            "auto_updates_disabled",
            subject,
            "Automatic security updates are disabled.",
            severity="fail" if require_auto_updates else "warn",
            fix="Enable automatic security updates (e.g. unattended-upgrades or scheduled patch timer).",
        ))

    metrics: Dict[str, Any] = {
        "os_family": os_family,
        "running_kernel": running_kernel,
        "installed_kernel": installed_kernel,
        "running_kernel_modules_present": modules_present,
        "reboot_required": reboot_required,
        "reboot_pending_days": reboot_age_days,
        "security_updates_count": sec_count,
        "security_updates_verified": bool(facts.get("security_updates_verified", sec_count is not None)),
        "total_updates_count": facts.get("total_updates_count"),
        "oldest_security_age_days": sec_age_days,
        "package_index_age_days": index_age_days,
        "last_auto_patch_age_days": auto_age_days,
        "auto_security_updates_enabled": auto_enabled,
        "thresholds": {
            "max_security_patch_age_days": max_security_patch_age_days,
            "security_grace_hours": security_grace_hours,
            "max_reboot_pending_days": max_reboot_pending_days,
            "max_index_stale_days": max_index_stale_days,
            "max_auto_patch_age_days": max_auto_patch_age_days,
        },
        "now_iso": now_dt.isoformat(),
    }
    return _summarize_check(
        "patching",
        findings,
        metrics,
        ok_summary=f"OS patching healthy ({os_family}).",
    )


def _read_thermal_zones(root: Path) -> List[Dict[str, Any]]:
    zones: List[Dict[str, Any]] = []
    thermal_dir = root / "sys/class/thermal"
    if not thermal_dir.is_dir():
        return zones
    try:
        entries = sorted(thermal_dir.glob("thermal_zone*"))
    except OSError:
        return zones
    for z in entries:
        temp_raw = _read_text_safe(z / "temp")
        if temp_raw is None:
            continue
        try:
            raw_val = float(temp_raw.strip())
        except ValueError:
            continue
        if not math.isfinite(raw_val):
            continue
        # Linux sysfs thermal_zone*/temp is in millidegrees Celsius.
        temp_c = raw_val / 1000.0 if abs(raw_val) > 200.0 else raw_val
        z_type = (_read_text_safe(z / "type") or z.name).strip()
        zones.append({"name": z.name, "type": z_type, "temp_c": round(temp_c, 2)})
    return zones


def _read_thermal_throttle_count(root: Path) -> Optional[int]:
    cpu_dir = root / "sys/devices/system/cpu"
    if not cpu_dir.is_dir():
        return None
    total = 0
    found = False
    try:
        paths = list(cpu_dir.glob("cpu*/thermal_throttle/*_throttle_count"))
    except OSError:
        return None
    for p in paths:
        raw = _read_text_safe(p)
        if raw is None:
            continue
        try:
            total += int(raw.strip())
            found = True
        except ValueError:
            continue
    return total if found else None


def _read_power_supply(root: Path, platform_system: str, run: RunnerFn, timeout: float) -> Dict[str, Any]:
    power: Dict[str, Any] = {
        "ac_online": None,
        "on_battery": None,
        "battery_charge_pct": None,
        "ups_status": None,
        "source": "unavailable",
    }
    ps_dir = root / "sys/class/power_supply"
    if ps_dir.is_dir():
        ac_vals: List[bool] = []
        batt_pcts: List[float] = []
        batt_discharging = False
        try:
            supplies = sorted(ps_dir.iterdir())
        except OSError:
            supplies = []
        for s in supplies:
            if not s.is_dir():
                continue
            s_type = (_read_text_safe(s / "type") or "").strip().lower()
            if s_type in ("mains", "usb", "ac"):
                online_raw = (_read_text_safe(s / "online") or "").strip()
                if online_raw in ("0", "1"):
                    ac_vals.append(online_raw == "1")
            elif s_type in ("battery", "ups"):
                cap_raw = (_read_text_safe(s / "capacity") or "").strip()
                if cap_raw:
                    try:
                        batt_pcts.append(float(cap_raw))
                    except ValueError:
                        pass
                st_raw = (_read_text_safe(s / "status") or "").strip().lower()
                if st_raw == "discharging":
                    batt_discharging = True
        if ac_vals:
            power["ac_online"] = any(ac_vals)
            power["on_battery"] = not any(ac_vals)
            power["source"] = "sysfs_power_supply"
        if batt_pcts:
            power["battery_charge_pct"] = round(min(batt_pcts), 1)
            power["source"] = "sysfs_power_supply"
            if power["on_battery"] is None:
                power["on_battery"] = batt_discharging
        return power

    if platform_system == "darwin":
        rc, out, _ = run(("pmset", "-g", "batt"), timeout)
        if rc == 0 and out.strip():
            low = out.lower()
            power["source"] = "pmset"
            if "ac power" in low:
                power["ac_online"] = True
                power["on_battery"] = False
            elif "battery power" in low:
                power["ac_online"] = False
                power["on_battery"] = True
            m = _PMSET_PCT_RE.search(out)
            if m:
                power["battery_charge_pct"] = float(m.group(1))
    return power


def _read_interfaces(root: Path, required: Sequence[str]) -> List[Dict[str, Any]]:
    net_dir = root / "sys/class/net"
    if not net_dir.is_dir():
        return []
    names: List[str] = []
    if required:
        names = list(required)
    else:
        try:
            names = sorted(p.name for p in net_dir.iterdir() if p.is_dir() and p.name != "lo")
        except OSError:
            return []
    out: List[Dict[str, Any]] = []
    for name in names:
        iface_dir = net_dir / name
        if not iface_dir.is_dir():
            out.append({"name": name, "present": False, "operstate": "missing", "carrier": False})
            continue
        operstate = (_read_text_safe(iface_dir / "operstate") or "unknown").strip().lower()
        carrier_raw = (_read_text_safe(iface_dir / "carrier") or "").strip()
        carrier: Optional[bool]
        if carrier_raw in ("0", "1"):
            carrier = carrier_raw == "1"
        else:
            carrier = (operstate == "up") if operstate != "unknown" else None
        out.append({
            "name": name,
            "present": True,
            "operstate": operstate,
            "carrier": carrier,
        })
    return out


def _read_spool_dir(spool_dir: Path, now_dt: datetime) -> Dict[str, Any]:
    if not spool_dir.is_dir():
        return {"path": str(spool_dir), "present": False, "queue_depth": 0, "oldest_unsynced_age_seconds": 0.0}
    count = 0
    oldest_mtime: Optional[float] = None
    try:
        for entry in spool_dir.iterdir():
            if not entry.is_file() or entry.name.startswith("."):
                continue
            count += 1
            try:
                mt = entry.stat().st_mtime
                if oldest_mtime is None or mt < oldest_mtime:
                    oldest_mtime = mt
            except OSError:
                continue
    except OSError:
        return {"path": str(spool_dir), "present": False, "queue_depth": 0, "oldest_unsynced_age_seconds": 0.0}
    oldest_age = max(0.0, now_dt.timestamp() - oldest_mtime) if oldest_mtime is not None else 0.0
    return {
        "path": str(spool_dir),
        "present": True,
        "queue_depth": count,
        "oldest_unsynced_age_seconds": round(oldest_age, 2),
    }


def _check_peripheral_glob(root: Path, pattern: str) -> List[str]:
    clean = pattern.lstrip("/")
    matches = sorted(glob_mod.glob(str(root / clean)))
    return [os.path.relpath(m, str(root)) for m in matches]


def collect_edge_facts(
    *,
    fs_root: Union[str, Path] = "/",
    platform_system: Optional[str] = None,
    runner: Optional[RunnerFn] = None,
    always_on: bool = False,
    required_peripherals: Sequence[Union[str, Mapping[str, Any]]] = (),
    required_interfaces: Sequence[str] = (),
    spool_dir: Optional[Union[str, Path]] = None,
    now_iso: Optional[Union[str, datetime]] = None,
    timeout_seconds: float = DEFAULT_PROBE_TIMEOUT_SECONDS,
    sleep: Callable[[float], None] = time.sleep,
) -> Dict[str, Any]:
    """Collect headless appliance & edge-device facts (thermal, power, peripherals, LAN, spool, watchdog)."""
    root = Path(fs_root)
    run = runner or _default_runner
    now_dt = parse_utc_datetime(now_iso) or datetime.now(timezone.utc)
    sys_name = (platform_system or platform.system()).strip().lower()

    zones = _read_thermal_zones(root)
    throttle_count = _read_thermal_throttle_count(root)
    throttle_read_at = time.monotonic()
    power = _read_power_supply(root, sys_name, run, timeout_seconds)
    interfaces = _read_interfaces(root, required_interfaces)

    peripherals_out: List[Dict[str, Any]] = []
    for spec in required_peripherals:
        if isinstance(spec, Mapping):
            name = str(spec.get("name") or spec.get("glob") or spec.get("path") or "peripheral")
            pat = str(spec.get("glob") or spec.get("path") or "")
        else:
            name = str(spec)
            pat = str(spec)
        matched = _check_peripheral_glob(root, pat) if pat else []
        peripherals_out.append({
            "name": name,
            "glob": pat,
            "present": bool(matched),
            "matches": matched,
        })

    spool_info: Optional[Dict[str, Any]] = None
    if spool_dir is not None:
        spool_info = _read_spool_dir(Path(spool_dir), now_dt)

    # Watchdog & headless boot target (cross-platform safe).
    watchdog_devices = _check_peripheral_glob(root, "dev/watchdog*")
    watchdog_enabled: Optional[bool] = bool(watchdog_devices) if sys_name == "linux" else None
    boot_target: Optional[str] = None
    if sys_name == "linux":
        rc_bt, out_bt, _ = run(("systemctl", "get-default"), timeout_seconds)
        if rc_bt == 0 and out_bt.strip():
            boot_target = out_bt.strip()

    # The kernel counts from boot, so one reading only says that it happened once. Slowed down now is a count that still grows.
    throttle_growth = None
    if throttle_count:
        sleep(max(0.0, THROTTLE_SAMPLE_SECONDS - (time.monotonic() - throttle_read_at)))
        throttle_growth = max(0, (_read_thermal_throttle_count(root) or 0) - throttle_count)

    return {
        "os_family": "macos" if sys_name == "darwin" else sys_name,
        "always_on": always_on,
        "thermal_zones": zones,
        "thermal_throttle_count": throttle_count,
        "thermal_source": "sysfs_thermal" if zones else "unavailable",
        "thermal_throttle_growth": throttle_growth,
        "throttled": bool(throttle_growth),
        "power": power,
        "peripherals": peripherals_out,
        "required_peripherals": [dict(p) if isinstance(p, Mapping) else {"name": str(p), "glob": str(p)} for p in required_peripherals],
        "interfaces": interfaces,
        "required_interfaces": list(required_interfaces),
        "offline_spool": spool_info,
        "watchdog_enabled": watchdog_enabled,
        "watchdog_devices": watchdog_devices,
        "boot_target": boot_target,
        "auto_restart_enabled": None,
        "ssh_reachable": None,
        "lan_reachable": None,
        "collected_at": now_dt.isoformat(),
    }


def audit_edge_devices(
    facts: Mapping[str, Any],
    *,
    now_iso: Optional[Union[str, datetime]] = None,
    warn_temp_c: float = DEFAULT_WARN_TEMP_C,
    crit_temp_c: float = DEFAULT_CRIT_TEMP_C,
    min_battery_pct: float = DEFAULT_MIN_BATTERY_PCT,
    max_spool_depth: int = DEFAULT_MAX_SPOOL_DEPTH,
    max_spool_age_seconds: float = DEFAULT_MAX_SPOOL_AGE_SECONDS,
    always_on: Optional[bool] = None,
    expect_headless_target: bool = False,
    require_watchdog: bool = False,
    headless_targets: Sequence[str] = DEFAULT_HEADLESS_TARGETS,
) -> Dict[str, Any]:
    """Fail-closed audit of headless appliance & edge-device health."""
    findings: List[Dict[str, Any]] = []
    if not isinstance(facts, Mapping):
        findings.append(_finding(
            "invalid_edge_facts",
            "edge",
            "Edge device facts payload must be a JSON object.",
            severity="fail",
            fix="Provide a valid edge device facts object from collect_edge_facts() or --input.",
        ))
        return _summarize_check("edge", findings, {}, ok_summary="Edge device checks passed.")

    now_dt = parse_utc_datetime(now_iso) or parse_utc_datetime(facts.get("collected_at")) or datetime.now(timezone.utc)
    device_name = str(facts.get("device") or facts.get("host") or "edge-device")
    is_always_on = bool(facts.get("always_on", False) if always_on is None else always_on)

    # 1. Thermal checks
    zones = facts.get("thermal_zones") or []
    max_temp_c: Optional[float] = None
    if isinstance(zones, list):
        for z in zones:
            if not isinstance(z, Mapping):
                continue
            raw_t = z.get("temp_c")
            if raw_t is None or isinstance(raw_t, bool):
                continue
            try:
                temp_c = float(raw_t)
            except (TypeError, ValueError):
                continue
            if not math.isfinite(temp_c):
                continue
            if max_temp_c is None or temp_c > max_temp_c:
                max_temp_c = temp_c
            z_name = str(z.get("name") or z.get("type") or "thermal_zone")
            if temp_c >= crit_temp_c:
                findings.append(_finding(
                    "thermal_critical",
                    f"{device_name}:{z_name}",
                    f"CPU/zone temperature {temp_c:.1f} C >= critical threshold {crit_temp_c:.1f} C.",
                    severity="fail",
                    detail={"zone": z_name, "temp_c": temp_c, "crit_temp_c": crit_temp_c},
                    fix="Inspect cooling fans, airflow, heatsink contact, and reduce appliance load immediately.",
                ))
            elif temp_c >= warn_temp_c:
                findings.append(_finding(
                    "thermal_warning",
                    f"{device_name}:{z_name}",
                    f"CPU/zone temperature {temp_c:.1f} C >= warn threshold {warn_temp_c:.1f} C.",
                    severity="warn",
                    detail={"zone": z_name, "temp_c": temp_c, "warn_temp_c": warn_temp_c},
                    fix="Check enclosure ventilation and ambient temperature.",
                ))

    if bool(facts.get("throttled", False)):
        findings.append(_finding(
            "thermal_throttling",
            device_name,
            "Active thermal throttling detected on edge appliance.",
            severity="fail",
            detail={
                "thermal_throttle_count": facts.get("thermal_throttle_count"),
                "thermal_throttle_growth": facts.get("thermal_throttle_growth"),
            },
            fix="Inspect cooling hardware and thermal paste before performance degradation becomes outage.",
        ))

    # 2. Power / UPS / battery checks
    power = facts.get("power") if isinstance(facts.get("power"), Mapping) else {}
    ac_online = power.get("ac_online")
    on_battery = power.get("on_battery")
    charge_raw = power.get("battery_charge_pct")
    charge_pct: Optional[float] = None
    if charge_raw is not None and not isinstance(charge_raw, bool):
        try:
            charge_pct = float(charge_raw)
        except (TypeError, ValueError):
            charge_pct = None
    if on_battery is None and ac_online is False:
        on_battery = True

    if is_always_on and ac_online is False:
        findings.append(_finding(
            "ac_power_lost",
            device_name,
            "Always-on appliance has lost AC mains power.",
            severity="fail",
            detail={"ac_online": ac_online, "on_battery": on_battery, "battery_charge_pct": charge_pct},
            fix="Restore mains power and verify UPS runtime before battery depletion.",
        ))

    if on_battery and charge_pct is not None and charge_pct < min_battery_pct:
        findings.append(_finding(
            "battery_low",
            device_name,
            f"Device on battery with low charge {charge_pct:.1f}% (< min {min_battery_pct:.1f}%).",
            severity="fail",
            detail={"on_battery": True, "battery_charge_pct": charge_pct, "min_battery_pct": min_battery_pct},
            fix="Connect AC power or initiate graceful appliance shutdown.",
        ))

    ups_status = str(power.get("ups_status") or "").strip().upper()
    if ups_status:
        tokens = set(re.split(r"[\s,|]+", ups_status))
        bad_tokens = sorted(tokens & _UPS_FAULT_TOKENS)
        if bad_tokens:
            findings.append(_finding(
                "ups_fault",
                device_name,
                f"UPS reported fault/warning status: {ups_status}",
                severity="fail",
                detail={"ups_status": ups_status, "tokens": bad_tokens},
                fix="Inspect UPS battery and power input immediately.",
            ))

    # 3. Required local peripherals (USB thermal printer, serial scanner, etc.)
    peripherals = facts.get("peripherals") or []
    if isinstance(peripherals, list):
        for p in peripherals:
            if not isinstance(p, Mapping):
                continue
            p_name = str(p.get("name") or p.get("path") or p.get("glob") or "peripheral")
            required = bool(p.get("required", True))
            present = bool(p.get("present", False))
            if required and not present:
                findings.append(_finding(
                    "peripheral_missing",
                    f"{device_name}:{p_name}",
                    f"Required local peripheral missing: {p_name}.",
                    severity="fail",
                    detail={"peripheral": dict(p)},
                    fix="Verify USB/serial cable, power supply, and device permissions on the appliance.",
                ))

    # 4. LAN interface link carrier
    interfaces = facts.get("interfaces") or []
    req_ifaces = {str(x) for x in (facts.get("required_interfaces") or [])}
    if isinstance(interfaces, list):
        seen_ifaces = set()
        for iface in interfaces:
            if not isinstance(iface, Mapping):
                continue
            i_name = str(iface.get("name") or "iface")
            seen_ifaces.add(i_name)
            is_req = bool(iface.get("required", i_name in req_ifaces))
            if not is_req:
                continue
            present = bool(iface.get("present", True))
            operstate = str(iface.get("operstate") or "unknown").strip().lower()
            carrier = iface.get("carrier")
            if not present or operstate == "missing":
                findings.append(_finding(
                    "lan_interface_missing",
                    f"{device_name}:{i_name}",
                    f"Required LAN interface missing: {i_name}.",
                    severity="fail",
                    detail={"interface": i_name},
                    fix="Verify NIC driver and physical network hardware.",
                ))
            elif operstate != "up" or carrier is False:
                findings.append(_finding(
                    "lan_carrier_down",
                    f"{device_name}:{i_name}",
                    f"Required LAN interface {i_name} link is down (operstate={operstate}, carrier={carrier}).",
                    severity="fail",
                    detail={"interface": i_name, "operstate": operstate, "carrier": carrier},
                    fix="Check Ethernet cable, switch port, and interface link state.",
                ))
        for missing_name in sorted(req_ifaces - seen_ifaces):
            findings.append(_finding(
                "lan_interface_missing",
                f"{device_name}:{missing_name}",
                f"Required LAN interface missing from facts: {missing_name}.",
                severity="fail",
                detail={"interface": missing_name},
                fix="Verify NIC is present and reported by network telemetry.",
            ))

    # 5. Offline spool queue depth & oldest unsynced item age
    spool = facts.get("offline_spool")
    spool_depth: Optional[int] = None
    spool_oldest_age_s: Optional[float] = None
    if isinstance(spool, Mapping):
        if spool.get("present") is False:
            findings.append(_finding(
                "spool_dir_missing",
                device_name,
                f"Offline spool directory missing: {spool.get('path')}.",
                severity="fail",
                detail={"path": spool.get("path")},
                fix="Create or remount the offline spool directory.",
            ))
        raw_depth = spool.get("queue_depth")
        if raw_depth is not None and not isinstance(raw_depth, bool):
            try:
                spool_depth = int(raw_depth)
                if spool_depth > max_spool_depth:
                    findings.append(_finding(
                        "spool_depth_exceeded",
                        device_name,
                        f"Offline spool depth {spool_depth} exceeds limit {max_spool_depth}.",
                        severity="fail",
                        detail={"queue_depth": spool_depth, "max_spool_depth": max_spool_depth},
                        fix="Restore upstream sync or inspect failing spool worker.",
                    ))
            except (TypeError, ValueError):
                findings.append(_finding(
                    "invalid_spool_depth",
                    device_name,
                    f"Unparseable offline spool queue_depth: {raw_depth!r}",
                    severity="fail",
                ))
        if spool.get("oldest_unsynced_age_seconds") is not None and not isinstance(spool.get("oldest_unsynced_age_seconds"), bool):
            try:
                spool_oldest_age_s = float(spool["oldest_unsynced_age_seconds"])
            except (TypeError, ValueError):
                spool_oldest_age_s = None
                findings.append(_finding(
                    "invalid_spool_age",
                    device_name,
                    "Unparseable oldest_unsynced_age_seconds.",
                    severity="fail",
                ))
        elif spool.get("oldest_unsynced_at") is not None:
            dt = parse_utc_datetime(spool.get("oldest_unsynced_at"))
            if dt is None:
                findings.append(_finding(
                    "invalid_spool_age",
                    device_name,
                    "Unparseable oldest_unsynced_at timestamp.",
                    severity="fail",
                ))
            else:
                spool_oldest_age_s = max(0.0, (now_dt - dt).total_seconds())
        if spool_oldest_age_s is not None and spool_oldest_age_s > max_spool_age_seconds and (spool_depth is None or spool_depth > 0):
            findings.append(_finding(
                "spool_item_stale",
                device_name,
                f"Oldest unsynced spool item is {spool_oldest_age_s:.0f}s old (> max {max_spool_age_seconds:.0f}s).",
                severity="fail",
                detail={"oldest_unsynced_age_seconds": round(spool_oldest_age_s, 1), "max_spool_age_seconds": max_spool_age_seconds},
                fix="Inspect upstream connectivity and retry stuck offline spool items.",
            ))

    # 6. Watchdog / auto-restart / reachability / headless boot target
    watchdog_enabled = facts.get("watchdog_enabled")
    if watchdog_enabled is False:
        findings.append(_finding(
            "watchdog_disabled",
            device_name,
            "Hardware/software watchdog is disabled on appliance.",
            severity="fail" if require_watchdog else "warn",
            fix="Enable /dev/watchdog or systemd RuntimeWatchdogSec on unattended appliances.",
        ))

    if facts.get("auto_restart_enabled") is False:
        findings.append(_finding(
            "auto_restart_disabled",
            device_name,
            "Service auto-restart after crash/power-loss is disabled.",
            severity="warn",
            fix="Enable BIOS AC-power-on and systemd Restart=always on appliance services.",
        ))

    if facts.get("ssh_reachable") is False:
        findings.append(_finding(
            "ssh_unreachable",
            device_name,
            "SSH reachability self-check failed.",
            severity="fail",
            fix="Verify sshd is running and listening on the management interface.",
        ))

    if facts.get("lan_reachable") is False:
        findings.append(_finding(
            "lan_unreachable",
            device_name,
            "LAN gateway/peer reachability self-check failed.",
            severity="fail",
            fix="Inspect routing, DHCP lease, and switch connectivity.",
        ))

    boot_target = facts.get("boot_target")
    if isinstance(boot_target, str) and boot_target.strip():
        bt = boot_target.strip()
        if bt in ("emergency.target", "rescue.target"):
            findings.append(_finding(
                "boot_target_recovery",
                device_name,
                f"Appliance default boot target is recovery mode: {bt}.",
                severity="fail",
                detail={"boot_target": bt},
                fix="Set default boot target back to multi-user.target.",
            ))
        elif expect_headless_target and bt not in set(headless_targets):
            findings.append(_finding(
                "boot_target_not_headless",
                device_name,
                f"Boot target {bt} does not match headless target(s) {list(headless_targets)}.",
                severity="fail",
                detail={"boot_target": bt, "expected": list(headless_targets)},
                fix="Run systemctl set-default multi-user.target on headless appliances.",
            ))

    metrics: Dict[str, Any] = {
        "device": device_name,
        "always_on": is_always_on,
        "max_temp_c": max_temp_c,
        "throttled": bool(facts.get("throttled", False)),
        "ac_online": ac_online,
        "on_battery": on_battery,
        "battery_charge_pct": charge_pct,
        "peripherals_checked": len(peripherals) if isinstance(peripherals, list) else 0,
        "interfaces_checked": len(interfaces) if isinstance(interfaces, list) else 0,
        "spool_depth": spool_depth,
        "spool_oldest_unsynced_age_seconds": spool_oldest_age_s,
        "watchdog_enabled": watchdog_enabled,
        "boot_target": boot_target,
        "thresholds": {
            "warn_temp_c": warn_temp_c,
            "crit_temp_c": crit_temp_c,
            "min_battery_pct": min_battery_pct,
            "max_spool_depth": max_spool_depth,
            "max_spool_age_seconds": max_spool_age_seconds,
        },
        "now_iso": now_dt.isoformat(),
    }
    return _summarize_check(
        "edge",
        findings,
        metrics,
        ok_summary=f"Edge appliance healthy ({device_name}).",
    )


def _combine_reports(reports: Dict[str, Dict[str, Any]]) -> Dict[str, Any]:
    all_findings: List[Dict[str, Any]] = []
    worst_exit = 0
    for r in reports.values():
        all_findings.extend(r.get("findings") or [])
        worst_exit = max(worst_exit, int(r.get("exit_code", 0)))
    failures = [f for f in all_findings if f["severity"] == "fail"]
    warnings = [f for f in all_findings if f["severity"] == "warn"]
    status = "fail" if worst_exit == 2 else ("warn" if worst_exit == 1 else "ok")
    return {
        "schema": SCHEMA,
        "ok": worst_exit < 2,
        "status": status,
        "exit_code": worst_exit,
        "findings": all_findings,
        "warnings": warnings,
        "failures": failures,
        "checks": reports,
        "summary": (
            "All patching and edge-device checks passed."
            if worst_exit == 0
            else f"{status.upper()} ({len(failures)} failure(s), {len(warnings)} warning(s))"
        ),
    }


def _load_json_input(path: str) -> Any:
    raw = sys.stdin.read() if path == "-" else Path(path).read_text(encoding="utf-8")
    return json.loads(raw)


def _format_human(report: Mapping[str, Any]) -> str:
    lines = [f"siso-patch-edge ({report.get('schema', SCHEMA)}): {str(report.get('status', 'unknown')).upper()} — {report.get('summary', '')}"]
    for f in report.get("findings") or []:
        sev = str(f.get("severity", "info")).upper()
        lines.append(f"  [{sev}] {f.get('code')} ({f.get('subject')}): {f.get('message')}")
        if f.get("fix"):
            lines.append(f"         fix: {f['fix']}")
    return "\n".join(lines)


def _add_common_flags(p: argparse.ArgumentParser) -> None:
    p.add_argument("--live", action="store_true", help="Collect live facts from this host (cross-platform safe, no network by default).")
    p.add_argument("--input", dest="input_path", help="Path to JSON facts file (or '-' for stdin).")
    p.add_argument("--json", action="store_true", help="Emit machine-readable JSON report to stdout.")
    p.add_argument("--check", action="store_true", help="Exit 0 (ok), 1 (warn), or 2 (fail/error).")
    p.add_argument("--now", dest="now_iso", help="Override UTC clock with ISO-8601 timestamp.")
    p.add_argument("--allow-network", action="store_true", help="Allow read-only network update probes (e.g. checkupdates / softwareupdate -l).")
    p.add_argument("--max-security-patch-age-days", type=float, default=DEFAULT_MAX_SECURITY_PATCH_AGE_DAYS)
    p.add_argument("--max-reboot-pending-days", type=float, default=DEFAULT_MAX_REBOOT_PENDING_DAYS)
    p.add_argument("--max-index-stale-days", type=float, default=DEFAULT_MAX_INDEX_STALE_DAYS)
    p.add_argument("--warn-temp-c", type=float, default=DEFAULT_WARN_TEMP_C)
    p.add_argument("--crit-temp-c", type=float, default=DEFAULT_CRIT_TEMP_C)
    p.add_argument("--min-battery-pct", type=float, default=DEFAULT_MIN_BATTERY_PCT)
    p.add_argument("--max-spool-depth", type=int, default=DEFAULT_MAX_SPOOL_DEPTH)
    p.add_argument("--max-spool-age-seconds", type=float, default=DEFAULT_MAX_SPOOL_AGE_SECONDS)
    p.add_argument("--always-on", action="store_true", help="Treat host as an always-on appliance (AC loss fails closed).")
    p.add_argument("--require-peripheral", action="append", default=[], help="Required device glob/path (repeatable, e.g. /dev/usb/lp*).")
    p.add_argument("--require-interface", action="append", default=[], help="Required LAN interface name (repeatable).")
    p.add_argument("--spool-dir", help="Offline spool directory to measure depth and oldest file age.")
    p.add_argument("--expect-headless-target", action="store_true", help="Fail if default boot target is not multi-user.target.")
    p.add_argument("--require-watchdog", action="store_true", help="Fail if watchdog is disabled.")
    p.add_argument("--require-auto-updates", action="store_true", help="Fail if automatic security updates are disabled.")


def main(argv: Optional[Sequence[str]] = None) -> int:
    """CLI entrypoint for ``bin/siso-patch-edge`` (exit 0 ok, 1 warn, 2 fail/error)."""
    parser = argparse.ArgumentParser(
        prog="siso-patch-edge",
        description="Zero-dependency OS patching and headless edge-device auditor.",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    for name, help_text in (
        ("patch", "Audit OS & security patching."),
        ("edge", "Audit headless appliance & edge-device health."),
        ("all", "Audit both OS patching and edge-device health."),
    ):
        sp = sub.add_parser(name, help=help_text)
        _add_common_flags(sp)

    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else 2
        return 0 if code == 0 else 2

    if not args.live and not args.input_path:
        msg = "siso-patch-edge: specify --live or --input <json>"
        if getattr(args, "json", False):
            print(json.dumps({"schema": SCHEMA, "ok": False, "status": "fail", "exit_code": 2, "error": msg}, indent=2))
        else:
            print(msg, file=sys.stderr)
        return 2

    try:
        payload: Any = None
        if args.input_path:
            payload = _load_json_input(args.input_path)
            if not isinstance(payload, Mapping):
                raise ValueError("Input JSON must be an object.")
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        err = {"schema": SCHEMA, "ok": False, "status": "fail", "exit_code": 2, "error": str(exc)}
        if args.json:
            print(json.dumps(err, indent=2, sort_keys=True))
        else:
            print(f"siso-patch-edge: error reading input: {exc}", file=sys.stderr)
        return 2

    reports: Dict[str, Dict[str, Any]] = {}
    if args.command in ("patch", "all"):
        if args.input_path:
            p_facts = payload.get("patch", payload) if isinstance(payload, Mapping) else payload
        else:
            p_facts = collect_patch_facts(
                allow_network=args.allow_network,
                now_iso=args.now_iso,
            )
        reports["patch"] = audit_patching(
            p_facts,
            now_iso=args.now_iso,
            max_security_patch_age_days=args.max_security_patch_age_days,
            max_reboot_pending_days=args.max_reboot_pending_days,
            max_index_stale_days=args.max_index_stale_days,
            require_auto_updates=args.require_auto_updates,
        )

    if args.command in ("edge", "all"):
        if args.input_path:
            e_facts = payload.get("edge", payload) if isinstance(payload, Mapping) else payload
        else:
            e_facts = collect_edge_facts(
                always_on=args.always_on,
                required_peripherals=args.require_peripheral,
                required_interfaces=args.require_interface,
                spool_dir=args.spool_dir,
                now_iso=args.now_iso,
            )
        reports["edge"] = audit_edge_devices(
            e_facts,
            now_iso=args.now_iso,
            warn_temp_c=args.warn_temp_c,
            crit_temp_c=args.crit_temp_c,
            min_battery_pct=args.min_battery_pct,
            max_spool_depth=args.max_spool_depth,
            max_spool_age_seconds=args.max_spool_age_seconds,
            always_on=True if args.always_on else None,
            expect_headless_target=args.expect_headless_target,
            require_watchdog=args.require_watchdog,
        )

    final_report = _combine_reports(reports) if args.command == "all" else next(iter(reports.values()))

    if args.json:
        print(json.dumps(final_report, indent=2, sort_keys=True))
    else:
        print(_format_human(final_report))

    return int(final_report["exit_code"])


if __name__ == "__main__":
    raise SystemExit(main())
