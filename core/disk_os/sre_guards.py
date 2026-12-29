"""Zero-dependency Observability & SRE machine-kernel guards.

Pure, deterministic, fail-closed checks (Python 3.11+ standard library only)
covering four recurring host-reliability blind spots:

1. ``audit_staging_tmpfs`` — multi-GB staging / ``PrivateTmp`` guard.
2. ``audit_alert_channels`` — multi-channel non-silent deadman guard.
3. ``audit_oomd_slice_isolation`` — protected-service ``systemd-oomd`` / cgroup
   slice isolation guard.
4. ``audit_release_bloat_and_silent_failures`` — co-located stale release bloat
   and sustained silent HTTP 401/403/5xx / stuck retry queue guard.

Each guard returns a structured dictionary with ``guard``, ``ok``, ``status``
(``"ok"`` or ``"fail"``), ``findings``, ``metrics``, and ``summary``. Missing
or unparseable safety evidence fails closed (``ok=False``).
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
import json
import math
import os
from pathlib import Path
import re
import shlex
import sys
import time
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple, Union

from .cgroup_walls import parse_unit

SCHEMA = "siso.sre-guards/1"

KIB = 1024
MIB = 1024 ** 2
GIB = 1024 ** 3
TIB = 1024 ** 4

DEFAULT_STAGING_SAFETY_MULTIPLIER = Decimal("2.5")
DEFAULT_MAX_DEGRADED_SECONDS = 900.0
DEFAULT_MAX_HEARTBEAT_AGE_SECONDS = 600.0
DEFAULT_MIN_INDEPENDENT_CHANNELS = 2
DEFAULT_MAX_RELEASES = 5
DEFAULT_MAX_RELEASE_BYTES = 5 * GIB
DEFAULT_MAX_CONSECUTIVE_FAILURES = 10
DEFAULT_MAX_RETRY_AGE_SECONDS = 3600.0

DEFAULT_STAGING_SERVICE_PATTERNS: Tuple[str, ...] = (
    "backup",
    "offload",
    "encrypt",
    "archiv",
    "upload",
    "record",
    "snapshot",
    "restic",
    "rclone",
    "borg",
    "pg_dump",
    "pg_basebackup",
    "gpg",
    "age",
    "tar",
    "spool",
)

DEFAULT_STAGING_ENV_KEYS: Tuple[str, ...] = (
    "TMPDIR",
    "TEMP",
    "TMP",
    "STAGING_DIR",
    "SPOOL_DIR",
    "BACKUP_TMPDIR",
    "OFFLOAD_TMPDIR",
    "RESTIC_CACHE_DIR",
    "RCLONE_TEMP_DIR",
    "WORK_DIR",
)

_STAGING_CLI_FLAG_RE = re.compile(
    r"(?:--?(?:temp-?dir|tmp-?dir|staging-?dir|work-?dir|cache-?dir|spool-?dir))(?:=|\s+)([^\s\"']+)"
)

_DEFAULT_OOM_MANAGED_SLICES = frozenset({
    "default",
    "app.slice",
    "system.slice",
    "user.slice",
})

_PROTECTED_HINTS: Tuple[str, ...] = (
    "runner",
    "gateway",
    "watch",
    "daemon",
    "api",
    "server",
    "proxy",
    "ingress",
    "broker",
    "health",
    "live",
)

_BATCH_HINTS: Tuple[str, ...] = (
    "batch",
    "nightly",
    "backup",
    "offload",
    "archiv",
    "index",
    "compact",
    "vacuum",
    "cron",
    "scrub",
    "import",
    "export",
    "report",
    "etl",
    "build",
    "test",
    "ci",
    "digest",
    "sweep",
    "reap",
    "transcode",
)

_HEALTHY_CHANNEL_STATES = frozenset({"healthy", "ok", "active", "ready"})
_DEGRADED_CHANNEL_STATES = frozenset({
    "needs_qr",
    "auth_expired",
    "disabled",
    "degraded",
    "unauthenticated",
    "disconnected",
    "error",
    "failed",
    "down",
    "unknown",
})

_SYSTEMD_TRUE = frozenset({"1", "yes", "true", "on", "disconnected"})
_SYSTEMD_FALSE = frozenset({"0", "no", "false", "off"})

_LOCAL_HOST_RE = re.compile(
    r"^(?:https?://)?(?:localhost|127(?:\.\d{1,3}){3}|\[::1\]|::1)(?:[:/]|$)",
    re.IGNORECASE,
)

_BYTE_UNITS: Dict[str, int] = {
    "": 1,
    "B": 1,
    "K": KIB,
    "KB": 1000,
    "KIB": KIB,
    "M": MIB,
    "MB": 1000 ** 2,
    "MIB": MIB,
    "G": GIB,
    "GB": 1000 ** 3,
    "GIB": GIB,
    "T": TIB,
    "TB": 1000 ** 4,
    "TIB": TIB,
    "P": 1024 ** 5,
    "PB": 1000 ** 5,
    "PIB": 1024 ** 5,
}
_EXTENDED_BYTE_RE = re.compile(r"^\s*(\d+(?:\.\d+)?)\s*([A-Za-z]*)\s*$")
_PERCENT_RE = re.compile(r"^\s*(\d+(?:\.\d+)?)\s*%\s*$")

_KV_SERVICE_RE = re.compile(r"\b(?:service|svc|target|upstream|client)=([A-Za-z0-9._:/-]+)")
_KV_STATUS_RE = re.compile(r"\b(?:status|code|http_status|status_code)=(\d{3})\b")
_HTTP_LOG_STATUS_RE = re.compile(r'HTTP/\d(?:\.\d)?"\s+(\d{3})\b')
_ISO_PREFIX_RE = re.compile(r"(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)")


def _finding(
    code: str,
    subject: str,
    message: str,
    *,
    severity: str = "fail",
    detail: Optional[Dict[str, Any]] = None,
    fix: Optional[str] = None,
) -> Dict[str, Any]:
    return {
        "code": code,
        "severity": severity,
        "subject": subject,
        "message": message,
        "detail": detail or {},
        "fix": fix,
    }


def _guard_result(
    guard: str,
    findings: List[Dict[str, Any]],
    metrics: Dict[str, Any],
    ok_summary: str,
) -> Dict[str, Any]:
    fail_count = sum(1 for f in findings if f["severity"] == "fail")
    warn_count = sum(1 for f in findings if f["severity"] == "warn")
    ok = fail_count == 0
    if ok:
        summary = ok_summary if warn_count == 0 else f"{ok_summary} ({warn_count} warning(s))"
    else:
        codes = ", ".join(sorted({f["code"] for f in findings if f["severity"] == "fail"}))
        summary = f"FAIL ({fail_count} issue(s): {codes})"
    return {
        "guard": guard,
        "ok": ok,
        "status": "ok" if ok else "fail",
        "findings": findings,
        "metrics": metrics,
        "summary": summary,
    }


def _is_real_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(float(value))


def _is_exact_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def parse_byte_size(value: Any, *, total_ram_bytes: Optional[int] = None) -> Optional[int]:
    """Parse an integer byte count or systemd/human size string (e.g. ``4G``, ``1.5GiB``, ``50%``)."""
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, int):
        return value if value > 0 else None
    if isinstance(value, float):
        return int(value) if math.isfinite(value) and value > 0 else None
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text or text.lower() in ("infinity", "none", "auto", "unset"):
        return None
    pct = _PERCENT_RE.fullmatch(text)
    if pct:
        if total_ram_bytes is None or total_ram_bytes <= 0:
            return None
        try:
            ratio = Decimal(pct.group(1)) / Decimal("100")
        except InvalidOperation:
            return None
        total = int(ratio * Decimal(total_ram_bytes))
        return total if total > 0 else None
    match = _EXTENDED_BYTE_RE.fullmatch(text)
    if not match:
        return None
    unit = match.group(2).upper()
    factor = _BYTE_UNITS.get(unit)
    if factor is None:
        return None
    try:
        amount = Decimal(match.group(1))
    except InvalidOperation:
        return None
    total = int(amount * Decimal(factor))
    return total if total > 0 else None


def parse_timestamp(value: Any) -> Optional[float]:
    """Parse an epoch timestamp (int/float) or ISO-8601 datetime string into UTC epoch seconds."""
    if _is_real_number(value):
        ts = float(value)
        return ts if ts >= 0 else None
    if isinstance(value, str):
        raw = value.strip()
        if not raw:
            return None
        try:
            if raw.endswith("Z"):
                raw = raw[:-1] + "+00:00"
            dt = datetime.fromisoformat(raw)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt.timestamp()
        except ValueError:
            return None
    return None


def _last_directive(sections: Mapping[str, Mapping[str, List[str]]], section: str, key: str) -> Optional[str]:
    values = sections.get(section, {}).get(key)
    return values[-1] if values else None


def _all_directives(sections: Mapping[str, Mapping[str, List[str]]], section: str, key: str) -> List[str]:
    return list(sections.get(section, {}).get(key, ()))


def _parse_environment_directives(sections: Mapping[str, Mapping[str, List[str]]]) -> Dict[str, str]:
    env: Dict[str, str] = {}
    for raw in _all_directives(sections, "Service", "Environment"):
        try:
            tokens = shlex.split(raw)
        except ValueError:
            tokens = raw.split()
        for token in tokens:
            if "=" in token:
                k, v = token.split("=", 1)
                env[k.strip()] = v.strip()
    return env


def _normalize_mount_path(path: str) -> str:
    cleaned = os.path.normpath(path.strip()) if path.strip() else "/"
    return cleaned if cleaned.startswith("/") else "/" + cleaned


def parse_mount_facts(
    mounts: Union[Sequence[Mapping[str, Any]], str, None],
) -> List[Dict[str, Any]]:
    """Parse mount/df facts from either structured mappings or raw ``df -T -B1`` text."""
    if mounts is None:
        return []
    out: List[Dict[str, Any]] = []
    if isinstance(mounts, str):
        for raw_line in mounts.splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split()
            if not parts:
                continue
            lower_first = parts[0].lower()
            if lower_first in ("filesystem", "source"):
                continue
            # `df -T -B1` format: Filesystem Type 1B-blocks Used Available Use% Mounted-on
            if len(parts) >= 7 and parts[2].isdigit():
                size_b = int(parts[2])
                avail_b = int(parts[4]) if parts[4].isdigit() else None
                out.append({
                    "source": parts[0],
                    "fstype": parts[1].lower(),
                    "size_bytes": size_b,
                    "avail_bytes": avail_b,
                    "mountpoint": _normalize_mount_path(" ".join(parts[6:])),
                })
                continue
            # `/proc/mounts` format: source target fstype options dump pass
            if len(parts) >= 4 and parts[1].startswith("/"):
                size_b = None
                for opt in parts[3].split(","):
                    if opt.startswith("size="):
                        size_b = parse_byte_size(opt.split("=", 1)[1])
                out.append({
                    "source": parts[0],
                    "mountpoint": _normalize_mount_path(parts[1]),
                    "fstype": parts[2].lower(),
                    "size_bytes": size_b,
                    "avail_bytes": None,
                })
        return out

    for entry in mounts:
        if not isinstance(entry, Mapping):
            continue
        mp_raw = entry.get("mountpoint") or entry.get("target") or entry.get("path")
        if not isinstance(mp_raw, str) or not mp_raw.strip():
            continue
        fstype_raw = entry.get("fstype") or entry.get("fs_type") or entry.get("type") or ""
        size_raw = entry.get("size_bytes", entry.get("total_bytes", entry.get("bytes")))
        avail_raw = entry.get("avail_bytes", entry.get("available_bytes"))
        out.append({
            "source": str(entry.get("source", "")),
            "mountpoint": _normalize_mount_path(mp_raw),
            "fstype": str(fstype_raw).strip().lower(),
            "size_bytes": parse_byte_size(size_raw) if size_raw is not None else None,
            "avail_bytes": parse_byte_size(avail_raw) if avail_raw is not None else None,
        })
    return out


def _resolve_mount(path: str, mounts: Sequence[Mapping[str, Any]]) -> Optional[Mapping[str, Any]]:
    norm = _normalize_mount_path(path)
    best: Optional[Mapping[str, Any]] = None
    best_len = -1
    for entry in mounts:
        mp = _normalize_mount_path(str(entry["mountpoint"]))
        if mp == "/":
            matched = norm.startswith("/")
        else:
            matched = norm == mp or norm.startswith(mp + "/")
        if matched and len(mp) > best_len:
            best = entry
            best_len = len(mp)
    return best


def _extract_temporary_filesystems(
    sections: Mapping[str, Mapping[str, List[str]]],
    *,
    total_ram_bytes: Optional[int] = None,
) -> List[Dict[str, Any]]:
    """Parse systemd ``TemporaryFileSystem=/path:options`` entries."""
    out: List[Dict[str, Any]] = []
    for raw in _all_directives(sections, "Service", "TemporaryFileSystem"):
        for spec in raw.split():
            if ":" in spec:
                path_part, opts_part = spec.split(":", 1)
            else:
                path_part, opts_part = spec, ""
            size_b: Optional[int] = None
            for opt in opts_part.split(","):
                if opt.startswith("size="):
                    size_b = parse_byte_size(opt.split("=", 1)[1], total_ram_bytes=total_ram_bytes)
            out.append({
                "mountpoint": _normalize_mount_path(path_part),
                "fstype": "tmpfs",
                "size_bytes": size_b,
                "avail_bytes": size_b,
                "from_unit_directive": True,
            })
    return out


def _is_staging_service(
    name: str,
    sections: Mapping[str, Mapping[str, List[str]]],
    patterns: Sequence[str],
) -> bool:
    if not name.endswith(".service"):
        return False
    haystack_parts = [name]
    haystack_parts.extend(_all_directives(sections, "Unit", "Description"))
    for key in ("ExecStart", "ExecStartPre", "ExecStartPost"):
        haystack_parts.extend(_all_directives(sections, "Service", key))
    haystack = " ".join(haystack_parts).lower()
    return any(pat.lower() in haystack for pat in patterns)


def _extract_staging_paths(sections: Mapping[str, Mapping[str, List[str]]]) -> List[str]:
    paths: List[str] = []
    env = _parse_environment_directives(sections)
    for key in DEFAULT_STAGING_ENV_KEYS:
        val = env.get(key)
        if val and val.startswith("/"):
            norm = _normalize_mount_path(val)
            if norm not in paths:
                paths.append(norm)
    for key in ("ExecStart", "ExecStartPre", "ExecStartPost"):
        for cmd in _all_directives(sections, "Service", key):
            for match in _STAGING_CLI_FLAG_RE.finditer(cmd):
                candidate = match.group(1).strip()
                if candidate.startswith("/"):
                    norm = _normalize_mount_path(candidate)
                    if norm not in paths:
                        paths.append(norm)
    if not paths:
        # Standard POSIX tools default temporary staging to /tmp when no explicit staging dir is set.
        paths.append("/tmp")
    return paths


def _artifact_bytes_for_unit(
    unit_name: str,
    max_artifact_bytes: Union[int, Mapping[str, int]],
) -> Optional[int]:
    if isinstance(max_artifact_bytes, Mapping):
        raw = max_artifact_bytes.get(unit_name, max_artifact_bytes.get("default"))
        return parse_byte_size(raw)
    return parse_byte_size(max_artifact_bytes)


# ---------------------------------------------------------------------------
# Guard 1: Multi-GB Staging / PrivateTmp Guard
# ---------------------------------------------------------------------------


def audit_staging_tmpfs(
    units: Mapping[str, str],
    mounts: Union[Sequence[Mapping[str, Any]], str, None],
    *,
    max_artifact_bytes: Union[int, Mapping[str, int]],
    safety_multiplier: Union[float, Decimal] = DEFAULT_STAGING_SAFETY_MULTIPLIER,
    target_units: Optional[Sequence[str]] = None,
    staging_service_patterns: Sequence[str] = DEFAULT_STAGING_SERVICE_PATTERNS,
    total_ram_bytes: Optional[int] = None,
) -> Dict[str, Any]:
    """Fail closed if backup/offload/encryption/archiver units use ``PrivateTmp`` or under-sized ``tmpfs`` staging.

    Usable staging capacity on ``tmpfs`` is bounded by ``min(tmpfs_bytes, MemoryMax_bytes)``.
    Any staging mount whose usable capacity falls below ``safety_multiplier * max_artifact_bytes``
    (default ``2.5x``) fails closed.
    """
    findings: List[Dict[str, Any]] = []
    parsed_mounts = parse_mount_facts(mounts)

    try:
        mult = Decimal(str(safety_multiplier))
    except InvalidOperation:
        mult = Decimal("0")
    if mult <= 0:
        findings.append(_finding(
            "invalid_safety_multiplier",
            "audit_staging_tmpfs",
            f"safety_multiplier must be positive, got {safety_multiplier!r}",
            fix="Provide a positive safety_multiplier (default 2.5).",
        ))
        return _guard_result("staging_tmpfs", findings, {"checked_units": 0}, "staging tmpfs OK")

    if not isinstance(units, Mapping) or not units:
        findings.append(_finding(
            "no_units_provided",
            "audit_staging_tmpfs",
            "No systemd units supplied for staging/tmpfs audit; refusing to pass without evidence.",
            fix="Supply unit definitions or point siso-alert-doctor at the systemd unit directory.",
        ))
        return _guard_result("staging_tmpfs", findings, {"checked_units": 0}, "staging tmpfs OK")

    if target_units is not None:
        selected_names = list(target_units)
        for req in selected_names:
            if req not in units:
                findings.append(_finding(
                    "target_unit_missing",
                    req,
                    f"Requested staging unit {req} not found in supplied unit map.",
                    fix=f"Ensure {req} is present and readable in the audited unit set.",
                ))
    else:
        selected_names = [
            name for name in sorted(units)
            if _is_staging_service(name, parse_unit(units[name]), staging_service_patterns)
        ]

    checked: List[str] = []
    for name in selected_names:
        if name not in units:
            continue
        checked.append(name)
        sec = parse_unit(units[name])
        artifact_b = _artifact_bytes_for_unit(name, max_artifact_bytes)
        if artifact_b is None or artifact_b <= 0:
            findings.append(_finding(
                "invalid_max_artifact_bytes",
                name,
                f"Unit {name} has missing or non-positive max_artifact_bytes.",
                fix="Configure a positive max_artifact_bytes budget for this staging unit.",
            ))
            continue

        required_b = int(math.ceil(mult * Decimal(artifact_b)))

        # 1. Fail closed if PrivateTmp is enabled on a backup/offload/encryption/archiver service.
        private_tmp_raw = _last_directive(sec, "Service", "PrivateTmp")
        if private_tmp_raw is not None:
            pt_val = private_tmp_raw.strip().lower()
            if pt_val in _SYSTEMD_TRUE:
                findings.append(_finding(
                    "private_tmp_enabled",
                    name,
                    f"Staging service {name} sets PrivateTmp={private_tmp_raw}, isolating /tmp and risking silent tmpfs overflow.",
                    detail={"private_tmp": private_tmp_raw, "required_bytes": required_b},
                    fix=f"Set PrivateTmp=no and Environment=TMPDIR=/var/spool/{name.removesuffix('.service')} on persistent storage.",
                ))
            elif pt_val not in _SYSTEMD_FALSE:
                findings.append(_finding(
                    "private_tmp_unparseable",
                    name,
                    f"Staging service {name} has unrecognized PrivateTmp={private_tmp_raw!r}.",
                    detail={"private_tmp": private_tmp_raw},
                    fix="Set PrivateTmp=no explicitly.",
                ))

        # 2. Check MemoryMax and effective mount capacity for every staging path.
        mem_max_raw = _last_directive(sec, "Service", "MemoryMax")
        mem_max_b: Optional[int] = None
        if mem_max_raw is not None and mem_max_raw.strip().lower() != "infinity":
            mem_max_b = parse_byte_size(mem_max_raw, total_ram_bytes=total_ram_bytes)
            if mem_max_b is None:
                findings.append(_finding(
                    "unparseable_memory_max",
                    name,
                    f"Staging service {name} has unparseable MemoryMax={mem_max_raw!r}.",
                    detail={"memory_max": mem_max_raw},
                    fix="Use an explicit byte size (e.g. MemoryMax=8G) or supply total_ram_bytes for percentages.",
                ))

        unit_tfs = _extract_temporary_filesystems(sec, total_ram_bytes=total_ram_bytes)
        effective_mounts = list(parsed_mounts) + unit_tfs
        staging_paths = _extract_staging_paths(sec)

        for spath in staging_paths:
            mount = _resolve_mount(spath, effective_mounts)
            if mount is None:
                findings.append(_finding(
                    "staging_mount_unknown",
                    name,
                    f"Cannot determine backing mount for staging path {spath} on {name}.",
                    detail={"staging_path": spath},
                    fix="Provide mount/df facts covering all staging paths or configure a known persistent staging directory.",
                ))
                continue

            fstype = str(mount.get("fstype", "")).lower()
            is_ram_backed = fstype in ("tmpfs", "ramfs") or bool(mount.get("from_unit_directive"))
            mount_size = mount.get("size_bytes")
            mount_avail = mount.get("avail_bytes")

            if is_ram_backed:
                tmpfs_cap = mount_size if mount_size is not None else mount_avail
                if tmpfs_cap is None:
                    findings.append(_finding(
                        "tmpfs_capacity_unknown",
                        name,
                        f"Staging path {spath} on {name} maps to {fstype} ({mount['mountpoint']}) with unknown capacity.",
                        detail={"staging_path": spath, "mountpoint": mount["mountpoint"], "fstype": fstype},
                        fix="Move staging TMPDIR off tmpfs to a persistent disk mount with >= 2.5x max_artifact_bytes free.",
                    ))
                    continue
                usable_b = min(tmpfs_cap, mem_max_b) if mem_max_b is not None else tmpfs_cap
                if usable_b < required_b:
                    findings.append(_finding(
                        "tmpfs_staging_capacity_insufficient",
                        name,
                        (
                            f"Staging path {spath} on {name} uses {fstype} ({mount['mountpoint']}) with usable capacity "
                            f"{usable_b} B (min(tmpfs={tmpfs_cap}, MemoryMax={mem_max_b})) < required "
                            f"{required_b} B ({mult}x {artifact_b} B)."
                        ),
                        detail={
                            "staging_path": spath,
                            "mountpoint": mount["mountpoint"],
                            "fstype": fstype,
                            "tmpfs_bytes": tmpfs_cap,
                            "memory_max_bytes": mem_max_b,
                            "usable_bytes": usable_b,
                            "max_artifact_bytes": artifact_b,
                            "required_bytes": required_b,
                            "safety_multiplier": float(mult),
                        },
                        fix=f"Set Environment=TMPDIR=/var/spool/staging on a persistent filesystem with >= {required_b} B free.",
                    ))
            else:
                # Persistent disk mount: still fail closed if reported free/total space is below required headroom.
                disk_cap = mount_avail if mount_avail is not None else mount_size
                if disk_cap is not None and disk_cap < required_b:
                    findings.append(_finding(
                        "staging_disk_capacity_insufficient",
                        name,
                        (
                            f"Persistent staging mount {mount['mountpoint']} ({fstype}) for {name} has "
                            f"{disk_cap} B < required {required_b} B ({mult}x {artifact_b} B)."
                        ),
                        detail={
                            "staging_path": spath,
                            "mountpoint": mount["mountpoint"],
                            "fstype": fstype,
                            "disk_bytes": disk_cap,
                            "max_artifact_bytes": artifact_b,
                            "required_bytes": required_b,
                        },
                        fix=f"Free space on {mount['mountpoint']} or point TMPDIR at a volume with >= {required_b} B available.",
                    ))

    metrics = {
        "total_units": len(units),
        "checked_units": len(checked),
        "checked_unit_names": checked,
        "mount_count": len(parsed_mounts),
        "safety_multiplier": float(mult),
    }
    return _guard_result(
        "staging_tmpfs",
        findings,
        metrics,
        f"Checked {len(checked)} staging unit(s): no PrivateTmp or under-sized tmpfs staging.",
    )


def collect_staging_tmpfs_facts(
    unit_dirs: Sequence[Union[str, Path]] = ("/etc/systemd/system", "/usr/lib/systemd/system"),
    mount_paths: Sequence[str] = ("/", "/tmp", "/var", "/var/tmp", "/srv"),
) -> Tuple[Dict[str, str], List[Dict[str, Any]]]:
    """Optional live host collector for systemd unit texts and mount/statvfs capacity facts."""
    units: Dict[str, str] = {}
    for udir in unit_dirs:
        root = Path(udir)
        if not root.is_dir():
            continue
        try:
            entries = sorted(root.iterdir(), key=lambda p: p.name)
        except OSError:
            continue
        for entry in entries:
            if entry.name in units or not entry.name.endswith((".service", ".slice", ".timer")):
                continue
            if entry.is_symlink() and not entry.exists():
                continue
            if not entry.is_file():
                continue
            try:
                units[entry.name] = entry.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue

    mounts: List[Dict[str, Any]] = []
    seen_mps: set[str] = set()
    proc_mounts = Path("/proc/mounts")
    if proc_mounts.is_file():
        try:
            for line in proc_mounts.read_text(encoding="utf-8", errors="replace").splitlines():
                parts = line.split()
                if len(parts) < 3:
                    continue
                mp = _normalize_mount_path(parts[1])
                fstype = parts[2].lower()
                if mp in seen_mps:
                    continue
                seen_mps.add(mp)
                size_b: Optional[int] = None
                avail_b: Optional[int] = None
                try:
                    st = os.statvfs(mp)
                    size_b = st.f_frsize * st.f_blocks
                    avail_b = st.f_frsize * st.f_bavail
                except OSError:
                    pass
                mounts.append({
                    "source": parts[0],
                    "mountpoint": mp,
                    "fstype": fstype,
                    "size_bytes": size_b,
                    "avail_bytes": avail_b,
                })
        except OSError:
            pass

    if not mounts:
        for mp in mount_paths:
            if not os.path.exists(mp):
                continue
            norm = _normalize_mount_path(mp)
            if norm in seen_mps:
                continue
            seen_mps.add(norm)
            try:
                st = os.statvfs(norm)
                mounts.append({
                    "source": "statvfs",
                    "mountpoint": norm,
                    "fstype": "unknown",
                    "size_bytes": st.f_frsize * st.f_blocks,
                    "avail_bytes": st.f_frsize * st.f_bavail,
                })
            except OSError:
                continue
    return units, mounts


# ---------------------------------------------------------------------------
# Guard 2: Multi-Channel Non-Silent Deadman Guard
# ---------------------------------------------------------------------------


def audit_alert_channels(
    channels: Sequence[Mapping[str, Any]],
    *,
    active_subscribers: Optional[int] = None,
    deadman: Optional[Mapping[str, Any]] = None,
    min_independent_channels: int = DEFAULT_MIN_INDEPENDENT_CHANNELS,
    max_degraded_seconds: float = DEFAULT_MAX_DEGRADED_SECONDS,
    max_heartbeat_age_seconds: float = DEFAULT_MAX_HEARTBEAT_AGE_SECONDS,
    now: Optional[float] = None,
) -> Dict[str, Any]:
    """Fail closed on single-point-of-failure alerting, stale auth degradation, zero subscribers, or deadman drift."""
    findings: List[Dict[str, Any]] = []
    now_ts = float(now) if now is not None else time.time()

    if not _is_exact_int(min_independent_channels) or min_independent_channels < 2:
        findings.append(_finding(
            "invalid_min_channels",
            "alert_channels",
            f"min_independent_channels must be an integer >= 2, got {min_independent_channels!r}.",
            fix="Keep at least 2 independent alert channels configured.",
        ))

    if not _is_real_number(max_degraded_seconds) or max_degraded_seconds < 0:
        findings.append(_finding(
            "invalid_max_degraded_seconds",
            "alert_channels",
            f"max_degraded_seconds must be non-negative, got {max_degraded_seconds!r}.",
            fix="Set max_degraded_seconds to a non-negative value (default 900).",
        ))

    if not _is_real_number(max_heartbeat_age_seconds) or max_heartbeat_age_seconds <= 0:
        findings.append(_finding(
            "invalid_max_heartbeat_age_seconds",
            "deadman",
            f"max_heartbeat_age_seconds must be positive, got {max_heartbeat_age_seconds!r}.",
            fix="Set max_heartbeat_age_seconds to a positive interval (default 600).",
        ))

    healthy_channels: List[str] = []
    independent_healthy_groups: set[str] = set()
    degraded_channels: List[str] = []
    inferred_subscribers = 0
    saw_per_channel_subscribers = False

    if not isinstance(channels, Sequence) or isinstance(channels, (str, bytes)):
        findings.append(_finding(
            "invalid_channels_input",
            "alert_channels",
            "channels must be a sequence of alert transport definitions.",
            fix="Pass a list of channel status mappings.",
        ))
        channel_list: List[Mapping[str, Any]] = []
    else:
        channel_list = [c for c in channels if isinstance(c, Mapping)]
        if len(channel_list) != len(channels):
            findings.append(_finding(
                "malformed_channel_entry",
                "alert_channels",
                "One or more channel entries are not valid mappings.",
                fix="Fix malformed alert channel entries.",
            ))

    for idx, ch in enumerate(channel_list):
        name = str(ch.get("name") or f"channel-{idx}").strip()
        enabled = ch.get("enabled", True)
        raw_state = ch.get("state", ch.get("status", "unknown"))
        state = "disabled" if enabled is False else str(raw_state).strip().lower()

        indep_key = str(
            ch.get("independence_group")
            or ch.get("transport")
            or ch.get("provider")
            or name
        ).strip().lower()

        ch_subs = ch.get("active_subscribers")
        if ch_subs is not None:
            saw_per_channel_subscribers = True

        if state in _HEALTHY_CHANNEL_STATES:
            healthy_channels.append(name)
            independent_healthy_groups.add(indep_key)
            if _is_exact_int(ch_subs) and ch_subs > 0:
                inferred_subscribers += ch_subs
        else:
            degraded_channels.append(name)
            deg_sec: Optional[float] = None
            if "degraded_seconds" in ch and ch["degraded_seconds"] is not None:
                if _is_real_number(ch["degraded_seconds"]) and float(ch["degraded_seconds"]) >= 0:
                    deg_sec = float(ch["degraded_seconds"])
            elif "degraded_since" in ch and ch["degraded_since"] is not None:
                since_ts = parse_timestamp(ch["degraded_since"])
                if since_ts is not None and now_ts >= since_ts:
                    deg_sec = now_ts - since_ts

            if deg_sec is None:
                findings.append(_finding(
                    "channel_degraded_duration_unknown",
                    name,
                    f"Alert channel {name} is in state={state!r} with missing/invalid degraded duration; failing closed.",
                    detail={"state": state, "max_degraded_seconds": max_degraded_seconds},
                    fix=f"Re-authenticate or re-enable {name}, and emit degraded_seconds / degraded_since telemetry.",
                ))
            elif deg_sec > float(max_degraded_seconds):
                findings.append(_finding(
                    "channel_degraded_too_long",
                    name,
                    f"Alert channel {name} has been in state={state!r} for {deg_sec:.0f}s (> {max_degraded_seconds:.0f}s).",
                    detail={
                        "state": state,
                        "degraded_seconds": deg_sec,
                        "max_degraded_seconds": float(max_degraded_seconds),
                    },
                    fix=f"Restore or re-authenticate channel {name} immediately.",
                ))
            else:
                findings.append(_finding(
                    "channel_degraded_within_grace",
                    name,
                    f"Alert channel {name} is in state={state!r} for {deg_sec:.0f}s (within {max_degraded_seconds:.0f}s grace).",
                    severity="warn",
                    detail={
                        "state": state,
                        "degraded_seconds": deg_sec,
                        "max_degraded_seconds": float(max_degraded_seconds),
                    },
                    fix=f"Investigate channel {name} before grace window expires.",
                ))

    # 1. Require at least min_independent_channels (default 2) independent healthy channels.
    if len(independent_healthy_groups) < min_independent_channels:
        findings.append(_finding(
            "insufficient_independent_healthy_channels",
            "alert_channels",
            (
                f"Only {len(independent_healthy_groups)} independent healthy alert channel(s) active "
                f"(healthy={healthy_channels}); need at least {min_independent_channels}."
            ),
            detail={
                "healthy_channels": healthy_channels,
                "independent_healthy_groups": sorted(independent_healthy_groups),
                "required": min_independent_channels,
            },
            fix="Configure and verify at least two independent healthy alert transports (e.g. SMTP + external webhook/push).",
        ))

    # 2. Require active_subscribers > 0.
    effective_subscribers: Optional[int]
    if active_subscribers is not None:
        if not _is_exact_int(active_subscribers) or active_subscribers < 0:
            findings.append(_finding(
                "invalid_active_subscribers",
                "alert_channels",
                f"active_subscribers must be a non-negative integer, got {active_subscribers!r}.",
                fix="Provide a valid integer active_subscribers count.",
            ))
            effective_subscribers = None
        else:
            effective_subscribers = active_subscribers
            if active_subscribers == 0:
                findings.append(_finding(
                    "no_active_subscribers",
                    "alert_channels",
                    "active_subscribers == 0; alerts have no live human or on-call recipients.",
                    detail={"active_subscribers": 0},
                    fix="Register at least one active on-call subscriber across healthy alert channels.",
                ))
    else:
        effective_subscribers = inferred_subscribers if saw_per_channel_subscribers else 0
        if effective_subscribers <= 0:
            findings.append(_finding(
                "no_active_subscribers",
                "alert_channels",
                "No active alert subscribers reported (effective active_subscribers == 0).",
                detail={"active_subscribers": effective_subscribers},
                fix="Ensure active_subscribers > 0 on healthy alert channels.",
            ))

    # 3. Require configured, external, fresh deadman heartbeat.
    deadman_age: Optional[float] = None
    if not isinstance(deadman, Mapping) or not deadman:
        findings.append(_finding(
            "deadman_unconfigured",
            "deadman",
            "External deadman switch is missing or unconfigured.",
            fix="Configure an external deadman heartbeat monitor (e.g. Healthchecks/Cronitor/external probe).",
        ))
    else:
        configured_flag = deadman.get("configured")
        endpoint = str(deadman.get("endpoint") or deadman.get("url") or deadman.get("provider") or "").strip()
        is_configured = (configured_flag is True) or (configured_flag is None and bool(endpoint))
        if configured_flag is False or not is_configured:
            findings.append(_finding(
                "deadman_unconfigured",
                "deadman",
                "External deadman switch is disabled or unconfigured.",
                detail={"configured": configured_flag, "endpoint": endpoint},
                fix="Enable and configure an external deadman heartbeat target.",
            ))
        else:
            if deadman.get("external") is False or (endpoint and _LOCAL_HOST_RE.match(endpoint)):
                findings.append(_finding(
                    "deadman_not_external",
                    "deadman",
                    "Deadman switch points to a local/loopback target instead of an external host.",
                    detail={"endpoint": endpoint, "external": deadman.get("external")},
                    fix="Point the deadman heartbeat at an independent off-box endpoint.",
                ))

            if "heartbeat_age_seconds" in deadman and deadman["heartbeat_age_seconds"] is not None:
                if _is_real_number(deadman["heartbeat_age_seconds"]):
                    deadman_age = float(deadman["heartbeat_age_seconds"])
            elif "last_heartbeat_at" in deadman and deadman["last_heartbeat_at"] is not None:
                hb_ts = parse_timestamp(deadman["last_heartbeat_at"])
                if hb_ts is not None:
                    deadman_age = now_ts - hb_ts

            if deadman_age is None or deadman_age < -60.0:
                findings.append(_finding(
                    "deadman_heartbeat_missing",
                    "deadman",
                    "External deadman switch has missing or invalid last heartbeat timestamp/age.",
                    detail={"heartbeat_age_seconds": deadman_age},
                    fix="Emit and verify periodic deadman pings and record last_heartbeat_at.",
                ))
            elif deadman_age > float(max_heartbeat_age_seconds):
                findings.append(_finding(
                    "deadman_heartbeat_stale",
                    "deadman",
                    (
                        f"External deadman heartbeat is stale: {deadman_age:.0f}s old "
                        f"(> max_heartbeat_age_seconds={max_heartbeat_age_seconds:.0f}s)."
                    ),
                    detail={
                        "heartbeat_age_seconds": deadman_age,
                        "max_heartbeat_age_seconds": float(max_heartbeat_age_seconds),
                    },
                    fix="Check deadman sender timer/network reachability and restore heartbeats.",
                ))

    metrics = {
        "total_channels": len(channel_list),
        "healthy_channels": len(healthy_channels),
        "independent_healthy_groups": len(independent_healthy_groups),
        "degraded_channels": len(degraded_channels),
        "active_subscribers": effective_subscribers,
        "deadman_heartbeat_age_seconds": deadman_age,
    }
    return _guard_result(
        "alert_channels",
        findings,
        metrics,
        (
            f"{len(independent_healthy_groups)} independent healthy channel(s), "
            f"{effective_subscribers} subscriber(s), deadman heartbeat fresh."
        ),
    )


# ---------------------------------------------------------------------------
# Guard 3: Protected-Service systemd-oomd / cgroup Slice Isolation Guard
# ---------------------------------------------------------------------------


def _slice_ancestry(slice_name: str, slice_sections: Mapping[str, Mapping[str, Mapping[str, List[str]]]]) -> List[str]:
    """Return [slice_name, parent, grandparent, ...] following explicit Slice= and systemd '-' naming."""
    chain: List[str] = []
    cur = slice_name.strip() or "default"
    seen: set[str] = set()
    while cur and cur not in seen:
        seen.add(cur)
        chain.append(cur)
        parent: Optional[str] = None
        if cur in slice_sections:
            explicit = _last_directive(slice_sections[cur], "Slice", "Slice")
            if explicit:
                parent = explicit.strip()
        if parent is None and cur.endswith(".slice") and "-" in cur[:-6]:
            parent = cur[:-6].rsplit("-", 1)[0] + ".slice"
        if parent is None:
            break
        cur = parent
    return chain


def _is_oomd_kill_enabled(sections: Mapping[str, Mapping[str, List[str]]], section: str) -> bool:
    for key in ("ManagedOOMMemoryPressure", "ManagedOOMSwap"):
        val = _last_directive(sections, section, key)
        if val is not None and val.strip().lower() == "kill":
            return True
    return False


def _has_oomd_avoid(sections: Mapping[str, Mapping[str, List[str]]], section: str) -> bool:
    val = _last_directive(sections, section, "ManagedOOMPreference")
    return val is not None and val.strip().lower() == "avoid"


def _has_memory_floor(
    sections: Mapping[str, Mapping[str, List[str]]],
    section: str,
    *,
    total_ram_bytes: Optional[int] = None,
) -> bool:
    for key in ("MemoryMin", "MemoryLow"):
        val = _last_directive(sections, section, key)
        if parse_byte_size(val, total_ram_bytes=total_ram_bytes) is not None:
            return True
    return False


def _has_memory_cap(
    sections: Mapping[str, Mapping[str, List[str]]],
    section: str,
    *,
    total_ram_bytes: Optional[int] = None,
) -> bool:
    for key in ("MemoryMax", "MemoryHigh"):
        val = _last_directive(sections, section, key)
        if parse_byte_size(val, total_ram_bytes=total_ram_bytes) is not None:
            return True
    return False


def _parse_oom_score_adjust(sections: Mapping[str, Mapping[str, List[str]]]) -> Optional[int]:
    raw = _last_directive(sections, "Service", "OOMScoreAdjust")
    if raw is None:
        return None
    try:
        val = int(raw.strip())
    except ValueError:
        return None
    return val if -1000 <= val <= 1000 else None


def _classify_services(
    parsed_units: Mapping[str, Dict[str, Dict[str, List[str]]]],
    all_unit_names: Iterable[str],
    protected_services: Optional[Sequence[str]],
    batch_services: Optional[Sequence[str]],
) -> Tuple[List[str], List[str]]:
    timer_targets = {
        name[:-6] + ".service"
        for name in all_unit_names
        if name.endswith(".timer")
    }
    service_names = sorted(n for n in parsed_units if n.endswith(".service"))

    if protected_services is not None:
        prot = list(protected_services)
    else:
        prot = []
        for name in service_names:
            sec = parsed_units[name]
            restart = (_last_directive(sec, "Service", "Restart") or "").strip().lower()
            svc_type = (_last_directive(sec, "Service", "Type") or "").strip().lower()
            desc = " ".join(_all_directives(sec, "Unit", "Description")).lower()
            lname = name.lower()
            if name in timer_targets or svc_type == "oneshot":
                continue
            if any(h in lname or h in desc for h in _BATCH_HINTS):
                continue
            if restart in ("always", "on-failure") or any(h in lname or h in desc for h in _PROTECTED_HINTS):
                prot.append(name)

    prot_set = set(prot)
    if batch_services is not None:
        batch = list(batch_services)
    else:
        batch = []
        for name in service_names:
            if name in prot_set:
                continue
            sec = parsed_units[name]
            svc_type = (_last_directive(sec, "Service", "Type") or "").strip().lower()
            haystack = " ".join(
                [name]
                + _all_directives(sec, "Unit", "Description")
                + _all_directives(sec, "Service", "ExecStart")
            ).lower()
            if name in timer_targets or svc_type == "oneshot" or any(h in haystack for h in _BATCH_HINTS):
                batch.append(name)
    return prot, batch


def audit_oomd_slice_isolation(
    units: Mapping[str, str],
    *,
    protected_services: Optional[Sequence[str]] = None,
    batch_services: Optional[Sequence[str]] = None,
    oomd_managed_slices: Sequence[str] = tuple(sorted(_DEFAULT_OOM_MANAGED_SLICES)),
    total_ram_bytes: Optional[int] = None,
) -> Dict[str, Any]:
    """Fail closed when critical always-on services share an OOM-managed slice with batch jobs or lack protection."""
    findings: List[Dict[str, Any]] = []
    if not isinstance(units, Mapping) or not units:
        findings.append(_finding(
            "no_units_provided",
            "oomd_slice_isolation",
            "No systemd units supplied for systemd-oomd slice isolation audit.",
            fix="Supply systemd service and slice unit definitions.",
        ))
        return _guard_result("oomd_slice_isolation", findings, {"protected_count": 0, "batch_count": 0}, "OOMd isolation OK")

    parsed: Dict[str, Dict[str, Dict[str, List[str]]]] = {
        name: parse_unit(text) for name, text in units.items()
    }
    slice_sections = {name: sec for name, sec in parsed.items() if name.endswith(".slice")}

    oom_managed: set[str] = {s.strip() for s in oomd_managed_slices if s.strip()}
    for sname, ssec in slice_sections.items():
        if _is_oomd_kill_enabled(ssec, "Slice"):
            oom_managed.add(sname)

    prot_list, batch_list = _classify_services(parsed, units.keys(), protected_services, batch_services)

    if not prot_list:
        findings.append(_finding(
            "no_protected_services_identified",
            "oomd_slice_isolation",
            "No protected always-on services identified in supplied units; refusing to pass without targets.",
            fix="Pass protected_services=[...] explicitly or include protected service units.",
        ))
        return _guard_result("oomd_slice_isolation", findings, {"protected_count": 0, "batch_count": len(batch_list)}, "OOMd isolation OK")

    # Map batch jobs to their effective slices and ancestors.
    batch_by_slice: Dict[str, List[str]] = {}
    batch_by_ancestor: Dict[str, List[str]] = {}
    unbounded_batch_jobs: List[str] = []

    for bname in batch_list:
        if bname not in parsed:
            findings.append(_finding(
                "batch_service_missing",
                bname,
                f"Specified batch service {bname} is missing from unit map.",
                fix=f"Include {bname} in audited units.",
            ))
            continue
        bsec = parsed[bname]
        bslice = (_last_directive(bsec, "Service", "Slice") or "default").strip() or "default"
        batch_by_slice.setdefault(bslice, []).append(bname)
        b_ancestry = _slice_ancestry(bslice, slice_sections)
        for anc in b_ancestry:
            batch_by_ancestor.setdefault(anc, []).append(bname)
        batch_has_cap = _has_memory_cap(bsec, "Service", total_ram_bytes=total_ram_bytes) or any(
            anc in slice_sections and _has_memory_cap(slice_sections[anc], "Slice", total_ram_bytes=total_ram_bytes)
            for anc in b_ancestry
        )
        if not batch_has_cap:
            unbounded_batch_jobs.append(bname)

    for pname in prot_list:
        if pname not in parsed:
            findings.append(_finding(
                "protected_service_missing",
                pname,
                f"Protected service {pname} is missing from supplied systemd units.",
                fix=f"Verify {pname} is installed and readable.",
            ))
            continue

        psec = parsed[pname]
        pslice = (_last_directive(psec, "Service", "Slice") or "default").strip() or "default"
        p_ancestry = _slice_ancestry(pslice, slice_sections)

        # 1. Protected service must never opt into oomd kill itself.
        if _is_oomd_kill_enabled(psec, "Service"):
            findings.append(_finding(
                "protected_service_oomd_kill_enabled",
                pname,
                f"Protected service {pname} explicitly enables ManagedOOM kill.",
                fix="Remove ManagedOOMMemoryPressure=kill / ManagedOOMSwap=kill and set ManagedOOMPreference=avoid.",
            ))

        # 2. Check ManagedOOMPreference=avoid on service or its dedicated slice.
        avoid_on_service = _has_oomd_avoid(psec, "Service")
        avoid_on_dedicated_slice = (
            pslice not in _DEFAULT_OOM_MANAGED_SLICES
            and pslice in slice_sections
            and _has_oomd_avoid(slice_sections[pslice], "Slice")
        )
        has_avoid = avoid_on_service or avoid_on_dedicated_slice

        # 3. Check dedicated slice vs default/app.slice & shared slice with batch jobs.
        in_default_oom_slice = pslice in _DEFAULT_OOM_MANAGED_SLICES
        direct_batch_peers = sorted(batch_by_slice.get(pslice, []))
        shared_oom_ancestors = [
            anc for anc in p_ancestry
            if anc in oom_managed and batch_by_ancestor.get(anc)
        ]

        if direct_batch_peers:
            findings.append(_finding(
                "shared_slice_with_batch_job",
                pname,
                (
                    f"Protected service {pname} shares slice {pslice!r} directly with heavy batch job(s) "
                    f"{direct_batch_peers}."
                ),
                detail={"slice": pslice, "batch_peers": direct_batch_peers, "has_avoid": has_avoid},
                fix=f"Move {pname} into a dedicated slice (e.g. Slice=protected.slice) and keep batch jobs in batch.slice.",
            ))
        elif shared_oom_ancestors and not has_avoid:
            peers = sorted({b for anc in shared_oom_ancestors for b in batch_by_ancestor.get(anc, [])})
            findings.append(_finding(
                "shared_oom_managed_ancestor_without_avoid",
                pname,
                (
                    f"Protected service {pname} (slice={pslice!r}) shares OOM-managed ancestor slice(s) "
                    f"{shared_oom_ancestors} with batch job(s) {peers} without ManagedOOMPreference=avoid."
                ),
                detail={
                    "slice": pslice,
                    "shared_oom_ancestors": shared_oom_ancestors,
                    "batch_peers": peers,
                },
                fix=f"Add ManagedOOMPreference=avoid and move {pname} to a top-level dedicated slice outside {shared_oom_ancestors[0]}.",
            ))

        if in_default_oom_slice and not has_avoid:
            findings.append(_finding(
                "default_oom_slice_without_isolation",
                pname,
                f"Protected service {pname} runs in default OOM-managed slice {pslice!r} without dedicated Slice= or ManagedOOMPreference=avoid.",
                detail={"slice": pslice},
                fix=f"Set Slice=protected.slice, ManagedOOMPreference=avoid, and MemoryLow= on {pname}.",
            ))
        elif not has_avoid:
            findings.append(_finding(
                "missing_oomd_avoid_preference",
                pname,
                f"Protected service {pname} lacks ManagedOOMPreference=avoid.",
                detail={"slice": pslice},
                fix=f"Add ManagedOOMPreference=avoid to {pname} (or its dedicated slice {pslice}).",
            ))

        # 4. Check memory headroom protection (MemoryLow/MemoryMin floor, or OOMScoreAdjust<=-500 with bounded batch).
        has_mem_floor = _has_memory_floor(psec, "Service", total_ram_bytes=total_ram_bytes) or any(
            anc not in _DEFAULT_OOM_MANAGED_SLICES
            and anc in slice_sections
            and _has_memory_floor(slice_sections[anc], "Slice", total_ram_bytes=total_ram_bytes)
            for anc in p_ancestry
        )
        oom_adj = _parse_oom_score_adjust(psec)
        has_kernel_oom_shield = oom_adj is not None and oom_adj <= -500
        batch_all_capped = len(unbounded_batch_jobs) == 0

        if not has_mem_floor and not (has_kernel_oom_shield and batch_all_capped):
            findings.append(_finding(
                "missing_memory_headroom_protection",
                pname,
                (
                    f"Protected service {pname} lacks memory headroom protection "
                    f"(no MemoryLow/MemoryMin floor and unbounded batch jobs={unbounded_batch_jobs})."
                ),
                detail={
                    "slice": pslice,
                    "has_memory_floor": has_mem_floor,
                    "oom_score_adjust": oom_adj,
                    "unbounded_batch_jobs": unbounded_batch_jobs,
                },
                fix=f"Set MemoryLow= on {pname} (or its dedicated slice) and MemoryMax= on heavy batch slices.",
            ))

    metrics = {
        "total_units": len(units),
        "protected_count": len(prot_list),
        "protected_services": prot_list,
        "batch_count": len(batch_list),
        "batch_services": batch_list,
        "unbounded_batch_jobs": unbounded_batch_jobs,
        "oom_managed_slices": sorted(oom_managed),
    }
    return _guard_result(
        "oomd_slice_isolation",
        findings,
        metrics,
        f"Verified {len(prot_list)} protected service(s) isolated from {len(batch_list)} batch job(s) under systemd-oomd.",
    )


# ---------------------------------------------------------------------------
# Guard 4: Co-Located Stale Release Bloat & Silent 401/5xx Loop Guard
# ---------------------------------------------------------------------------


def _scan_release_directory(path: Path) -> Tuple[int, int, List[str]]:
    """Return ``(release_count, total_bytes, entry_names)`` for a release directory on disk.

    Skips symlinks like ``current -> rel-005`` so active pointers are not double-counted.
    """
    names: List[str] = []
    total_bytes = 0
    for entry in sorted(os.scandir(path), key=lambda e: e.name):
        if entry.is_symlink():
            continue
        names.append(entry.name)
        if entry.is_file(follow_symlinks=False):
            try:
                total_bytes += entry.stat(follow_symlinks=False).st_size
            except OSError:
                pass
        elif entry.is_dir(follow_symlinks=False):
            for root, _dirs, files in os.walk(entry.path, followlinks=False):
                for fname in files:
                    fpath = os.path.join(root, fname)
                    try:
                        if not os.path.islink(fpath):
                            total_bytes += os.lstat(fpath).st_size
                    except OSError:
                        pass
    return len(names), total_bytes, names


def _infer_release_env(name: str, explicit_env: Optional[str]) -> str:
    if explicit_env:
        return str(explicit_env).strip().lower()
    lower = name.lower()
    for token in ("dev", "staging", "stage", "preview", "canary", "test", "prod", "live"):
        if re.search(rf"(?:^|[/_\-.]){token}(?:$|[/_\-.])", lower):
            return "staging" if token == "stage" else token
    return "unknown"


def _is_silent_failure_status(status: int) -> bool:
    return status in (401, 403) or (500 <= status <= 599)


def parse_http_log_lines(text: str, *, default_service: str = "default") -> List[Dict[str, Any]]:
    """Parse JSONL, key=value, or HTTP access/client log lines into structured status events."""
    events: List[Dict[str, Any]] = []
    for line_no, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("{") and line.endswith("}"):
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                events.append({"service": default_service, "status": None, "malformed": True, "line": line_no})
                continue
            if isinstance(obj, Mapping):
                events.append(dict(obj))
                continue
        svc_match = _KV_SERVICE_RE.search(line)
        status_match = _KV_STATUS_RE.search(line) or _HTTP_LOG_STATUS_RE.search(line)
        if status_match:
            ts_match = _ISO_PREFIX_RE.search(line)
            events.append({
                "service": svc_match.group(1) if svc_match else default_service,
                "status": int(status_match.group(1)),
                "timestamp": ts_match.group(1) if ts_match else None,
            })
        else:
            events.append({"service": default_service, "status": None, "malformed": True, "line": line_no})
    return events


def audit_release_bloat_and_silent_failures(
    *,
    release_dirs: Optional[Sequence[Union[Mapping[str, Any], str, Path]]] = None,
    http_events: Optional[Union[Sequence[Mapping[str, Any]], str]] = None,
    retry_queues: Optional[Sequence[Mapping[str, Any]]] = None,
    max_releases: int = DEFAULT_MAX_RELEASES,
    max_bytes: int = DEFAULT_MAX_RELEASE_BYTES,
    colocated_max_total_bytes: Optional[int] = None,
    max_consecutive_failures: int = DEFAULT_MAX_CONSECUTIVE_FAILURES,
    max_retry_age_seconds: float = DEFAULT_MAX_RETRY_AGE_SECONDS,
    now: Optional[float] = None,
) -> Dict[str, Any]:
    """Fail closed on stale co-located release bloat or sustained silent 401/403/5xx / stuck retry loops."""
    findings: List[Dict[str, Any]] = []
    now_ts = float(now) if now is not None else time.time()

    if release_dirs is None and http_events is None and retry_queues is None:
        findings.append(_finding(
            "no_audit_inputs_provided",
            "release_bloat_and_silent_failures",
            "No release_dirs, http_events, or retry_queues supplied; refusing to pass without evidence.",
            fix="Provide release_dirs, http_events, and/or retry_queues to audit.",
        ))
        return _guard_result("release_bloat_and_silent_failures", findings, {}, "releases & HTTP OK")

    # (a) Release directory bloat audit
    release_summaries: List[Dict[str, Any]] = []
    aggregate_bytes = 0
    colocated_nonprod_bytes = 0
    nonprod_envs = frozenset({"dev", "staging", "preview", "test", "canary"})

    if release_dirs is not None:
        for idx, item in enumerate(release_dirs):
            if isinstance(item, (str, Path)):
                spec: Dict[str, Any] = {"path": str(item)}
            elif isinstance(item, Mapping):
                spec = dict(item)
            else:
                findings.append(_finding(
                    "malformed_release_spec",
                    f"release_dir[{idx}]",
                    "Release directory entry must be a path or mapping.",
                    fix="Provide a directory path or structured release summary dict.",
                ))
                continue

            subject = str(spec.get("name") or spec.get("path") or f"release_dir[{idx}]")
            env_name = _infer_release_env(subject, spec.get("env"))
            cap_releases = spec.get("max_releases", max_releases)
            cap_bytes = spec.get("max_bytes", max_bytes)
            cap_bytes_parsed = parse_byte_size(cap_bytes)

            if not _is_exact_int(cap_releases) or cap_releases <= 0:
                findings.append(_finding(
                    "invalid_release_cap",
                    subject,
                    f"Invalid max_releases={cap_releases!r} for {subject}.",
                    fix="Set max_releases to a positive integer.",
                ))
                continue
            if cap_bytes_parsed is None or cap_bytes_parsed <= 0:
                findings.append(_finding(
                    "invalid_release_byte_cap",
                    subject,
                    f"Invalid max_bytes={cap_bytes!r} for {subject}.",
                    fix="Set max_bytes to a positive byte limit.",
                ))
                continue

            rel_count: Optional[int] = None
            rel_bytes: Optional[int] = None
            if "releases" in spec and isinstance(spec["releases"], Sequence) and not isinstance(spec["releases"], (str, bytes)):
                rels = spec["releases"]
                rel_count = len(rels)
                total = 0
                bad_entry = False
                for r in rels:
                    if not isinstance(r, Mapping) or not _is_exact_int(r.get("size_bytes")) or r["size_bytes"] < 0:
                        bad_entry = True
                        break
                    total += r["size_bytes"]
                if bad_entry:
                    findings.append(_finding(
                        "invalid_release_metrics",
                        subject,
                        f"Malformed release item in {subject}; expected non-negative integer size_bytes.",
                        fix="Provide valid release size metrics.",
                    ))
                    continue
                rel_bytes = total
            elif "release_count" in spec or "total_bytes" in spec:
                rc = spec.get("release_count")
                tb = spec.get("total_bytes")
                if not _is_exact_int(rc) or rc < 0 or not _is_exact_int(tb) or tb < 0:
                    findings.append(_finding(
                        "invalid_release_metrics",
                        subject,
                        f"Invalid release_count={rc!r} or total_bytes={tb!r} for {subject}.",
                        fix="Provide non-negative integer release_count and total_bytes.",
                    ))
                    continue
                rel_count, rel_bytes = rc, tb
            elif "path" in spec:
                p = Path(str(spec["path"]))
                if not p.is_dir():
                    findings.append(_finding(
                        "release_dir_unreadable",
                        subject,
                        f"Release directory {p} does not exist or is not readable.",
                        fix=f"Verify {p} exists and permissions allow inspection.",
                    ))
                    continue
                rel_count, rel_bytes, _ = _scan_release_directory(p)
            else:
                findings.append(_finding(
                    "invalid_release_metrics",
                    subject,
                    f"Release spec for {subject} has neither path, releases, nor release_count/total_bytes.",
                    fix="Provide a readable directory path or explicit release metrics.",
                ))
                continue

            aggregate_bytes += rel_bytes
            if env_name in nonprod_envs:
                colocated_nonprod_bytes += rel_bytes

            release_summaries.append({
                "subject": subject,
                "env": env_name,
                "release_count": rel_count,
                "total_bytes": rel_bytes,
                "max_releases": cap_releases,
                "max_bytes": cap_bytes_parsed,
            })

            if rel_count > cap_releases:
                code = "colocated_nonprod_release_bloat" if env_name in nonprod_envs else "release_count_exceeds_cap"
                findings.append(_finding(
                    code,
                    subject,
                    f"Release dir {subject} (env={env_name}) holds {rel_count} releases (> cap {cap_releases}).",
                    detail={
                        "env": env_name,
                        "release_count": rel_count,
                        "max_releases": cap_releases,
                        "total_bytes": rel_bytes,
                    },
                    fix=f"Prune stale releases in {subject} down to <= {cap_releases} releases.",
                ))

            if rel_bytes > cap_bytes_parsed:
                code = "colocated_nonprod_release_bytes_bloat" if env_name in nonprod_envs else "release_bytes_exceeds_cap"
                findings.append(_finding(
                    code,
                    subject,
                    f"Release dir {subject} (env={env_name}) consumes {rel_bytes} B (> cap {cap_bytes_parsed} B).",
                    detail={
                        "env": env_name,
                        "total_bytes": rel_bytes,
                        "max_bytes": cap_bytes_parsed,
                        "release_count": rel_count,
                    },
                    fix=f"Reclaim old releases in {subject} to stay below {cap_bytes_parsed} B.",
                ))

        if colocated_max_total_bytes is not None:
            coloc_cap = parse_byte_size(colocated_max_total_bytes)
            if coloc_cap is None:
                findings.append(_finding(
                    "invalid_colocated_cap",
                    "release_dirs",
                    f"Invalid colocated_max_total_bytes={colocated_max_total_bytes!r}.",
                    fix="Set colocated_max_total_bytes to a positive byte size.",
                ))
            elif aggregate_bytes > coloc_cap:
                findings.append(_finding(
                    "colocated_releases_total_bytes_exceeded",
                    "release_dirs",
                    f"Combined co-located releases consume {aggregate_bytes} B (> host cap {coloc_cap} B).",
                    detail={
                        "aggregate_bytes": aggregate_bytes,
                        "colocated_nonprod_bytes": colocated_nonprod_bytes,
                        "colocated_max_total_bytes": coloc_cap,
                    },
                    fix="Enforce tighter DEV/staging release retention or isolate non-prod releases onto separate storage.",
                ))

    # (b) Silent 401/403/5xx loop & stuck retry queue audit
    parsed_events: List[Mapping[str, Any]] = []
    if isinstance(http_events, str):
        parsed_events = parse_http_log_lines(http_events)
    elif http_events is not None:
        if not isinstance(http_events, Sequence):
            findings.append(_finding(
                "invalid_http_events",
                "http_events",
                "http_events must be a sequence of dicts or raw log text.",
                fix="Pass structured HTTP events/counters or raw log text.",
            ))
        else:
            parsed_events = list(http_events)

    trailing_streak: Dict[str, int] = {}
    max_streak: Dict[str, int] = {}
    last_failure_status: Dict[str, int] = {}
    queue_entries: List[Mapping[str, Any]] = list(retry_queues) if retry_queues is not None else []

    for idx, ev in enumerate(parsed_events):
        if not isinstance(ev, Mapping):
            findings.append(_finding(
                "malformed_http_event",
                f"http_event[{idx}]",
                "HTTP event entry is not a mapping.",
                fix="Emit valid JSON/dict HTTP telemetry.",
            ))
            continue
        if ev.get("malformed"):
            findings.append(_finding(
                "unparseable_http_log_line",
                str(ev.get("service", "http_log")),
                f"Unparseable HTTP log line at line {ev.get('line', idx + 1)}; failing closed.",
                detail={"line": ev.get("line", idx + 1)},
                fix="Ensure HTTP status logs use structured JSONL or key=value status=<NNN> format.",
            ))
            continue

        svc = str(ev.get("service") or ev.get("target") or "default").strip()

        # Structured counter summary form: consecutive_failures / retry_queue_*
        if "consecutive_failures" in ev:
            cf = ev["consecutive_failures"]
            if not _is_exact_int(cf) or cf < 0:
                findings.append(_finding(
                    "invalid_failure_counter",
                    svc,
                    f"Invalid consecutive_failures={cf!r} for service {svc}.",
                    fix="Emit non-negative integer consecutive_failures.",
                ))
            else:
                last_st = ev.get("last_status", ev.get("status"))
                status_qualifies = True
                if last_st is not None:
                    if not _is_exact_int(last_st) or not (100 <= last_st <= 599):
                        findings.append(_finding(
                            "invalid_http_status",
                            svc,
                            f"Invalid HTTP status {last_st!r} for service {svc}.",
                            fix="Emit valid 3-digit HTTP status codes.",
                        ))
                        status_qualifies = False
                    else:
                        status_qualifies = _is_silent_failure_status(last_st)
                if status_qualifies:
                    trailing_streak[svc] = max(trailing_streak.get(svc, 0), cf)
                    max_streak[svc] = max(max_streak.get(svc, 0), cf)
                    if _is_exact_int(last_st):
                        last_failure_status[svc] = last_st
            if "retry_queue_oldest_seconds" in ev or "retry_queue_depth" in ev:
                queue_entries.append({
                    "service": svc,
                    "depth": ev.get("retry_queue_depth", 1 if ev.get("retry_queue_oldest_seconds") else 0),
                    "oldest_age_seconds": ev.get("retry_queue_oldest_seconds"),
                })
            continue

        # Raw per-request status event form
        status = ev.get("status", ev.get("status_code", ev.get("code")))
        if not _is_exact_int(status) or not (100 <= status <= 599):
            findings.append(_finding(
                "invalid_http_status",
                svc,
                f"Invalid or missing HTTP status {status!r} for service {svc}.",
                fix="Emit valid 3-digit HTTP status codes.",
            ))
            continue

        if _is_silent_failure_status(status):
            cur = trailing_streak.get(svc, 0) + 1
            trailing_streak[svc] = cur
            max_streak[svc] = max(max_streak.get(svc, 0), cur)
            last_failure_status[svc] = status
        else:
            trailing_streak[svc] = 0
            max_streak.setdefault(svc, 0)

    for svc in sorted(trailing_streak):
        streak = trailing_streak[svc]
        if streak >= max_consecutive_failures:
            findings.append(_finding(
                "sustained_silent_http_failures",
                svc,
                (
                    f"Service {svc} hit {streak} consecutive HTTP 401/403/5xx failures "
                    f"(last_status={last_failure_status.get(svc)}, threshold={max_consecutive_failures})."
                ),
                detail={
                    "service": svc,
                    "consecutive_failures": streak,
                    "last_status": last_failure_status.get(svc),
                    "threshold": max_consecutive_failures,
                },
                fix=f"Inspect credentials/upstream health for {svc} and alert on auth/5xx failure streaks.",
            ))
        elif max_streak.get(svc, 0) >= max_consecutive_failures:
            findings.append(_finding(
                "recovered_http_failure_streak",
                svc,
                (
                    f"Service {svc} had a prior streak of {max_streak[svc]} consecutive 401/403/5xx failures "
                    f"before recovering."
                ),
                severity="warn",
                detail={"service": svc, "max_streak": max_streak[svc]},
                fix=f"Review root cause of transient auth/upstream outage on {svc}.",
            ))

    stuck_queues = 0
    for idx, q in enumerate(queue_entries):
        if not isinstance(q, Mapping):
            findings.append(_finding(
                "malformed_retry_queue",
                f"retry_queue[{idx}]",
                "Retry queue entry must be a mapping.",
                fix="Emit structured retry queue metrics.",
            ))
            continue
        svc = str(q.get("service") or q.get("queue") or f"retry_queue[{idx}]").strip()
        depth_raw = q.get("depth", q.get("pending", q.get("size", 0)))
        if not _is_exact_int(depth_raw) or depth_raw < 0:
            findings.append(_finding(
                "invalid_retry_queue_depth",
                svc,
                f"Invalid retry queue depth {depth_raw!r} for {svc}.",
                fix="Emit non-negative integer retry queue depth.",
            ))
            continue
        if depth_raw == 0:
            continue

        age_sec: Optional[float] = None
        if "oldest_age_seconds" in q and q["oldest_age_seconds"] is not None:
            if _is_real_number(q["oldest_age_seconds"]) and float(q["oldest_age_seconds"]) >= 0:
                age_sec = float(q["oldest_age_seconds"])
        elif "oldest_enqueued_at" in q and q["oldest_enqueued_at"] is not None:
            enq_ts = parse_timestamp(q["oldest_enqueued_at"])
            if enq_ts is not None and now_ts >= enq_ts:
                age_sec = now_ts - enq_ts

        if age_sec is None:
            stuck_queues += 1
            findings.append(_finding(
                "retry_queue_age_unknown",
                svc,
                f"Retry queue for {svc} has depth={depth_raw} with missing/invalid oldest item age; failing closed.",
                detail={"service": svc, "depth": depth_raw},
                fix=f"Expose oldest_age_seconds or oldest_enqueued_at for retry queue {svc}.",
            ))
        elif age_sec > float(max_retry_age_seconds):
            stuck_queues += 1
            findings.append(_finding(
                "stuck_retry_queue",
                svc,
                (
                    f"Retry queue for {svc} has {depth_raw} pending item(s) stuck for {age_sec:.0f}s "
                    f"(> max_retry_age_seconds={max_retry_age_seconds:.0f}s)."
                ),
                detail={
                    "service": svc,
                    "depth": depth_raw,
                    "oldest_age_seconds": age_sec,
                    "max_retry_age_seconds": float(max_retry_age_seconds),
                },
                fix=f"Investigate dead-letter/auth failure blocking retry queue {svc} and drain or fix upstream.",
            ))

    metrics = {
        "release_dirs_checked": len(release_summaries),
        "aggregate_release_bytes": aggregate_bytes,
        "colocated_nonprod_bytes": colocated_nonprod_bytes,
        "releases": release_summaries,
        "http_services_checked": len(trailing_streak),
        "trailing_failure_streaks": dict(trailing_streak),
        "retry_queues_checked": len(queue_entries),
        "stuck_retry_queues": stuck_queues,
    }
    return _guard_result(
        "release_bloat_and_silent_failures",
        findings,
        metrics,
        (
            f"Checked {len(release_summaries)} release dir(s), {len(trailing_streak)} HTTP service(s), "
            f"{len(queue_entries)} retry queue(s): all within caps."
        ),
    )


# ---------------------------------------------------------------------------
# Orchestrator & CLI (`bin/siso-alert-doctor`)
# ---------------------------------------------------------------------------


ALL_GUARD_NAMES: Tuple[str, ...] = (
    "staging_tmpfs",
    "alert_channels",
    "oomd_slice_isolation",
    "release_bloat_and_silent_failures",
)


def run_all_guards(
    config: Mapping[str, Any],
    *,
    selected_guards: Optional[Sequence[str]] = None,
    now: Optional[float] = None,
    guard_overrides: Optional[Mapping[str, Mapping[str, Any]]] = None,
) -> Dict[str, Any]:
    """Run all (or selected) SRE guards from a structured config snapshot."""
    names = list(selected_guards) if selected_guards else list(ALL_GUARD_NAMES)
    results: Dict[str, Dict[str, Any]] = {}

    for gname in names:
        if guard_overrides and gname in guard_overrides:
            results[gname] = dict(guard_overrides[gname])
            continue
        section = config.get(gname)
        if not isinstance(section, Mapping):
            results[gname] = _guard_result(
                gname,
                [_finding(
                    "guard_config_missing",
                    gname,
                    f"No configuration block provided for guard {gname!r}; failing closed.",
                    fix=f"Add a {gname!r} section to the siso-alert-doctor input JSON.",
                )],
                {},
                f"{gname} OK",
            )
            continue

        if gname == "staging_tmpfs":
            results[gname] = audit_staging_tmpfs(
                section.get("units", {}),
                section.get("mounts"),
                max_artifact_bytes=section.get("max_artifact_bytes", 0),
                safety_multiplier=section.get("safety_multiplier", DEFAULT_STAGING_SAFETY_MULTIPLIER),
                target_units=section.get("target_units"),
                total_ram_bytes=section.get("total_ram_bytes"),
            )
        elif gname == "alert_channels":
            results[gname] = audit_alert_channels(
                section.get("channels", []),
                active_subscribers=section.get("active_subscribers"),
                deadman=section.get("deadman"),
                min_independent_channels=section.get("min_independent_channels", DEFAULT_MIN_INDEPENDENT_CHANNELS),
                max_degraded_seconds=section.get("max_degraded_seconds", DEFAULT_MAX_DEGRADED_SECONDS),
                max_heartbeat_age_seconds=section.get("max_heartbeat_age_seconds", DEFAULT_MAX_HEARTBEAT_AGE_SECONDS),
                now=now if now is not None else section.get("now"),
            )
        elif gname == "oomd_slice_isolation":
            results[gname] = audit_oomd_slice_isolation(
                section.get("units", {}),
                protected_services=section.get("protected_services"),
                batch_services=section.get("batch_services"),
                oomd_managed_slices=section.get("oomd_managed_slices", tuple(sorted(_DEFAULT_OOM_MANAGED_SLICES))),
                total_ram_bytes=section.get("total_ram_bytes"),
            )
        elif gname == "release_bloat_and_silent_failures":
            results[gname] = audit_release_bloat_and_silent_failures(
                release_dirs=section.get("release_dirs"),
                http_events=section.get("http_events"),
                retry_queues=section.get("retry_queues"),
                max_releases=section.get("max_releases", DEFAULT_MAX_RELEASES),
                max_bytes=section.get("max_bytes", DEFAULT_MAX_RELEASE_BYTES),
                colocated_max_total_bytes=section.get("colocated_max_total_bytes"),
                max_consecutive_failures=section.get("max_consecutive_failures", DEFAULT_MAX_CONSECUTIVE_FAILURES),
                max_retry_age_seconds=section.get("max_retry_age_seconds", DEFAULT_MAX_RETRY_AGE_SECONDS),
                now=now if now is not None else section.get("now"),
            )
        else:
            results[gname] = _guard_result(
                gname,
                [_finding("unknown_guard", gname, f"Unknown guard {gname!r}.")],
                {},
                f"{gname} OK",
            )

    passed = sum(1 for r in results.values() if r.get("status") == "ok")
    not_applicable = sum(1 for r in results.values() if r.get("status") == "not_applicable")
    unknown = sum(1 for r in results.values() if r.get("status") == "unknown")
    failed = sum(1 for r in results.values() if r.get("status") not in ("ok", "not_applicable", "unknown"))
    overall_ok = len(results) > 0 and passed > 0 and failed == 0 and unknown == 0
    if overall_ok:
        overall_status = "ok"
    elif len(results) > 0 and not_applicable == len(results):
        overall_status = "not_applicable"
    elif passed == 0 and unknown > 0 and failed == 0:
        overall_status = "unknown"
    else:
        overall_status = "fail"
    return {
        "schema": SCHEMA,
        "ok": overall_ok,
        "status": overall_status,
        "counts": {
            "total": len(results),
            "passed": passed,
            "failed": failed,
            "unknown": unknown,
            "not_applicable": not_applicable,
            "findings": sum(len(r["findings"]) for r in results.values()),
        },
        "guards": results,
    }


def _format_human_report(report: Mapping[str, Any]) -> str:
    lines = [
        f"siso-alert-doctor ({report['schema']}): {report['status'].upper()} "
        f"({report['counts']['passed']}/{report['counts']['total']} guards passed)",
    ]
    for name, res in report["guards"].items():
        status = res.get("status", "fail")
        if status == "ok":
            tag = "OK  "
        elif status == "not_applicable":
            tag = "N/A "
        elif status == "unknown":
            tag = "UNKN"
        else:
            tag = "FAIL"
        lines.append(f"  [{tag}] {name}: {res['summary']}")
        for finding in res["findings"]:
            sev = finding["severity"].upper()
            lines.append(f"         - {sev} [{finding['code']}] ({finding['subject']}): {finding['message']}")
            if finding.get("fix"):
                lines.append(f"           fix: {finding['fix']}")
    return "\n".join(lines)


def _build_live_config(args: argparse.Namespace) -> Dict[str, Any]:
    from .sre_live_collect import collect_live_config, load_host_profile

    profile = load_host_profile(args.profile) if getattr(args, "profile", None) else None
    config, _overrides, _meta = collect_live_config(
        profile=profile,
        unit_dirs=args.unit_dir,
        proc_mounts_path=getattr(args, "proc_mounts", None),
        staging_paths=getattr(args, "staging_path", None),
        protected_services=args.protected_service,
        batch_services=args.batch_service,
        max_artifact_bytes=args.max_artifact_bytes,
        use_systemctl=False if getattr(args, "no_systemctl", False) else None,
        alerts_json=args.alerts_json,
        channel_health=getattr(args, "channel_health", None),
        deadman_file=getattr(args, "deadman_file", None),
        active_subscribers=getattr(args, "active_subscribers", None),
        max_degraded_seconds=getattr(args, "max_degraded_seconds", None),
        max_heartbeat_age_seconds=getattr(args, "max_heartbeat_age_seconds", None),
        release_dirs=args.release_dir,
        http_logs=[args.http_log] if args.http_log else None,
        http_log_tail_lines=getattr(args, "http_log_tail_lines", None),
        http_log_tail_bytes=getattr(args, "http_log_tail_bytes", None),
        retry_queue_files=getattr(args, "retry_queue_file", None),
        max_releases=args.max_releases,
        max_release_bytes=args.max_release_bytes,
        probe_timeout_seconds=getattr(args, "probe_timeout", None),
    )
    return config


def main(argv: Optional[Sequence[str]] = None) -> int:
    """CLI entrypoint for ``bin/siso-alert-doctor``."""
    parser = argparse.ArgumentParser(
        prog="siso-alert-doctor",
        description="Zero-dependency fail-closed SRE & alerting doctor for Bedrock Machine.",
    )
    parser.add_argument(
        "--config",
        "--input",
        dest="config",
        help="Path to JSON snapshot containing guard inputs (use '-' for stdin).",
    )
    parser.add_argument(
        "--live",
        action="store_true",
        help="Collect live host systemd units, mount facts, probes, and bounded log tails.",
    )
    parser.add_argument(
        "--profile",
        help="Path to siso.sre-host-profile/1 JSON inventory for --live mode.",
    )
    parser.add_argument(
        "--guard",
        action="append",
        choices=list(ALL_GUARD_NAMES),
        help="Run only specific guard(s); may be repeated (default: all 4 guards).",
    )
    parser.add_argument(
        "--unit-dir",
        action="append",
        help="Systemd unit directory to scan in --live mode (repeatable).",
    )
    parser.add_argument(
        "--proc-mounts",
        help="Path to /proc/mounts (or fixture file) in --live mode.",
    )
    parser.add_argument(
        "--staging-path",
        action="append",
        help="Staging directory path to inspect via statvfs in --live mode (repeatable).",
    )
    parser.add_argument(
        "--no-systemctl",
        action="store_true",
        help="Skip live systemctl show queries in --live mode.",
    )
    parser.add_argument(
        "--protected-service",
        action="append",
        help="Protected always-on service name in --live mode (repeatable).",
    )
    parser.add_argument(
        "--batch-service",
        action="append",
        help="Heavy batch/nightly service name in --live mode (repeatable).",
    )
    parser.add_argument(
        "--max-artifact-bytes",
        default=None,
        help="Max backup/recording artifact size for staging_tmpfs in --live mode (default: 4G).",
    )
    parser.add_argument(
        "--alerts-json",
        help="Path to alert_channels JSON file in --live mode.",
    )
    parser.add_argument(
        "--channel-health",
        action="append",
        help="Alert channel health probe (<url|file> or <name>=<url|file>, repeatable).",
    )
    parser.add_argument(
        "--deadman-file",
        help="Path to deadman heartbeat JSON or timestamp file in --live mode.",
    )
    parser.add_argument(
        "--active-subscribers",
        type=int,
        default=None,
        help="Override active subscriber count in --live mode.",
    )
    parser.add_argument(
        "--max-degraded-seconds",
        type=float,
        default=None,
        help="Max grace seconds for a degraded alert channel in --live mode (default: 900).",
    )
    parser.add_argument(
        "--max-heartbeat-age-seconds",
        type=float,
        default=None,
        help="Max deadman heartbeat age seconds in --live mode (default: 600).",
    )
    parser.add_argument(
        "--probe-timeout",
        type=float,
        default=None,
        help="Bounded timeout seconds per HTTP/systemctl probe in --live mode (clamped <= 2.0).",
    )
    parser.add_argument(
        "--release-dir",
        action="append",
        help="Release directory path to audit in --live mode (repeatable).",
    )
    parser.add_argument(
        "--http-log",
        action="append",
        help="Path to HTTP status log file to tail in --live mode (repeatable).",
    )
    parser.add_argument(
        "--http-log-tail-lines",
        type=int,
        default=None,
        help="Max trailing lines to read per HTTP log file (default: 500).",
    )
    parser.add_argument(
        "--http-log-tail-bytes",
        type=int,
        default=None,
        help="Max trailing bytes to read per HTTP log file (default: 262144).",
    )
    parser.add_argument(
        "--retry-queue-file",
        action="append",
        help="Path to JSON retry queue telemetry file in --live mode (repeatable).",
    )
    parser.add_argument(
        "--max-releases",
        type=int,
        default=None,
        help=f"Maximum releases per directory in --live mode (default: {DEFAULT_MAX_RELEASES}).",
    )
    parser.add_argument(
        "--max-release-bytes",
        default=None,
        help="Maximum bytes per release directory in --live mode (default: 5G).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable siso.sre-guards/1 JSON report.",
    )

    args = parser.parse_args(argv)
    if not args.config and not args.live:
        parser.error("Provide --config <path|-> or --live.")

    try:
        if args.config:
            raw = sys.stdin.read() if args.config == "-" else Path(args.config).read_text(encoding="utf-8")
            config = json.loads(raw)
            if not isinstance(config, Mapping):
                raise ValueError("Top-level JSON config must be an object.")
            selected = args.guard if args.guard else list(ALL_GUARD_NAMES)
            report = run_all_guards(config, selected_guards=selected)
        else:
            from .sre_live_collect import load_host_profile, run_live_guards

            profile = load_host_profile(args.profile) if args.profile else None
            report = run_live_guards(
                selected_guards=args.guard,
                profile=profile,
                unit_dirs=args.unit_dir,
                proc_mounts_path=args.proc_mounts,
                staging_paths=args.staging_path,
                protected_services=args.protected_service,
                batch_services=args.batch_service,
                max_artifact_bytes=args.max_artifact_bytes,
                use_systemctl=False if args.no_systemctl else None,
                alerts_json=args.alerts_json,
                channel_health=args.channel_health,
                deadman_file=args.deadman_file,
                active_subscribers=args.active_subscribers,
                max_degraded_seconds=args.max_degraded_seconds,
                max_heartbeat_age_seconds=args.max_heartbeat_age_seconds,
                release_dirs=args.release_dir,
                http_logs=args.http_log,
                http_log_tail_lines=args.http_log_tail_lines,
                http_log_tail_bytes=args.http_log_tail_bytes,
                retry_queue_files=args.retry_queue_file,
                max_releases=args.max_releases,
                max_release_bytes=args.max_release_bytes,
                probe_timeout_seconds=args.probe_timeout,
            )
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        err_payload = {
            "schema": SCHEMA,
            "ok": False,
            "status": "fail",
            "error": str(exc),
        }
        if args.json:
            print(json.dumps(err_payload, indent=2, sort_keys=True))
        else:
            print(f"siso-alert-doctor: error loading inputs: {exc}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print(_format_human_report(report))

    return 0 if report["ok"] else 1
