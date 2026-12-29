"""Zero-dependency live SRE telemetry collector for ``bin/siso-alert-doctor --live``.

Collects real host evidence (Python 3.11+ standard library only) for all four
guards in :mod:`disk_os.sre_guards`:

1. ``staging_tmpfs`` — reads ``/proc/mounts`` (or injected mount file),
   scans configured staging paths via ``os.statvfs``, and merges systemd unit
   files + ``.d/*.conf`` drop-ins + live ``systemctl show`` overrides.
2. ``alert_channels`` — probes local/remote channel health URLs or JSON files
   with bounded timeouts (<= 2.0s per probe, zero hangs) and reads deadman
   heartbeat files fail-closed.
3. ``oomd_slice_isolation`` — inspects systemd unit files, drop-ins, and live
   ``systemctl show`` properties to detect shared-slice critical services vs
   batch jobs lacking ``ManagedOOMPreference=avoid``.
4. ``release_bloat_and_silent_failures`` — scans release directories and tails
   bounded trailing windows of HTTP status logs so huge logs never exhaust RAM.

On non-Linux hosts (e.g. macOS) without injected Linux fixtures, systemd/proc
guards degrade explicitly with ``status="not_applicable"`` (``ok=None``) and
unconfigured alert/release/log guards report ``status="unknown"`` (``ok=False``)
— never a silent fake-pass.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import platform
import shutil
import socket
import subprocess
import time
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple, Union
import urllib.error
import urllib.parse
import urllib.request

from .sre_guards import (
    DEFAULT_MAX_CONSECUTIVE_FAILURES,
    DEFAULT_MAX_DEGRADED_SECONDS,
    DEFAULT_MAX_HEARTBEAT_AGE_SECONDS,
    DEFAULT_MAX_RELEASE_BYTES,
    DEFAULT_MAX_RELEASES,
    DEFAULT_MAX_RETRY_AGE_SECONDS,
    DEFAULT_MIN_INDEPENDENT_CHANNELS,
    DEFAULT_STAGING_SAFETY_MULTIPLIER,
    GIB,
    SCHEMA,
    _DEFAULT_OOM_MANAGED_SLICES,
    _finding,
    _normalize_mount_path,
    parse_byte_size,
    parse_mount_facts,
    parse_timestamp,
    run_all_guards,
)

PROFILE_SCHEMA = "siso.sre-host-profile/1"
MAX_PROBE_TIMEOUT_SECONDS = 2.0
DEFAULT_PROBE_TIMEOUT_SECONDS = 2.0
DEFAULT_HTTP_LOG_TAIL_LINES = 500
DEFAULT_HTTP_LOG_TAIL_BYTES = 262_144  # 256 KiB per log file
DEFAULT_STAGING_PATHS: Tuple[str, ...] = ("/tmp", "/var/tmp")
DEFAULT_SYSTEM_UNIT_DIRS: Tuple[str, ...] = ("/etc/systemd/system", "/usr/lib/systemd/system")
DEFAULT_USER_UNIT_SUBDIR = ".config/systemd/user"

_UNIT_SUFFIXES = (".service", ".slice", ".timer")
_SYSTEMCTL_PROPERTIES: Tuple[str, ...] = (
    "Id",
    "FragmentPath",
    "ActiveState",
    "SubState",
    "Type",
    "Restart",
    "Slice",
    "PrivateTmp",
    "MemoryMax",
    "MemoryHigh",
    "MemoryLow",
    "MemoryMin",
    "ManagedOOMPreference",
    "ManagedOOMMemoryPressure",
    "ManagedOOMSwap",
    "OOMScoreAdjust",
    "Environment",
    "TemporaryFileSystem",
)
_SLICE_PROPERTIES = frozenset({
    "MemoryMax",
    "MemoryHigh",
    "MemoryLow",
    "MemoryMin",
    "ManagedOOMPreference",
    "ManagedOOMMemoryPressure",
    "ManagedOOMSwap",
    "Slice",
})
_SERVICE_PROPERTIES = frozenset({
    "Type",
    "Restart",
    "Slice",
    "PrivateTmp",
    "MemoryMax",
    "MemoryHigh",
    "MemoryLow",
    "MemoryMin",
    "ManagedOOMPreference",
    "ManagedOOMMemoryPressure",
    "ManagedOOMSwap",
    "OOMScoreAdjust",
    "Environment",
    "TemporaryFileSystem",
})

_PROFILE_ALLOWED_KEYS = frozenset({
    "schema",
    "host",
    "platform",
    "os",
    "staging_paths",
    "unit_dirs",
    "proc_mounts_path",
    "max_artifact_bytes",
    "safety_multiplier",
    "target_units",
    "protected_services",
    "batch_services",
    "use_systemctl",
    "oomd_managed_slices",
    "alerts_json",
    "channel_health",
    "active_subscribers",
    "deadman_file",
    "deadman_external",
    "max_degraded_seconds",
    "max_heartbeat_age_seconds",
    "min_independent_channels",
    "release_dirs",
    "colocated_max_total_bytes",
    "http_logs",
    "http_log_tail_lines",
    "http_log_tail_bytes",
    "max_consecutive_failures",
    "retry_queues",
    "retry_queue_files",
    "max_retry_age_seconds",
    "guards",
    "probe_timeout_seconds",
})


def _clamp_timeout(timeout: Optional[float]) -> float:
    """Strictly bound network/subprocess probe timeouts to ``(0, 2.0]`` seconds."""
    if timeout is None:
        return DEFAULT_PROBE_TIMEOUT_SECONDS
    try:
        val = float(timeout)
    except (TypeError, ValueError):
        return DEFAULT_PROBE_TIMEOUT_SECONDS
    if val <= 0:
        return 0.1
    return min(val, MAX_PROBE_TIMEOUT_SECONDS)


def _expand_path(raw: Union[str, Path], *, base_dir: Optional[Path] = None) -> Path:
    text = os.path.expanduser(str(raw))
    path = Path(text)
    if not path.is_absolute() and base_dir is not None:
        path = base_dir / path
    return path


def _explicit_result(
    guard: str,
    status: str,
    code: str,
    message: str,
    *,
    severity: str,
    ok: Optional[bool],
    metrics: Optional[Dict[str, Any]] = None,
    fix: Optional[str] = None,
) -> Dict[str, Any]:
    """Build a non-passing explicit ``not_applicable`` or ``unknown`` guard result."""
    return {
        "guard": guard,
        "ok": ok,
        "status": status,
        "findings": [_finding(code, guard, message, severity=severity, detail=metrics or {}, fix=fix)],
        "metrics": metrics or {},
        "summary": f"{status.upper()}: {message}",
    }


def read_total_ram_bytes(proc_meminfo_path: Union[str, Path] = "/proc/meminfo") -> Optional[int]:
    """Read host physical RAM bytes from ``/proc/meminfo`` or POSIX ``sysconf``."""
    meminfo = Path(proc_meminfo_path)
    if meminfo.is_file():
        try:
            for line in meminfo.read_text(encoding="utf-8", errors="replace").splitlines():
                if line.startswith("MemTotal:"):
                    parts = line.split()
                    if len(parts) >= 2 and parts[1].isdigit():
                        kib = int(parts[1])
                        return kib * 1024 if kib > 0 else None
        except OSError:
            pass
    try:
        pages = os.sysconf("SC_PHYS_PAGES")
        page_size = os.sysconf("SC_PAGE_SIZE")
        if isinstance(pages, int) and isinstance(page_size, int) and pages > 0 and page_size > 0:
            return pages * page_size
    except (AttributeError, OSError, ValueError):
        pass
    return None


def detect_platform_info(
    *,
    proc_mounts_path: Union[str, Path] = "/proc/mounts",
    system_override: Optional[str] = None,
    which_fn: Any = shutil.which,
) -> Dict[str, Any]:
    """Detect host OS capabilities without invoking slow or hanging commands."""
    sys_name = (system_override or platform.system()).strip().lower()
    is_linux = sys_name == "linux"
    is_macos = sys_name == "darwin"
    systemctl_path = which_fn("systemctl") if callable(which_fn) else None
    has_proc_mounts = Path(proc_mounts_path).is_file()
    return {
        "system": sys_name,
        "is_linux": is_linux,
        "is_macos": is_macos,
        "has_proc_mounts": has_proc_mounts,
        "has_systemctl": bool(systemctl_path),
        "systemctl_path": systemctl_path,
        "total_ram_bytes": read_total_ram_bytes(),
    }


def default_unit_dirs(*, home: Optional[Path] = None) -> List[Path]:
    """Return standard Linux system and user systemd unit directories."""
    base_home = home if home is not None else Path.home()
    return [*(Path(d) for d in DEFAULT_SYSTEM_UNIT_DIRS), base_home / DEFAULT_USER_UNIT_SUBDIR]


# ---------------------------------------------------------------------------
# Guard 1 & 3 helpers: /proc/mounts, staging statvfs, unit drop-ins, systemctl
# ---------------------------------------------------------------------------


def read_proc_mounts(
    proc_mounts_path: Union[str, Path] = "/proc/mounts",
    *,
    use_statvfs: Optional[bool] = None,
) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """Parse ``/proc/mounts`` (or an injected fixture path) into structured mount dicts."""
    path = Path(proc_mounts_path)
    is_real_proc = str(path) == "/proc/mounts"
    should_statvfs = is_real_proc if use_statvfs is None else bool(use_statvfs)
    meta: Dict[str, Any] = {
        "proc_mounts_path": str(path),
        "source": "missing",
        "statvfs_used": should_statvfs,
        "mount_count": 0,
        "error": None,
    }
    if not path.is_file():
        return [], meta

    try:
        raw = path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        meta["error"] = str(exc)
        return [], meta

    parsed = parse_mount_facts(raw)
    seen: set[str] = set()
    mounts: List[Dict[str, Any]] = []
    for entry in parsed:
        mp = _normalize_mount_path(str(entry["mountpoint"]))
        if mp in seen:
            continue
        seen.add(mp)
        size_b = entry.get("size_bytes")
        avail_b = entry.get("avail_bytes")
        if should_statvfs and os.path.exists(mp):
            try:
                st = os.statvfs(mp)
                stat_total = st.f_frsize * st.f_blocks
                stat_avail = st.f_frsize * st.f_bavail
                if stat_total > 0:
                    size_b = stat_total
                avail_b = stat_avail
            except OSError:
                pass
        mounts.append({
            "source": entry.get("source", ""),
            "mountpoint": mp,
            "fstype": entry.get("fstype", ""),
            "size_bytes": size_b,
            "avail_bytes": avail_b,
        })

    meta["source"] = "proc_mounts"
    meta["mount_count"] = len(mounts)
    return mounts, meta


def scan_staging_paths(paths: Sequence[Union[str, Path]] = DEFAULT_STAGING_PATHS) -> List[Dict[str, Any]]:
    """Inspect configured staging paths via ``os.statvfs`` without touching their contents."""
    results: List[Dict[str, Any]] = []
    seen: set[str] = set()
    for raw in paths:
        norm = _normalize_mount_path(os.path.expanduser(str(raw)))
        if norm in seen:
            continue
        seen.add(norm)
        item: Dict[str, Any] = {
            "path": norm,
            "exists": False,
            "size_bytes": None,
            "avail_bytes": None,
            "error": None,
        }
        if not os.path.exists(norm):
            results.append(item)
            continue
        item["exists"] = True
        try:
            st = os.statvfs(norm)
            item["size_bytes"] = st.f_frsize * st.f_blocks
            item["avail_bytes"] = st.f_frsize * st.f_bavail
        except OSError as exc:
            item["error"] = str(exc)
        results.append(item)
    return results


def _merge_staging_statvfs_into_mounts(
    mounts: List[Dict[str, Any]],
    staging_scans: Sequence[Mapping[str, Any]],
) -> List[Dict[str, Any]]:
    """Add statvfs entries for staging paths that are missing from ``mounts``."""
    out = list(mounts)
    existing_mps = {_normalize_mount_path(str(m["mountpoint"])) for m in out}
    for scan in staging_scans:
        if not scan.get("exists") or scan.get("size_bytes") is None:
            continue
        mp = _normalize_mount_path(str(scan["path"]))
        if mp in existing_mps:
            continue
        out.append({
            "source": "statvfs",
            "mountpoint": mp,
            "fstype": "unknown",
            "size_bytes": scan.get("size_bytes"),
            "avail_bytes": scan.get("avail_bytes"),
        })
        existing_mps.add(mp)
    return out


def read_unit_files_with_dropins(
    unit_dirs: Sequence[Union[str, Path]],
) -> Tuple[Dict[str, str], Dict[str, Any]]:
    """Read systemd unit files and merge ``<unit>.d/*.conf`` drop-in overrides in lexical order."""
    units: Dict[str, str] = {}
    dropins: Dict[str, List[Path]] = {}
    scanned_dirs: List[str] = []
    existing_dirs = 0

    for dir_idx, udir in enumerate(unit_dirs):
        root = Path(os.path.expanduser(str(udir)))
        scanned_dirs.append(str(root))
        if not root.is_dir():
            continue
        existing_dirs += 1
        try:
            entries = sorted(root.iterdir(), key=lambda p: p.name)
        except OSError:
            continue
        for entry in entries:
            if entry.is_dir() and entry.name.endswith(".d"):
                unit_name = entry.name[:-2]
                if unit_name.endswith(_UNIT_SUFFIXES):
                    try:
                        confs = sorted(
                            (p for p in entry.iterdir() if p.is_file() and p.suffix == ".conf"),
                            key=lambda p: p.name,
                        )
                    except OSError:
                        confs = []
                    if confs:
                        dropins.setdefault(unit_name, []).extend((dir_idx, p) for p in confs)
                continue
            if entry.name in units or not entry.name.endswith(_UNIT_SUFFIXES):
                continue
            if entry.is_symlink() and not entry.exists():
                continue
            if not entry.is_file():
                continue
            try:
                units[entry.name] = entry.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue

    dropin_count = 0
    for unit_name, conf_items in dropins.items():
        if unit_name not in units:
            continue
        # Earlier unit_dirs have higher priority in systemd, while parse_unit takes last directive.
        # Sort by (basename asc, dir_idx desc) so higher-precedence drop-ins win.
        chunks = [units[unit_name].rstrip("\n")]
        for _dir_idx, conf in sorted(conf_items, key=lambda item: (item[1].name, -item[0])):
            try:
                chunks.append(conf.read_text(encoding="utf-8", errors="replace").rstrip("\n"))
                dropin_count += 1
            except OSError:
                continue
        units[unit_name] = "\n\n".join(chunks) + "\n"

    meta = {
        "scanned_dirs": scanned_dirs,
        "existing_dirs": existing_dirs,
        "unit_count": len(units),
        "dropin_files_merged": dropin_count,
    }
    return units, meta


def parse_systemctl_show_output(text: str) -> Dict[str, Dict[str, str]]:
    """Parse ``systemctl show --property=... unit1 unit2`` output into ``{unit_id: {prop: val}}``."""
    out: Dict[str, Dict[str, str]] = {}
    current: Dict[str, str] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            if current.get("Id"):
                out[current["Id"]] = current
            current = {}
            continue
        if "=" in line:
            key, val = line.split("=", 1)
            current[key.strip()] = val.strip()
    if current.get("Id"):
        out[current["Id"]] = current
    return out


def query_systemctl_show(
    unit_names: Sequence[str],
    *,
    user: bool = False,
    timeout: float = DEFAULT_PROBE_TIMEOUT_SECONDS,
    systemctl_path: Optional[str] = None,
    runner: Any = subprocess.run,
) -> Tuple[Dict[str, Dict[str, str]], Dict[str, Any]]:
    """Query active unit properties via a single bounded ``systemctl show`` call."""
    clamped = _clamp_timeout(timeout)
    names = sorted({n.strip() for n in unit_names if n.strip().endswith(_UNIT_SUFFIXES)})
    meta: Dict[str, Any] = {
        "queried": False,
        "user": user,
        "requested": len(names),
        "returned": 0,
        "timed_out": False,
        "error": None,
    }
    if not names:
        return {}, meta

    binary = systemctl_path or shutil.which("systemctl")
    if not binary:
        meta["error"] = "systemctl_not_found"
        return {}, meta

    cmd = [binary]
    if user:
        cmd.append("--user")
    cmd.extend(["show", "--no-pager", f"--property={','.join(_SYSTEMCTL_PROPERTIES)}", *names])

    meta["queried"] = True
    try:
        proc = runner(cmd, capture_output=True, text=True, timeout=clamped, check=False)
    except subprocess.TimeoutExpired:
        meta["timed_out"] = True
        meta["error"] = f"systemctl_timeout_after_{clamped:.1f}s"
        return {}, meta
    except OSError as exc:
        meta["error"] = str(exc)
        return {}, meta

    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout or "").strip()
        meta["error"] = err[:200] if err else f"systemctl_exit_{proc.returncode}"
        return {}, meta

    parsed = parse_systemctl_show_output(proc.stdout or "")
    meta["returned"] = len(parsed)
    return parsed, meta


def merge_systemctl_overrides(
    units: Mapping[str, str],
    live_props: Mapping[str, Mapping[str, str]],
) -> Dict[str, str]:
    """Overlay effective ``systemctl show`` directives onto parsed unit texts."""
    merged = dict(units)
    for unit_name, props in live_props.items():
        if not unit_name.endswith((".service", ".slice")):
            continue
        section = "Slice" if unit_name.endswith(".slice") else "Service"
        allowed = _SLICE_PROPERTIES if section == "Slice" else _SERVICE_PROPERTIES
        lines: List[str] = []
        for key, raw_val in props.items():
            if key not in allowed:
                continue
            val = raw_val.strip()
            if not val or val == "[not set]":
                continue
            if key == "OOMScoreAdjust" and val == "0":
                continue
            if key in ("MemoryLow", "MemoryMin") and val == "0":
                continue
            if key == "ManagedOOMPreference" and val.lower() == "none":
                continue
            if key in ("ManagedOOMMemoryPressure", "ManagedOOMSwap") and val.lower() == "auto":
                continue
            lines.append(f"{key}={val}")
        if not lines:
            continue
        override_block = f"[{section}]\n" + "\n".join(lines) + "\n"
        base = merged.get(unit_name, "")
        merged[unit_name] = (base.rstrip("\n") + "\n\n" + override_block) if base else override_block
    return merged


# ---------------------------------------------------------------------------
# Guard 2 helpers: bounded channel health probes & deadman files
# ---------------------------------------------------------------------------


def _parse_channel_spec(spec: Union[str, Mapping[str, Any]], idx: int) -> Dict[str, Any]:
    if isinstance(spec, Mapping):
        out = dict(spec)
        out.setdefault("name", f"channel-{idx}")
        return out
    raw = str(spec).strip()
    name: Optional[str] = None
    if "=" in raw:
        lhs, rhs = raw.split("=", 1)
        if lhs.strip() and not lhs.strip().startswith(("http://", "https://", "/")):
            name = lhs.strip()
            raw = rhs.strip()
    if raw.startswith(("http://", "https://")):
        parsed = urllib.parse.urlparse(raw)
        derived = name or f"http-{parsed.hostname or idx}"
        return {"name": derived, "url": raw, "transport": "webhook"}
    path = Path(os.path.expanduser(raw))
    return {"name": name or path.stem or f"file-{idx}", "file": str(path), "transport": path.stem or "file"}


def probe_channel_health(
    spec: Union[str, Mapping[str, Any]],
    *,
    idx: int = 0,
    timeout: float = DEFAULT_PROBE_TIMEOUT_SECONDS,
    base_dir: Optional[Path] = None,
    now: Optional[float] = None,
) -> Tuple[Optional[Dict[str, Any]], Dict[str, Any], Optional[Dict[str, Any]]]:
    """Probe a single alert channel file or HTTP(S) URL with bounded timeout.

    Returns ``(channel_dict, probe_meta, full_bundle_or_none)``.
    A file containing a full ``alert_channels`` bundle returns ``(None, meta, bundle)``.
    """
    entry = _parse_channel_spec(spec, idx)
    name = str(entry.get("name") or f"channel-{idx}").strip()
    transport = str(entry.get("transport") or entry.get("independence_group") or "unknown").strip()
    clamped = _clamp_timeout(entry.get("timeout_seconds", timeout))
    now_ts = float(now) if now is not None else time.time()

    url = entry.get("url")
    file_raw = entry.get("file") or entry.get("path")
    meta: Dict[str, Any] = {
        "name": name,
        "kind": "url" if url else ("file" if file_raw else "inline"),
        "target": str(url or file_raw or ""),
        "timeout_seconds": clamped,
        "ok": False,
        "http_status": None,
        "error": None,
    }

    if url:
        parsed_url = urllib.parse.urlparse(str(url))
        if parsed_url.scheme not in ("http", "https") or not parsed_url.netloc:
            meta["error"] = f"invalid_probe_url:{url}"
            return ({
                "name": name,
                "transport": transport,
                "independence_group": entry.get("independence_group") or transport,
                "state": "error",
                "degraded_seconds": None,
                "error": meta["error"],
            }, meta, None)
        req = urllib.request.Request(str(url), headers={"Accept": "application/json", "User-Agent": "siso-alert-doctor/1"})
        try:
            with urllib.request.urlopen(req, timeout=clamped) as resp:
                status_code = int(getattr(resp, "status", 200))
                meta["http_status"] = status_code
                body = resp.read(65_536).decode("utf-8", errors="replace").strip()
        except urllib.error.HTTPError as exc:
            code = int(exc.code)
            try:
                exc.close()
            except OSError:
                pass
            meta["http_status"] = code
            meta["error"] = f"http_{code}"
            return ({
                "name": name,
                "transport": transport,
                "independence_group": entry.get("independence_group") or transport,
                "state": "error",
                "degraded_seconds": None,
                "http_status": code,
                "error": meta["error"],
            }, meta, None)
        except (urllib.error.URLError, TimeoutError, socket.timeout, OSError) as exc:
            meta["error"] = str(exc)[:200]
            return ({
                "name": name,
                "transport": transport,
                "independence_group": entry.get("independence_group") or transport,
                "state": "error",
                "degraded_seconds": None,
                "error": meta["error"],
            }, meta, None)

        meta["ok"] = 200 <= status_code < 300
        if body.startswith("{"):
            try:
                payload = json.loads(body)
            except json.JSONDecodeError:
                payload = None
            if isinstance(payload, Mapping):
                if "channels" in payload and isinstance(payload["channels"], list):
                    return None, meta, dict(payload)
                channel = dict(payload)
                channel.setdefault("name", name)
                channel.setdefault("transport", transport)
                if entry.get("independence_group"):
                    channel.setdefault("independence_group", entry["independence_group"])
                if entry.get("active_subscribers") is not None:
                    channel.setdefault("active_subscribers", entry["active_subscribers"])
                if not meta["ok"]:
                    channel["state"] = "error"
                elif "state" not in channel and "status" not in channel:
                    channel["state"] = "healthy" if payload.get("ok") is True else "unknown"
                return channel, meta, None
        state = "healthy" if meta["ok"] else "error"
        channel = {
            "name": name,
            "transport": transport,
            "independence_group": entry.get("independence_group") or transport,
            "state": state,
            "http_status": status_code,
        }
        if entry.get("active_subscribers") is not None:
            channel["active_subscribers"] = entry["active_subscribers"]
        return channel, meta, None

    if file_raw:
        fpath = _expand_path(file_raw, base_dir=base_dir)
        meta["target"] = str(fpath)
        if not fpath.is_file():
            meta["error"] = "file_not_found"
            return ({
                "name": name,
                "transport": transport,
                "independence_group": entry.get("independence_group") or transport,
                "state": "error",
                "degraded_seconds": None,
                "error": meta["error"],
            }, meta, None)
        try:
            payload = json.loads(fpath.read_text(encoding="utf-8", errors="replace"))
        except (OSError, json.JSONDecodeError) as exc:
            meta["error"] = str(exc)[:200]
            return ({
                "name": name,
                "transport": transport,
                "independence_group": entry.get("independence_group") or transport,
                "state": "error",
                "degraded_seconds": None,
                "error": meta["error"],
            }, meta, None)
        if not isinstance(payload, Mapping):
            meta["error"] = "invalid_json_object"
            return ({
                "name": name,
                "transport": transport,
                "independence_group": entry.get("independence_group") or transport,
                "state": "error",
                "degraded_seconds": None,
                "error": meta["error"],
            }, meta, None)
        meta["ok"] = True
        if "channels" in payload and isinstance(payload["channels"], list):
            return None, meta, dict(payload)
        channel = dict(payload)
        channel.setdefault("name", name)
        channel.setdefault("transport", transport)
        if entry.get("independence_group"):
            channel.setdefault("independence_group", entry["independence_group"])
        if entry.get("active_subscribers") is not None:
            channel.setdefault("active_subscribers", entry["active_subscribers"])
        if "state" not in channel and "status" not in channel:
            channel["state"] = "unknown"
        if channel.get("degraded_since") is None and channel.get("degraded_seconds") is None:
            # Preserve fail-closed behavior if degraded without duration.
            _ = now_ts
        return channel, meta, None

    # Inline channel object in profile JSON.
    meta["ok"] = True
    return entry, meta, None


def read_deadman_file(
    path: Union[str, Path],
    *,
    external: Optional[bool] = None,
    base_dir: Optional[Path] = None,
) -> Tuple[Optional[Dict[str, Any]], Dict[str, Any]]:
    """Read a deadman heartbeat JSON or timestamp file fail-closed."""
    fpath = _expand_path(path, base_dir=base_dir)
    meta: Dict[str, Any] = {"path": str(fpath), "ok": False, "error": None}
    if not fpath.is_file():
        meta["error"] = "file_not_found"
        return None, meta
    try:
        raw = fpath.read_text(encoding="utf-8", errors="replace").strip()
    except OSError as exc:
        meta["error"] = str(exc)[:200]
        return None, meta
    if not raw:
        meta["error"] = "empty_deadman_file"
        return {"configured": True, "external": bool(external) if external is not None else False}, meta

    if raw.startswith("{"):
        try:
            obj = json.loads(raw)
        except json.JSONDecodeError as exc:
            meta["error"] = f"invalid_json:{exc}"
            return {"configured": True, "external": bool(external) if external is not None else False}, meta
        if not isinstance(obj, Mapping):
            meta["error"] = "invalid_json_object"
            return {"configured": True, "external": bool(external) if external is not None else False}, meta
        deadman = dict(obj)
        if external is not None and "external" not in deadman:
            deadman["external"] = bool(external)
        meta["ok"] = True
        return deadman, meta

    ts: Optional[float] = None
    try:
        num = float(raw)
        if num >= 0 and num < 1e12:
            ts = num
    except ValueError:
        ts = parse_timestamp(raw)
    if ts is None:
        meta["error"] = "unparseable_deadman_timestamp"
        return {"configured": True, "external": bool(external) if external is not None else False}, meta

    meta["ok"] = True
    return {
        "configured": True,
        "external": bool(external) if external is not None else False,
        "endpoint": f"file://{fpath}",
        "last_heartbeat_at": ts,
    }, meta


# ---------------------------------------------------------------------------
# Guard 4 helpers: bounded log tailing & retry queue files
# ---------------------------------------------------------------------------


def tail_file_lines(
    path: Union[str, Path],
    *,
    max_lines: int = DEFAULT_HTTP_LOG_TAIL_LINES,
    max_bytes: int = DEFAULT_HTTP_LOG_TAIL_BYTES,
) -> Dict[str, Any]:
    """Read at most the trailing ``max_bytes`` and ``max_lines`` of a log file.

    Drops a partial leading line when seeking into the middle of a file so
    bounded log windows never manufacture false ``unparseable_http_log_line``
    errors.
    """
    fpath = Path(os.path.expanduser(str(path)))
    byte_cap = max(1, int(max_bytes))
    line_cap = max(1, int(max_lines))
    with fpath.open("rb") as fh:
        fh.seek(0, os.SEEK_END)
        file_size = fh.tell()
        start = max(0, file_size - byte_cap)
        fh.seek(start)
        data = fh.read(byte_cap)

    seek_truncated = start > 0
    if seek_truncated:
        nl = data.find(b"\n")
        if nl != -1:
            data = data[nl + 1:]
        else:
            data = b""

    text = data.decode("utf-8", errors="replace")
    all_lines = text.splitlines()
    line_truncated = len(all_lines) > line_cap
    kept = all_lines[-line_cap:] if line_truncated else all_lines
    return {
        "path": str(fpath),
        "text": "\n".join(kept) + ("\n" if kept else ""),
        "lines": len(kept),
        "truncated": seek_truncated or line_truncated,
        "bytes_read": len(data),
        "file_size": file_size,
    }


def _tag_log_lines_with_service(text: str, default_service: Optional[str]) -> str:
    """Attach ``default_service`` to JSONL or plain HTTP access log lines lacking a service key."""
    if not default_service:
        return text
    out_lines: List[str] = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("{") and line.endswith("}"):
            try:
                obj = json.loads(line)
                if isinstance(obj, Mapping) and not obj.get("service") and not obj.get("target"):
                    obj = dict(obj)
                    obj["service"] = default_service
                    out_lines.append(json.dumps(obj, separators=(",", ":")))
                    continue
            except json.JSONDecodeError:
                pass
            out_lines.append(line)
        elif "service=" not in line and "target=" not in line:
            out_lines.append(f"{line} service={default_service}")
        else:
            out_lines.append(line)
    return "\n".join(out_lines) + ("\n" if out_lines else "")


# ---------------------------------------------------------------------------
# Host profile loader & live orchestrator
# ---------------------------------------------------------------------------


def load_host_profile(path: Union[str, Path]) -> Dict[str, Any]:
    """Load and validate a ``siso.sre-host-profile/1`` JSON inventory file."""
    fpath = Path(os.path.expanduser(str(path))).resolve()
    raw = json.loads(fpath.read_text(encoding="utf-8"))
    if not isinstance(raw, Mapping):
        raise ValueError("Host profile must be a JSON object.")
    schema = raw.get("schema")
    if schema is not None and schema != PROFILE_SCHEMA:
        raise ValueError(f"Unsupported host profile schema {schema!r}; expected {PROFILE_SCHEMA!r}.")
    unknown = sorted(set(raw.keys()) - _PROFILE_ALLOWED_KEYS)
    if unknown:
        raise ValueError(f"Unknown host profile field(s): {', '.join(unknown)}.")
    profile = dict(raw)
    profile["_profile_path"] = str(fpath)
    profile["_profile_dir"] = str(fpath.parent)
    return profile


def _as_list(value: Any) -> List[Any]:
    if value is None:
        return []
    if isinstance(value, (str, Path)):
        return [value]
    if isinstance(value, Sequence) and not isinstance(value, (bytes, bytearray)):
        return list(value)
    return [value]


def _pick(cli_val: Any, profile: Mapping[str, Any], key: str, default: Any = None) -> Any:
    if cli_val is not None:
        return cli_val
    if key in profile and profile[key] is not None:
        return profile[key]
    return default


def collect_live_config(
    *,
    profile: Optional[Mapping[str, Any]] = None,
    unit_dirs: Optional[Sequence[Union[str, Path]]] = None,
    proc_mounts_path: Optional[Union[str, Path]] = None,
    staging_paths: Optional[Sequence[Union[str, Path]]] = None,
    protected_services: Optional[Sequence[str]] = None,
    batch_services: Optional[Sequence[str]] = None,
    target_units: Optional[Sequence[str]] = None,
    max_artifact_bytes: Optional[Union[int, str]] = None,
    safety_multiplier: Optional[float] = None,
    use_systemctl: Optional[bool] = None,
    alerts_json: Optional[Union[str, Path]] = None,
    channel_health: Optional[Sequence[Union[str, Mapping[str, Any]]]] = None,
    deadman_file: Optional[Union[str, Path]] = None,
    active_subscribers: Optional[int] = None,
    max_degraded_seconds: Optional[float] = None,
    max_heartbeat_age_seconds: Optional[float] = None,
    min_independent_channels: Optional[int] = None,
    release_dirs: Optional[Sequence[Union[str, Path, Mapping[str, Any]]]] = None,
    http_logs: Optional[Sequence[Union[str, Path, Mapping[str, Any]]]] = None,
    http_log_tail_lines: Optional[int] = None,
    http_log_tail_bytes: Optional[int] = None,
    retry_queue_files: Optional[Sequence[Union[str, Path]]] = None,
    max_releases: Optional[int] = None,
    max_release_bytes: Optional[Union[int, str]] = None,
    colocated_max_total_bytes: Optional[Union[int, str]] = None,
    max_consecutive_failures: Optional[int] = None,
    max_retry_age_seconds: Optional[float] = None,
    probe_timeout_seconds: Optional[float] = None,
    system_override: Optional[str] = None,
    systemctl_runner: Any = subprocess.run,
    now: Optional[float] = None,
) -> Tuple[Dict[str, Any], Dict[str, Dict[str, Any]], Dict[str, Any]]:
    """Collect live host evidence for all four SRE guards.

    Returns ``(config_for_run_all_guards, explicit_guard_overrides, collector_meta)``.
    """
    prof = dict(profile) if profile else {}
    base_dir = Path(str(prof["_profile_dir"])) if prof.get("_profile_dir") else None
    timeout = _clamp_timeout(_pick(probe_timeout_seconds, prof, "probe_timeout_seconds", DEFAULT_PROBE_TIMEOUT_SECONDS))

    eff_proc_mounts = str(
        _expand_path(_pick(proc_mounts_path, prof, "proc_mounts_path", "/proc/mounts"), base_dir=base_dir)
    )
    sys_override = system_override or prof.get("system") or prof.get("os") or prof.get("platform")
    plat = detect_platform_info(proc_mounts_path=eff_proc_mounts, system_override=sys_override)

    explicit_unit_dirs_raw = unit_dirs if unit_dirs is not None else prof.get("unit_dirs")
    has_explicit_unit_dirs = bool(explicit_unit_dirs_raw)
    eff_unit_dirs: List[Path] = (
        [_expand_path(d, base_dir=base_dir) for d in _as_list(explicit_unit_dirs_raw)]
        if has_explicit_unit_dirs
        else default_unit_dirs()
    )

    eff_staging_paths = [
        str(_expand_path(p, base_dir=base_dir))
        for p in _as_list(_pick(staging_paths, prof, "staging_paths", DEFAULT_STAGING_PATHS))
    ]
    staging_scans = scan_staging_paths(eff_staging_paths)

    has_explicit_proc_mounts = (proc_mounts_path is not None) or (prof.get("proc_mounts_path") is not None)
    non_linux_no_fixtures = (
        not plat["is_linux"]
        and not has_explicit_unit_dirs
        and not has_explicit_proc_mounts
    )

    if non_linux_no_fixtures:
        mounts: List[Dict[str, Any]] = []
        mounts_meta: Dict[str, Any] = {
            "proc_mounts_path": eff_proc_mounts,
            "source": "not_applicable",
            "statvfs_used": False,
            "mount_count": 0,
            "error": None,
        }
        units: Dict[str, str] = {}
        units_meta: Dict[str, Any] = {
            "scanned_dirs": [],
            "existing_dirs": 0,
            "unit_count": 0,
            "dropin_files_merged": 0,
        }
        systemctl_meta: Dict[str, Any] = {"queried": False, "skipped": True}
    else:
        use_statvfs = False if (has_explicit_proc_mounts and eff_proc_mounts != "/proc/mounts") else None
        mounts, mounts_meta = read_proc_mounts(eff_proc_mounts, use_statvfs=use_statvfs)
        if not has_explicit_proc_mounts or eff_proc_mounts == "/proc/mounts":
            mounts = _merge_staging_statvfs_into_mounts(mounts, staging_scans)

        units, units_meta = read_unit_files_with_dropins(eff_unit_dirs)

        # Only query live systemctl when not running against a synthetic unit-dir fixture
        # unless caller explicitly opted in with use_systemctl=True.
        eff_use_systemctl = (
            bool(use_systemctl)
            if use_systemctl is not None
            else (bool(prof["use_systemctl"]) if prof.get("use_systemctl") is not None else (not has_explicit_unit_dirs))
        )
        systemctl_meta = {"queried": False, "skipped": True}
        if eff_use_systemctl and plat["has_systemctl"] and units:
            sys_props, sys_meta = query_systemctl_show(
                list(units.keys()),
                user=False,
                timeout=timeout,
                systemctl_path=plat["systemctl_path"],
                runner=systemctl_runner,
            )
            if sys_props:
                units = merge_systemctl_overrides(units, sys_props)
            systemctl_meta = sys_meta
            systemctl_meta["skipped"] = False

    config: Dict[str, Any] = {}
    overrides: Dict[str, Dict[str, Any]] = {}

    eff_max_artifact = parse_byte_size(_pick(max_artifact_bytes, prof, "max_artifact_bytes", "4G")) or (4 * GIB)
    eff_safety_mult = _pick(safety_multiplier, prof, "safety_multiplier", DEFAULT_STAGING_SAFETY_MULTIPLIER)
    eff_target_units = _pick(target_units, prof, "target_units", None)

    non_linux_no_systemd = non_linux_no_fixtures

    # --- Guard 1: staging_tmpfs ---
    if non_linux_no_systemd:
        overrides["staging_tmpfs"] = _explicit_result(
            "staging_tmpfs",
            "not_applicable",
            "guard_not_applicable_platform",
            f"systemd/procfs staging_tmpfs guard is not applicable on {plat['system']} without injected unit/mount fixtures.",
            severity="info",
            ok=None,
            metrics={
                "platform": plat["system"],
                "has_proc_mounts": plat["has_proc_mounts"],
                "has_systemctl": plat["has_systemctl"],
                "staging_scans": staging_scans,
            },
            fix="Provide --unit-dir and --proc-mounts fixtures to evaluate Linux unit staging rules on this host.",
        )
    else:
        config["staging_tmpfs"] = {
            "units": units,
            "mounts": mounts,
            "max_artifact_bytes": eff_max_artifact,
            "safety_multiplier": eff_safety_mult,
            "target_units": list(eff_target_units) if eff_target_units else None,
            "total_ram_bytes": plat["total_ram_bytes"],
        }

    # --- Guard 3: oomd_slice_isolation ---
    if non_linux_no_systemd:
        overrides["oomd_slice_isolation"] = _explicit_result(
            "oomd_slice_isolation",
            "not_applicable",
            "guard_not_applicable_platform",
            f"systemd-oomd slice isolation guard is not applicable on {plat['system']} without systemd or injected unit fixtures.",
            severity="info",
            ok=None,
            metrics={
                "platform": plat["system"],
                "has_systemctl": plat["has_systemctl"],
                "unit_count": units_meta["unit_count"],
            },
            fix="Provide --unit-dir fixtures to evaluate systemd-oomd isolation rules on this host.",
        )
    else:
        config["oomd_slice_isolation"] = {
            "units": units,
            "protected_services": list(_as_list(_pick(protected_services, prof, "protected_services", None))) or None,
            "batch_services": list(_as_list(_pick(batch_services, prof, "batch_services", None))) or None,
            "oomd_managed_slices": list(
                _as_list(prof.get("oomd_managed_slices", tuple(sorted(_DEFAULT_OOM_MANAGED_SLICES))))
            ),
            "total_ram_bytes": plat["total_ram_bytes"],
        }

    # --- Guard 2: alert_channels ---
    eff_alerts_json = _pick(alerts_json, prof, "alerts_json", None)
    eff_channel_specs = _as_list(channel_health) if channel_health is not None else _as_list(prof.get("channel_health"))
    eff_deadman_file = _pick(deadman_file, prof, "deadman_file", None)
    eff_max_degraded = _pick(max_degraded_seconds, prof, "max_degraded_seconds", DEFAULT_MAX_DEGRADED_SECONDS)
    eff_max_hb_age = _pick(max_heartbeat_age_seconds, prof, "max_heartbeat_age_seconds", DEFAULT_MAX_HEARTBEAT_AGE_SECONDS)
    eff_min_channels = _pick(min_independent_channels, prof, "min_independent_channels", DEFAULT_MIN_INDEPENDENT_CHANNELS)
    eff_active_subs = _pick(active_subscribers, prof, "active_subscribers", None)

    channel_probes_meta: List[Dict[str, Any]] = []
    deadman_meta: Optional[Dict[str, Any]] = None

    if eff_alerts_json or eff_channel_specs or eff_deadman_file:
        alert_cfg: Dict[str, Any] = {
            "channels": [],
            "min_independent_channels": eff_min_channels,
            "max_degraded_seconds": eff_max_degraded,
            "max_heartbeat_age_seconds": eff_max_hb_age,
        }
        if eff_alerts_json:
            ap = _expand_path(eff_alerts_json, base_dir=base_dir)
            loaded = json.loads(ap.read_text(encoding="utf-8"))
            if not isinstance(loaded, Mapping):
                raise ValueError(f"Alerts JSON {ap} must be an object.")
            alert_cfg.update(dict(loaded))
            alert_cfg["channels"] = list(loaded.get("channels", []))
            if "min_independent_channels" in prof or min_independent_channels is not None:
                alert_cfg["min_independent_channels"] = eff_min_channels
            if "max_degraded_seconds" in prof or max_degraded_seconds is not None:
                alert_cfg["max_degraded_seconds"] = eff_max_degraded
            if "max_heartbeat_age_seconds" in prof or max_heartbeat_age_seconds is not None:
                alert_cfg["max_heartbeat_age_seconds"] = eff_max_hb_age
        for idx, spec in enumerate(eff_channel_specs):
            ch, pmeta, bundle = probe_channel_health(
                spec, idx=idx, timeout=timeout, base_dir=base_dir, now=now
            )
            channel_probes_meta.append(pmeta)
            if bundle is not None:
                alert_cfg["channels"].extend(bundle.get("channels", []))
                if alert_cfg.get("active_subscribers") is None and bundle.get("active_subscribers") is not None:
                    alert_cfg["active_subscribers"] = bundle["active_subscribers"]
                if alert_cfg.get("deadman") is None and bundle.get("deadman") is not None:
                    alert_cfg["deadman"] = bundle["deadman"]
            elif ch is not None:
                alert_cfg["channels"].append(ch)
        if eff_active_subs is not None:
            alert_cfg["active_subscribers"] = eff_active_subs
        if eff_deadman_file:
            dm, deadman_meta = read_deadman_file(
                eff_deadman_file,
                external=prof.get("deadman_external"),
                base_dir=base_dir,
            )
            alert_cfg["deadman"] = dm
        if now is not None:
            alert_cfg["now"] = now
        config["alert_channels"] = alert_cfg
    else:
        overrides["alert_channels"] = _explicit_result(
            "alert_channels",
            "unknown",
            "live_alert_sources_unconfigured",
            "No --alerts-json, --channel-health, or --deadman-file configured; refusing silent pass.",
            severity="fail",
            ok=False,
            metrics={"platform": plat["system"], "probes": 0},
            fix="Pass --channel-health/--deadman-file, --alerts-json, or a --profile JSON inventory.",
        )

    # --- Guard 4: release_bloat_and_silent_failures ---
    eff_release_dirs_raw = _as_list(release_dirs) if release_dirs is not None else _as_list(prof.get("release_dirs"))
    eff_http_logs_raw = _as_list(http_logs) if http_logs is not None else _as_list(prof.get("http_logs"))
    eff_retry_files_raw = (
        _as_list(retry_queue_files) if retry_queue_files is not None else _as_list(prof.get("retry_queue_files"))
    )
    eff_retry_inline = list(prof.get("retry_queues", [])) if isinstance(prof.get("retry_queues"), list) else []
    eff_tail_lines = int(_pick(http_log_tail_lines, prof, "http_log_tail_lines", DEFAULT_HTTP_LOG_TAIL_LINES))
    eff_tail_bytes = int(_pick(http_log_tail_bytes, prof, "http_log_tail_bytes", DEFAULT_HTTP_LOG_TAIL_BYTES))

    log_meta: List[Dict[str, Any]] = []
    if eff_release_dirs_raw or eff_http_logs_raw or eff_retry_files_raw or eff_retry_inline:
        rel_dirs_resolved: List[Any] = []
        for item in eff_release_dirs_raw:
            if isinstance(item, Mapping):
                spec = dict(item)
                if spec.get("path"):
                    spec["path"] = str(_expand_path(spec["path"], base_dir=base_dir))
                rel_dirs_resolved.append(spec)
            else:
                rel_dirs_resolved.append(str(_expand_path(item, base_dir=base_dir)))

        http_chunks: List[str] = []
        http_log_errors: List[Dict[str, Any]] = []
        for item in eff_http_logs_raw:
            default_svc: Optional[str] = None
            if isinstance(item, Mapping):
                lpath = _expand_path(item["path"], base_dir=base_dir)
                default_svc = str(item.get("service")) if item.get("service") else None
            else:
                lpath = _expand_path(item, base_dir=base_dir)
            try:
                tailed = tail_file_lines(lpath, max_lines=eff_tail_lines, max_bytes=eff_tail_bytes)
            except OSError as exc:
                log_meta.append({"path": str(lpath), "ok": False, "error": str(exc)})
                http_log_errors.append({"service": default_svc or lpath.stem, "status": None, "malformed": True, "line": 0})
                continue
            log_meta.append({
                "path": tailed["path"],
                "ok": True,
                "lines": tailed["lines"],
                "truncated": tailed["truncated"],
                "bytes_read": tailed["bytes_read"],
                "file_size": tailed["file_size"],
            })
            tagged = _tag_log_lines_with_service(tailed["text"], default_svc)
            if tagged:
                http_chunks.append(tagged)

        retries: List[Dict[str, Any]] = list(eff_retry_inline)
        for rf in eff_retry_files_raw:
            rpath = _expand_path(rf, base_dir=base_dir)
            if not rpath.is_file():
                retries.append({"service": rpath.stem, "depth": 1, "oldest_age_seconds": None})
                continue
            payload = json.loads(rpath.read_text(encoding="utf-8"))
            if isinstance(payload, list):
                retries.extend(x for x in payload if isinstance(x, Mapping))
            elif isinstance(payload, Mapping):
                if isinstance(payload.get("retry_queues"), list):
                    retries.extend(x for x in payload["retry_queues"] if isinstance(x, Mapping))
                else:
                    retries.append(dict(payload))

        rel_cfg: Dict[str, Any] = {
            "max_releases": int(_pick(max_releases, prof, "max_releases", DEFAULT_MAX_RELEASES)),
            "max_bytes": parse_byte_size(_pick(max_release_bytes, prof, "max_release_bytes", DEFAULT_MAX_RELEASE_BYTES))
            or DEFAULT_MAX_RELEASE_BYTES,
            "max_consecutive_failures": int(
                _pick(max_consecutive_failures, prof, "max_consecutive_failures", DEFAULT_MAX_CONSECUTIVE_FAILURES)
            ),
            "max_retry_age_seconds": float(
                _pick(max_retry_age_seconds, prof, "max_retry_age_seconds", DEFAULT_MAX_RETRY_AGE_SECONDS)
            ),
        }
        coloc = _pick(colocated_max_total_bytes, prof, "colocated_max_total_bytes", None)
        if coloc is not None:
            rel_cfg["colocated_max_total_bytes"] = parse_byte_size(coloc) or coloc
        if rel_dirs_resolved:
            rel_cfg["release_dirs"] = rel_dirs_resolved
        if http_log_errors:
            # Parse real log text and append malformed markers so unreadable logs fail closed.
            from .sre_guards import parse_http_log_lines

            parsed_all: List[Dict[str, Any]] = []
            for chunk in http_chunks:
                parsed_all.extend(parse_http_log_lines(chunk))
            parsed_all.extend(http_log_errors)
            rel_cfg["http_events"] = parsed_all
        elif http_chunks:
            rel_cfg["http_events"] = "".join(http_chunks)
        if retries:
            rel_cfg["retry_queues"] = retries
        if now is not None:
            rel_cfg["now"] = now
        config["release_bloat_and_silent_failures"] = rel_cfg
    else:
        overrides["release_bloat_and_silent_failures"] = _explicit_result(
            "release_bloat_and_silent_failures",
            "unknown",
            "live_release_or_log_sources_unconfigured",
            "No --release-dir, --http-log, or --retry-queue-file configured; refusing silent pass.",
            severity="fail",
            ok=False,
            metrics={"platform": plat["system"]},
            fix="Pass --release-dir/--http-log or configure them in a --profile JSON inventory.",
        )

    collector_meta: Dict[str, Any] = {
        "schema": SCHEMA,
        "profile": prof.get("_profile_path"),
        "host": prof.get("host"),
        "platform": plat,
        "mounts": mounts_meta,
        "staging_scans": staging_scans,
        "units": units_meta,
        "systemctl": systemctl_meta,
        "channel_probes": channel_probes_meta,
        "deadman_probe": deadman_meta,
        "http_logs": log_meta,
        "probe_timeout_seconds": timeout,
        "http_log_tail_lines": eff_tail_lines,
        "http_log_tail_bytes": eff_tail_bytes,
    }
    return config, overrides, collector_meta


def run_live_guards(
    *,
    selected_guards: Optional[Sequence[str]] = None,
    profile: Optional[Mapping[str, Any]] = None,
    now: Optional[float] = None,
    **collect_kwargs: Any,
) -> Dict[str, Any]:
    """Collect live host telemetry and evaluate selected (or all) SRE guards."""
    t0 = time.monotonic()
    config, overrides, meta = collect_live_config(profile=profile, now=now, **collect_kwargs)
    guards = selected_guards or (profile.get("guards") if profile else None)
    report = run_all_guards(config, selected_guards=guards, now=now, guard_overrides=overrides)
    meta["elapsed_ms"] = round((time.monotonic() - t0) * 1000.0, 2)
    report["collector"] = meta
    return report
