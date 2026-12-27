"""Out-of-band disk and storage alerts that never depend on PostgreSQL being up.

Writes structured JSON alarms directly to non-database sinks (local append-only
file with fsync, local Unix stream/datagram socket, and/or stderr) so a stopped,
wedged, or crashed database cannot silence a full-disk alarm.
"""
from __future__ import annotations

import errno
import os
from pathlib import Path
import socket
import sys
from typing import Any, Dict, List, Optional, TextIO

from ..pg_recovery.logical import canonical
from ..release_receiver.errors import Refused
from ..release_receiver.trust import whole

ALERT_SCHEMA = "siso.out-of-band-alert/1"
SEVERITIES = ("warning", "critical", "emergency")
MAX_SUN_PATH_BYTES = 104  # conservative portable limit for AF_UNIX sun_path


def _clean_int(value: Optional[int], name: str) -> Optional[int]:
    if value is None:
        return None
    if not whole(value):
        raise Refused("invalid_alert_field", field=name)
    return value


def build_alert(
    event: str,
    severity: str = "critical",
    *,
    message: str = "",
    free_bytes: Optional[int] = None,
    required_bytes: Optional[int] = None,
    path: Optional[str] = None,
    details: Optional[Dict[str, Any]] = None,
    emitted_at: Optional[str] = None,
) -> Dict[str, Any]:
    """Construct a deterministic JSON-serializable out-of-band alert payload."""
    if not isinstance(event, str) or not event.strip():
        raise Refused("invalid_alert_event")
    if severity not in SEVERITIES:
        raise Refused("invalid_alert_severity", severity=str(severity)[:32])
    alert: Dict[str, Any] = {
        "schema": ALERT_SCHEMA,
        "event": event.strip(),
        "severity": severity,
        "message": str(message),
        "free_bytes": _clean_int(free_bytes, "free_bytes"),
        "required_bytes": _clean_int(required_bytes, "required_bytes"),
        "path": None if path is None else str(path),
        "details": dict(details) if details else {},
        "emitted_at": emitted_at,
    }
    return alert


def _fsync_dir(directory: Path) -> None:
    fd = os.open(directory, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def write_file_sink(path: Path, payload_bytes: bytes) -> Dict[str, Any]:
    """Append a single durable NDJSON alert line to a non-DB local file."""
    target = Path(path)
    if target.is_symlink():
        return {"sink": "file", "ok": False, "path": str(target), "error": "symlink_refused"}
    line = payload_bytes if payload_bytes.endswith(b"\n") else payload_bytes + b"\n"
    try:
        fd = os.open(target, os.O_RDWR | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            size = os.fstat(fd).st_size
            if size and os.pread(fd, 1, size - 1) != b"\n":
                line = b"\n" + line
            view = memoryview(line)
            while view:
                view = view[os.write(fd, view):]
            os.fsync(fd)
        finally:
            os.close(fd)
        if not size:
            _fsync_dir(target.parent)
        return {"sink": "file", "ok": True, "path": str(target)}
    except OSError as exc:
        return {"sink": "file", "ok": False, "path": str(target), "error": exc.strerror or type(exc).__name__}


def write_socket_sink(socket_path: Path, payload_bytes: bytes, *, timeout: float = 2.0) -> Dict[str, Any]:
    """Send a single NDJSON alert line to a local Unix stream or datagram socket."""
    target = Path(socket_path)
    raw_path = os.fsencode(str(target))
    if len(raw_path) > MAX_SUN_PATH_BYTES:
        return {"sink": "socket", "ok": False, "path": str(target), "error": "socket_path_too_long"}
    line = payload_bytes if payload_bytes.endswith(b"\n") else payload_bytes + b"\n"
    # Try SOCK_STREAM first; fall back to SOCK_DGRAM if the peer is a datagram listener.
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            sock.connect(str(target))
            sock.sendall(line)
        return {"sink": "socket", "ok": True, "path": str(target), "mode": "stream"}
    except OSError as exc:
        if exc.errno != errno.EPROTOTYPE:
            return {"sink": "socket", "ok": False, "path": str(target), "error": exc.strerror or type(exc).__name__}
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            sock.sendto(line, str(target))
        return {"sink": "socket", "ok": True, "path": str(target), "mode": "dgram"}
    except OSError as exc:
        return {"sink": "socket", "ok": False, "path": str(target), "error": exc.strerror or type(exc).__name__}


def write_stderr_sink(payload_bytes: bytes, *, stream: Optional[TextIO] = None) -> Dict[str, Any]:
    """Emit a single NDJSON alert line to stderr (or an injected text stream)."""
    target = sys.stderr if stream is None else stream
    text = (payload_bytes if payload_bytes.endswith(b"\n") else payload_bytes + b"\n").decode("utf-8")
    try:
        target.write(text)
        target.flush()
        return {"sink": "stderr", "ok": True}
    except (OSError, ValueError) as exc:
        return {"sink": "stderr", "ok": False, "error": type(exc).__name__}


def emit_alert(
    alert: Dict[str, Any],
    *,
    file_path: Optional[Path] = None,
    socket_path: Optional[Path] = None,
    stderr: bool = True,
    stream: Optional[TextIO] = None,
    timeout: float = 2.0,
) -> Dict[str, Any]:
    """Deliver an alert to every configured non-DB sink independently.

    Failure of one sink never prevents delivery to the remaining sinks.
    If neither file nor socket is supplied and stderr is False, stderr is still
    used so an alarm is never silently dropped.
    """
    payload = canonical(alert) + b"\n"
    results: List[Dict[str, Any]] = []
    if file_path is not None:
        results.append(write_file_sink(file_path, payload))
    if socket_path is not None:
        results.append(write_socket_sink(socket_path, payload, timeout=timeout))
    if stderr or not results:
        results.append(write_stderr_sink(payload, stream=stream))
    return {
        "ok": any(item["ok"] for item in results),
        "all_ok": all(item["ok"] for item in results),
        "sinks": results,
        "alert": alert,
    }


def emit_disk_full_alert(
    *,
    free_bytes: int,
    required_bytes: int,
    path: Optional[str] = None,
    message: str = "insufficient disk capacity for safe PostgreSQL operation",
    severity: str = "critical",
    details: Optional[Dict[str, Any]] = None,
    file_path: Optional[Path] = None,
    socket_path: Optional[Path] = None,
    stderr: bool = True,
    stream: Optional[TextIO] = None,
    emitted_at: Optional[str] = None,
) -> Dict[str, Any]:
    """Convenience helper for full-disk / insufficient-capacity alarms."""
    alert = build_alert(
        "disk_full",
        severity=severity,
        message=message,
        free_bytes=free_bytes,
        required_bytes=required_bytes,
        path=path,
        details=details,
        emitted_at=emitted_at,
    )
    return emit_alert(
        alert,
        file_path=file_path,
        socket_path=socket_path,
        stderr=stderr,
        stream=stream,
    )
