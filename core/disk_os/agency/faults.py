"""The only thing that may leave a client's machine: eight fields, each from a closed list, a hash or a whole number.

Nothing is cleaned up and sent anyway. A value that does not fit its field stops the whole report, and the refusal names the
field and the kind of problem, never the value. What a program said in words (messages, SQL, paths) is dropped on the machine
before hashing: a hash of an email address can be guessed back.
"""
from __future__ import annotations

import contextlib
import datetime as dt
import fcntl
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
from typing import Any, Dict, Iterable, Iterator, List, Optional, Sequence
import urllib.error
import urllib.parse
import urllib.request

from ..release_receiver.disk import Disk
from ..release_receiver.errors import Refused
from ..release_receiver.fetch import SOCKET_TIMEOUT_S, check_url
from ..release_receiver.trust import strict_json, whole
from .contract import PACK, RELEASE, RINGS, Json

FIELDS = frozenset(("release_version", "ring", "os_pack_ids", "fault_fingerprint", "error_code", "count", "window_start", "health_ints"))
HEALTH = {"uptime_h": 200_000, "latency_bucket": 9, "status_code": 599}
LATENCY_MS = (0, 50, 100, 250, 500, 1_000, 2_500, 5_000, 10_000)  # bucket 0 is "not measured", 9 is slower than all of these
NO_FAULT = "0" * 64
ERROR_CODES = frozenset((
    "NONE", "APP_CRASH", "UNHANDLED_EXCEPTION", "RULE_VIOLATION", "DATABASE_ERROR", "HTTP_SERVER_ERROR", "TIMEOUT", "OUT_OF_MEMORY",
    "DISK_FULL", "DEPENDENCY_DOWN", "OWN_CODE_ERROR", "RELEASE_REFUSED", "REHEARSAL_FAILED", "UPGRADE_ROLLED_BACK", "UPGRADE_HALTED"))
MAX_COUNT, MAX_BYTES, MAX_SPOOL_BYTES = 1_000_000, 4096, 1 << 20
_SHA256 = re.compile(r"[0-9a-f]{64}")
_WINDOW = re.compile(r"20[0-9]{2}-[01][0-9]-[0-3][0-9]T[0-2][0-9]:00:00Z")  # the hour and no closer
_KINDS = (  # only to say what was wrong; the closed fields below are what keeps it out
    ("email", re.compile(r"[^\s@]+@[^\s@]+\.[^\s@]+")),
    ("url", re.compile(r"(?i)\b[a-z][a-z0-9+.-]*://|[?&][\w.-]+=")),
    ("sql", re.compile(r"(?i)\b(?:select\b.+\bfrom|insert\s+into|update\b.+\bset|delete\s+from|(?:create|alter|drop)\s+table)\b")),
    ("phone", re.compile(r"\+?\(?\d(?:[\s().-]{0,3}\d){7,14}")),
    ("free_text", re.compile(r"\S\s+\S")),
)
_PYTHON = re.compile(r'File "([^"\n]+)", line \d+, in ([\w<>.]+)')
_SCRIPT = re.compile(r"^\s*at (?:async )?(?:(?:new )?([\w$.<>]+)[^(\n]*\()?([^()\n]+?):\d+:\d+\)?\s*$", re.M)
_TYPE = re.compile(r"^(?:Uncaught )?([A-Za-z_$][\w$.]{0,120}?(?:Error|Exception|Exit|Interrupt))(?=:|\s*$)", re.M)
_RULE = re.compile(r"[A-Za-z][A-Za-z0-9]*(?:[._/-][A-Za-z][A-Za-z0-9]*){0,11}")
_OWN = re.compile(r"[/\\]own(?:-[0-9a-f]+)?[/\\]")


def kind_of(value: Any) -> str:
    """What a refused value looks like. The value itself is never repeated."""
    text = value if isinstance(value, str) else json.dumps(value, default=str)
    return next((kind for kind, pattern in _KINDS if pattern.search(text)), "not_allowed")


def validate(report: Any, packs: Optional[Iterable[str]] = None) -> Json:
    """The report unchanged, or a refusal. With `packs`, a pack id outside the signed list is refused too."""
    if not isinstance(report, dict):
        raise Refused("report_refused", field="report", kind="not_allowed")
    for name in report:
        if name not in FIELDS:
            raise Refused("report_refused", field="unknown_key", kind=kind_of(name))
    for name in sorted(FIELDS - set(report)):
        raise Refused("report_refused", field=name, kind="missing")
    ids, health, known = report["os_pack_ids"], report["health_ints"], None if packs is None else frozenset(packs)
    quiet = report["count"] == 0
    good = {
        "release_version": isinstance(report["release_version"], str) and re.fullmatch(RELEASE, report["release_version"]),
        "ring": whole(report["ring"], RINGS[0], RINGS[-1]),
        "os_pack_ids": isinstance(ids, list) and len(ids) <= 64 and all(isinstance(one, str) and re.fullmatch(PACK, one) for one in ids)
        and ids == sorted(set(ids)) and (known is None or known.issuperset(ids)),
        "fault_fingerprint": isinstance(report["fault_fingerprint"], str) and _SHA256.fullmatch(report["fault_fingerprint"])
        and (report["fault_fingerprint"] == NO_FAULT) == quiet,
        "error_code": isinstance(report["error_code"], str) and report["error_code"] in ERROR_CODES
        and (report["error_code"] == "NONE") == quiet,
        "count": whole(report["count"], 0, MAX_COUNT),
        "window_start": isinstance(report["window_start"], str) and _WINDOW.fullmatch(report["window_start"]),
        "health_ints": isinstance(health, dict) and set(health) == set(HEALTH)
        and all(whole(health[name], 0, most) for name, most in HEALTH.items()),
    }
    for name, fine in good.items():
        if not fine:
            raise Refused("report_refused", field=name, kind=kind_of(report[name]))
    return report


def parse(raw: bytes, packs: Optional[Iterable[str]] = None) -> Json:
    """Bytes from outside. Repeated keys, fractions and NaN are refused before any field is read."""
    try:
        if len(raw) > MAX_BYTES:
            raise ValueError("too large")
        report = strict_json(raw)
    except (ValueError, RecursionError):
        raise Refused("report_refused", field="report", kind="unreadable") from None
    return validate(report, packs)


def encode(report: Json, packs: Optional[Iterable[str]] = None) -> bytes:
    return json.dumps(validate(report, packs), sort_keys=True, separators=(",", ":")).encode("ascii")


def fingerprint(text: str) -> str:
    """One hash for one fault on every machine: the error type and the functions it went through, or one rule code.

    Messages, folders and line numbers are left out, and the client's own code is only ever called `own`."""
    frames = [(path, name) for path, name in _PYTHON.findall(text)] or [(path, name) for name, path in _SCRIPT.findall(text)]
    steps = ["own" if _OWN.search(path) else path.replace("\\", "/").rsplit("/", 1)[-1] + ":" + (name or "?") for path, name in frames[:40]]
    types = _TYPE.findall(text)
    if steps or types:
        shape = ["stack", types[-1] if types else "?", *steps]
    elif len(text.strip()) <= 96 and _RULE.fullmatch(text.strip()):
        shape = ["rule", text.strip()]
    else:
        raise Refused("fault_not_recognised", kind=kind_of(text), why="give a stack trace or one rule code, not words")
    return hashlib.sha256("\n".join(shape).encode()).hexdigest()


def hour(now: dt.datetime) -> str:
    return now.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:00:00Z")


def latency_bucket(milliseconds: Optional[int]) -> int:
    return 0 if milliseconds is None else next((n for n, most in enumerate(LATENCY_MS) if n and milliseconds <= most), 9)


def make(version: str, ring: int, packs: Sequence[str], known: Iterable[str], now: dt.datetime, *, code: str = "NONE",
         fault: str = NO_FAULT, count: int = 0, health: Optional[Dict[str, int]] = None) -> Json:
    """A pack that is not in the signed release list is left out: a private pack may be named after its client."""
    known = frozenset(known)
    return validate({"release_version": version, "ring": ring, "os_pack_ids": sorted(known.intersection(packs)), "fault_fingerprint": fault,
                     "error_code": code, "count": count, "window_start": hour(now), "health_ints": {**dict.fromkeys(HEALTH, 0), **(health or {})}},
                    known)


class Spool:
    """Faults wait here until somebody sends them. Only finished, valid reports are ever written down."""

    def __init__(self, folder: Path, disk: Disk) -> None:
        self.folder, self.disk = folder, disk
        self.waiting, self.sending, self.last = (folder / name for name in ("faults.jsonl", "sending.jsonl", "last-heartbeat.json"))

    @contextlib.contextmanager
    def _lock(self, name: str, wait: bool) -> Iterator[None]:
        self.disk.mkdir(self.folder, 0o700)
        fd = os.open(self.folder / name, os.O_RDWR | os.O_CREAT, 0o600)
        try:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | (0 if wait else fcntl.LOCK_NB))
            except BlockingIOError:
                raise Refused("another_run_is_active") from None
            yield
        finally:
            os.close(fd)

    def record(self, report: Json) -> None:
        validate(report)
        with self._lock(".write.lock", True):
            if self.waiting.exists() and self.waiting.stat().st_size > MAX_SPOOL_BYTES:
                raise Refused("fault_spool_full", why="send the waiting reports")
            self.disk.append_line(self.waiting, report)

    def _gather(self) -> List[Json]:
        """Same fault, same hour: one report with the sum. A line torn by a power cut is left out.

        A cut inside `flush` may count faults twice, never lose one."""
        lines = []
        for path in (self.sending, self.waiting):
            if path.exists():
                lines += path.read_bytes().splitlines()
        sums: Dict[str, Json] = {}
        for line in lines:
            try:
                report = parse(line)
            except Refused:
                continue
            same = sums.setdefault(json.dumps({**report, "count": 0}, sort_keys=True), {**report, "count": 0})
            same["count"] = min(MAX_COUNT, same["count"] + report["count"])
        return list(sums.values())

    def peek(self) -> List[Json]:
        return self._gather()

    def flush(self, heartbeat: Json, send: Any) -> int:
        """Send what waits, then the heartbeat, at most one an hour. What could not be sent is kept for the next run."""
        with self._lock(".send.lock", False):
            with self._lock(".write.lock", True):
                left = self._gather()
                self._keep(left)
                self.disk.unlink(self.waiting)
            sent = 0
            try:
                while left:
                    send(left[0])
                    left.pop(0)
                    sent += 1
            finally:
                self._keep(left)
            stamp = {"release_version": heartbeat["release_version"], "window_start": heartbeat["window_start"]}
            if not self.last.exists() or json.loads(self.last.read_bytes()) != stamp:
                send(heartbeat)
                self.disk.write_json(self.last, stamp)
                sent += 1
        return sent

    def _keep(self, reports: List[Json]) -> None:
        temp = self.sending.with_suffix(".tmp")
        temp.write_bytes(b"".join(encode(report) + b"\n" for report in reports))
        self.disk.sync_path(temp)
        os.replace(temp, self.sending)
        self.disk.sync_path(self.folder)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any) -> None:
        return None


def post(url: str, report: Json, packs: Iterable[str], *, production: bool = True) -> None:
    """One report to one fixed address. The bytes that go out are the bytes that were checked."""
    check_url(url, production)
    if urllib.parse.urlsplit(url).query or urllib.parse.urlsplit(url).fragment:
        raise Refused("source_url_invalid")
    body = encode(report, packs)
    parse(body, packs)
    request = urllib.request.Request(url, data=body, method="POST", headers={"Content-Type": "application/json", "User-Agent": "siso-agency"})
    try:
        with urllib.request.build_opener(_NoRedirect).open(request, timeout=SOCKET_TIMEOUT_S):
            pass
    except urllib.error.HTTPError as error:
        error.close()
        raise Refused("report_not_sent", status=error.code) from None
    except (OSError, ValueError, http.client.HTTPException) as error:
        raise Refused("report_not_sent", why=type(error).__name__) from None
