"""Who may take a release, and when. The signed rollout record holds the facts; `decide` is the only reader of them.

    ring 0 our own machines -> ring 1 trials -> ring 2 one client in ten -> ring 3 everybody

A ring opens after every ring before it was open for its soak time, sent enough reports and stayed under the fault limit.
Silence is not health: a ring that sent nothing holds the next one. Too many faults in any ring stop the release for all.
"""
from __future__ import annotations

import datetime as dt
import re
from typing import Any, Dict, Iterable, Optional

from ..release_receiver.errors import Refused
from ..release_receiver.state import stamp
from ..release_receiver.trust import KeyStore, parse_time, read_signed, whole
from .contract import CHANNEL, PACK, RELEASE, RINGS, Json

SCHEMA = "siso.agency-rollout/1"
FIELDS = frozenset(("schema", "key_id", "channel", "version", "sequence", "revision", "issued_at", "expires_at", "manifests", "packs",
                    "max_fault_bp", "halted", "rings", "signature"))
RING_FIELDS = frozenset(("opened_at", "soak_hours", "min_reports", "reports", "faults"))
MAX_LIFE = dt.timedelta(days=7)  # an old record that still says "healthy" can be replayed for no longer than this
_TARGET = re.compile(r"(?:linux|darwin)-(?:x86_64|arm64)")
_SHA256 = re.compile(r"[0-9a-f]{64}")


def _text(pattern: str, value: Any) -> bool:
    return isinstance(value, str) and bool(re.fullmatch(pattern, value))


def _time(value: Any, field: str) -> dt.datetime:
    try:
        return parse_time(value)
    except ValueError:
        raise Refused("rollout_invalid", field=field) from None


def check(rollout: Json) -> Json:
    """The shape of a rollout record, signed or still a draft."""
    missing, unknown = FIELDS - set(rollout) - {"signature"}, set(rollout) - FIELDS
    if missing or unknown:
        raise Refused("rollout_invalid", missing=sorted(missing), unknown=sorted(unknown))
    manifests, packs, rings = rollout["manifests"], rollout["packs"], rollout["rings"]
    good = {
        "schema": rollout["schema"] == SCHEMA,
        "key_id": isinstance(rollout["key_id"], str),
        "channel": _text(CHANNEL, rollout["channel"]),
        "version": _text(RELEASE, rollout["version"]),
        "sequence": whole(rollout["sequence"], 1),
        "revision": whole(rollout["revision"], 1),
        "manifests": isinstance(manifests, dict) and bool(manifests) and all(
            _TARGET.fullmatch(target) and isinstance(sha, str) and _SHA256.fullmatch(sha) for target, sha in manifests.items()),
        "packs": isinstance(packs, list) and len(packs) <= 256 and all(_text(PACK, pack) for pack in packs),
        "max_fault_bp": whole(rollout["max_fault_bp"], 0, 10_000),
        "halted": type(rollout["halted"]) is bool,
        "rings": isinstance(rings, list) and len(rings) == len(RINGS) and all(
            isinstance(ring, dict) and set(ring) == RING_FIELDS and whole(ring["soak_hours"], 1, 24 * 90)
            and whole(ring["min_reports"], 1) and whole(ring["reports"]) and whole(ring["faults"]) for ring in rings),
    }
    for field, fine in good.items():
        if not fine:
            raise Refused("rollout_invalid", field=field)
    for ring in rings:
        if ring["opened_at"] is not None:
            _time(ring["opened_at"], "opened_at")
    issued, expires = _time(rollout["issued_at"], "issued_at"), _time(rollout["expires_at"], "expires_at")
    if not issued < expires <= issued + MAX_LIFE:
        raise Refused("rollout_invalid", field="expires_at", why=f"must end within {MAX_LIFE.days} days of issued_at")
    return rollout


def read_rollout(raw: bytes, keys: KeyStore, now: dt.datetime, channel: str) -> Json:
    rollout = check(read_signed(raw, keys, SCHEMA, "rollout"))
    if rollout["channel"] != channel:
        raise Refused("wrong_channel", rollout=rollout["channel"], machine=channel)
    if parse_time(rollout["expires_at"]) <= now:
        raise Refused("rollout_expired", expires_at=rollout["expires_at"])
    return rollout


def elevated(ring: Json, max_fault_bp: int) -> bool:
    """Faulty reports for every ten thousand good ones. Faults from a ring that never said it was well count in full."""
    return bool(ring["faults"] * 10_000 > max_fault_bp * max(ring["reports"], 1))


def _stopped(rollout: Json) -> Optional[Json]:
    for number, ring in enumerate(rollout["rings"]):
        if elevated(ring, rollout["max_fault_bp"]):
            return {"why": "halted_by_faults", "at_ring": number}
    return {"why": "halted"} if rollout["halted"] else None


def _behind(rollout: Json, ring: int, now: dt.datetime) -> Optional[Json]:
    """The first earlier ring that is not proven yet."""
    for number, earlier in enumerate(rollout["rings"][:ring]):
        if earlier["opened_at"] is None:
            return {"why": "earlier_ring_not_open", "at_ring": number}
        until = parse_time(earlier["opened_at"]) + dt.timedelta(hours=earlier["soak_hours"])
        if now < until:
            return {"why": "soaking", "at_ring": number, "until": stamp(until)}
        if earlier["reports"] < earlier["min_reports"]:
            return {"why": "too_few_reports", "at_ring": number}
    return None


def decide(rollout: Json, ring: int, now: dt.datetime) -> Json:
    """`{"eligible": True}`, or why this ring must wait and which ring it waits for."""
    if type(ring) is not int or ring not in RINGS:
        raise Refused("ring_unknown")
    held = _stopped(rollout) or _behind(rollout, ring, now)
    opened = rollout["rings"][ring]["opened_at"]
    if not held and (opened is None or parse_time(opened) > now):
        held = {"why": "ring_not_open", "at_ring": ring}
    return {"eligible": held is None, **(held or {})}


def advance(rollout: Json, reports: Iterable[Json], now: dt.datetime, life: dt.timedelta = dt.timedelta(days=1)) -> Json:
    """The next unsigned record, from every report so far: count again, stop on faults, or open at most one more ring.

    A halt stays. Only a new release, with its own sequence, starts again."""
    check(rollout)
    rings = [{**ring, "reports": 0, "faults": 0} for ring in rollout["rings"]]
    for report in reports:
        ring = rings[report["ring"]]
        if report["release_version"] != rollout["version"] or ring["opened_at"] is None:
            continue
        if parse_time(report["window_start"]) + dt.timedelta(hours=1) > parse_time(ring["opened_at"]):
            ring["faults" if report["count"] else "reports"] += 1
    fresh: Dict[str, Any] = {key: value for key, value in rollout.items() if key != "signature"}
    fresh.update(rings=rings, revision=rollout["revision"] + 1, issued_at=stamp(now), expires_at=stamp(now + life))
    fresh["halted"] = _stopped(fresh) is not None
    shut = next((number for number in RINGS if rings[number]["opened_at"] is None), None)
    if not fresh["halted"] and shut is not None and _behind(fresh, shut, now) is None:
        rings[shut]["opened_at"] = stamp(now)
    return check(fresh)
