"""Persistent effect hold. Only an operator may reconcile and remove both markers."""
import datetime as dt
import fcntl
from pathlib import Path

from ..release_receiver.disk import Disk
from ..release_receiver.errors import Refused
from ..release_receiver.state import Home, stamp
from .contracts import check_record
from .observer import BINDING, evaluate_dual_observer

SEAL = "ADMISSION_SEALED.json"
DRIFT = {
    "policy_changed": "REJECT_POLICY_CHANGED",
    "observer_stopped": "REJECT_DISABLED_OBSERVER",
    "unexpected_outbound_attempt": "REJECT_OUTBOUND_PACKET_DETECTED",
    "proof_expired": "REJECT_STALE_PROOF",
}


def _present(path):
    # A dangling link also stops admission. Never interpret an I/O error as absence.
    try:
        path.lstat()
        return True
    except FileNotFoundError:
        return False


def held(state):
    return any(_present(state / name) for marker in (SEAL, "OUTBOUND_PAUSED.json")
               for name in (marker, f".{marker}.new"))


def enforce_drift_interlock(admission, event=None, *, state: Path, now=None, disk=None):
    """Check an in-memory verified decision at startup and on every event.

    Hold senders first. A crash between the two publications leaves a durable
    hold, and either marker alone forces the missing one back on the next call.
    """
    now = now if now is not None else dt.datetime.now(dt.timezone.utc)
    disk = disk or Disk()
    home = Home(state, disk)
    seal = state / SEAL
    reason, binding = None, {}
    try:
        check_record(admission)
        binding = {key: admission[key] for key in BINDING}
        evaluate_dual_observer(admission["observer_proof"], admission, now=now)
        if event is not None:
            reason = DRIFT.get(event, "REJECT_UNKNOWN_DRIFT") if isinstance(event, str) else "REJECT_UNKNOWN_DRIFT"
    except Refused as error:
        reason = error.code
    try:
        # Serialize with the receiver so an unrelated hold keeps its history.
        with open(state / ".lock", "a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            if reason is None and not held(state):
                return admission
            reason = reason or "REJECT_PERSISTENT_HOLD"
            if not _present(seal) or not home.pause_file.is_file():
                home.pause(now, "admission_sealed", why=reason)
            if not _present(seal):
                disk.write_json(seal, {"schema": "siso.admission-sealed/1", "verdict": "HALT",
                                       "sealed_at": stamp(now), "reasons": [reason], **binding})
    except (OSError, TypeError, ValueError, KeyError, Refused):
        reason = "REJECT_HOLD_WRITE_FAILED"
    return {**(admission if isinstance(admission, dict) else {}), "verdict": "HALT", "reasons": [reason]}
