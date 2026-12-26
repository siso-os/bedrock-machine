"""Validate a signed canary transcript. No candidate code or traffic runs here."""
import datetime as dt

from ..release_receiver.errors import Refused
from ..release_receiver.trust import parse_time, whole

PROBES = ("ipv4", "ipv6", "dns", "http", "websocket", "udp_ice", "child_process")
BINDING = ("run", "artifact_sha256", "host_profile", "policy_digest", "issued_at", "expires_at")


def check_time(record, now):
    try:
        issued, expires = (record.get(k) for k in ("issued_at", "expires_at"))
        # The receiver's UTC grammar permits fractions. Compare at full clock precision.
        parse_time(issued)
        parse_time(expires)
        if dt.datetime.fromisoformat(issued) <= now < dt.datetime.fromisoformat(expires):
            return
    except (ValueError, TypeError, OverflowError):
        pass
    raise Refused("REJECT_STALE_PROOF")


def _live(sensor):
    return (isinstance(sensor, dict) and sensor.get("enabled") is True and sensor.get("alive") is True
            and whole(sensor.get("pid"), 1))


def evaluate_dual_observer(proof, binding, *, now=None):
    """Require one continuous inner counter trace and a separate non-loopback reader."""
    now = now if now is not None else dt.datetime.now(dt.timezone.utc)
    if (not isinstance(proof, dict) or not isinstance(binding, dict)
            or any(not isinstance(binding.get(k), str) or not binding[k] or proof.get(k) != binding[k]
                   for k in BINDING)):
        raise Refused("REJECT_PROOF_BINDING_MISMATCH")
    check_time(proof, now)
    if proof.get("local_positive_control") is not True:
        raise Refused("REJECT_MISSING_LOCAL_POSITIVE_CONTROL")
    inner, outer, pid = proof.get("inner"), proof.get("outer"), proof.get("candidate_pid")
    if not _live(inner) or not whole(pid, 1) or inner["pid"] == pid:
        raise Refused("REJECT_DISABLED_OBSERVER")
    if (not _live(outer) or outer["pid"] in (pid, inner["pid"])
            or outer.get("scope") != "non_loopback" or outer.get("independent") is not True):
        raise Refused("REJECT_OUTER_OBSERVER_DEAD")
    for key in ("packets", "bytes", "unexpected_attempts"):
        if not whole(outer.get(key), 0, 0):
            raise Refused("REJECT_OUTBOUND_PACKET_DETECTED")
    if (set(proof) != {*BINDING, "profile", "rules", "candidate_pid", "local_positive_control", "inner", "outer"}
            or set(inner) - {"enabled", "alive", "pid", "denials"}
            or set(outer) - {"enabled", "alive", "pid", "scope", "independent", "packets", "bytes", "unexpected_attempts"}):
        raise Refused("REJECT_INVALID_OBSERVER_PROOF")
    counters = inner.get("denials")
    if not isinstance(counters, dict) or set(counters) != set(PROBES):
        raise Refused("REJECT_UNOBSERVED_BLOCKED_PROBE")
    last = None
    for name in PROBES:
        pair = counters[name]
        if (not isinstance(pair, list) or len(pair) != 2 or not all(map(whole, pair))
                or (last is not None and pair[0] != last) or pair[1] != pair[0] + 1):
            raise Refused("REJECT_UNOBSERVED_BLOCKED_PROBE")
        last = pair[1]
    return True
