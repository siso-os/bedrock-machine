"""Recompute admission from trusted local paths and signed observations."""
import hashlib
from pathlib import Path
import subprocess

from ..release_receiver.disk import sha256_file
from ..release_receiver.errors import Refused
from .adapters import parse_platform_policy
from .contracts import authenticated, outside_candidate
from .interlock import held
from .observer import evaluate_dual_observer
from .profile import validate_profile


def verify_admission(envelope, *, run: str, host_profile: str, artifact: Path, candidate: Path,
                     policy: Path, keys: Path, state: Path, now=None, require_openssl=False):
    """The caller supplies the run, host identity and operator-controlled paths independently."""
    record = {}
    try:
        if not candidate.is_dir() or not state.is_dir() or not all(p.is_file() for p in (artifact, policy, keys)):
            raise Refused("REJECT_INVALID_ADMISSION")
        for path in (policy, keys, state):
            outside_candidate(path, candidate)
        if held(state):
            return {"verdict": "HALT", "reasons": ["REJECT_PERSISTENT_HOLD"]}
        record = authenticated(envelope, keys, require_openssl=require_openssl)
        raw = policy.read_bytes()
        expected = dict(run=run, host_profile=host_profile, artifact_sha256=sha256_file(artifact),
                        policy_digest=hashlib.sha256(raw).hexdigest())
        if not expected.items() <= record.items():
            raise Refused("REJECT_PROOF_BINDING_MISMATCH")
        proof = record["observer_proof"]
        profile = proof.get("profile")
        validate_profile(profile)
        parse_platform_policy(profile["platform"], raw.decode("utf-8"))
        parse_platform_policy(profile["platform"], proof.get("rules"))
        if proof["rules"].encode() != raw:
            raise Refused("REJECT_PROOF_BINDING_MISMATCH")
        evaluate_dual_observer(proof, record, now=now)
        if held(state):
            return {**record, "verdict": "HALT", "reasons": ["REJECT_PERSISTENT_HOLD"]}
        return record
    except Refused as error:
        reason = error.code
    except (OSError, ValueError, TypeError, RecursionError, subprocess.SubprocessError):
        reason = "REJECT_INVALID_ADMISSION"
    return {**record, "verdict": "DENY", "reasons": [reason]}
