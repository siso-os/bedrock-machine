"""Admission.v1 is the payload of a {key_id, admission, signature} envelope."""
import base64
import re
import subprocess
from pathlib import Path

from ..pg_recovery.logical import canonical
from ..pg_recovery.proof import SHA
from ..release_receiver import ed25519
from ..release_receiver.errors import Refused
from ..release_receiver.trust import KeyStore, NAME, canonical_bytes, strict_json
from .observer import BINDING

SCHEMA = "siso.bedrock-machine-admission/1"
FIELDS = {"schema", *BINDING, "observer_proof", "checks", "verdict", "reasons"}
CHECKS = ("profile", "platform_policy", "local_positive_control", "inner_denials", "outer_silence")


def check_record(record):
    if (not isinstance(record, dict) or set(record) != FIELDS or record["schema"] != SCHEMA
            or record["verdict"] not in ("ADMIT", "DENY", "HALT")
            or not isinstance(record["observer_proof"], dict)
            or not isinstance(record["checks"], list) or not isinstance(record["reasons"], list)
            or not all(isinstance(record[k], str) and NAME.fullmatch(record[k]) for k in ("run", "host_profile"))
            or not all(isinstance(record[k], str) and SHA.fullmatch(record[k])
                       for k in ("artifact_sha256", "policy_digest"))):
        raise Refused("REJECT_INVALID_ADMISSION")
    if record["verdict"] != "ADMIT" or record["reasons"] or record["checks"] != list(CHECKS):
        raise Refused("REJECT_NOT_ADMITTED")


def outside_candidate(path: Path, candidate: Path):
    # Check both names. A link inside the release pointing out is still under
    # the candidate's control, as is an outside link pointing back into it.
    if (path.absolute().is_relative_to(candidate.absolute())
            or path.resolve().is_relative_to(candidate.resolve())
            or path.is_symlink() or (path.is_file() and path.stat().st_nlink != 1)):
        raise Refused("REJECT_POLICY_INSIDE_CANDIDATE")


def authenticated(envelope, keys):
    """Use the receiver's strict Ed25519 checks. Here OpenSSL 3+ must also answer."""
    signed = strict_json(canonical(envelope))
    if set(signed) != {"key_id", "admission", "signature"} or not isinstance(signed["signature"], str):
        raise Refused("REJECT_INVALID_SIGNATURE")
    key = KeyStore.load(keys).usable(signed["key_id"])
    try:
        signature = base64.b64decode(signed["signature"], validate=True)
    except ValueError:
        raise Refused("REJECT_INVALID_SIGNATURE") from None
    message = canonical_bytes(signed)
    exe = ed25519._openssl()
    if not exe:
        raise Refused("REJECT_OPENSSL_REQUIRED")
    version = subprocess.run([exe, "version"], capture_output=True, timeout=5, check=True)
    match = re.match(rb"OpenSSL (\d+)\.", version.stdout)
    if not match or int(match[1]) < 3:
        raise Refused("REJECT_OPENSSL_REQUIRED")
    if (not ed25519.verify_pure(key, message, signature)
            or ed25519._verify_openssl(key, message, signature) is not True):
        raise Refused("REJECT_INVALID_SIGNATURE")
    record = signed["admission"]
    check_record(record)
    return record
