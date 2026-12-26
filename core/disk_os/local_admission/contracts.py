"""Admission.v1 is the payload of a {key_id, admission, signature} envelope."""
import base64
import functools
import re
import subprocess
import tempfile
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


# Stock macOS ships LibreSSL, which cannot check Ed25519. Homebrew's keg-only openssl@3 stays off PATH.
OPENSSL3 = ("/opt/homebrew/opt/openssl@3/bin/openssl", "/usr/local/opt/openssl@3/bin/openssl")


@functools.lru_cache(maxsize=None)
def _is_openssl3(exe: str) -> bool:
    try:
        version = subprocess.run([exe, "version"], capture_output=True, text=True, timeout=5).stdout
        usage = subprocess.run([exe, "pkeyutl", "-help"], capture_output=True, text=True, timeout=5)
    except (OSError, subprocess.SubprocessError):
        return False
    match = re.match(r"OpenSSL (\d+)\.", version)
    return bool(match) and int(match[1]) >= 3 and "-rawin" in usage.stdout + usage.stderr


def _openssl3():
    """The first OpenSSL 3 or newer that can check Ed25519: the receiver's, then Homebrew's. None without one."""
    return next((exe for exe in (ed25519._openssl(), *OPENSSL3) if exe and _is_openssl3(exe)), None)


def _verify_openssl3(exe, public_key, message, signature):
    """ed25519._verify_openssl run with exactly this binary. None when it cannot answer."""
    with tempfile.TemporaryDirectory(prefix="siso-verify-") as folder:
        key, text, sig = (Path(folder) / name for name in ("key.der", "message", "signature"))
        key.write_bytes(ed25519.SPKI_PREFIX + public_key)
        text.write_bytes(message)
        sig.write_bytes(signature)
        try:
            done = subprocess.run([exe, "pkeyutl", "-verify", "-pubin", "-keyform", "DER", "-inkey", str(key), "-rawin",
                                   "-in", str(text), "-sigfile", str(sig)], capture_output=True, timeout=10)
        except (OSError, subprocess.SubprocessError):
            return None
    return done.returncode == 0


def authenticated(envelope, keys, *, require_openssl=False):
    """The receiver's strict RFC 8032 check decides. An OpenSSL 3 that is present must agree, so it can
    only turn a yes into a no. require_openssl refuses on a machine without one."""
    signed = strict_json(canonical(envelope))
    if set(signed) != {"key_id", "admission", "signature"} or not isinstance(signed["signature"], str):
        raise Refused("REJECT_INVALID_SIGNATURE")
    key = KeyStore.load(keys).usable(signed["key_id"])
    try:
        signature = base64.b64decode(signed["signature"], validate=True)
    except ValueError:
        raise Refused("REJECT_INVALID_SIGNATURE") from None
    message = canonical_bytes(signed)
    exe = _openssl3()
    if exe is None and require_openssl:
        raise Refused("REJECT_OPENSSL_REQUIRED")
    if (not ed25519.verify_pure(key, message, signature)
            or (exe is not None and _verify_openssl3(exe, key, message, signature) is not True)):
        raise Refused("REJECT_INVALID_SIGNATURE")
    record = signed["admission"]
    check_record(record)
    return record
