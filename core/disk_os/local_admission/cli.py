"""Verify a signed Admission.v1 offline against an operator's policy and key store."""
import argparse
from pathlib import Path

from ..pg_recovery.logical import canonical
from ..release_receiver.trust import strict_json
from .verifier import verify_admission


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("command", choices=("verify",))
    parser.add_argument("--admission", type=Path, required=True, help="signed JSON envelope")
    parser.add_argument("--run", required=True)
    parser.add_argument("--host-profile", required=True)
    for name in ("artifact", "candidate", "policy", "keys", "state"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--require-openssl", action="store_true", help="refuse without OpenSSL 3 or newer")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    try:
        envelope = strict_json(args.admission.read_bytes())
        result = verify_admission(envelope, run=args.run, host_profile=args.host_profile, artifact=args.artifact,
                                  candidate=args.candidate, policy=args.policy, keys=args.keys, state=args.state,
                                  require_openssl=args.require_openssl)
    except (OSError, ValueError, RecursionError):
        result = {"verdict": "DENY", "reasons": ["REJECT_INVALID_ADMISSION"]}
    print(canonical(result).decode() if args.json else " ".join([result["verdict"], *result["reasons"]]))
    return {"ADMIT": 0, "DENY": 1, "HALT": 4}[result["verdict"]]
