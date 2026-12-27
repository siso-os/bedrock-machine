"""The signed compatibility contract and the trusted read-only probe protocol."""
from __future__ import annotations

import base64
from dataclasses import dataclass
import hashlib
from pathlib import Path
import secrets
import tarfile

from ..local_admission import verify_admission
from ..local_admission.contracts import outside_candidate
from ..local_admission.observer import check_time
from ..pg_recovery.logical import canonical
from ..pg_recovery.proof import SHA
from ..release_receiver import archive, ed25519
from ..release_receiver.disk import sha256_file
from ..release_receiver.errors import Refused
from ..release_receiver.trust import KeyStore, canonical_bytes, read_manifest, strict_json, whole


@dataclass(frozen=True)
class Admission:
    envelope: Path
    rules: Path
    run: str

    def verify(self, receiver, candidate: Path, artifact: Path, expected_sha: str):
        try:
            outside_candidate(self.envelope, candidate)
            evidence = strict_json(self.envelope.read_bytes())
        except (OSError, ValueError, RecursionError):
            raise Refused("REJECT_INVALID_ADMISSION") from None
        result = verify_admission(evidence, run=self.run, host_profile=receiver.profile,
                                  artifact=artifact, candidate=candidate, policy=self.rules,
                                  keys=receiver.keys_file, state=receiver.home.root, now=receiver.now())
        if result["verdict"] != "ADMIT":
            raise Refused(result["reasons"][0])
        # Hashing a large archive can itself use the last seconds of a proof.
        check_time(result, receiver.now())
        if result["artifact_sha256"] != expected_sha:
            raise Refused("REJECT_PROOF_BINDING_MISMATCH")


def compatibility(keys: KeyStore, descriptor: dict, manifest: dict, previous_digest: str | None,
                  source: str, store: str, schema_version: int) -> None:
    if manifest["db_migration_mode"] != "none" or "migrate" in manifest:
        raise Refused("code_only_required")
    try:
        signature = base64.b64decode(descriptor["signature"], validate=True)
    except (ValueError, KeyError, TypeError):
        raise Refused("invalid_compatibility_signature") from None
    if not ed25519.verify(keys.usable(manifest["key_id"]), canonical_bytes(descriptor), signature):
        raise Refused("invalid_compatibility_signature")
    expected = dict(schema="Compatibility.v1", key_id=manifest["key_id"], sequence=manifest["sequence"],
                    manifest_digest=manifest["_digest"], artifact_sha256=manifest["artifact_sha256"],
                    previous_artifact_sha256=previous_digest, source_plan_digest=source, store_plan_digest=store)
    extras = {"schema_min", "schema_max", "old_reader_compatible", "signature", "recovery_set_digest"}
    if (set(descriptor) != expected.keys() | extras or not expected.items() <= descriptor.items()
            or type(descriptor["old_reader_compatible"]) is not bool or not whole(descriptor["sequence"], 1)
            or not all(isinstance(d, str) and SHA.fullmatch(d) for d in (source, store, descriptor["recovery_set_digest"]))
            or not whole(descriptor["schema_min"], 0, schema_version)
            or not whole(descriptor["schema_max"], schema_version)
            or not manifest["min_compatible_schema_version"] <= schema_version <= manifest["schema_version"]):
        raise Refused("incompatible_release")


def signed_tree(receiver, release_id: str, expected_digest: str) -> dict:
    """Recheck prior signed bytes as well as the installed files before handing them a writer grant."""
    directory = receiver.home.releases / release_id
    package = receiver.home.backups / (release_id + ".tar.gz")
    meta = receiver._meta(release_id)
    manifest = read_manifest(canonical(meta["manifest"]), KeyStore.load(receiver.keys_file), receiver.now(), expected_digest)
    if (manifest["_digest"] != expected_digest or manifest["db_migration_mode"] != "none"
            or release_id != f"{manifest['version']}-seq{manifest['sequence']}"
            or package.is_symlink() or directory.is_symlink() or sha256_file(package) != manifest["artifact_sha256"]):
        raise Refused("release_damaged")
    expected = dict(release_id=release_id, manifest_sha256=expected_digest,
                    **{key: manifest[key] for key in ("version", "sequence", "schema_version")})
    if meta["release"] != expected:
        raise Refused("release_damaged")
    entries = archive.inspect(package)
    paths = list(directory.rglob("*"))
    if (any(p.is_symlink() for p in paths) or
            {p.relative_to(directory).as_posix() for p in paths if not p.is_dir()} != set(entries) | {archive.META_NAME}):
        raise Refused("release_damaged")
    with tarfile.open(package, "r:gz") as tar:
        for member in tar:
            if member.isreg():
                path = directory / member.name
                with tar.extractfile(member) as source:
                    if (sha256_file(path) != hashlib.file_digest(source, "sha256").hexdigest()
                            or path.stat().st_mode & 0o777 != (0o755 if member.mode & 0o111 else 0o644)):
                        raise Refused("release_damaged")
    return manifest


def read_only_probe(probe, release_id, artifact_sha256, schema_version):
    """Only a trusted host adapter can attest route results and independent attempt counters."""
    request = dict(nonce=secrets.token_hex(16), release_id=release_id, artifact_sha256=artifact_sha256,
                   schema_version=schema_version, read_only=True, jobs_enabled=False, effects_enabled=False)
    answer = probe(dict(request))
    expected = dict(request, allowed_status=200, denied_status=403, writes=0, job_leases=0, outbound_effects=0)
    if not isinstance(answer, dict) or canonical(answer) != canonical(expected):
        raise Refused("read_only_probe_failed")
