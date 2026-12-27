"""Durable Switch.v1 protocol. Only pointers and grants can be reversed."""
from __future__ import annotations

import contextlib
from pathlib import Path
import re
import tempfile

from ..fleet import installed_profile
from ..local_admission.interlock import held
from ..pg_recovery.logical import canonical
from ..pg_recovery.pg import Pg
from ..pg_recovery.proof import digest, verify_binding, verify_set
from ..policy import Policy
from ..production_box import PROFILE
from ..release_receiver import archive
from ..release_receiver.disk import sha256_file
from ..release_receiver.engine import HALTED, Receiver
from ..release_receiver.errors import NeedsHuman, Refused
from ..release_receiver.fetch import Fetcher
from ..release_receiver.trust import KeyStore, read_manifest, strict_json
from . import control
from .contract import Admission, compatibility, read_only_probe, signed_tree

PHASES = ("RECOVER", "VERIFY", "STAGE", "RESTORE_PROVED", "FENCE", "CHECKPOINT", "EXPAND",
          "FLIP_CLOSED", "PROBE_READ_ONLY", "COMMITTED_CLOSED", "OPEN_INTENT", "ACTIVE",
          "JOBS_ENABLED", "EFFECTS_RECONCILED")
POSSIBLE = PHASES[PHASES.index("OPEN_INTENT"):]
STABLE = ("EFFECTS_RECONCILED", "REVERSED")


def grants(rec):
    before = rec["before"]
    off = control.closed(before["writer_epoch"], before["schema_version"])
    active = dict(off, writer_epoch=off["writer_epoch"] + 1, writer=rec["release_id"])
    jobs = dict(active, jobs_enabled=True)
    return off, active, jobs, dict(jobs, effects_enabled=True)


class Supervisor:
    def __init__(self, receiver: Receiver, pg: Pg):
        self.receiver, self.pg, self.home = receiver, pg, receiver.home
        if receiver.db is not None or receiver.library is not None:
            raise Refused("code_only_required")
        self.path = self.home.root / "Switch.v1.json"

    def _save(self, rec, phase, **updates):
        rec.update(phase=phase, **updates)
        self.receiver.disk.write_json(self.path, {**rec, "checksum": digest(rec)})
        self.receiver.disk.tick("switch " + phase)

    def _read(self):
        rec = self.home.read(self.path)
        if rec is not None:
            checksum = rec.pop("checksum", None)
            if rec.get("schema") != "Switch.v1" or checksum != digest(rec):
                raise Refused("switch_record_damaged")
        return rec

    def _pointer(self, name="current"):
        value = self.home.pointer(name)
        path = self.home.root / name
        if path.is_symlink() and (not value or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,63}-seq[0-9]+", value)):
            raise Refused("damaged_pointer")
        return value

    def _halt(self, rec, reason):
        # A failed freeze is still a halt. Reattempt it on every boot and
        # never remove either marker, including after an interrupted halt.
        with contextlib.suppress(Exception):
            primary = self.pg.identity()
            if not rec or primary == rec["primary"]:
                current = control.read(self.pg)
                control.replace(self.pg, primary, current, control.closed(current["writer_epoch"], current["schema_version"]))
        self.home.pause(self.receiver.now(), "halted", why=reason)
        if not self.home.halted_file.exists():
            self.receiver.disk.write_json(self.home.halted_file, {"state": HALTED, "reason": reason})
        if rec and rec.get("phase") != HALTED:
            self._save(rec, HALTED, reason=reason)
        raise NeedsHuman(reason)

    def _check(self, *, dry_run=False):
        """Prove the pointer and server are a reachable pair for the last durable phase."""
        rec = None
        try:
            rec = self._read()
            if self.home.halted_file.exists() or held(self.home.root) or self.home.pending_file.exists():
                raise Refused("persistent_hold")
            pointer, previous = self._pointer(), self._pointer("previous")
            actual = control.read(self.pg)
            if rec is None:
                if (pointer or previous or self.home.state()["highest_sequence"]
                        or actual != control.closed(0, actual["schema_version"])):
                    raise Refused("missing_switch_record")
                return None, actual
            if rec["primary"] != self.pg.identity():
                raise Refused("primary_changed")
            phase = rec["phase"]
            keys = KeyStore.load(self.receiver.keys_file)
            candidate = read_manifest(canonical(rec["manifest"]), keys, self.receiver.now(), rec["manifest_sha256"])
            desc = rec["descriptor"]
            compatibility(keys, desc, candidate, desc["previous_artifact_sha256"], desc["source_plan_digest"],
                          desc["store_plan_digest"], rec["before"]["schema_version"])
            if (candidate["_digest"] != rec["manifest_sha256"] or candidate["sequence"] != rec["sequence"]
                    or rec["release_id"] != f"{candidate['version']}-seq{candidate['sequence']}"):
                raise Refused("wrong_switch_manifest")
            off, active, jobs, enabled = grants(rec)
            old, new, prior = rec["previous"], rec["release_id"], rec["prior_previous_id"]
            allowed = {
                "RECOVER": [rec["before"]], "VERIFY": [rec["before"]], "STAGE": [rec["before"]],
                "RESTORE_PROVED": [rec["before"]], "FENCE": [rec["before"], off],
                "CHECKPOINT": [off], "EXPAND": [off], "FLIP_CLOSED": [off], "PROBE_READ_ONLY": [off],
                "COMMITTED_CLOSED": [off], "OPEN_INTENT": [off, active], "ACTIVE": [active, jobs],
                "JOBS_ENABLED": [jobs], "EFFECTS_RECONCILED": [enabled],
                "REVERSED": [dict(off, writer_epoch=rec["writer_epoch"], writer=old or "")],
            }
            if actual not in allowed.get(phase, []):
                raise Refused("unexpected_writer_grant")
            pairs = [(old, prior)]
            if phase == "FLIP_CLOSED":
                pairs += [(old, old), (new, old)]
            elif phase in ("PROBE_READ_ONLY", "COMMITTED_CLOSED", *POSSIBLE):
                pairs = [(new, old)]
            if (pointer, previous) not in pairs:
                raise Refused("unexpected_code_pointer")
            if phase != "REVERSED" and (rec["possible_writes"] != (phase in POSSIBLE)
                                        or rec["writer_epoch"] != (active if phase in POSSIBLE else off)["writer_epoch"]):
                raise Refused("bad_epoch_record")
            if phase in STABLE or phase == "JOBS_ENABLED":
                if pointer:
                    key = "previous_digest" if phase == "REVERSED" else "manifest_sha256"
                    signed_tree(self.receiver, pointer, rec[key])
                if self.home.state()["highest_sequence"] < rec["sequence"]:
                    raise Refused("lost_sequence")
            return rec, actual
        except Exception as error:
            if dry_run:
                raise Refused("unsafe_switch_state") from error
            self._halt(rec, getattr(error, "code", "ambiguous_switch"))

    def apply(self, *, manifest: Path, artifact: Path, descriptor: Path, source_plan: Path,
              store_plan: Path, recovery: Path, files: Path, probe, dry_run=False,
              admission: Admission | None = None, disk_policy: Path | None = None):
        r = self.receiver
        with contextlib.ExitStack() as stack:
            if not dry_run:
                stack.enter_context(r._alone(postgres=True))
            prior, before = self._check(dry_run=dry_run)
            if prior and prior["phase"] not in STABLE:
                raise Refused("recover_first")
            policy = Policy.load(disk_policy, strict=True)
            if installed_profile() == PROFILE and policy.profile != PROFILE:
                raise Refused("production_policy_required")
            if policy.require_admission and admission is None:
                raise Refused("admission_required")
            if policy.profile == PROFILE:
                data = Path(self.pg.sql("SHOW data_directory"))
                for path in (data, data / "pg_wal", recovery, files, self.home.root):
                    if policy.classify(str(path.resolve()))[0] != "L0":
                        raise Refused("unprotected_production_path")
            keys = KeyStore.load(r.keys_file)
            raw = manifest.read_bytes()
            signed = read_manifest(raw, keys, r.now())
            state = self.home.state()
            if signed["sequence"] <= state["highest_sequence"]:
                raise Refused("sequence_not_newer")
            r._check_host(signed, state)
            previous = self._pointer()
            previous_digest = None
            previous_artifact = None
            if previous:
                previous_digest = prior["previous_digest" if prior["phase"] == "REVERSED" else "manifest_sha256"]
                previous_artifact = signed_tree(r, previous, previous_digest)["artifact_sha256"]
            desc = strict_json(descriptor.read_bytes())
            compatibility(keys, desc, signed, previous_artifact, sha256_file(source_plan),
                          sha256_file(store_plan), before["schema_version"])
            scratch = stack.enter_context(tempfile.TemporaryDirectory(dir=None if dry_run else self.home.incoming))
            package, _ = r._get_artifact(Path(scratch), Fetcher([], True, None), artifact, signed)
            r._check_space(signed, sum(archive.inspect(package).values()))
            if admission is not None:
                admission.verify(r, Path(scratch), package, signed["artifact_sha256"])
            proof = verify_set(self.pg, recovery, files, desc["recovery_set_digest"])
            release = f"{signed['version']}-seq{signed['sequence']}"
            if dry_run:
                return {"action": "would_switch", "release_id": release}
            primary = {key: proof[key] for key in ("system_identifier", "timeline", "database")}
            rec = dict(schema="Switch.v1", before=before, primary=primary, release_id=release,
                       sequence=signed["sequence"], version=signed["version"], manifest_sha256=signed["_digest"],
                       manifest=strict_json(raw), schema_version=signed["schema_version"],
                       previous=previous, previous_digest=previous_digest, prior_previous_id=self._pointer("previous"),
                       descriptor=desc, writer_epoch=before["writer_epoch"], possible_writes=False)
            self._save(rec, "RECOVER")
            try:
                self._save(rec, "VERIFY")
                self.home.burn(r.now(), rec["sequence"], release)
                self._save(rec, "STAGE")
                r._stage(rec, rec["manifest"], package)
                r.disk.copy_file(package, self.home.backups / (release + ".tar.gz"))
                r.disk.sync_path(self.home.backups)
                self._save(rec, "RESTORE_PROVED")
                self._activate(rec, proof, files, probe, admission)
            except Exception:
                self._reverse(*self._check())
                raise
            return self._receipt(rec)

    def _activate(self, rec, proof, files, probe, admission):
        off, active, jobs, _ = grants(rec)
        r, primary = self.receiver, rec["primary"]
        self._save(rec, "FENCE")
        control.replace(self.pg, primary, rec["before"], off)
        self._save(rec, "CHECKPOINT")
        verify_binding(self.pg, proof, files)
        self._save(rec, "EXPAND")  # Code-only profile: no migration command exists here.
        self._save(rec, "FLIP_CLOSED")
        r._flip({**rec, "previous": self.receiver._summary(rec["previous"])})
        self._save(rec, "PROBE_READ_ONLY")
        installed = signed_tree(r, rec["release_id"], rec["manifest_sha256"])
        read_only_probe(probe, rec["release_id"], installed["artifact_sha256"], off["schema_version"])
        self._check()
        signed_tree(r, rec["release_id"], rec["manifest_sha256"])
        self._save(rec, "COMMITTED_CLOSED")
        self._store_pointers(rec)
        # The probe and pointer writes may outlive a proof. Re-read the
        # envelope, host rules and installed archive while still fenced.
        if admission is not None:
            release = rec["release_id"]
            admission.verify(r, self.home.releases / release, self.home.backups / (release + ".tar.gz"),
                             installed["artifact_sha256"])
        if held(self.home.root):
            raise Refused("persistent_hold")
        self._save(rec, "OPEN_INTENT", possible_writes=True, writer_epoch=active["writer_epoch"])
        control.replace(self.pg, primary, off, active)
        r.disk.tick("switch GRANTED")
        self._save(rec, "ACTIVE")
        control.replace(self.pg, primary, active, jobs)
        self._save(rec, "JOBS_ENABLED")

    def _store_pointers(self, rec):
        self.home.save_state(self.receiver.now(), highest=rec["sequence"], active=self.receiver._summary(self._pointer()),
                             previous=self.receiver._summary(self._pointer("previous")),
                             db_schema_version=rec["before"]["schema_version"])

    def _reverse(self, rec, actual):
        """No restore path. Drain the candidate, then re-authorize only the signed prior tree."""
        try:
            previous, primary = rec["previous"], rec["primary"]
            epoch = rec["writer_epoch"] + int(rec["possible_writes"])
            off = control.closed(actual["writer_epoch"], actual["schema_version"])
            self._save(rec, "REVERSING")
            control.replace(self.pg, primary, actual, off)
            if rec["possible_writes"] and (not previous or rec["descriptor"]["old_reader_compatible"] is not True):
                raise Refused("old_reader_incompatible")
            if previous:
                old = signed_tree(self.receiver, previous, rec["previous_digest"])
                if (old["artifact_sha256"] != rec["descriptor"]["previous_artifact_sha256"]
                        or not old["min_compatible_schema_version"] <= off["schema_version"] <= old["schema_version"]):
                    raise Refused("old_reader_incompatible")
            self.home.point("current", previous)
            self.home.point("previous", rec["prior_previous_id"])
            self._store_pointers(rec)
            control.replace(self.pg, primary, off, dict(off, writer_epoch=epoch, writer=previous or ""))
            self._save(rec, "REVERSED", writer_epoch=epoch)
            return self._receipt(rec)
        except Exception as error:
            self._halt(rec, getattr(error, "code", "reversal_failed"))

    @staticmethod
    def _receipt(rec):
        return {"action": rec["phase"], "writer_epoch": rec["writer_epoch"], "possible_writes": rec["possible_writes"]}

    def recover(self):
        with self.receiver._alone(postgres=True):
            rec, actual = self._check()
            if rec is None:
                return {"action": "empty"}
            if rec["phase"] in STABLE:
                return self._receipt(rec)
            return self._reverse(rec, actual)

    def reverse(self):
        with self.receiver._alone(postgres=True):
            rec, actual = self._check()
            if not rec or rec["phase"] not in ("EFFECTS_RECONCILED", "JOBS_ENABLED"):
                raise Refused("no_active_candidate")
            return self._reverse(rec, actual)

    def reconcile(self, writer_epoch: int):
        """Explicit acknowledgement from the trusted outbox reconciler for this grant only."""
        with self.receiver._alone(postgres=True):
            rec, actual = self._check()
            if not rec or rec["phase"] != "JOBS_ENABLED" or rec["writer_epoch"] != writer_epoch:
                raise Refused("stale_reconciliation")
            self._save(rec, "RECONCILING")
            control.replace(self.pg, rec["primary"], actual, grants(rec)[3])
            self._save(rec, "EFFECTS_RECONCILED")
            return self._receipt(rec)
