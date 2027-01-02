"""Each bug below is put into a copy of the release receiver. The named test must then fail.

A test that still passes with the bug in place guards nothing. Every bug removes one promise the receiver makes about
signatures, sequence numbers or live data.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RECEIVER = "core/disk_os/release_receiver"
BUGS = (  # what is broken, file, text to find, text to put there, the test that must notice
    ("a bad signature is accepted", "trust.py", "if not ed25519.verify(public_key, canonical_bytes(manifest), raw_signature):",
     "if False:", "Trust.test_bad_releases_change_nothing_and_use_up_no_number"),
    ("a revoked key works under a new name", "trust.py", 'if any(other["status"] == "revoked" and', "if any(False and",
     "Trust.test_a_revoked_key_stays_revoked_under_a_new_name"),
    ("a key file anyone can write is trusted", "trust.py", "if path.stat().st_mode & stat.S_IWOTH:", "if False:",
     "Trust.test_a_key_store_others_can_write_is_not_trusted"),
    ("a used sequence number is accepted again", "engine.py", 'manifest["sequence"] <= state["highest_sequence"]:',
     'manifest["sequence"] < 0:', "Sequence.test_a_failed_install_uses_up_its_number_for_good"),
    ("an archive may write outside its folder", "archive.py", 'or ".." in parts', "",
     "Trust.test_an_archive_cannot_leave_its_folder"),
    ("a development address is a source", "fetch.py", 'raise Refused("development_source_refused", host=host)', "pass",
     "Sources.test_development_and_plain_addresses_are_refused_in_production"),
    ("an order taken after the update is overwritten", "engine.py", "if db not in self._expected(rec) or not mine:", "if False:",
     "Data.test_a_write_after_the_flip_is_never_overwritten"),
    ("a damaged backup is put back", "engine.py", '!= rec["snapshot"]["pre_flip_db_sha256"]:', "is None:",
     "Data.test_a_damaged_backup_is_not_put_back"),
    ("messages go out again after a restore", "engine.py", 'self.home.pause(self.now(), "data_restored",', "dict(",
     "People.test_sending_stays_off_until_somebody_reconciled"),
    ("old code is put on a newer database", "engine.py", 'raise Refused("schema_older_than_database", database=have, manifest=new)',
     "pass", "Data.test_code_older_than_the_database_is_refused"),
    ("a release with no way back installs unasked", "engine.py", "if why and auto_rollback and not allow_breaking_stop:", "if False:",
     "Data.test_a_breaking_release_needs_a_person_first_and_stops_instead_of_going_back"),
)
ENROLL_BUGS = (  # planted sequence-monotonicity faults in ops/client_enroll.py
    ("a failed client-enroll frees its sequence number on rollback", "client_enroll.py",
     '"highest_sequence": burned_highest,  # monotonic: failed release burns its sequence',
     '"highest_sequence": previous_sequence if restored_version else 0,',
     "TestClientEnrollAndHealth.test_failed_and_rolled_back_releases_burn_sequence_monotonically"),
    ("a crashed client-enroll frees its sequence number on PENDING recovery", "client_enroll.py",
     '"highest_sequence": burned_highest,  # monotonic: interrupted activation burns its sequence',
     '"highest_sequence": restored_sequence,',
     "TestClientEnrollAndHealth.test_failed_and_rolled_back_releases_burn_sequence_monotonically"),
    ("a manual client-enroll rollback frees its sequence number", "client_enroll.py",
     '"highest_sequence": burned_highest,  # monotonic: manual rollback never frees a sequence',
     '"highest_sequence": restored_seq,',
     "TestClientEnrollAndHealth.test_failed_and_rolled_back_releases_burn_sequence_monotonically"),
)


PG_BUGS = (
    ("a production policy accepts cleanup roots", "policy.py", "            validate(raw)", "            pass",
     "test_production_box.ProductionBox.test_unsafe_overrides_and_missing_explicit_policy_are_refused"),
    ("the final admission check is skipped", "erp_switch/supervisor.py",
     "admission.verify(r, self.home.releases / release", "False and admission.verify(r, self.home.releases / release",
     "test_erp_switch.Switch.test_admission_tampered_while_closed_reverses_before_intent"),
    ("post-base WAL goes unchecked", "pg_recovery/physical.py", "for name in expected:", "for name in ():",
     "test_pg_recovery.Recovery.test_missing_truncated_or_corrupt_wal"),
    ("a different timeline is accepted", "pg_recovery/physical.py", 'or ranges[0]["Timeline"] != timeline', "",
     "test_pg_recovery.Recovery.test_wrong_timeline_or_system"),
    ("a missing object version is silently defaulted", "pg_recovery/proof.py", 'if kind == "objects":',
     'if kind == "objects":\n                info.setdefault("version", "v1")',
     "test_pg_recovery.Protocol.test_missing_object_version"),
    ("the replayed payload is ignored", "pg_recovery/physical.py", "if actual != payload.hex():", "if False:",
     "test_pg_recovery.Recovery.test_replay_rejects_different_post_base_payload"),
    ("the SQLite receiver takes a cluster", "release_receiver/engine.py", 'if any((folder / "PG_VERSION")',
     'if False and any((folder / "PG_VERSION")', "test_erp_switch.Profile.test_postgres_is_never_a_sqlite_path"),
    ("plan and artifact bindings are ignored", "erp_switch/contract.py", "or not expected.items() <= descriptor.items()", "",
     "test_erp_switch.Switch.test_digest_swaps_stale_receipts_and_migration_are_refused_before_hooks"),
    ("a due job is accepted during read-only probing", "erp_switch/contract.py", "job_leases=0",
     'job_leases=answer.get("job_leases")', "test_erp_switch.Switch.test_due_job_rejects_probe_before_open"),
    ("opening writers is recorded as safe until acknowledged", "erp_switch/supervisor.py", "possible_writes=True",
     'possible_writes=rec["previous"] is None', "test_erp_switch.Switch.test_intent_without_ack_already_reserves_an_epoch"),
    ("reversal reuses the writer epoch", "erp_switch/supervisor.py", '+ int(rec["possible_writes"])', "+ 0",
     "test_erp_switch.Switch.test_post_acknowledgement_reversal_preserves_bytes"),
    ("reversal loses acknowledged rows", "erp_switch/supervisor.py", 'self._save(rec, "REVERSED", writer_epoch=epoch)',
     """self._save(rec, "REVERSED", writer_epoch=epoch)
            self.pg.sql("SET bedrock.writer_epoch='3'; SET bedrock.release_id='1.0.0-seq1'; DELETE FROM public.items WHERE id=42")""",
     "test_erp_switch.Switch.test_post_acknowledgement_reversal_preserves_bytes"),
    ("an incompatible reader is reopened", "erp_switch/supervisor.py",
     'or rec["descriptor"]["old_reader_compatible"] is not True', "",
     "test_erp_switch.Switch.test_incompatible_halts_after_intent_and_after_ack"),
    ("a reconnect can present the old epoch", "erp_switch/control.py",
     "OR grant_row.writer_epoch::text IS DISTINCT FROM current_setting('bedrock.writer_epoch', true)", "",
     "test_erp_switch.Switch.test_stale_session_and_reconnect_are_fenced"),
)


AGENCY_BUGS = (
    ("a stranger's release is installed", "release_receiver/trust.py", "if not ed25519.verify(public_key, canonical_bytes(manifest), raw_signature):",
     "if False:", "test_agency.Upgrade.test_nothing_is_written_or_run_before_the_signatures_hold"),
    ("a ring opens while the one before still soaks", "agency/rings.py", "        if now < until:", "        if False:",
     "test_agency.Rings.test_each_ring_waits_for_the_ones_before"),
    ("a silent ring counts as healthy", "agency/rings.py", 'if earlier["reports"] < earlier["min_reports"]:', "if False:",
     "test_agency.Rings.test_each_ring_waits_for_the_ones_before"),
    ("faults no longer stop a rollout", "agency/rings.py", 'if elevated(ring, rollout["max_fault_bp"]):', "if False:",
     "test_agency.Reports.test_a_bad_release_stops_at_the_first_ring_by_itself"),
    ("a replayed rollout hides a halt", "agency/client.py", 'if rollout["revision"] < newest:', "if False:",
     "test_agency.Upgrade.test_a_replayed_record_cannot_hide_a_halt"),
    ("the rehearsal is skipped", "agency/client.py", "        self._rehearse(manifest, package)\n", "",
     "test_agency.Upgrade.test_a_bad_migration_is_found_before_anything_stops"),
    ("a release may patch the client's own code", "agency/client.py", "        if self.damaged_bundles():", "        if False:",
     "test_agency.Beside.test_an_upgrade_that_patches_own_code_is_undone"),
    ("an unknown key leaves the machine", "agency/faults.py", "        if name not in FIELDS:", "        if False:",
     "test_agency.Private.test_unknown_keys_are_refused_and_not_repeated"),
    ("a value that does not fit is sent", "agency/faults.py", "        if not fine:", "        if False:",
     "test_agency.Private.test_planted_personal_data_is_refused_in_every_field"),
    ("a private pack name is reported", "agency/faults.py", " and (known is None or known.issuperset(ids))", "",
     "test_agency.Private.test_a_private_pack_name_never_leaves"),
    ("words are hashed instead of refused", "agency/faults.py", "_RULE.fullmatch(text.strip()):", "text.strip():",
     "test_agency.Private.test_words_get_no_fingerprint"),
)


def pg_outcome(bug):
    """Require an assertion failure in the named test. Setup or subprocess errors do not kill a mutant."""
    _, name, old, new, test = bug
    with tempfile.TemporaryDirectory() as tmp:
        for part in ("core", "tests"):
            shutil.copytree(ROOT / part, Path(tmp, part), ignore=shutil.ignore_patterns("__pycache__"))
        file = Path(tmp, "core/disk_os", name)
        text = file.read_text()
        if text.count(old) != 1:
            return "mutation site missing or ambiguous"
        file.write_text(text.replace(old, new))
        env = {**os.environ, "PYTHONPATH": os.pathsep.join((str(Path(tmp, "core")), tmp)), "PYTHONDONTWRITEBYTECODE": "1"}
        run = subprocess.run([sys.executable, "-m", "unittest", f"tests.{test}"], cwd=tmp, env=env,
                             capture_output=True, text=True, timeout=300)
        if (run.returncode == 1 and "Ran 1 test " in run.stderr and "FAILED (failures=" in run.stderr
                and "AssertionError" in run.stderr and "errors=" not in run.stderr and "skipped=" not in run.stderr):
            return "failed"
        return run.stderr[-900:]


def outcome(bug) -> str:
    _, name, old, new, test = bug
    with tempfile.TemporaryDirectory() as tmp:
        for part in (RECEIVER, "bin", "tests"):
            shutil.copytree(ROOT / part, Path(tmp, part), ignore=shutil.ignore_patterns("__pycache__"))
        shutil.copy2(ROOT / "core/disk_os/release.py", Path(tmp, "core/disk_os/release.py"))
        shutil.copy2(ROOT / "core/disk_os/__init__.py", Path(tmp, "core/disk_os/__init__.py"))
        file = Path(tmp, RECEIVER, name)
        text = file.read_text()
        if old and not text.count(old):
            return "the text to change is gone"
        file.write_text(text.replace(old, new) if old else text)
        env = {**os.environ, "PYTHONPATH": os.pathsep.join((str(Path(tmp, "core")), tmp)), "PYTHONDONTWRITEBYTECODE": "1"}
        run = subprocess.run([sys.executable, "-m", "unittest", f"tests.test_release_receiver.{test}"], cwd=tmp, env=env,
                             capture_output=True, text=True, timeout=300)
        ran = "Ran 1 test" in run.stderr and "Error: module" not in run.stderr and "_FailedTest" not in run.stderr
        return ("passed" if run.returncode == 0 else "failed") if ran else run.stderr[-600:]


def enroll_outcome(bug) -> str:
    _, name, old, new, test = bug
    with tempfile.TemporaryDirectory() as tmp:
        for part in ("ops", "bin", "tests"):
            shutil.copytree(ROOT / part, Path(tmp, part), ignore=shutil.ignore_patterns("__pycache__"))
        file = Path(tmp, "ops", name)
        text = file.read_text()
        if old and not text.count(old):
            return "the text to change is gone"
        file.write_text(text.replace(old, new) if old else text)
        env = {**os.environ, "PYTHONPATH": tmp, "PYTHONDONTWRITEBYTECODE": "1"}
        run = subprocess.run([sys.executable, "-m", "unittest", f"tests.test_client_enroll.{test}"], cwd=tmp, env=env,
                             capture_output=True, text=True, timeout=300)
        ran = "Ran 1 test" in run.stderr and "Error: module" not in run.stderr and "_FailedTest" not in run.stderr
        return ("passed" if run.returncode == 0 else "failed") if ran else run.stderr[-600:]


_PG_BUGS_BY_DESC = {bug[0]: bug for bug in PG_BUGS}
_PG_MUTATION_TESTS = {
    "test_pg_mutation_production_policy_accepts_cleanup_roots": "a production policy accepts cleanup roots",
    "test_pg_mutation_final_admission_check_skipped": "the final admission check is skipped",
    "test_pg_mutation_post_base_wal_unchecked": "post-base WAL goes unchecked",
    "test_pg_mutation_different_timeline_accepted": "a different timeline is accepted",
    "test_pg_mutation_missing_object_version_defaulted": "a missing object version is silently defaulted",
    "test_pg_mutation_replayed_payload_ignored": "the replayed payload is ignored",
    "test_pg_mutation_sqlite_receiver_takes_cluster": "the SQLite receiver takes a cluster",
    "test_pg_mutation_plan_and_artifact_bindings_ignored": "plan and artifact bindings are ignored",
    "test_pg_mutation_due_job_accepted_during_probe": "a due job is accepted during read-only probing",
    "test_pg_mutation_opening_writers_recorded_safe_before_ack": "opening writers is recorded as safe until acknowledged",
    "test_pg_mutation_reversal_reuses_writer_epoch": "reversal reuses the writer epoch",
    "test_pg_mutation_reversal_loses_acknowledged_rows": "reversal loses acknowledged rows",
    "test_pg_mutation_incompatible_reader_reopened": "an incompatible reader is reopened",
    "test_pg_mutation_reconnect_presents_old_epoch": "a reconnect can present the old epoch",
}


class PlantedBugs(unittest.TestCase):
    def _assert_pg_mutation(self, description: str) -> None:
        self.assertEqual(len(_PG_MUTATION_TESTS), len(PG_BUGS))
        self.assertEqual(set(_PG_MUTATION_TESTS.values()), set(_PG_BUGS_BY_DESC))
        self.assertEqual(pg_outcome(_PG_BUGS_BY_DESC[description]), "failed", description)

    def test_pg_mutation_production_policy_accepts_cleanup_roots(self) -> None:
        self._assert_pg_mutation("a production policy accepts cleanup roots")

    def test_pg_mutation_final_admission_check_skipped(self) -> None:
        self._assert_pg_mutation("the final admission check is skipped")

    def test_pg_mutation_post_base_wal_unchecked(self) -> None:
        self._assert_pg_mutation("post-base WAL goes unchecked")

    def test_pg_mutation_different_timeline_accepted(self) -> None:
        self._assert_pg_mutation("a different timeline is accepted")

    def test_pg_mutation_missing_object_version_defaulted(self) -> None:
        self._assert_pg_mutation("a missing object version is silently defaulted")

    def test_pg_mutation_replayed_payload_ignored(self) -> None:
        self._assert_pg_mutation("the replayed payload is ignored")

    def test_pg_mutation_sqlite_receiver_takes_cluster(self) -> None:
        self._assert_pg_mutation("the SQLite receiver takes a cluster")

    def test_pg_mutation_plan_and_artifact_bindings_ignored(self) -> None:
        self._assert_pg_mutation("plan and artifact bindings are ignored")

    def test_pg_mutation_due_job_accepted_during_probe(self) -> None:
        self._assert_pg_mutation("a due job is accepted during read-only probing")

    def test_pg_mutation_opening_writers_recorded_safe_before_ack(self) -> None:
        self._assert_pg_mutation("opening writers is recorded as safe until acknowledged")

    def test_pg_mutation_reversal_reuses_writer_epoch(self) -> None:
        self._assert_pg_mutation("reversal reuses the writer epoch")

    def test_pg_mutation_reversal_loses_acknowledged_rows(self) -> None:
        self._assert_pg_mutation("reversal loses acknowledged rows")

    def test_pg_mutation_incompatible_reader_reopened(self) -> None:
        self._assert_pg_mutation("an incompatible reader is reopened")

    def test_pg_mutation_reconnect_presents_old_epoch(self) -> None:
        self._assert_pg_mutation("a reconnect can present the old epoch")

    def test_every_bug_is_noticed(self) -> None:
        with ThreadPoolExecutor(4) as pool:
            for bug, got in zip(BUGS, pool.map(outcome, BUGS)):
                with self.subTest(bug[0]):
                    self.assertEqual(got, "failed")

    def test_the_same_tests_pass_without_a_bug(self) -> None:
        clean = [("", bug[1], "", "", bug[4]) for bug in BUGS]
        with ThreadPoolExecutor(4) as pool:
            for bug, got in zip(BUGS, pool.map(outcome, clean)):
                with self.subTest(bug[4]):
                    self.assertEqual(got, "passed")

    def test_every_enroll_bug_is_noticed(self) -> None:
        with ThreadPoolExecutor(4) as pool:
            for bug, got in zip(ENROLL_BUGS, pool.map(enroll_outcome, ENROLL_BUGS)):
                with self.subTest(bug[0]):
                    self.assertEqual(got, "failed")

    def test_every_agency_bug_is_noticed(self) -> None:
        with ThreadPoolExecutor(4) as pool:
            for bug, got in zip(AGENCY_BUGS, pool.map(pg_outcome, AGENCY_BUGS)):
                with self.subTest(bug[0]):
                    self.assertEqual(got, "failed")

    def test_enroll_tests_pass_without_a_bug(self) -> None:
        clean = [("", bug[1], "", "", bug[4]) for bug in ENROLL_BUGS]
        with ThreadPoolExecutor(4) as pool:
            for bug, got in zip(ENROLL_BUGS, pool.map(enroll_outcome, clean)):
                with self.subTest(bug[4]):
                    self.assertEqual(got, "passed")


if __name__ == "__main__":
    unittest.main()
