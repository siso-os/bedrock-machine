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


class PlantedBugs(unittest.TestCase):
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

    def test_enroll_tests_pass_without_a_bug(self) -> None:
        clean = [("", bug[1], "", "", bug[4]) for bug in ENROLL_BUGS]
        with ThreadPoolExecutor(4) as pool:
            for bug, got in zip(ENROLL_BUGS, pool.map(enroll_outcome, clean)):
                with self.subTest(bug[4]):
                    self.assertEqual(got, "passed")


if __name__ == "__main__":
    unittest.main()
