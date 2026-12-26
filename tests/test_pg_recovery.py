"""RecoverySet.v1 readback and fail-closed archive, capacity and checkpoint checks."""
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import stat
import tempfile
import unittest
from unittest.mock import patch

from tests.pg_fixture import primary, proof, side_files
from disk_os.pg_recovery import cli
from disk_os.pg_recovery.logical import canonical
from disk_os.pg_recovery.pg import TOOLS, _installation
from disk_os.pg_recovery.physical import replay, segments, verify_physical
from disk_os.pg_recovery.proof import NAME_OF_SET, capacity, checkpoint, verify_binding, verify_set
from disk_os.release_receiver.errors import Refused


class Protocol(unittest.TestCase):
    def test_discovery_prefers_first_complete_supported_installation(self):
        with tempfile.TemporaryDirectory() as tmp:
            folders = []
            for major in (15, 19, 18, 16):
                folder = Path(tmp) / str(major) / "bin"
                folder.mkdir(parents=True)
                folders.append(str(folder))
                initdb = folder / "initdb"
                initdb.write_text(f"#!/bin/sh\necho 'initdb (PostgreSQL) {major}.1 (distribution build)'\n")
                initdb.chmod(0o700)
                for tool in TOOLS:
                    if tool != "initdb" and not (major == 19 and tool == "pg_verifybackup"):
                        (folder / tool).symlink_to("initdb")
            with patch.dict(os.environ, PATH=os.pathsep.join(folders)):
                _installation.cache_clear()
                self.addCleanup(_installation.cache_clear)
                self.assertEqual(_installation(), (Path(folders[2]), 18))

    def test_capacity_includes_two_copies_candidate_restore_and_backlog(self):
        self.assertEqual(capacity(38, 10, 3, 5), 38)
        with self.assertRaises(Refused):
            capacity(37, 10, 3, 5)
        for bad in (False, -1):
            with self.assertRaises(Refused):
                capacity(100, 1, bad, 1)

    def test_wal_range_crosses_log_boundary(self):
        row = dict(segment_bytes=16 << 20, timeline=2, start_lsn="1/FF000028",
                   end_lsn="1/FF000100", lsn="2/100", wal_through="2/1000000")
        self.assertEqual(segments(row), ["0000000200000001000000FF", "000000020000000200000000"])
        with self.assertRaises(Refused):
            segments({**row, "lsn": row["end_lsn"]})

    def test_missing_object_version(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            side_files(path)
            doc = checkpoint(path)
            del doc["objects"]["blob"]["version"]
            (path / "checkpoint.json").write_text(json.dumps(doc))
            with self.assertRaisesRegex(Refused, "object_version_missing"):
                checkpoint(path)

    def test_missing_or_wrong_side_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            side_files(path)
            for name in ("objects/blob/v1", "sidecars/index"):
                part = path / name
                old = part.read_bytes()
                part.unlink()
                with self.assertRaises(Refused):
                    checkpoint(path)
                part.write_bytes(b"changed")
                with self.assertRaises(Refused):
                    checkpoint(path)
                part.write_bytes(old)


class Recovery(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.pg, cls.root = cls.enterClassContext(primary())
        cls.digest = proof(cls.pg, cls.root)
        cls.folder, cls.files = cls.root / "proof", cls.root / "files"
        cls.record = json.loads((cls.folder / NAME_OF_SET).read_bytes())

    def test_physical_tools_must_match_live_major(self):
        folder, major = _installation()
        self.assertEqual(int(self.pg.sql("SHOW server_version_num")) // 10000, major)
        with patch("disk_os.pg_recovery.pg._installation", return_value=(folder, major + 1)):
            with self.assertRaisesRegex(Refused, "postgresql_major_mismatch"):
                self.pg.identity()

    def test_post_base_transaction_replayed(self):
        record = verify_set(self.pg, self.folder, self.files, self.digest)
        self.assertEqual(record["schema"], "RecoverySet.v1")
        self.assertEqual(self.digest, hashlib.sha256(canonical(record)).hexdigest())
        self.assertGreaterEqual(len(record["wal"]), 2)
        self.assertEqual(record["system_identifier"], self.pg.identity()["system_identifier"])
        self.assertEqual(len(record["payload_sha256"]), 64)
        self.assertEqual(len(list(self.folder.glob(".restore-*"))), 0)

    def test_replay_rejects_different_post_base_payload(self):
        with self.assertRaisesRegex(Refused, "post_backup_transaction_missing"):
            replay(self.pg, self.folder, self.record, b"different transaction")

    def test_dump_inventory_schema_and_duplicate_rows(self):
        self.assertEqual((self.folder / "logical.dump").read_bytes()[:5], b"PGDMP")
        for name in ("logical.dump", "inventory.json", "contents.json", NAME_OF_SET):
            self.assertEqual(stat.S_IMODE((self.folder / name).stat().st_mode), 0o600)
        self.assertFalse(list(self.folder.glob("*.partial")))
        data = json.loads((self.folder / "contents.json").read_bytes())
        self.assertEqual(data["tables"]["public.items"]["rows"], 3)
        self.assertEqual(len(data["schema_sha256"]), 64)
        inventory = json.loads((self.folder / "inventory.json").read_bytes())
        self.assertIn("operator", [r["rolname"] for r in inventory["roles"]])
        self.assertIn("public", inventory["schemas"])

    def test_missing_truncated_or_corrupt_wal(self):
        # The last segment follows the backup manifest's own verification range.
        path = self.folder / "wal" / max(self.record["wal"])
        saved = path.with_suffix(".saved")
        path.rename(saved)
        try:
            with self.assertRaisesRegex(Refused, "wal_length_or_gap"):
                verify_physical(self.folder, self.record)
            data = saved.read_bytes()
            path.write_bytes(data[:-1])
            with self.assertRaisesRegex(Refused, "wal_length_or_gap"):
                verify_physical(self.folder, self.record)
            path.write_bytes(data[:-1] + bytes([data[-1] ^ 1]))
            with self.assertRaisesRegex(Refused, "wal_digest_differs"):
                verify_physical(self.folder, self.record)
        finally:
            saved.replace(path)

    def test_wrong_timeline_or_system(self):
        with self.assertRaisesRegex(Refused, "wrong_backup_timeline"):
            verify_physical(self.folder, {**self.record, "timeline": 2})
        with self.assertRaisesRegex(Refused, "wrong_wal_header"):
            verify_physical(self.folder, {**self.record, "system_identifier": "1"})
        for change in ({"timeline": 2}, {"system_identifier": "1"}, {"database": "other"}):
            with self.assertRaisesRegex(Refused, "wrong_recovery_primary"):
                verify_binding(self.pg, {**self.record, **change}, self.files)

    def test_digest_swap_and_changed_logical_inventory(self):
        with self.assertRaisesRegex(Refused, "wrong_recovery_set"):
            verify_set(self.pg, self.folder, self.files, "0" * 64)
        path = self.folder / "inventory.json"
        original = path.read_bytes()
        try:
            path.write_bytes(b"{}")
            with self.assertRaisesRegex(Refused, "logical_digest_differs"):
                verify_set(self.pg, self.folder, self.files, self.digest)
        finally:
            path.write_bytes(original)

    def test_cli_dry_run_and_synchronous_refusal(self):
        dest = self.root / "new"
        args = ["capture", "--socket", str(self.pg.socket), "--user", self.pg.user, "--database", self.pg.database,
                "--folder", str(dest), "--files", str(self.files), "--archive", str(self.root / "archive"),
                "--candidate-bytes", "1", "--wal-backlog-bytes", "2", "--json", "--dry-run"]
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(cli.main(args), 0)
            self.assertEqual(json.loads(out.getvalue())["action"], "would_prove")
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(cli.main([*args, "--synchronous"]), 1)
            self.assertEqual(json.loads(out.getvalue())["error"], "synchronous_durability_unverified")
        self.assertFalse(dest.exists())
