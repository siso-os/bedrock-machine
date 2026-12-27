"""An observation-only production policy keeps cluster and recovery files out of every cleanup list."""
import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from disk_os import autopilot, cli, fleet, production_box, release, share
from disk_os.leases import LeaseStore
from disk_os.policy import Policy


class ProductionBox(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.path = self.root / "policy.json"
        self.data, self.wal, self.archive = (self.root / name for name in ("cluster", "wal", "archive"))
        for folder in (self.data, self.wal, self.archive):
            folder.mkdir()
        (self.data / "pg_wal").symlink_to(self.wal)
        self.raw = production_box.preset(pg_data=[str(self.data)], protect=[str(self.archive)])
        self.path.write_text(json.dumps(self.raw))

    def test_shipped_generator_and_heartbeat_floor(self):
        self.assertIn("core/disk_os/production_box.py", release.PUBLIC_FILES)
        result = subprocess.run([sys.executable, "-m", "disk_os.production_box", "--pg-data", self.data,
                                 "--protect", self.archive], capture_output=True, check=True)
        self.assertEqual(json.loads(result.stdout), self.raw)
        with contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(cli.main(["heartbeat", "--policy", str(self.path), "--no-record", "--json"]), 0)
        reading = json.loads(output.getvalue())["data"]
        self.assertEqual((reading["role"], reading["disk"]["floor_gb"]), ("production-box", 64))
        self.assertEqual(fleet.pressure_state(63 * 2**30, 64 * 2**30), "hold")
        self.assertEqual(fleet.pressure_state(31 * 2**30, 64 * 2**30), "emergency")

    def test_installer_schedules_only_observation_and_refuses_unsafe_merge(self):
        options = dict(profile="production-box", home_dir=str(self.root), stage_only=True)
        plan = fleet.install_agent(**options)
        self.assertTrue(all("heartbeat" in unit for unit in plan["units"]))
        units = "".join(Path(unit).read_text() for unit in plan["units"])
        self.assertIn("heartbeat --role production-box", units)
        self.assertNotIn("--apply", units)
        path = Path(plan["policy_path"])
        self.assertTrue(Policy.load(path).require_admission)
        path.write_text(json.dumps({"tmp_roots": [str(self.root)]}))
        with self.assertRaises(ValueError):
            fleet.install_agent(**options, merge_existing_policy=True)

    def test_sweeps_and_prunes_leave_data_external_wal_and_archives_intact(self):
        policy = Policy.load(self.path)
        store = LeaseStore(str(self.root / "state" / "state.sqlite"))
        with patch.dict(os.environ, {"XDG_CACHE_HOME": str(self.root / "cache")}):
            self.assertEqual(Path(share.book_path(store, policy)), self.root / "cache/siso-disk/share.sqlite")
        self.assertFalse(policy.use_catalog_defaults)
        self.assertEqual(policy.classify("/var/lib/postgresql/16/main/base")[0], "L0")
        files = [self.data / "PG_VERSION", self.data / "base/1/42", self.wal / "000000010000000000000001",
                 self.archive / "RecoverySet.v1.json"]
        for path in files:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(b"preserve")
            os.utime(path, (1, 1))
            self.assertEqual(policy.classify(str(path))[0], "L0")
        self.assertEqual(policy.classify(str(self.data / "pg_wal" / files[2].name))[0], "L0")
        for apply in (False, True):
            self.assertEqual(autopilot.prune_l1_caches(policy, store, dry_run=not apply)["pruned_count"], 0)
            self.assertEqual(autopilot.prune_versioned_caches(policy, store, dry_run=not apply)["removed_count"], 0)
            self.assertEqual(autopilot.sweep_tmp(policy, store, apply=apply, short=True)["reaped_count"], 0)
            self.assertEqual(autopilot.sweep_scratch(policy, store, apply=apply)["reaped_count"], 0)
            self.assertTrue(share.sweep(policy, store, apply=apply)["off"])
        self.assertFalse(policy.native_prunes or policy.emergency_native_prunes)
        for path in files:
            self.assertEqual(path.read_bytes(), b"preserve")

    def test_unsafe_overrides_and_missing_explicit_policy_are_refused(self):
        for change in (dict(cache_paths=[str(self.root)]), dict(tmp_roots=[str(self.wal)]),
                       dict(cache_keep_latest=[dict(root=str(self.data), keep=1)]), dict(native_prunes=[["cleanup"]]),
                       dict(share=dict(roots=[str(self.data)], isolate_db=True)), dict(use_catalog_defaults=True),
                       dict(erp_switch=dict(require_admission=False)), dict(erp_switch=dict(require_admission=1)),
                       dict(sacred_paths=[])):
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.path.write_text(json.dumps({**self.raw, **change}))
                Policy.load(self.path)
        with self.assertRaises(FileNotFoundError):
            Policy.load(self.root / "missing", strict=True)
        for path in ("relative", "/", "/srv/../other"):
            with self.subTest(path=path), self.assertRaises(ValueError):
                production_box.preset(pg_data=[path])
