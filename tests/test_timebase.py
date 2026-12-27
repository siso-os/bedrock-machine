"""Planted clock faults against local quarantine and fleet routing."""
import os
from pathlib import Path
import sqlite3
import tempfile
import time
import unittest
from unittest.mock import patch

from disk_os import fleet_plane, leases, router, timebase
from disk_os.mutator import SafetyRefusal, purge_quarantine, quarantine_worktree
from disk_os.policy import Policy
from tests.test_phase2_adversarial import _make_linked_worktree
from tests.test_v55_fleet_router_propose import _hb, _v2_hb


class TimebaseTests(unittest.TestCase):
    def setUp(self):
        timebase.current_boot_id.cache_clear()
        self.addCleanup(timebase.current_boot_id.cache_clear)

    def test_linux_boot_id(self):
        with patch("sys.platform", "linux"), patch.object(Path, "read_text", return_value="boot-a\n") as read:
            self.assertEqual(leases.current_boot_id(), "boot-a")
            self.assertEqual(timebase.current_boot_id(), "boot-a")
            read.assert_called_once_with(encoding="ascii")

    def test_darwin_boot_id(self):
        raw = "{ sec = 1700000000, usec = 123456 }\n"
        with patch("sys.platform", "darwin"), patch("subprocess.check_output", return_value=raw) as call:
            self.assertEqual(leases.current_boot_id(), "darwin:1700000000.123456")
            call.assert_called_once_with(["sysctl", "-n", "kern.boottime"], text=True)

    def test_unavailable_identity(self):
        with patch("sys.platform", "linux"), patch.object(Path, "read_text", side_effect=OSError), \
                patch("subprocess.check_output", side_effect=OSError):
            self.assertEqual(timebase.current_boot_id(), "unknown")

    def test_elapsed_sources(self):
        for days in (-30, 400):
            self.assertEqual(timebase.elapsed_since("a", 10, 0, now_wall_s=days * 86400,
                                                   now_boot_id="a", now_boot_s=70), (60, "monotonic"))
        for old, new, start in (("a", "b", 1), ("unknown", "unknown", 1), ("non-linux", "non-linux", 1),
                                ("a", "a", None), ("a", "a", 100), (None, None, None)):
            for wall, expected in ((5, 0), (30, 20)):
                self.assertEqual(timebase.elapsed_since(old, start, 10, now_wall_s=wall,
                                                       now_boot_id=new, now_boot_s=50), (expected, "wall"))

    def test_boot_clock_priority_and_stamp(self):
        with patch.object(time, "CLOCK_BOOTTIME", 42, create=True), \
                patch.object(time, "clock_gettime", return_value=10.12345) as read, \
                patch.object(timebase, "current_boot_id", return_value="a"), patch("time.time", return_value=50.9):
            self.assertEqual(timebase.clock_stamp(), {"boot_id": "a", "boot_s": 10.123, "wall_s": 50})
            read.assert_called_once_with(42)


class HoldTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name).resolve()
        lanes = root / "lanes"
        lanes.mkdir()
        self.store = leases.LeaseStore(db_path=str(root / "state.sqlite"), ledger_dir=str(root / "ledger"))
        self.policy = Policy(sacred_paths=(str(root / "protected"),), worktree_roots=(str(lanes),))
        wt, _, _ = _make_linked_worktree(str(lanes))
        self.enterContext(patch.dict(os.environ, SISO_MOVE_GUARD_DECISIONS=os.devnull))
        self.boot = self.enterContext(patch.object(timebase, "current_boot_id", return_value="a"))
        self.clock = self.enterContext(patch.object(timebase, "boot_elapsed_s", return_value=100))
        self.start = int(time.time())
        self.wall = self.enterContext(patch("time.time", return_value=self.start))
        self.op = quarantine_worktree(wt, self.policy, self.store, hold_seconds=86400)["op_id"]

    def assert_held(self):
        with self.assertRaises(SafetyRefusal) as refusal:
            purge_quarantine(self.op, self.store, self.policy)
        self.assertEqual(refusal.exception.exit_code, 2)
        self.assertEqual(self.store.get_intent(self.op)["state"], "QUARANTINED")

    def test_forward_jump(self):
        self.wall.return_value += 400 * 86400
        self.clock.return_value += 60
        self.assert_held()
        self.clock.return_value += 86400
        self.assertTrue(purge_quarantine(self.op, self.store, self.policy)["purged"])

    def test_backward_jump(self):
        self.wall.return_value -= 30 * 86400
        self.clock.return_value += 86401
        self.assert_held()
        self.assertTrue(leases._lease_row_is_live(None, None, None, 60, self.start, int(time.time()), False))

    def test_reboot_uses_wall_deadline(self):
        self.boot.return_value = "b"
        self.assert_held()
        self.wall.return_value += 86400
        self.assertTrue(purge_quarantine(self.op, self.store, self.policy)["purged"])


class HeartbeatTests(unittest.TestCase):
    def test_future_and_jitter(self):
        now = int(time.time())
        for offset in (15, 300, 301, 7200):
            skew = offset > 300
            age = -1 if skew else 0
            self.assertEqual(timebase.heartbeat_age_s(now + offset, now), (age, skew))
            for hb in (_hb(ts=now + offset), _v2_hb(now + offset)):
                snap = router._hb_to_snapshot(hb, now)
                self.assertEqual(snap["hb_age_s"], age)
                result = router._evaluate_candidate("n1", "n1", True, "", {}, snap, "ok", "disk")
                self.assertEqual(result["eligible"], not skew)
                self.assertEqual("stale-heartbeat:clock-skew" in result["reasons"], skew)
                with patch("time.time", return_value=now):
                    page = fleet_plane.render_fleet_html({"ts": now, "node_count": 1, "online_count": 1,
                        "nodes": [{"node": "n1", "status": "ok", "heartbeat": hb}]})
                    self.assertEqual("STALE HB (clock skew)" in page, skew)

    def test_future_scan(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = str(Path(tmp) / "index.sqlite")
            conn = sqlite3.connect(db)
            try:
                conn.execute("CREATE TABLE snapshots (id INTEGER, ts INTEGER)")
                conn.execute("INSERT INTO snapshots VALUES (1, ?)", (int(time.time()) + 7200,))
                conn.commit()
            finally:
                conn.close()
            self.assertEqual(fleet_plane._read_latest_scan_metrics(db)["scan_age_s"], -1)
