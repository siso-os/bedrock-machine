"""Regression tests for RAM/tmpfs pressure eviction, Linux headless browser reaping, and glob warm-CI cache rules."""
from __future__ import annotations

import os
import tempfile
import time
import unittest
from unittest import mock

from disk_os import autopilot, reapers, tmpwatch
from disk_os.leases import LeaseStore
from disk_os.policy import Policy


def _write(path: str, data: bytes) -> str:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as fh:
        fh.write(data)
    return path


def _age(path: str, hours: float) -> None:
    ts = time.time() - hours * 3600.0
    for cur, dirs, files in os.walk(path):
        for name in dirs + files:
            os.utime(os.path.join(cur, name), (ts, ts), follow_symlinks=False)
    os.utime(path, (ts, ts))


class OrphanedLinuxHeadlessBrowsersTests(unittest.TestCase):
    def test_detects_agent_tmp_and_opt_chrome_and_headless_shell_while_protecting_user_chrome(self) -> None:
        home = tempfile.mkdtemp(prefix="disk-os-browser-home-")
        self.addCleanup(lambda: os.path.exists(home) and __import__("shutil").rmtree(home, True))
        agent_tmp = os.path.join(home, ".cache", "agent-tmp")
        os.makedirs(agent_tmp, exist_ok=True)

        ps_raw = "\n".join([
            # 1. User interactive Chrome -> MUST stay untouched
            "  501     1 90000 06-10:00:00 /opt/google/chrome/chrome --ozone-platform=wayland",
            # 2. Protected user profile even with remote-debugging-port=0 -> MUST stay untouched
            f"  502     1 90000    05:00:00 /opt/google/chrome/chrome --remote-debugging-port=0 --user-data-dir={home}/.config/google-chrome/Default",
            # 3. Protected .siso/userdata server-browser -> MUST stay untouched
            f"  503     1 50000    05:00:00 {home}/.siso/tools/chrome-headless-shell --headless=new --user-data-dir={home}/.siso/userdata/server-browser/default",
            # 4. Pipe-mode headless shell -> MUST stay untouched
            f"  504     1 50000    05:00:00 {home}/.cache/ms-playwright/chrome-headless-shell --headless=new --remote-debugging-pipe",
            # 5. Live parent (PPID != 1) -> MUST stay untouched
            f"  505   500 50000    05:00:00 /opt/google/chrome/chrome --remote-debugging-port=0 --user-data-dir={agent_tmp}/app-live/p-1",
            # 6. Orphaned /opt/google/chrome/chrome with --remote-debugging-port=0 in ~/.cache/agent-tmp -> DETECTED
            f" 1001     1 56000    06:50:00 /opt/google/chrome/chrome --remote-debugging-port=0 --remote-debugging-address=127.0.0.1 --user-data-dir={agent_tmp}/app-matrix-native-AEZjVy/p-1",
            f" 1002  1001 24000    06:50:00 /opt/google/chrome/chrome --type=renderer --user-data-dir={agent_tmp}/app-matrix-native-AEZjVy/p-1",
            # 7. Orphaned chrome-headless-shell without explicit --user-data-dir -> DETECTED
            f" 2001     1 15000    09:45:00 {home}/.cache/ms-playwright/chromium_headless_shell-1260/chrome-headless-shell --headless=new --remote-debugging-address=127.0.0.1 --remote-debugging-port=0",
            # 8. Orphaned /opt/google/chrome/chrome --headless=new with ~/.cache/agent-tmp udir -> DETECTED
            f" 3001     1 32000    03:10:00 /opt/google/chrome/chrome --headless=new --user-data-dir={agent_tmp}/app-journey-1/p-2",
        ])
        rows = reapers.parse_browser_ps_rows(ps_raw)
        with mock.patch.dict(os.environ, {"HOME": home}):
            orphans = reapers.detect_orphaned_headless_browsers(
                procs=rows,
                min_age_s=600,
                has_cdp_client=lambda _pid: False,
            )
        pids = sorted(o["pid"] for o in orphans)
        self.assertEqual(pids, [1001, 2001, 3001])
        by_pid = {o["pid"]: o for o in orphans}
        self.assertEqual(by_pid[1001]["helper_pids"], [1002])


class TmpfsPressureSpillAndMemGuardTests(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory(prefix="disk-os-tmpfs-guard-")
        self.addCleanup(self._td.cleanup)
        base = os.path.realpath(self._td.name)
        self.tmp_root = os.path.join(base, "tmpfs")
        self.house = os.path.join(base, "house")
        self.state_dir = os.path.join(base, "state")
        os.makedirs(self.tmp_root)
        os.makedirs(self.house)
        os.makedirs(self.state_dir)
        self.store = LeaseStore(os.path.join(self.state_dir, "state.sqlite"))

    def test_guard_tmpfs_triggers_at_50pct_when_mem_available_under_8gib(self) -> None:
        pol = Policy(tmp_roots=(self.tmp_root,), tmp_pressure_pct=85.0, tmp_rescue_house=self.house, policy_source="test")
        warm = [{"path": self.tmp_root, "used_pct": 55.0}]
        cool = [{"path": self.tmp_root, "used_pct": 40.0}]

        with mock.patch("disk_os.autopilot.sweep_tmp", return_value={
            "reaped_count": 0, "reaped_bytes": 0, "rescued_count": 0, "rescued_bytes": 0,
            "held_count": 0, "held_bytes": 0, "tmpfs_used_pct_before": 55.0, "tmpfs_used_pct_after": 20.0,
        }) as sweep_mock:
            # 55% tmpfs + 12 GiB available RAM -> no sweep
            res_ok = autopilot._guard_tmpfs(pol, self.store, apply=False, cooldown_min=15.0, healths=warm,
                                            mem_available_bytes=12 * 1024**3)
            self.assertEqual(res_ok["action"], "none")
            sweep_mock.assert_not_called()

            # 40% tmpfs + 5 GiB available RAM -> below 50% tmpfs threshold -> no sweep
            res_low_tmp = autopilot._guard_tmpfs(pol, self.store, apply=False, cooldown_min=15.0, healths=cool,
                                                 mem_available_bytes=5 * 1024**3)
            self.assertEqual(res_low_tmp["action"], "none")
            sweep_mock.assert_not_called()

            # 55% tmpfs + 5 GiB available RAM -> triggers tmp-pressure-sweep!
            res_fire = autopilot._guard_tmpfs(pol, self.store, apply=False, cooldown_min=15.0, healths=warm,
                                              mem_available_bytes=5 * 1024**3)
            self.assertEqual(res_fire["action"], "tmp-pressure-sweep")
            self.assertEqual(res_fire["trigger"], "mem-available-low")
            sweep_mock.assert_called_once()

    def test_pressure_sweep_spills_oversized_unheld_named_dir_losslessly_to_disk(self) -> None:
        bench = os.path.join(self.tmp_root, "oss-ci-bench")
        payload = b"benchmark-output-" * 200
        _write(os.path.join(bench, "report.log"), payload)
        _age(bench, 3.0)

        fresh = os.path.join(self.tmp_root, "r3z-fresh")
        _write(os.path.join(fresh, "live.log"), payload)
        _age(fresh, 0.5)

        held = os.path.join(self.tmp_root, "r3z-held")
        _write(os.path.join(held, "open.log"), payload)
        _age(held, 4.0)

        pol = Policy(tmp_roots=(self.tmp_root,), tmp_rescue_house=self.house, policy_source="test")
        fake_root_kind = lambda p: "tmpfs" if os.path.realpath(p).startswith(self.tmp_root) else "persistent"

        with mock.patch.object(tmpwatch, "NAMED_FROM", 500), \
             mock.patch.object(tmpwatch, "TMPFS_SPILL_MIN_DISK_FREE", 0), \
             mock.patch.object(tmpwatch, "root_kind", side_effect=fake_root_kind), \
             mock.patch.object(tmpwatch, "discover_service_referenced_paths", return_value=set()):
            res = tmpwatch.sweep_tmp(
                pol,
                self.store,
                apply=True,
                pressure=True,
                entry_cap=100,  # force oversized blob spill path
                live_paths=({os.path.join(held, "open.log")}, True),
                budget_s=60.0,
            )

        self.assertEqual(res["reaped_count"], 1, res)
        self.assertFalse(os.path.exists(bench))
        self.assertTrue(os.path.exists(fresh))
        self.assertTrue(os.path.exists(held))
        self.assertEqual(res["rescued_count"], 1)
        spill_dest = res["rescued"][0]["spill_dest"]
        self.assertTrue(os.path.isdir(spill_dest))
        with open(os.path.join(spill_dest, "report.log"), "rb") as fh:
            self.assertEqual(fh.read(), payload)

    def test_pressure_spill_refuses_when_destination_is_tmpfs(self) -> None:
        bench = os.path.join(self.tmp_root, "r3z-2bbb")
        _write(os.path.join(bench, "out.log"), b"z" * 2000)
        _age(bench, 4.0)
        pol = Policy(tmp_roots=(self.tmp_root,), tmp_rescue_house=self.house, policy_source="test")
        with mock.patch.object(tmpwatch, "NAMED_FROM", 500), \
             mock.patch.object(tmpwatch, "root_kind", return_value="tmpfs"), \
             mock.patch.object(tmpwatch, "discover_service_referenced_paths", return_value=set()):
            res = tmpwatch.sweep_tmp(
                pol, self.store, apply=True, pressure=True, entry_cap=100, live_paths=(set(), True), budget_s=60.0,
            )
        self.assertEqual(res["reaped_count"], 0)
        self.assertTrue(os.path.exists(bench))
        self.assertIn("tmpfs-spill-dest-is-tmpfs", res["held_reasons"])


class GlobCacheKeepLatestTests(unittest.TestCase):
    def test_glob_root_evicts_stale_warm_ci_pr_caches_across_agent_slots(self) -> None:
        with tempfile.TemporaryDirectory(prefix="disk-os-warm-ci-") as td:
            base = os.path.realpath(td)
            for slot in ("agent1", "agent2"):
                pr_root = os.path.join(base, slot, ".cache", "siso-warm-ci", "pr")
                for idx, hours in ((101, 10.0), (102, 5.0), (103, 0.5)):
                    d = os.path.join(pr_root, f"pr-{idx}")
                    _write(os.path.join(d, "cache.bin"), b"c" * 4096)
                    _age(d, hours)

            pol = Policy(
                cache_keep_latest=({
                    "root": os.path.join(base, "agent*", ".cache", "siso-warm-ci", "pr"),
                    "keep": 1,
                    "skip_open": True,
                },),
                policy_source="test",
            )
            with mock.patch("disk_os.autopilot.collect_live_and_mapped_paths", return_value=(set(), True)), \
                 mock.patch("disk_os.autopilot.discover_service_referenced_paths", return_value=set()):
                res = autopilot.prune_versioned_caches(pol, store=None, dry_run=False, budget_s=30.0)

            self.assertEqual(res["removed_count"], 4, res)
            self.assertEqual(res["kept_count"], 2, res)
            for slot in ("agent1", "agent2"):
                pr_root = os.path.join(base, slot, ".cache", "siso-warm-ci", "pr")
                self.assertEqual(os.listdir(pr_root), ["pr-103"])


if __name__ == "__main__":
    unittest.main()
