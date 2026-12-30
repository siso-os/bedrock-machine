"""Exercise the real guard, CLI, index reader and receipt writer without touching an installed service."""
from __future__ import annotations

import contextlib
import inspect
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from disk_os import autopilot, finished, saves, share
from disk_os.autopilot import run_autopilot, run_guard
from disk_os.cli import main
from disk_os.fleet import GUARD_LIMIT_S, _render_launchagents, external_scan, install_agent, installed_profile
from disk_os.fs_ops import run_lock
from disk_os.leases import LeaseStore
from disk_os.policy import Policy
from disk_os.scanner import init_db


class GuardTelemetryTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name)
        self.state = self.home / "siso-disk"
        self.state.mkdir()
        (self.state / "machine.json").write_text('{"profile":"mac-server"}')
        env = patch.dict(os.environ, {"HOME": tmp.name, "XDG_STATE_HOME": tmp.name, "XDG_CONFIG_HOME": tmp.name})
        env.start()
        self.addCleanup(env.stop)
        # The guard takes the hourly snapshot (tests/test_v34_sight.py). Here it must never walk the real disk.
        snapshot = patch("disk_os.cli.refresh_snapshot", return_value={"taken": False})
        for one in (snapshot, patch("disk_os.cli.SURVEY_APART", False)):
            one.start()
            self.addCleanup(one.stop)

    def cli(self, *args):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.assertEqual(main([*args, "--json"]), 0)
        return json.loads(output.getvalue())["data"]

    def test_external_scan_guard_refreshes_heartbeat_on_cooldown(self):
        launch = self.home / "Library/LaunchAgents"
        launch.mkdir(parents=True)
        external = launch / "com.siso.machines-siso-disk-scan.plist"
        external.touch()
        units = _render_launchagents("siso-disk", str(self.home))
        self.assertNotIn("com.siso.disk-scan.plist", units)
        self.assertIn("com.siso.disk-guard.plist", units)
        (self.state / "guard-last-escalation").touch()
        db = self.state / "index.sqlite"
        init_db(str(db)).close()
        with patch("disk_os.autopilot.run_autopilot", side_effect=AssertionError("unwanted sweep")):
            result = self.cli("guard", "--floor", "1000000", "--apply")
        self.assertEqual(result["action"], "cooldown")
        path = self.state / "heartbeat.json"
        hb = json.loads(path.read_text())
        self.assertEqual(result["heartbeat_ts"], hb["ts"])
        self.assertEqual(hb["disk"]["floor_gb"], 1000000)
        self.assertEqual(hb["role"], "mac-server")
        self.assertEqual(hb["scan_age_s"], -1)
        path.unlink()
        self.cli("guard", "--floor", "0")
        self.assertFalse(path.exists())
        external.unlink()
        self.cli("guard", "--floor", "0", "--apply")
        self.assertFalse(path.exists())

    def test_no_record_needs_no_lease_db(self):
        before = set(self.state.iterdir())
        self.assertEqual(self.cli("heartbeat", "--no-record")["disk"]["floor_gb"], 30)
        self.assertEqual(set(self.state.iterdir()), before)

    def test_telemetry_error_never_loses_a_completed_guard_result(self):
        with patch("disk_os.cli.external_scan", return_value=True), patch(
            "disk_os.cli.run_guard", return_value={"action": "escalated-autopilot", "autopilot": {"net_free_bytes": 136}}
        ) as guard, patch("disk_os.cli.build_heartbeat", side_effect=OSError("private error")):
            data = self.cli("guard", "--apply")
        self.assertEqual(data["autopilot"]["net_free_bytes"], 136)
        self.assertEqual(data["heartbeat_error"], "unavailable")
        guard.assert_called_once()

    def test_the_time_limit_is_longer_than_all_the_guards_own_budgets(self):
        before = [inspect.signature(part).parameters["budget_s"].default for part in (finished.sweep, saves.sweep)] + [autopilot.FIRST_AID_BUDGET_S]
        after = [inspect.signature(share.anywhere).parameters["budget_s"].default, autopilot.GUARD_DEDUPE_BUDGET_S, autopilot.COMPRESS_BUDGET_S]
        # The long turn of sharing comes only when what is before it took less than a short turn.
        for own in ([*before, autopilot.SHARE_TURN_S, *after], [autopilot.SHARE_TURN_S, autopilot.SHARE_LONG_TURN_S, *after]):
            self.assertGreater(GUARD_LIMIT_S, 1.5 * sum(own))

    def test_a_guard_that_is_ended_twice_in_a_row_is_an_issue_until_one_finishes(self):
        def about_it():
            path = self.state / "issues.jsonl"
            rows = [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []
            return [row for row in rows if "guard:ended" in json.dumps(row)]

        with patch("disk_os.cli.external_scan", return_value=False):
            for told in (False, False, True):  # the third run is the first that can see two ended ones
                self.assertEqual(bool(about_it()), False)
                with patch("disk_os.cli.run_guard", side_effect=SystemExit), contextlib.suppress(SystemExit):
                    self.cli("guard", "--apply")
                self.assertEqual(bool(about_it()), told)
            self.assertIn("2 runs in a row", json.dumps(about_it()))
            with patch("disk_os.cli.run_guard", return_value={"action": "none"}):
                self.cli("guard", "--apply")
        self.assertEqual(about_it()[-1]["status"], "solved")
        self.assertFalse((self.state / autopilot.GUARD_RUNNING).exists())

    def test_no_progress_cooldown_skips_refresh_snapshot_in_cli(self):
        with patch("disk_os.cli.external_scan", return_value=False), patch(
            "disk_os.cli.run_guard",
            return_value={"free_bytes": 1, "floor_bytes": 10, "below_floor": True,
                          "action": "cooldown", "cooldown_skipped": True, "cooldown_reason": "no-progress"},
        ), patch("disk_os.cli.refresh_snapshot", side_effect=AssertionError("should skip snapshot")) as snap:
            data = self.cli("guard", "--apply")
        self.assertTrue(data["cooldown_skipped"])
        self.assertEqual(data["snapshot"], {"taken": False, "skipped": "no-progress-cooldown"})
        snap.assert_not_called()

    def test_cross_platform_staging_preserves_active_settings_and_observe_only(self):
        state = self.home / ".local/state/siso-disk/machine.json"
        policy = self.home / ".config/siso-disk/policy.json"
        for f in (state, policy):
            f.parent.mkdir(parents=True)
            f.write_text('{"existing":true}')
        with patch("disk_os.fleet.platform.system", return_value="Darwin"):
            staged = install_agent("linux-vps", home_dir=str(self.home), stage_only=True, overwrite_policy=True)
            self.assertTrue(all("heartbeat" in u for u in staged["units"]))
            self.assertIn("heartbeat --role linux-vps", "".join(Path(u).read_text() for u in staged["units"]))
            with self.assertRaises(ValueError):
                install_agent("linux-vps", home_dir=str(self.home))
        for f in (state, policy):
            self.assertEqual(f.read_text(), '{"existing":true}')
        self.assertEqual(staged["activated"], [])
        self.assertIn("staged-units/linux-vps", staged["policy_path"])

    def test_mismatched_no_enable_cannot_rewrite_running_host_and_xdg_falls_back(self):
        with patch("disk_os.fleet.platform.system", return_value="Linux"):
            with self.assertRaises(ValueError):
                install_agent("mac-client", home_dir=str(self.home), enable_schedulers=False)
        (self.state / "machine.json").unlink()
        installed = self.home / ".local/state/siso-disk/machine.json"
        installed.parent.mkdir(parents=True)
        installed.write_text('{"profile":"linux-vps"}')
        self.assertEqual(installed_profile(), "linux-vps")

    def test_pressure_only_defers_dedupe_and_applied_receipts_measure_signed_free(self):
        store = LeaseStore(str(self.state / "state.sqlite"), str(self.state / "ledgers"))
        policy = Policy(policy_source="test", dedupe_groups=({"members": []},))
        runs = self.state / "runs"
        with patch("disk_os.autopilot.dedupe_policy_groups", return_value={"deduped_bytes": 0, "candidate_bytes": 0}) as dd:
            for mem, expected in (({"mem_avail_bytes": 10, "psi_mem_avg10": 23}, ["memory-psi"]), ({}, ["ram-unknown"])):
                with patch("disk_os.autopilot.collect_memory", return_value=mem):
                    res = run_autopilot(policy, store, apply=True, runs_path=str(runs), file_issues=False)
                dd.assert_not_called()
                row = json.loads(runs.read_text().splitlines()[-1])
                self.assertEqual(row["dedupe_deferred_for"], expected)
                self.assertEqual(row["net_free_bytes"], row["df_free_after_bytes"] - row["df_free_before_bytes"])
                self.assertIn("l1", res)
            with patch("disk_os.autopilot.collect_memory", return_value={"mem_avail_bytes": 1024**3}):
                run_autopilot(policy, store, apply=True, runs_path=str(runs), file_issues=False)
                dd.assert_called_once()
            preview = run_autopilot(policy, store, apply=False, runs_path=str(runs), file_issues=False)
            self.assertIsNone(preview["summary"]["net_free_bytes"])
            self.assertEqual(len(runs.read_text().splitlines()), 3)

    def test_below_floor_issue_names_an_unfinished_pass(self):
        store = LeaseStore(str(self.state / "state.sqlite"), str(self.state / "ledgers"))
        issues = self.state / "issues.jsonl"
        result = {"summary": {"df_free_after_bytes": 1, "dedupe_deferred_for": ["memory-low"]}}
        with patch("disk_os.autopilot.run_autopilot", return_value=result):
            run_guard(Policy(policy_source="test"), store, apply=True, free_bytes=1, issues_path=str(issues))
        issue = json.loads(issues.read_text())
        self.assertIn("Dedupe deferred", issue["detail"])
        self.assertIn("pressure", issue["recommended_fix"])

    def test_disabled_external_scan_plist_does_not_suppress_scan_unit(self):
        launch = self.home / "Library/LaunchAgents"
        launch.mkdir(parents=True)
        (launch / "com.siso.machines-siso-disk-scan.plist").touch()
        disabled = type("R", (), {"stdout": '\t"com.siso.machines-siso-disk-scan" => disabled\n'})()
        enabled = type("R", (), {"stdout": '\t"com.siso.machines-siso-disk-scan" => enabled\n'})()
        with patch("disk_os.fleet.platform.system", return_value="Darwin"):
            with patch("disk_os.fleet.subprocess.run", return_value=disabled):
                self.assertFalse(external_scan(str(self.home)))
                self.assertIn("com.siso.disk-scan.plist", _render_launchagents("siso-disk", str(self.home)))
            with patch("disk_os.fleet.subprocess.run", return_value=enabled):
                self.assertTrue(external_scan(str(self.home)))

    def test_dry_run_commands_do_not_block_on_run_lock(self):
        import subprocess, sys
        store = LeaseStore(str(self.state / "state.sqlite"), str(self.state / "ledgers"))
        policy = self.state / "policy.json"
        policy.write_text('{"tmp_roots":[],"finished_copies":{},"compress_folders":[]}')
        lock = self.state / "run.lock"
        # Hold run.lock in this process via flock so dry-run calls would hang if they requested run.lock.
        pkg_root = str(Path(__file__).resolve().parents[1] / "core")
        env = {**os.environ, "PYTHONPATH": pkg_root}
        with run_lock(str(lock)):
            for cmd in (["finished"], ["tmp"], ["compress"]):
                proc = subprocess.run(
                    [sys.executable, "-m", "disk_os.cli", *cmd, "--policy", str(policy),
                     "--state-db", str(self.state / "state.sqlite"), "--json"],
                    capture_output=True, text=True, timeout=5, cwd=pkg_root, env=env,
                )
                self.assertEqual(proc.returncode, 0, f"{cmd}: {proc.stderr}")
            # run_autopilot(apply=False) must also skip run.lock.
            res = run_autopilot(Policy(policy_source="test"), store, apply=False, file_issues=False)
            self.assertIn("summary", res)

    def test_macos_swap_threshold_and_external_spotlight_findings(self):
        from disk_os.autopilot import _macos_external_spotlight_volumes, optimize_audit

        vols = self.home / "Volumes"
        (vols / "STORAGE-VAULT").mkdir(parents=True)
        (vols / "OTHER-VOL").mkdir(parents=True)
        (vols / ".timemachine").mkdir(parents=True)
        (vols / "Macintosh HD").symlink_to(self.home)

        def fake_mdutil(cmd, **_kwargs):
            text = "Indexing enabled.\n" if cmd[-1].endswith("STORAGE-VAULT") else "Indexing disabled.\n"
            return type("R", (), {"stdout": text, "returncode": 0})()

        fake_health = type("H", (), {"engine": "apfs", "df_free_bytes": 50 * 1024**3, "mount": "/"})()
        fake_engine = type("E", (), {"fs_health": staticmethod(lambda _p: fake_health)})()
        with (
            patch("disk_os.autopilot.platform.system", return_value="Darwin"),
            patch("disk_os.autopilot.detect_engine", return_value=fake_engine),
        ):
            with patch("disk_os.autopilot.subprocess.run", side_effect=fake_mdutil):
                self.assertEqual(_macos_external_spotlight_volumes(str(vols)), [str(vols / "STORAGE-VAULT")])
            with (
                patch("disk_os.autopilot._macos_vm_swap_bytes", return_value=int(3.5 * 1024**3)),
                patch("disk_os.autopilot._macos_external_spotlight_volumes", return_value=[str(vols / "STORAGE-VAULT")]),
            ):
                fps = {f["fingerprint"] for f in optimize_audit(Policy(policy_source="test"))["findings"]}
                self.assertIn("kernel:macos-swap-pressure", fps)
                self.assertIn("kernel:external-spotlight:STORAGE-VAULT", fps)
            with (
                patch("disk_os.autopilot._macos_vm_swap_bytes", return_value=2 * 1024**3),
                patch("disk_os.autopilot._macos_external_spotlight_volumes", return_value=[]),
            ):
                fps = {f["fingerprint"] for f in optimize_audit(Policy(policy_source="test"))["findings"]}
                self.assertNotIn("kernel:macos-swap-pressure", fps)
                self.assertNotIn("kernel:external-spotlight:STORAGE-VAULT", fps)

    def test_btrfs_unallocated_guard_reclaims_safely_with_cooldown_and_fail_loud(self):
        import subprocess
        from disk_os.autopilot import BTRFS_BALANCE_STAMP, guard_btrfs_unallocated, run_guard

        store = LeaseStore(str(self.state / "state.sqlite"), str(self.state / "ledgers"))
        issues_path = str(self.state / "issues.json")
        gib = 1024**3
        mk_health = lambda engine, unalloc_g, free_g: type(
            "H", (), {"engine": engine, "mount": "/", "unallocated_bytes": int(unalloc_g * gib), "df_free_bytes": int(free_g * gib)}
        )()

        # Non-btrfs is a no-op.
        self.assertIsNone(guard_btrfs_unallocated(mk_health("apfs", 1, 30), store, apply=True, issues_path=issues_path))
        # Healthy btrfs (>= 5 GiB unallocated) does nothing.
        res = guard_btrfs_unallocated(mk_health("btrfs", 6.0, 30), store, apply=True, issues_path=issues_path)
        self.assertEqual(res["action"], "none")
        # Low unallocated (< 5 GiB) with low df_free (< 10 GiB) refuses safely.
        res = guard_btrfs_unallocated(mk_health("btrfs", 3.0, 8.0), store, apply=True, issues_path=issues_path)
        self.assertEqual(res["action"], "skipped-low-free")
        # Dry run previews without running commands or writing a cooldown stamp.
        calls = []
        res = guard_btrfs_unallocated(
            mk_health("btrfs", 4.0, 28.0), store, apply=False, issues_path=issues_path,
            runner=lambda *a, **kw: calls.append(a),
        )
        self.assertEqual((res["action"], calls), ("would-balance", []))
        self.assertFalse((self.state / BTRFS_BALANCE_STAMP).exists())

        # Apply runs bounded balance and sets cooldown.
        def ok_runner(cmd, **_kwargs):
            calls.append(cmd)
            return type("R", (), {"returncode": 0, "stdout": "Done", "stderr": ""})()

        res = guard_btrfs_unallocated(mk_health("btrfs", 4.2, 28.0), store, apply=True, issues_path=issues_path, runner=ok_runner)
        self.assertEqual(res["action"], "balanced")
        self.assertEqual(len(calls), 1)
        self.assertIn("-dusage=10,limit=4", calls[0])
        # Second immediate run respects cooldown without calling btrfs again.
        res2 = guard_btrfs_unallocated(mk_health("btrfs", 4.2, 28.0), store, apply=True, issues_path=issues_path, runner=ok_runner)
        self.assertEqual((res2["action"], len(calls)), ("cooldown", 1))

        # Failure opens a deduped issue; timeout cancels the balance.
        (self.state / BTRFS_BALANCE_STAMP).unlink()
        cancel_calls = []

        def timeout_runner(cmd, **_kwargs):
            if "start" in cmd:
                raise subprocess.TimeoutExpired(cmd, 120)
            cancel_calls.append(cmd)
            return type("R", (), {"returncode": 0, "stdout": "", "stderr": ""})()

        res3 = guard_btrfs_unallocated(mk_health("btrfs", 3.5, 28.0), store, apply=True, issues_path=issues_path, runner=timeout_runner)
        self.assertEqual(res3["action"], "failed")
        self.assertTrue(res3.get("issue"))
        self.assertEqual(len(cancel_calls), 1)
        self.assertIn("cancel", cancel_calls[0])

        # Wired into run_guard even when df_free >= floor (the Btrfs ENOSPC blindspot).
        (self.state / BTRFS_BALANCE_STAMP).unlink()
        fake_health = mk_health("btrfs", 4.0, 50.0)
        fake_engine = type("E", (), {"fs_health": staticmethod(lambda _p: fake_health)})()
        with patch("disk_os.autopilot.detect_engine", return_value=fake_engine):
            guard_out = run_guard(Policy(policy_source="test"), store, floor_gib=30.0, apply=False, issues_path=issues_path)
        self.assertEqual(guard_out["action"], "none")
        self.assertEqual(guard_out["btrfs_balance"]["action"], "would-balance")


if __name__ == "__main__":
    unittest.main()
