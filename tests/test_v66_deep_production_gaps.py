"""Deep production regression suite for Disk OS v5.1+ gaps.

Covers:
1. Git-tracked clean `.sqlite`/`.db` files must NOT false-hold clean pushed worktrees (while ignored,
   untracked, dirty, WAL/SHM/journal sidecar, assume-unchanged DBs and all `.env`/`.pem`/`.key` STILL fail closed).
2. `finished` parallel `git ls-remote` pre-fetch, fast pure-Python `.git` HEAD resolver, and hard `budget_s`;
   `autopilot` shared live/service snapshot across hibernation loop + `budget_s` / `skip_audit`.
3. macOS `DARWIN_USER_TEMP_DIR` (`T`) & `DARWIN_USER_CACHE_DIR` (`C`) discovery, safe `C/` subdirs, and
   orphaned `git-repack-*` / `index-sites-*` / `node-compile-cache-*` tmpwatch classification.
4. Uninstalled plugin orphan data (`plugins/data/*`) fail-closed detector & reaper.
5. Transcript APFS compression busy-retry queue, largest-first normal-mode ordering, and benign BSD flag handling.
6. Versioned binary pruning (`cache_keep_latest` with `allow_files`, `min_age_hours`, `~/.local/bin` symlink pinning),
   plus workspace `ci-cache` and `~/scratch` discovery.
7. Same-device (`st_dev`) vs external-volume symlinked Lima disk separation in `pressure`, `scanner`, `clones`, `atlas`.
"""
from __future__ import annotations

import json
import os
import stat
import subprocess
import tempfile
import threading
import time
import unittest
from unittest import mock

from disk_os import atlas, autopilot, catalog, clones, compress, ephemeral, finished, fleet, mutator, pressure, scanner, scratch, tmpwatch
from disk_os.leases import LeaseStore
from disk_os.mutator import SafetyRefusal, quarantine_worktree
from disk_os.policy import Policy
from tests.test_v29_lifecycle import V29Base, age, git, write


def _backdate(path: str, hours: float) -> None:
    ts = time.time() - hours * 3600.0
    if os.path.isdir(path) and not os.path.islink(path):
        for cur, dirs, files in os.walk(path, topdown=False):
            for name in files + dirs:
                os.utime(os.path.join(cur, name), (ts, ts), follow_symlinks=False)
    os.utime(path, (ts, ts), follow_symlinks=False)


class TrackedSqliteGuardTests(V29Base):
    """Gap #6: clean git-tracked `.sqlite`/`.db` files must not false-hold worktrees, while unsafe DBs/secrets still hold."""

    def setUp(self) -> None:
        super().setUp()
        self.wt_root = os.path.join(self.house, "_data", "worktrees", "demo")
        self.main = self.clone(os.path.join(self.wt_root, "main"))
        # Commit & push a tracked search.sqlite fixture into origin/main.
        db_rel = os.path.join("data", "search.sqlite")
        write(os.path.join(self.main, db_rel), "SQLite format 3\x00tracked-fixture")
        git(self.main, "add", db_rel)
        git(self.main, "commit", "-qm", "add tracked search.sqlite")
        git(self.main, "push", "-q", "origin", "main")
        self.policy = Policy(
            worktree_roots=(self.wt_root,),
            policy_source="test",
            tenant="t",
        )

    def _add_lane(self, name: str) -> str:
        lane = os.path.join(self.wt_root, name)
        git(self.main, "worktree", "add", "-q", "-b", name, lane, "origin/main")
        git(lane, "push", "-q", "-u", "origin", name)
        return lane

    def test_clean_tracked_sqlite_is_l2_and_quarantinable(self) -> None:
        lane = self._add_lane("clean-db-lane")
        rep = scanner.inspect_worktree(lane, self.policy, live_paths=set(), estimate_hib=False, service_refs=set())
        self.assertIsNotNone(rep)
        assert rep is not None
        self.assertEqual(rep.ignored_secret_count, 0)
        self.assertEqual(rep.level, "L2", f"expected L2 for clean tracked sqlite, got {rep.level} ({rep.blocker})")

        with mock.patch("disk_os.mutator.discover_live_proc_paths", return_value=set()), \
                mock.patch("disk_os.mutator.discover_service_referenced_paths", return_value=set()):
            res = quarantine_worktree(lane, self.policy, self.store, tenant="t", _allow_short_hold_for_test=True, hold_seconds=60)
        self.assertIn("op_id", res)
        self.assertFalse(os.path.lexists(lane))

    def test_ephemeral_and_scratch_allow_clean_tracked_sqlite_but_hold_untracked(self) -> None:
        sess = os.path.join(self.tmp, "sess-tracked")
        repo = os.path.join(sess, "repo")
        git(self.tmp, "clone", "-q", self.remote, repo)
        age(sess, 72)
        root_dev = os.lstat(self.tmp).st_dev
        cutoff = time.time() - 48 * 3600.0
        why, _sz, _keep = ephemeral._inspect_session(sess, root_dev, cutoff)
        self.assertIsNone(why, f"clean tracked sqlite should not hold session: {why}")
        insp = scratch.inspect_entry(sess, root_dev, cutoff)
        self.assertIsNone(insp["hold"], f"clean tracked sqlite should not hold scratch: {insp}")

        # Now drop an untracked local DB next to it -> MUST FAIL CLOSED in both!
        write(os.path.join(repo, "local-cache.sqlite"), "untracked-local-db")
        age(sess, 72)
        why2, _, _ = ephemeral._inspect_session(sess, root_dev, cutoff)
        self.assertEqual(why2, "sensitive-file:local-cache.sqlite")
        insp2 = scratch.inspect_entry(sess, root_dev, cutoff)
        self.assertEqual(insp2["hold"], "sensitive-file:local-cache.sqlite")

    def test_unsafe_db_and_secret_variants_all_fail_closed(self) -> None:
        # 1. Gitignored .sqlite -> MUST block
        lane_ign = self._add_lane("ign-db")
        write(os.path.join(self.main, ".git", "info", "exclude"), "local.sqlite\n")
        write(os.path.join(lane_ign, "local.sqlite"), "ignored-db")
        rep = scanner.inspect_worktree(lane_ign, self.policy, set(), False, set())
        assert rep is not None
        self.assertEqual(rep.level, "L4")
        self.assertEqual(rep.ignored_secret_count, 1)
        with mock.patch("disk_os.mutator.discover_live_proc_paths", return_value=set()), \
                mock.patch("disk_os.mutator.discover_service_referenced_paths", return_value=set()):
            with self.assertRaises(SafetyRefusal):
                quarantine_worktree(lane_ign, self.policy, self.store, tenant="t", _allow_short_hold_for_test=True, hold_seconds=60)

        # 2. Tracked .sqlite with untracked -wal sidecar -> MUST block!
        lane_wal = self._add_lane("wal-db")
        write(os.path.join(lane_wal, "data", "search.sqlite-wal"), "uncommitted-wal-frames")
        rep_wal = scanner.inspect_worktree(lane_wal, self.policy, set(), False, set())
        assert rep_wal is not None
        self.assertEqual(rep_wal.level, "L4")
        self.assertGreaterEqual(rep_wal.ignored_secret_count, 1)
        with mock.patch("disk_os.mutator.discover_live_proc_paths", return_value=set()), \
                mock.patch("disk_os.mutator.discover_service_referenced_paths", return_value=set()):
            with self.assertRaises(SafetyRefusal):
                quarantine_worktree(lane_wal, self.policy, self.store, tenant="t", _allow_short_hold_for_test=True, hold_seconds=60)

        # 3. Tracked .sqlite locally modified -> MUST block!
        lane_dirty = self._add_lane("dirty-db")
        write(os.path.join(lane_dirty, "data", "search.sqlite"), "mutated-locally")
        rep_dirty = scanner.inspect_worktree(lane_dirty, self.policy, set(), False, set())
        assert rep_dirty is not None
        self.assertEqual(rep_dirty.level, "L4")
        self.assertGreaterEqual(rep_dirty.ignored_secret_count, 1)

        # 4. Tracked .sqlite marked assume-unchanged -> MUST block!
        lane_au = self._add_lane("assume-unchanged-db")
        git(lane_au, "update-index", "--assume-unchanged", "data/search.sqlite")
        rep_au = scanner.inspect_worktree(lane_au, self.policy, set(), False, set())
        assert rep_au is not None
        self.assertEqual(rep_au.level, "L4")
        self.assertEqual(rep_au.ignored_secret_count, 1)

        # 5. Tracked .env secret -> NEVER exempted, MUST block!
        lane_env = self._add_lane("tracked-env")
        write(os.path.join(lane_env, "prod.env"), "SECRET=1")
        git(lane_env, "add", "prod.env")
        git(lane_env, "commit", "-qm", "accidental env")
        git(lane_env, "push", "-q", "origin", "tracked-env")
        rep_env = scanner.inspect_worktree(lane_env, self.policy, set(), False, set())
        assert rep_env is not None
        self.assertEqual(rep_env.level, "L4")
        self.assertGreaterEqual(rep_env.ignored_secret_count, 1)


class PerfAndBudgetTests(V29Base):
    """Gap #1: parallel remote prefetch, pure-Python HEAD lookup, shared hibernate live probe, and hard budget caps."""

    def test_finished_parallel_ls_remote_and_fast_git_head_info(self) -> None:
        wt_root = os.path.join(self.house, "_data", "worktrees")
        lanes: list[str] = []
        for idx in range(5):
            remote = os.path.join(self.tmp, f"remote-{idx}.git")
            os.makedirs(remote)
            git(remote, "init", "--bare", "-q")
            main_wt = os.path.join(wt_root, f"repo-{idx}", "main")
            os.makedirs(os.path.dirname(main_wt), exist_ok=True)
            git(self.tmp, "clone", "-q", remote, main_wt)
            write(os.path.join(main_wt, "README.md"), f"repo {idx}\n")
            git(main_wt, "add", ".")
            git(main_wt, "commit", "-qm", "init")
            git(main_wt, "branch", "-M", "main")
            git(main_wt, "push", "-q", "-u", "origin", "main")
            git(remote, "symbolic-ref", "HEAD", "refs/heads/main")
            git(main_wt, "remote", "set-head", "origin", "main")

            lane = os.path.join(wt_root, f"repo-{idx}", "done")
            git(main_wt, "worktree", "add", "-q", "-b", "done", lane)
            write(os.path.join(lane, "work.txt"), f"done {idx}")
            git(lane, "add", ".")
            git(lane, "commit", "-qm", "work")
            git(lane, "push", "-q", "-u", "origin", "done")
            git(main_wt, "merge", "-q", "--no-ff", "-m", "land", "done")
            git(main_wt, "push", "-q", "origin", "main")
            # Pack refs in one repo to prove packed-refs resolution works in _fast_git_head_info.
            if idx == 0:
                git(main_wt, "pack-refs", "--all")
            age(lane, 8)
            age(os.path.join(main_wt, ".git"), 8)
            lanes.append(lane)

            fast = finished._fast_git_head_info(lane)
            self.assertIsNotNone(fast)
            assert fast is not None
            self.assertEqual(fast[2], git(lane, "rev-parse", "HEAD"))
            self.assertEqual(fast[3], "done")

        policy = Policy(
            worktree_roots=(wt_root,),
            policy_source="test",
            tenant="t",
            finished_copies={"landed_hours": 6, "pushed_hours": 48},
        )
        real_git_run = finished.git_run
        lock = threading.Lock()
        overlap = threading.Event()
        in_flight = 0
        max_in_flight = 0
        ls_remote_calls = 0

        def concurrent_ls_remote(repo, args, **kw):
            nonlocal in_flight, max_in_flight, ls_remote_calls
            if args and args[0] == "ls-remote":
                with lock:
                    ls_remote_calls += 1
                    in_flight += 1
                    if in_flight > max_in_flight:
                        max_in_flight = in_flight
                    if in_flight >= 3:
                        overlap.set()
                try:
                    # Wait briefly for peer workers to enter concurrently; releases
                    # immediately once >=3 ls-remote calls overlap (serial code stalls
                    # with max_in_flight == 1 and fails deterministically).
                    overlap.wait(timeout=1.0)
                    return real_git_run(repo, args, **kw)
                finally:
                    with lock:
                        in_flight -= 1
            return real_git_run(repo, args, **kw)

        with mock.patch("disk_os.finished.in_use", return_value=set()), \
                mock.patch("disk_os.finished.discover_service_referenced_paths", return_value=set()), \
                mock.patch("disk_os.finished.git_run", side_effect=concurrent_ls_remote):
            out = finished.sweep(policy, self.store, apply=False, budget_s=15.0)
        self.assertEqual(len(out["removed"]), 5, out)
        self.assertEqual(ls_remote_calls, 5, f"expected 1 ls-remote per unique remote, got {ls_remote_calls}")
        self.assertGreaterEqual(
            max_in_flight,
            3,
            f"ls-remote ran without parallel prefetch (max_in_flight={max_in_flight})",
        )

    def test_finished_and_autopilot_budget_and_shared_live_probe(self) -> None:
        wt_root = os.path.join(self.house, "_data", "worktrees", "app")
        main_wt = self.clone(os.path.join(wt_root, "main"))
        write(os.path.join(main_wt, ".git", "info", "exclude"), "node_modules/\n")
        for i in range(3):
            lane = os.path.join(wt_root, f"lane-{i}")
            git(main_wt, "worktree", "add", "-q", "-b", f"lane-{i}", lane)
            write(os.path.join(lane, "node_modules", "pkg", "a.js"), "x" * 4096)
            age(lane, 72)
            age(os.path.join(main_wt, ".git"), 72)

        policy = Policy(
            worktree_roots=(wt_root,),
            policy_source="test",
            tenant="t",
            finished_copies={"landed_hours": 6},
        )
        # Tight budget_s stops finished cleanly.
        with mock.patch("disk_os.finished.in_use", return_value=set()), \
                mock.patch("disk_os.finished.discover_service_referenced_paths", return_value=set()):
            stopped_out = finished.sweep(policy, self.store, apply=False, budget_s=-1.0)
        self.assertTrue(stopped_out.get("stopped"))

        # Autopilot hibernation loop must NOT re-scan live processes once per worktree.
        live_calls = 0

        def count_live(*_a, **_kw):
            nonlocal live_calls
            live_calls += 1
            return (set(), None, False)

        with mock.patch("disk_os.autopilot._fetch_live_proc_paths", side_effect=count_live), \
                mock.patch("disk_os.autopilot.discover_service_referenced_paths", return_value=set()), \
                mock.patch("disk_os.autopilot.reap_orphaned_headless_browsers", return_value={"detected_count": 0}), \
                mock.patch("disk_os.mutator.discover_live_proc_paths", side_effect=AssertionError("mutator should reuse caller live_paths")):
            res = autopilot.run_autopilot(
                policy,
                self.store,
                apply=False,
                min_idle_hours=48.0,
                min_hib_bytes=1024,
                skip_audit=True,
                budget_s=15.0,
            )
        self.assertEqual(live_calls, 1)
        self.assertEqual(len(res["l1_5_hibernated"]), 3)


class DarwinTmpAndCacheTests(unittest.TestCase):
    """Gap #2 & #5: DARWIN_USER_TEMP_DIR / DARWIN_USER_CACHE_DIR, safe app caches, and git-repack/index-sites tmpwatch."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = os.path.realpath(self._tmp.name)
        self.store = LeaseStore(os.path.join(self.tmp, "state.sqlite"), os.path.join(self.tmp, "ledgers"))

    def test_darwin_user_cache_and_profile_policy_include_safe_roots_only(self) -> None:
        var_base = os.path.join(self.tmp, "private", "var", "folders", "aa", "bb")
        t_dir = os.path.join(var_base, "T")
        c_dir = os.path.join(var_base, "C")
        os.makedirs(os.path.join(t_dir, "git-repack-abc123"))
        os.makedirs(os.path.join(c_dir, "clang"))
        os.makedirs(os.path.join(c_dir, "com.google.Chrome.canary.helper"))
        os.makedirs(os.path.join(c_dir, "com.apple.system-keep"))
        home = os.path.join(self.tmp, "home")
        os.makedirs(home)

        with mock.patch("disk_os.fleet.platform.system", return_value="Darwin"), \
                mock.patch("disk_os.fleet._darwin_user_temp_dirs", return_value=[t_dir]), \
                mock.patch("disk_os.fleet._darwin_user_cache_dirs", return_value=[c_dir]), \
                mock.patch("disk_os.fleet._darwin_chrome_code_sign_clone_dir", return_value=[]):
            safe_c = fleet._darwin_safe_user_cache_paths()
            self.assertIn(os.path.join(c_dir, "clang"), safe_c)
            self.assertIn(os.path.join(c_dir, "com.google.Chrome.canary.helper"), safe_c)
            self.assertNotIn(os.path.join(c_dir, "com.apple.system-keep"), safe_c)
            self.assertNotIn(c_dir, safe_c)

            pol = fleet.build_profile_policy("mac-server", home)
            self.assertIn(t_dir, pol["tmp_roots"])
            self.assertIn(t_dir, pol["scan_roots"])
            self.assertIn(c_dir, pol["scan_roots"])
            self.assertIn(os.path.join(c_dir, "clang"), pol["cache_paths"])
            self.assertIn(f"{home}/Library/Application Support/Google/Chrome for Testing/Crashpad/pending", pol["cache_paths"])
            self.assertIn(f"{home}/.config/gcloud/logs", pol["cache_paths"])
            self.assertIn(f"{home}/Library/Caches/Electron", pol["cache_paths"])
            self.assertIn(f"{home}/Library/Caches/notion-updater/pending", pol["cache_paths"])
            self.assertIn("git-repack-*", pol["tmp_classes"]["cache"])
            self.assertIn("index-sites-*", pol["tmp_classes"]["cache"])
            self.assertIn("node-compile-cache-*", pol["tmp_classes"]["cache"])

    def test_tmpwatch_reaps_aged_git_repack_and_index_sites_but_holds_live_or_git(self) -> None:
        t_dir = os.path.join(self.tmp, "tmp-root")
        os.makedirs(t_dir)
        repack_old = os.path.join(t_dir, "git-repack-deadbeef")
        sites_old = os.path.join(t_dir, "index-sites-12345")
        repack_live = os.path.join(t_dir, "git-repack-liveproc")
        repack_git = os.path.join(t_dir, "git-repack-hasgit")
        write(os.path.join(repack_old, "pack-1.pack"), "pack-bytes" * 100)
        write(os.path.join(sites_old, "index.json"), "{}" * 100)
        write(os.path.join(repack_live, "pack-2.pack"), "active" * 100)
        write(os.path.join(repack_git, ".git", "HEAD"), "ref: refs/heads/main\n")
        for p in (repack_old, sites_old, repack_live, repack_git):
            _backdate(p, 96)

        classes = tuple((k, tuple(v)) for k, v in fleet._common_tmp_classes(os.getuid()).items())
        policy = Policy(tmp_roots=(t_dir,), tmp_classes=classes, policy_source="test")
        res = tmpwatch.sweep_tmp(
            policy,
            self.store,
            apply=True,
            live_paths=({os.path.join(repack_live, "pack-2.pack")}, True),
        )
        reaped = {r["path"] for r in res["reaped"]}
        self.assertIn(repack_old, reaped)
        self.assertIn(sites_old, reaped)
        self.assertNotIn(repack_live, reaped)
        self.assertNotIn(repack_git, reaped)
        self.assertFalse(os.path.lexists(repack_old))
        self.assertFalse(os.path.lexists(sites_old))
        self.assertTrue(os.path.isdir(repack_live))
        self.assertTrue(os.path.isdir(repack_git))


class OrphanPluginDataTests(unittest.TestCase):
    """Gap #3: uninstalled plugin orphan data reaper (fail-closed)."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = os.path.realpath(self._tmp.name)
        self.store = LeaseStore(os.path.join(self.tmp, "state.sqlite"), os.path.join(self.tmp, "ledgers"))

    def test_reaps_idle_uninstalled_plugin_data_and_holds_active_open_fresh_secret_l0(self) -> None:
        seat = os.path.join(self.tmp, "seat-alpha")
        plugins = os.path.join(seat, "plugins")
        data = os.path.join(plugins, "data")
        os.makedirs(data)
        write(os.path.join(plugins, "installed_plugins.json"), json.dumps({
            "plugins": {"active-tool@market": {"version": "1.0.0"}}
        }))
        write(os.path.join(seat, "settings.json"), json.dumps({
            "enabledPlugins": {"enabled-only@market": True}
        }))

        orphan_ok = os.path.join(data, "token-optimizer-example-token-optimizer")
        write(os.path.join(orphan_ok, "transcript-index.db"), "x" * 8192)
        write(os.path.join(orphan_ok, "session-store", "a.json"), "{}")
        _backdate(orphan_ok, 96)

        active_dir = os.path.join(data, "active-tool-market")
        write(os.path.join(active_dir, "index.db"), "active")
        _backdate(active_dir, 96)

        enabled_dir = os.path.join(data, "enabled-only-market")
        write(os.path.join(enabled_dir, "index.db"), "enabled")
        _backdate(enabled_dir, 96)

        fresh_dir = os.path.join(data, "orphan-fresh")
        write(os.path.join(fresh_dir, "index.db"), "fresh")
        _backdate(fresh_dir, 2)

        open_dir = os.path.join(data, "orphan-open")
        write(os.path.join(open_dir, "index.db"), "open")
        _backdate(open_dir, 96)

        secret_dir = os.path.join(data, "orphan-secret")
        write(os.path.join(secret_dir, ".env"), "API_KEY=1")
        _backdate(secret_dir, 96)

        l0_dir = os.path.join(data, "orphan-l0")
        write(os.path.join(l0_dir, "index.db"), "sacred")
        _backdate(l0_dir, 96)

        policy = Policy(
            plugin_roots=(os.path.join(self.tmp, "*", "plugins"),),
            sacred_paths=(l0_dir,),
            policy_source="test",
        )
        with mock.patch("disk_os.autopilot.collect_live_and_mapped_paths", return_value=({os.path.join(open_dir, "index.db")}, True)), \
                mock.patch("disk_os.autopilot.discover_service_referenced_paths", return_value=set()):
            res = autopilot.prune_orphan_plugin_data(policy, self.store, min_age_hours=48.0, dry_run=False)

        self.assertEqual(res["removed_count"], 1, res)
        self.assertFalse(os.path.lexists(orphan_ok))
        for kept in (active_dir, enabled_dir, fresh_dir, open_dir, secret_dir, l0_dir):
            self.assertTrue(os.path.isdir(kept), f"expected {kept} to stay; skipped={res['skipped']}")
        self.assertGreaterEqual(res["skipped_reasons"].get("plugin-installed-or-enabled", 0), 2)
        self.assertEqual(res["skipped_reasons"].get("live-process"), 1)
        self.assertEqual(res["skipped_reasons"].get("sensitive-secret"), 1)
        self.assertEqual(res["skipped_reasons"].get("sacred-L0"), 1)

    def test_corrupt_or_missing_manifest_fails_closed(self) -> None:
        plugins = os.path.join(self.tmp, "broken", "plugins")
        orphan = os.path.join(plugins, "data", "old-plugin")
        write(os.path.join(orphan, "x.db"), "data")
        _backdate(orphan, 96)
        write(os.path.join(plugins, "installed_plugins.json"), "{not-json")
        policy = Policy(plugin_roots=(plugins,), policy_source="test")
        with mock.patch("disk_os.autopilot.collect_live_and_mapped_paths", return_value=(set(), True)), \
                mock.patch("disk_os.autopilot.discover_service_referenced_paths", return_value=set()):
            res = autopilot.prune_orphan_plugin_data(policy, self.store, min_age_hours=48.0, dry_run=False)
        self.assertEqual(res["removed_count"], 0)
        self.assertTrue(os.path.isdir(orphan))

    def test_discover_plugin_roots_finds_dotdir_and_multi_seat_layouts(self) -> None:
        home = os.path.join(self.tmp, "home")
        p1 = os.path.join(home, ".toolcfg", "plugins")
        p2 = os.path.join(home, ".config", "tool-hub", "seat-1", "plugins")
        write(os.path.join(p1, "installed_plugins.json"), '{"plugins":{}}')
        write(os.path.join(p2, "installed_plugins.json"), '{"plugins":{}}')
        found = fleet._discover_plugin_roots(home)
        self.assertIn(os.path.normpath(p1), found)
        self.assertIn(os.path.normpath(p2), found)
        sig = catalog.classify_tool_signature(os.path.join(p2, "data", "orphan"))
        self.assertIsNotNone(sig)
        assert sig is not None
        self.assertEqual(sig["zone"], "Z3_CACHES")


class TranscriptCompressionTests(unittest.TestCase):
    """Gap #4: busy transcripts must be retried after close even past BOOK watermark; largest go first; benign flags allowed."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = os.path.realpath(self._tmp.name)
        self.state = os.path.join(self.tmp, "state")
        self.store = LeaseStore(os.path.join(self.state, "state.sqlite"), os.path.join(self.tmp, "ledgers"))

    def test_busy_transcript_is_retried_after_close_and_normal_orders_largest_first(self) -> None:
        folder = os.path.join(self.tmp, "projects")
        os.makedirs(folder)
        small = os.path.join(folder, "small.jsonl")
        big_busy = os.path.join(folder, "big-open.jsonl")
        med = os.path.join(folder, "medium.jsonl")
        write(small, "a" * 32768)
        write(med, "b" * 98304)
        write(big_busy, "c" * 262144)

        policy = Policy(policy_source="test", compress_folders=(folder,))
        compressed_order: list[str] = []

        def fake_store(path: str, _s: os.stat_result, _copy: str) -> int:
            compressed_order.append(path)
            return 16384

        # Pass 1: big_busy is open -> med goes before small (largest-first!), book[folder] advances, big_busy saved to BUSY_BOOK.
        with mock.patch.object(compress.sys, "platform", "darwin"), \
                mock.patch.object(compress, "WAIT", -60.0), \
                mock.patch.object(compress, "LOG_WAIT", -60.0), \
                mock.patch.object(compress, "in_use", return_value={big_busy}), \
                mock.patch.object(compress, "own_bytes", return_value=262144), \
                mock.patch.object(compress, "_store", side_effect=fake_store):
            out1 = compress.compress_folders(policy, self.store, dry_run=False, budget_s=30.0)
        self.assertEqual(compressed_order, [med, small])
        self.assertEqual(out1["folders"][0]["files"], 2)
        busy_book = os.path.join(self.state, compress.BUSY_BOOK)
        self.assertTrue(os.path.isfile(busy_book))

        # Push book[folder] far into the future so ctime < book - LOG_WAIT (reproducing the production skip bug!).
        with open(os.path.join(self.state, compress.BOOK), "w", encoding="utf-8") as fh:
            json.dump({folder: time.time() + 10 * 3600.0}, fh)

        # Pass 2: big_busy is now closed -> MUST be compressed via BUSY_BOOK retry and cleared afterward!
        compressed_order.clear()
        with mock.patch.object(compress.sys, "platform", "darwin"), \
                mock.patch.object(compress, "WAIT", -60.0), \
                mock.patch.object(compress, "LOG_WAIT", -60.0), \
                mock.patch.object(compress, "in_use", return_value=set()), \
                mock.patch.object(compress, "own_bytes", return_value=262144), \
                mock.patch.object(compress, "_store", side_effect=fake_store):
            out2 = compress.compress_folders(policy, self.store, dry_run=False, budget_s=30.0)
        self.assertEqual(compressed_order, [big_busy])
        self.assertEqual(out2["folders"][0]["files"], 1)
        self.assertFalse(os.path.exists(busy_book))

    def test_in_full_allows_benign_darwin_flags_and_blocks_compressed_or_immutable(self) -> None:
        class _FakeStat:
            st_mode = 0o100644
            st_size = 32768
            st_nlink = 1
            st_uid = os.getuid()
            st_ctime = 100.0
            st_blocks = 64

            def __init__(self, flags: int) -> None:
                self.st_flags = flags

        with mock.patch.object(compress, "own_bytes", return_value=32768):
            for benign in (0, 0x01, 0x40, 0x8000):  # none, UF_NODUMP, UF_TRACKED, UF_HIDDEN
                self.assertTrue(compress._in_full("/tmp/a.jsonl", _FakeStat(benign), 0.0, 200.0))  # type: ignore[arg-type]
            for blocked in (compress.COMPRESSED, 0x02, 0x04, 0x80, 0x20000, 0x80000):
                self.assertFalse(compress._in_full("/tmp/a.jsonl", _FakeStat(blocked), 0.0, 200.0))  # type: ignore[arg-type]


class VersionedBinariesAndWorkspaceLayoutTests(unittest.TestCase):
    """Gap #5: versioned binary pruning with symlink pinning + workspace ci-cache & ~/scratch discovery."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = os.path.realpath(self._tmp.name)
        self.store = LeaseStore(os.path.join(self.tmp, "state.sqlite"), os.path.join(self.tmp, "ledgers"))

    def test_versioned_cache_allow_files_pins_symlink_and_live_process(self) -> None:
        versions = os.path.join(self.tmp, "tool", "versions")
        bin_dir = os.path.join(self.tmp, "local-bin")
        os.makedirs(versions)
        os.makedirs(bin_dir)

        files = {}
        for idx, ver in enumerate(("2.0.1", "2.0.2", "2.0.3", "2.0.4", "2.0.5")):
            fp = os.path.join(versions, ver)
            write(fp, f"binary-{ver}" * 1024)
            os.chmod(fp, 0o755)
            # 2.0.1 oldest -> 2.0.5 newest (all >24h except 2.0.5)
            _backdate(fp, 120 - idx * 24 if ver != "2.0.5" else 1)
            files[ver] = fp

        # Pin oldest version (2.0.1) via active symlink in bin_dir; mark 2.0.2 as open by live process.
        os.symlink(files["2.0.1"], os.path.join(bin_dir, "mytool"))

        policy = Policy(
            cache_keep_latest=({
                "root": versions,
                "keep": 2,
                "skip_open": True,
                "allow_files": True,
                "min_age_hours": 24.0,
                "pin_symlink_dirs": [bin_dir],
            },),
            policy_source="test",
        )
        with mock.patch("disk_os.autopilot.collect_live_and_mapped_paths", return_value=({files["2.0.2"]}, True)), \
                mock.patch("disk_os.autopilot.discover_service_referenced_paths", return_value=set()):
            res = autopilot.prune_versioned_caches(policy, self.store, dry_run=False)

        self.assertEqual(res["removed_count"], 1, res)
        self.assertFalse(os.path.lexists(files["2.0.3"]))
        for keep_ver in ("2.0.1", "2.0.2", "2.0.4", "2.0.5"):
            self.assertTrue(os.path.isfile(files[keep_ver]), f"{keep_ver} must stay: {res}")
        self.assertEqual(res["skipped_reasons"].get("symlink-pinned"), 1)
        self.assertEqual(res["skipped_reasons"].get("live-process"), 1)

    def test_workspace_layout_discovers_ci_cache_and_home_scratch(self) -> None:
        home = os.path.join(self.tmp, "home")
        ws = os.path.join(home, "Demo_Workspace")
        os.makedirs(os.path.join(ws, "_data", "ci-cache", "node-compile"))
        os.makedirs(os.path.join(ws, "_data", "ci-cache", "npm", "_cacache"))
        os.makedirs(os.path.join(home, "scratch", "proj", "node_modules"))
        ver_dir = os.path.join(home, ".local", "share", "mytool", "versions")
        bin_dir = os.path.join(home, ".local", "bin")
        os.makedirs(ver_dir)
        os.makedirs(bin_dir)
        v1 = os.path.join(ver_dir, "1.0.0")
        write(v1, "bin")
        os.symlink(v1, os.path.join(bin_dir, "mytool"))

        with mock.patch("disk_os.fleet.MANAGED_WORKSPACES", {"Demo_Workspace"}):
            lay = fleet.workspace_layout(home)
        self.assertIn(os.path.join(ws, "_data", "ci-cache", "node-compile"), lay["cache_paths"])
        self.assertIn(os.path.join(ws, "_data", "ci-cache", "npm", "_cacache"), lay["cache_paths"])
        self.assertIn(os.path.join(home, "scratch"), lay["scratch_roots"])
        vc = fleet._default_versioned_caches(home)
        self.assertEqual(len(vc), 1)
        self.assertTrue(vc[0]["allow_files"])


class ExternalSymlinkDeviceTests(unittest.TestCase):
    """Gap #7: symlinked external-volume Lima disks must never inflate local SSD totals."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = os.path.realpath(self._tmp.name)

    def test_bounded_tree_size_never_follows_symlink_root(self) -> None:
        real_dir = os.path.join(self.tmp, "external-vol")
        write(os.path.join(real_dir, "big.bin"), "x" * 65536)
        link_dir = os.path.join(self.tmp, "linked-root")
        os.symlink(real_dir, link_dir)
        sz, cnt, trunc = scanner._bounded_tree_size(link_dir, time.monotonic() + 5.0)
        self.assertEqual((sz, cnt, trunc), (0, 0, False))

    def test_pressure_and_clones_separate_external_symlink_lima_disks_by_st_dev(self) -> None:
        home = os.path.join(self.tmp, "home")
        local_inst = os.path.join(home, ".lima", "vm-local")
        ext_inst = os.path.join(home, ".lima", "vm-ext")
        ext_vol = os.path.join(self.tmp, "ext-vol")
        os.makedirs(local_inst)
        os.makedirs(ext_inst)
        os.makedirs(ext_vol)

        local_disk = os.path.join(local_inst, "disk")
        ext_target = os.path.join(ext_vol, "disk")
        write(local_disk, "l" * 65536)
        write(ext_target, "e" * 262144)
        ext_link = os.path.join(ext_inst, "disk")
        os.symlink(ext_target, ext_link)

        real_stat = os.stat
        local_dev = os.lstat(home).st_dev
        fake_ext_dev = local_dev + 9999

        class _CrossDevStat:
            def __init__(self, inner: os.stat_result, dev: int) -> None:
                self._inner = inner
                self.st_dev = dev

            def __getattr__(self, name: str):
                return getattr(self._inner, name)

        def fake_stat(p, *args, **kwargs):
            st = real_stat(p, *args, **kwargs)
            if isinstance(p, str) and os.path.realpath(p) == ext_target:
                return _CrossDevStat(st, fake_ext_dev)
            return st

        with mock.patch("disk_os.pressure.os.stat", side_effect=fake_stat):
            vm = pressure._probe_vm_sparse_disks(home_override=home)
        self.assertEqual(len(vm["disks"]), 1)
        self.assertEqual(vm["disks"][0]["instance"], "vm-local")
        self.assertTrue(vm["disks"][0]["same_device"])
        self.assertEqual(len(vm["external_disks"]), 1)
        self.assertEqual(vm["external_disks"][0]["instance"], "vm-ext")
        self.assertFalse(vm["external_disks"][0]["same_device"])
        self.assertEqual(vm["external_disks"][0]["local_allocated_bytes"], 0)
        self.assertGreater(vm["external_disks"][0]["target_allocated_bytes"], 0)
        # Local total must ONLY reflect vm-local, never vm-ext!
        self.assertEqual(vm["total_allocated_bytes"], vm["disks"][0]["allocated_bytes"])

        # unique_usage must also keep local physical bytes strictly same-device and list external symlinks separately.
        with mock.patch("disk_os.clones.os.stat", side_effect=fake_stat):
            uniq = clones.unique_usage([os.path.join(home, ".lima")], depth=1)
        self.assertEqual(len(uniq["external_symlinks"]), 1)
        self.assertEqual(uniq["external_symlinks"][0]["path"], ext_link)
        self.assertFalse(uniq["external_symlinks"][0]["same_device"])
        self.assertEqual(uniq["external_symlinks"][0]["local_bytes"], 0)
        self.assertLess(uniq["total_physical_bytes"], 262144)

        # atlas._probe_vm_images must ignore symlinked VM disks and never cross st_dev.
        imgs = atlas._probe_vm_images([os.path.join(home, ".lima")], time.monotonic() + 5.0)
        self.assertEqual(imgs, [])  # both <256 MiB, and ext_link is symlink so never followed


if __name__ == "__main__":
    unittest.main()
