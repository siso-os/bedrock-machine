"""Regression tests for byte-budgeted cache eviction, unborn-git ephemeral harness reaping, and fair ephemeral root scheduling."""
from __future__ import annotations

import json
import os
import subprocess
import tempfile
import time
import unittest
from unittest import mock

from disk_os import autopilot, ephemeral, fleet, policy as policy_mod, tmpwatch
from disk_os.leases import LeaseStore


def _write(path: str, data: bytes) -> str:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as fh:
        fh.write(data)
    return path


def _age(path: str, hours: float) -> None:
    ts = time.time() - hours * 3600.0
    if os.path.isdir(path) and not os.path.islink(path):
        for cur, dirs, files in os.walk(path, topdown=False):
            for name in files + dirs:
                os.utime(os.path.join(cur, name), (ts, ts), follow_symlinks=False)
    os.utime(path, (ts, ts), follow_symlinks=False)


def _git(repo: str, *args: str) -> None:
    env = dict(
        os.environ,
        GIT_AUTHOR_NAME="Test",
        GIT_AUTHOR_EMAIL="test@example.com",
        GIT_COMMITTER_NAME="Test",
        GIT_COMMITTER_EMAIL="test@example.com",
    )
    subprocess.run(
        ["git", "-c", "gc.auto=0", "-c", "maintenance.auto=false", "-C", repo, *args],
        check=True,
        capture_output=True,
        env=env,
    )


class CacheKeepLatestMaxMibTests(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory(prefix="disk-os-max-mib-")
        self.addCleanup(self._td.cleanup)
        self.base = os.path.realpath(self._td.name)
        self.store = LeaseStore(os.path.join(self.base, "state", "state.sqlite"))

    def test_policy_validates_max_mib_and_keep_zero_rule(self) -> None:
        pol_file = os.path.join(self.base, "policy.json")
        # Valid: keep=0 with max_mib > 0
        with open(pol_file, "w", encoding="utf-8") as fh:
            json.dump({"cache_keep_latest": [{"root": self.base, "keep": 0, "max_mib": 1.5, "allow_files": True}]}, fh)
        pol = policy_mod.Policy.load(pol_file)
        self.assertEqual(pol.cache_keep_latest[0]["keep"], 0)
        self.assertEqual(pol.cache_keep_latest[0]["max_mib"], 1.5)

        # Invalid cases rejected fail-closed
        for bad in (
            [{"root": self.base, "keep": 0}],  # keep=0 without max_mib
            [{"root": self.base, "keep": -1, "max_mib": 10}],
            [{"root": self.base, "keep": 1, "max_mib": 0}],
            [{"root": self.base, "keep": 1, "max_mib": -5}],
            [{"root": self.base, "keep": 1, "max_mib": True}],
            [{"root": self.base, "keep": 1, "max_mib": "10"}],
        ):
            with self.subTest(bad=bad):
                with open(pol_file, "w", encoding="utf-8") as fh:
                    json.dump({"cache_keep_latest": bad}, fh)
                with self.assertRaises(ValueError):
                    policy_mod.Policy.load(pol_file)

    def test_max_mib_evicts_oldest_flat_files_respecting_min_age_live_and_sensitive(self) -> None:
        cache_dir = os.path.join(self.base, "node-compile-cache", "v22-arm64-abc")
        os.makedirs(cache_dir)
        chunk = b"b" * (1024 * 1024)  # 1 MiB per file
        files = []
        for idx in range(5):
            fp = _write(os.path.join(cache_dir, f"blob-{idx:02d}.cache"), chunk)
            # idx 4 = newest (1h old), idx 3 = 18h, idx 2 = 24h, idx 1 = 30h, idx 0 = oldest (40h)
            age_h = 1.0 if idx == 4 else (12.0 + (4 - idx) * 6.0)
            _age(fp, age_h)
            files.append(fp)

        # Sensitive file inside the cache dir MUST fail-closed and stay untouched
        secret = _write(os.path.join(cache_dir, ".env"), b"SECRET=1\n")
        _age(secret, 48.0)

        # Live-open file (oldest) MUST stay untouched even past max_mib
        live_fp = _write(os.path.join(cache_dir, "blob-live.cache"), chunk)
        _age(live_fp, 72.0)

        pol = policy_mod.Policy(
            cache_keep_latest=(
                {
                    "root": os.path.join(self.base, "node-compile-cache", "*"),
                    "keep": 0,
                    "max_mib": 2.5,
                    "allow_files": True,
                    "skip_open": True,
                    "min_age_hours": 12.0,
                },
            ),
            policy_source="test",
        )
        with (
            mock.patch("disk_os.autopilot.collect_live_and_mapped_paths", return_value=({live_fp}, True)),
            mock.patch("disk_os.autopilot.discover_service_referenced_paths", return_value=set()),
        ):
            res = autopilot.prune_versioned_caches(pol, self.store, dry_run=False, budget_s=20.0)

        # Newest 2 eligible files (blob-04, blob-03) fit within 2.5 MiB; oldest 3 (blob-00, blob-01, blob-02) evicted!
        self.assertEqual(res["removed_count"], 3)
        self.assertEqual(res["kept_count"], 2)
        self.assertTrue(os.path.exists(files[4]))
        self.assertTrue(os.path.exists(files[3]))
        self.assertFalse(os.path.exists(files[2]))
        self.assertFalse(os.path.exists(files[1]))
        self.assertFalse(os.path.exists(files[0]))
        self.assertTrue(os.path.exists(secret))
        self.assertTrue(os.path.exists(live_fp))
        self.assertEqual(res["skipped_reasons"].get("sensitive-file"), 1)
        self.assertEqual(res["skipped_reasons"].get("live-process"), 1)

    def test_max_mib_respects_min_age_on_young_overflow_files(self) -> None:
        cache_dir = os.path.join(self.base, "cache")
        os.makedirs(cache_dir)
        chunk = b"x" * (1024 * 1024)
        young_a = _write(os.path.join(cache_dir, "young-a.bin"), chunk)
        young_b = _write(os.path.join(cache_dir, "young-b.bin"), chunk)
        old_c = _write(os.path.join(cache_dir, "old-c.bin"), chunk)
        _age(young_a, 1.0)
        _age(young_b, 2.0)
        _age(old_c, 24.0)

        pol = policy_mod.Policy(
            cache_keep_latest=(
                {"root": cache_dir, "keep": 0, "max_mib": 1.2, "allow_files": True, "skip_open": False, "min_age_hours": 12.0},
            ),
            policy_source="test",
        )
        res = autopilot.prune_versioned_caches(pol, self.store, dry_run=False, budget_s=10.0)
        # young-a kept in budget; young-b overflows budget but skipped as too-new; old-c evicted!
        self.assertEqual(res["removed_count"], 1)
        self.assertTrue(os.path.exists(young_a))
        self.assertTrue(os.path.exists(young_b))
        self.assertFalse(os.path.exists(old_c))
        self.assertEqual(res["skipped_reasons"].get("too-new"), 1)


class UnbornScratchGitTmpwatchTests(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory(prefix="disk-os-unborn-git-")
        self.addCleanup(self._td.cleanup)
        self.root = os.path.realpath(self._td.name)

    def _policy(self) -> policy_mod.Policy:
        raw = fleet.build_profile_policy("linux-workstation", self.root)
        raw["tmp_roots"] = [self.root]
        raw["tmp_classes"]["ephemeral_harness"].append("gate-arrived-")
        pol_path = os.path.join(self.root, "policy.json")
        with open(pol_path, "w", encoding="utf-8") as fh:
            json.dump(raw, fh)
        return policy_mod.Policy.load(pol_path)

    def test_unborn_and_aborted_git_init_ephemeral_harness_reaped_while_real_repo_and_worktree_held(self) -> None:
        # 1. Valid unborn `git init && git add -A` staging copy -> MUST BE REAPED
        unborn = os.path.join(self.root, "gate-arrived-AbC123")
        os.makedirs(unborn)
        _write(os.path.join(unborn, "README.md"), b"staging copy\n")
        _git(unborn, "init", "-q", "-b", "main")
        _git(unborn, "add", "-A")
        _age(unborn, 2.0)

        # 2. Aborted/interrupted `.git` stub containing only empty `refs/` + loose `objects/` -> MUST BE REAPED
        aborted = os.path.join(self.root, "gate-arrived-DeF456")
        os.makedirs(os.path.join(aborted, ".git", "objects"))
        os.makedirs(os.path.join(aborted, ".git", "refs", "heads"))
        _write(os.path.join(aborted, "file.txt"), b"partial cleanup\n")
        _age(aborted, 2.0)

        # 3. Repo WITH a real commit -> MUST BE HELD fail-closed!
        committed = os.path.join(self.root, "gate-arrived-GhI789")
        os.makedirs(committed)
        _write(os.path.join(committed, "work.txt"), b"committed work\n")
        _git(committed, "init", "-q", "-b", "main")
        _git(committed, "add", "-A")
        _git(committed, "commit", "-q", "-m", "real commit")
        _age(committed, 2.0)

        # 4. Unborn repo WITH a configured remote -> MUST BE HELD fail-closed!
        with_remote = os.path.join(self.root, "gate-arrived-JkL012")
        os.makedirs(with_remote)
        _git(with_remote, "init", "-q", "-b", "main")
        _git(with_remote, "remote", "add", "origin", "https://example.com/org/repo.git")
        _age(with_remote, 2.0)

        # 5. Linked worktree (`.git` file pointing to parent repo) -> MUST BE HELD fail-closed!
        parent_repo = os.path.join(self.root, "parent-repo")
        os.makedirs(parent_repo)
        _write(os.path.join(parent_repo, "a.txt"), b"base\n")
        _git(parent_repo, "init", "-q", "-b", "main")
        _git(parent_repo, "add", "-A")
        _git(parent_repo, "commit", "-q", "-m", "init")
        linked = os.path.join(self.root, "gate-arrived-MnO345")
        _git(parent_repo, "worktree", "add", "-q", "-b", "wt-branch", linked)
        _age(linked, 2.0)

        pol = self._policy()
        res = tmpwatch.sweep_tmp(pol, None, apply=True, entry_cap=100)

        self.assertFalse(os.path.exists(unborn), f"unborn scratch git dir should be reaped: {res}")
        self.assertFalse(os.path.exists(aborted), f"aborted .git stub should be reaped: {res}")
        self.assertTrue(os.path.exists(committed), "repo with real commit MUST be held")
        self.assertTrue(os.path.exists(with_remote), "repo with configured remote MUST be held")
        self.assertTrue(os.path.exists(linked), "linked worktree MUST be held")

        held_by_path = {os.path.realpath(h["path"]): h["reason"] for h in res["held"]}
        self.assertEqual(held_by_path.get(committed), "ephemeral_harness-contains-git-checkout")
        self.assertEqual(held_by_path.get(with_remote), "ephemeral_harness-contains-git-checkout")
        self.assertEqual(held_by_path.get(linked), "ephemeral_harness-contains-git-checkout")


class EphemeralFairSchedulingAndHeldCacheTests(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory(prefix="disk-os-eph-fair-")
        self.addCleanup(self._td.cleanup)
        self.base = os.path.realpath(self._td.name)
        self.root_a = os.path.join(self.base, "seat-a", "tmp")
        self.root_b = os.path.join(self.base, "seat-b", "tmp")
        os.makedirs(self.root_a)
        os.makedirs(self.root_b)
        self.store = LeaseStore(os.path.join(self.base, "state", "state.sqlite"))

    def test_discover_sessions_interleaves_patterns_even_with_many_containers(self) -> None:
        # Pattern A expands to 3 containers; Pattern B expands to 1 container.
        # Pattern-level round-robin ensures Pattern B gets slot 1 instead of waiting behind all of A's containers.
        a1 = os.path.join(self.root_a, "p1", "s-a1")
        a2 = os.path.join(self.root_a, "p2", "s-a2")
        a3 = os.path.join(self.root_a, "p3", "s-a3")
        b1 = os.path.join(self.root_b, "p1", "s-b1")
        for d, hrs in ((a1, 96.0), (a2, 80.0), (a3, 70.0), (b1, 60.0)):
            os.makedirs(d)
            _age(d, hrs)

        pol = policy_mod.Policy(
            ephemeral_roots=(os.path.join(self.root_a, "*"), os.path.join(self.root_b, "*")),
            policy_source="test",
        )
        discovered = ephemeral.discover_sessions(pol)
        self.assertEqual(discovered[:2], [a1, b1])
        self.assertEqual(discovered[2:], [a2, a3])

    def test_discover_sessions_interleaves_containers_oldest_first(self) -> None:
        a_old = os.path.join(self.root_a, "s-a-old")
        a_new = os.path.join(self.root_a, "s-a-new")
        b_old = os.path.join(self.root_b, "s-b-old")
        b_new = os.path.join(self.root_b, "s-b-new")
        for d, hrs in ((a_old, 96.0), (a_new, 60.0), (b_old, 120.0), (b_new, 50.0)):
            os.makedirs(d)
            _age(d, hrs)

        pol = policy_mod.Policy(ephemeral_roots=(self.root_a, self.root_b), policy_source="test")
        discovered = ephemeral.discover_sessions(pol)
        # Round-robin: oldest of A, oldest of B, next of A, next of B
        self.assertEqual(discovered, [a_old, b_old, a_new, b_new])

    def test_held_cache_skips_reinspection_and_invalidates_on_mtime_change_and_no_writes_on_dry_run(self) -> None:
        s_held = os.path.join(self.root_a, "held-secret-session")
        _write(os.path.join(s_held, "sub", ".env"), b"API_KEY=supersecret\n")
        _age(s_held, 72.0)

        s_clean = os.path.join(self.root_b, "clean-session")
        _write(os.path.join(s_clean, "notes.txt"), b"ephemeral note\n")
        _age(s_clean, 72.0)

        pol = policy_mod.Policy(ephemeral_roots=(self.root_a, self.root_b), policy_source="test")
        cache_path = os.path.join(os.path.dirname(self.store.db_path), ephemeral.EPHEMERAL_HELD_CACHE_FILENAME)

        # Dry run MUST NOT write the held cache file
        with (
            mock.patch("disk_os.ephemeral.discover_live_proc_paths", return_value=set()),
            mock.patch("disk_os.ephemeral.discover_service_referenced_paths", return_value=set()),
        ):
            dry = ephemeral.prune_ephemeral_sessions(pol, self.store, min_idle_hours=48.0, dry_run=True)
        self.assertFalse(os.path.exists(cache_path))
        self.assertEqual(dry["held_count"], 1)
        self.assertEqual(dry["pruned_count"], 1)

        # Apply run #1: reaps s_clean, holds s_held and records deterministic hold in cache
        with (
            mock.patch("disk_os.ephemeral.discover_live_proc_paths", return_value=set()),
            mock.patch("disk_os.ephemeral.discover_service_referenced_paths", return_value=set()),
        ):
            run1 = ephemeral.prune_ephemeral_sessions(pol, self.store, min_idle_hours=48.0, dry_run=False)
        self.assertTrue(os.path.exists(cache_path))
        self.assertFalse(os.path.exists(s_clean))
        self.assertTrue(os.path.exists(s_held))
        self.assertEqual(run1["cached_held_skips"], 0)

        # Apply run #2: s_held hits cache without invoking _inspect_session!
        with (
            mock.patch("disk_os.ephemeral.discover_live_proc_paths", return_value=set()),
            mock.patch("disk_os.ephemeral.discover_service_referenced_paths", return_value=set()),
            mock.patch("disk_os.ephemeral._inspect_session", side_effect=AssertionError("should skip via held cache")),
        ):
            run2 = ephemeral.prune_ephemeral_sessions(pol, self.store, min_idle_hours=48.0, dry_run=False)
        self.assertEqual(run2["cached_held_skips"], 1)
        self.assertEqual(run2["held_count"], 1)

        # Remove .env inside sub/ (depth 2 change) -> invalidates mtime signature -> re-inspected & reaped!
        os.unlink(os.path.join(s_held, "sub", ".env"))
        _age(s_held, 72.0)
        with (
            mock.patch("disk_os.ephemeral.discover_live_proc_paths", return_value=set()),
            mock.patch("disk_os.ephemeral.discover_service_referenced_paths", return_value=set()),
        ):
            run3 = ephemeral.prune_ephemeral_sessions(pol, self.store, min_idle_hours=48.0, dry_run=False)
        self.assertEqual(run3["cached_held_skips"], 0)
        self.assertEqual(run3["pruned_count"], 1)
        self.assertFalse(os.path.exists(s_held))


if __name__ == "__main__":
    unittest.main()
