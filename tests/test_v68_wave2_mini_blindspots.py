"""Wave 2 regression suite for deep production storage blind spots.

Covers:
1. Glob-aware `dedupe_groups` dir matching (`externals.*`, `bin.*`) for identical runner/runtime pools.
2. Glob-aware `worktree_roots` discovery (`Projects/*/.worktrees`, state checkouts) and fail-closed nested
   linked worktree classification inside `primary_repo_roots`.
3. `cache_keep_latest` `match_glob` (rotated closed logs without touching active `.log`) and `pin_names`
   (toolchain/version pinning).
4. Shipped `TOOL_SIGNATURES` for `go/pkg/mod`, `.rustup/toolchains`, `*/runtime/versions`, and rotated logs.
5. Disk-aware `ops/vm_admit.py` (`--disk-floor-gib`, `--disk-need-gib`, local vs symlink-offloaded VM disk
   placement) and `optimize_audit()` local-SSD VM disk finding on tight volumes.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from disk_os import autopilot, catalog, dedupe, scanner
from disk_os.btrfs import FsHealth
from disk_os.policy import Policy
from tests.test_v29_lifecycle import V29Base, age, git, write

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "ops"))
import vm_admit  # noqa: E402


class GlobDedupeRunnerPoolTests(V29Base):
    """Gap #1: dedupe_groups must support fnmatch dir globs like `externals.*` and `bin.*`."""

    def test_dedupe_group_matches_versioned_runner_dir_globs(self) -> None:
        pool = os.path.join(self.tmp, "runner-pool")
        payload = b"R" * 16384
        for name in ("runner-1", "runner-2", "runner-3"):
            ext_file = os.path.join(pool, name, "externals.2.338.2", "node", "bin", "tool.bin")
            bin_file = os.path.join(pool, name, "bin.2.338.2", "Runner.Worker.dll")
            os.makedirs(os.path.dirname(ext_file), exist_ok=True)
            os.makedirs(os.path.dirname(bin_file), exist_ok=True)
            with open(ext_file, "wb") as f:
                f.write(payload)
            with open(bin_file, "wb") as f:
                f.write(payload + b"B" * 4096)
            age(os.path.join(pool, name, "externals.2.338.2"), 2)
            age(os.path.join(pool, name, "bin.2.338.2"), 2)

        policy = Policy(policy_source="test", tenant="t")
        res = dedupe.dedupe_group(
            [os.path.join(pool, "*")],
            policy,
            dep_dirs=("externals.*", "bin.*"),
            apply=False,
        )
        self.assertEqual(res["members"], 3)
        self.assertEqual(res["dep_dirs"], ["bin.2.338.2", "externals.2.338.2"])
        self.assertEqual(res["identical"], 4)  # 2 files * (3 - 1) sibling copies
        self.assertGreater(res["candidate_bytes"], 0)


class GlobWorktreeRootsTests(V29Base):
    """Gap #2: worktree_roots globs discover nested sub-worktrees and keep primary clones L0 fail-closed."""

    def test_glob_worktree_roots_discover_and_classify_nested_linked_worktrees(self) -> None:
        projects = os.path.join(self.tmp, "Projects")
        repo_a = os.path.join(projects, "alpha")
        os.makedirs(repo_a, exist_ok=True)
        git(repo_a, "init", "-q")
        write(os.path.join(repo_a, "README.md"), "alpha\n")
        git(repo_a, "add", ".")
        git(repo_a, "commit", "-qm", "init")

        nested_root = os.path.join(repo_a, ".worktrees")
        wt_lane = os.path.join(nested_root, "lane-1")
        git(repo_a, "worktree", "add", "-q", "-b", "lane-1", wt_lane)
        non_wt = os.path.join(nested_root, "not-a-worktree", "notes.txt")
        write(non_wt, "keep sacred\n")

        glob_root = os.path.join(projects, "*", ".worktrees")
        policy_path = os.path.join(self.tmp, "policy.json")
        with open(policy_path, "w", encoding="utf-8") as fh:
            json.dump({
                "primary_repo_roots": [projects],
                "worktree_roots": [glob_root],
            }, fh)
        policy = Policy.load(policy_path)

        found = scanner.discover_worktrees(policy.worktree_roots)
        self.assertEqual([os.path.realpath(p) for p in found], [os.path.realpath(wt_lane)])

        # Primary repo files stay L0; non-worktree files inside `.worktrees` fail closed to L0;
        # only the explicitly declared nested linked worktree (`.git` file) classifies as L2.
        self.assertEqual(policy.classify(os.path.join(repo_a, "README.md"))[0], "L0")
        self.assertEqual(policy.classify(non_wt)[0], "L0")
        self.assertEqual(policy.classify(wt_lane), ("L2", "worktree-root"))
        self.assertEqual(policy.classify(os.path.join(wt_lane, "README.md")), ("L2", "worktree-root"))


class CacheKeepLatestGlobAndPinTests(V29Base):
    """Gap #3: cache_keep_latest match_glob prunes rotated logs safely and pin_names pins active toolchains."""

    def test_match_glob_prunes_only_rotated_logs_and_keeps_active_log(self) -> None:
        log_dir = os.path.join(self.tmp, "logs", "provider")
        os.makedirs(log_dir, exist_ok=True)
        active = os.path.join(log_dir, "service.log")
        rot1 = os.path.join(log_dir, "service.log.1")
        rot2 = os.path.join(log_dir, "service.log.2")
        rot3 = os.path.join(log_dir, "service.log.3")
        for p, hrs in ((active, 72), (rot1, 30), (rot2, 50), (rot3, 80)):
            write(p, "x" * 2048)
            age(p, hrs)

        policy_path = os.path.join(self.tmp, "policy.json")
        with open(policy_path, "w", encoding="utf-8") as fh:
            json.dump({
                "cache_keep_latest": [{
                    "root": log_dir,
                    "keep": 1,
                    "skip_open": False,
                    "allow_files": True,
                    "min_age_hours": 24,
                    "match_glob": "*.log.[0-9]*",
                }],
            }, fh)
        policy = Policy.load(policy_path)

        res = autopilot.prune_versioned_caches(policy, self.store, dry_run=False, budget_s=10.0)
        self.assertEqual(res["removed_count"], 2)
        self.assertTrue(os.path.isfile(active), "active non-matching .log must never be touched")
        self.assertTrue(os.path.isfile(rot1), "newest rotated generation must be kept")
        self.assertFalse(os.path.exists(rot2))
        self.assertFalse(os.path.exists(rot3))

    def test_pin_names_protects_matching_toolchains(self) -> None:
        tc_root = os.path.join(self.tmp, "toolchains")
        for name, hrs in (("stable-aarch64", 200), ("1.92.0-aarch64", 150), ("1.95.0-aarch64", 100), ("1.101.0-aarch64", 10)):
            write(os.path.join(tc_root, name, "bin", "rustc"), "bin")
            age(os.path.join(tc_root, name), hrs)

        policy_path = os.path.join(self.tmp, "policy.json")
        with open(policy_path, "w", encoding="utf-8") as fh:
            json.dump({
                "cache_keep_latest": [{
                    "root": tc_root,
                    "keep": 1,
                    "skip_open": False,
                    "pin_names": ["stable-*"],
                }],
            }, fh)
        policy = Policy.load(policy_path)

        res = autopilot.prune_versioned_caches(policy, self.store, dry_run=False, budget_s=10.0)
        self.assertTrue(os.path.isdir(os.path.join(tc_root, "stable-aarch64")), "pinned stable toolchain must stay")
        self.assertTrue(os.path.isdir(os.path.join(tc_root, "1.101.0-aarch64")), "newest toolchain must stay")
        self.assertFalse(os.path.exists(os.path.join(tc_root, "1.92.0-aarch64")))
        self.assertFalse(os.path.exists(os.path.join(tc_root, "1.95.0-aarch64")))
        self.assertEqual(res["skipped_reasons"].get("name-pinned"), 1)


class CatalogWave2SignatureTests(unittest.TestCase):
    """Gap #4: shipped tool signatures cover Go mod cache, rustup toolchains, runtime versions, rotated logs."""

    def test_wave2_tool_signatures_classify_as_z3_caches(self) -> None:
        cases = (
            ("/home/user/go/pkg/mod", "go", "Z3_CACHES"),
            ("/home/user/.rustup/toolchains", "cargo", "Z3_CACHES"),
            ("/home/user/.app/runtime/versions/0.1.18", "cache", "Z3_CACHES"),
            ("/home/user/.app/logs/provider/worker.log.2", "cache", "Z3_CACHES"),
        )
        for path, family, zone in cases:
            sig = catalog.classify_tool_signature(path)
            self.assertIsNotNone(sig, path)
            assert sig is not None
            self.assertEqual((sig["tool_family"], sig["zone"], sig["protected"]), (family, zone, False), path)


class VmAdmitDiskPlacementTests(unittest.TestCase):
    """Gap #5: disk-aware VM admission and local-SSD VM disk audit."""

    def test_disk_floor_defers_local_vm_and_admits_offloaded_vm(self) -> None:
        vms = [
            {"name": "local-vm", "status": "Stopped", "memory_gib": 4.0, "disk_on_local_fs": True},
            {"name": "offloaded-vm", "status": "Stopped", "memory_gib": 4.0, "disk_on_local_fs": False},
        ]
        deferred = vm_admit.evaluate_admission(
            vms, "local-vm", 4.0, 16.0, disk_free_gib=25.0, disk_need_gib=8.0, disk_floor_gib=20.0
        )
        self.assertFalse(deferred["admit"])
        self.assertTrue(deferred["reason"].startswith("vm-disk-floor-exceeded:"), deferred)

        admitted_offloaded = vm_admit.evaluate_admission(
            vms, "offloaded-vm", 4.0, 16.0, disk_free_gib=25.0, disk_need_gib=8.0, disk_floor_gib=20.0
        )
        self.assertTrue(admitted_offloaded["admit"])
        self.assertFalse(admitted_offloaded["disk_on_local_fs"])

        # Floor disabled (0.0) stays backwards-compatible.
        compat = vm_admit.evaluate_admission(vms, "local-vm", 4.0, 16.0, disk_free_gib=5.0, disk_need_gib=8.0, disk_floor_gib=0.0)
        self.assertTrue(compat["admit"])

    def test_inspect_vm_disk_placement_detects_offloaded_symlink_by_st_dev(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            lima_home = Path(td) / "lima"
            vm_dir = lima_home / "box-a"
            vm_dir.mkdir(parents=True)
            disk = vm_dir / "disk"
            disk.write_bytes(b"0" * 4096)

            local = vm_admit.inspect_vm_disk_placement(str(lima_home), "box-a")
            self.assertTrue(local["disk_on_local_fs"])

            real_stat = os.stat

            def fake_stat(p, *args, **kwargs):
                st = real_stat(p, *args, **kwargs)
                if str(p).endswith("/disk"):
                    return mock.Mock(st_dev=st.st_dev + 999, st_blocks=2048)
                return st

            with mock.patch("vm_admit.os.stat", side_effect=fake_stat):
                offloaded = vm_admit.inspect_vm_disk_placement(str(lima_home), "box-a")
            self.assertFalse(offloaded["disk_on_local_fs"])
            self.assertEqual(offloaded["disk_allocated_gib"], 0.0)

    def test_optimize_audit_reports_local_ssd_vm_disk_on_tight_volume(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            vm_dir = os.path.join(td, ".lima", "stage-box")
            os.makedirs(vm_dir, exist_ok=True)
            disk_path = os.path.join(vm_dir, "disk")
            with open(disk_path, "wb") as f:
                f.write(b"x" * 4096)

            fake_health = FsHealth(
                engine="apfs",
                mount="/",
                device_bytes=228 * 1024**3,
                allocated_bytes=188 * 1024**3,
                unallocated_bytes=40 * 1024**3,
                df_free_bytes=40 * 1024**3,
                df_total_bytes=228 * 1024**3,
                data_alloc_bytes=188 * 1024**3,
                data_used_bytes=188 * 1024**3,
                meta_phys_alloc_bytes=0,
                meta_phys_used_bytes=0,
                meta_ratio=1.0,
                dynamic_reclaim=None,
            )
            real_stat = os.stat
            home_dev = real_stat(td).st_dev

            def fake_stat(p, *args, **kwargs):
                if os.path.normpath(str(p)) == os.path.normpath(disk_path):
                    return mock.Mock(st_dev=home_dev, st_blocks=(6 * 1024**3) // 512)
                return real_stat(p, *args, **kwargs)

            policy = Policy(policy_source="test", tenant="t")
            with mock.patch("disk_os.autopilot.detect_engine") as mock_eng, \
                    mock.patch("disk_os.autopilot.os.path.expanduser", return_value=td), \
                    mock.patch("disk_os.autopilot.os.stat", side_effect=fake_stat), \
                    mock.patch("disk_os.autopilot._macos_vm_swap_bytes", return_value=0), \
                    mock.patch("disk_os.autopilot._macos_external_spotlight_volumes", return_value=[]), \
                    mock.patch("disk_os.autopilot._macos_abandoned_backup_volumes", return_value=[]):
                mock_eng.return_value.fs_health.return_value = fake_health
                out = autopilot.optimize_audit(policy, budget_s=5.0)
            fps = [f["fingerprint"] for f in out["findings"]]
            self.assertIn("vm:local-ssd-vm-disks", fps)


if __name__ == "__main__":
    unittest.main()
