"""Regression tests for Linux native walk VmHWM accounting, policy sqlite_limits,
scratch unbacked auto-resolution, and glob worktree_roots in duplicate-repos."""
from __future__ import annotations

import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from disk_os import autopilot, cli, dup_repos, native_fast, scratch as scratch_mod, tracker
from disk_os.leases import LeaseStore
from disk_os.policy import Policy
from tests.only_on import LINUX

PKG_ROOT = Path(__file__).resolve().parent.parent


def _write(path: str, data: str = "x\n") -> str:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(data)
    return path


def _age_tree(path: str, hours: float) -> None:
    ts = os.stat(path).st_mtime - hours * 3600.0
    for cur, dirs, files in os.walk(path, topdown=False):
        for name in files:
            os.utime(os.path.join(cur, name), (ts, ts))
        for name in dirs:
            os.utime(os.path.join(cur, name), (ts, ts))
    os.utime(path, (ts, ts))


@LINUX
class TestLinuxNativeWalkVmHWM(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.mkdtemp(prefix="diskos_v71_rss_")

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_native_walk_ignores_inherited_parent_maxrss(self) -> None:
        for i in range(25):
            _write(os.path.join(self.tmp, "sub", f"file_{i}.txt"), f"payload {i}\n")

        bin_path = native_fast.ensure_native_bin()
        self.assertIsNotNone(bin_path)

        # Spawn a parent helper whose own ru_maxrss exceeds 48 MiB, then run siso-disk-native
        # with --mem-limit-mib 32. Before reading /proc/self/status VmHWM, Linux inherited the
        # parent's ru_maxrss across fork+execve and falsely aborted with mem_limit_exceeded=true.
        helper = (
            "import json, resource, subprocess, sys\n"
            "buf = bytearray(48 * 1024 * 1024)\n"
            "for off in range(0, len(buf), 4096):\n"
            "    buf[off] = 1\n"
            "parent_kib = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss\n"
            "proc = subprocess.run(\n"
            "    [sys.argv[1], 'walk', sys.argv[2], '--depth', '2', '--least', '0',\n"
            "     '--threads', '2', '--budget-ms', '5000', '--mem-limit-mib', '32'],\n"
            "    capture_output=True, text=True, check=True,\n"
            ")\n"
            "data = json.loads(proc.stdout)\n"
            "print(json.dumps({'parent_kib': parent_kib, 'mem_limit_exceeded': data.get('mem_limit_exceeded'), 'total_files': data.get('total_files')}))\n"
        )
        out = subprocess.check_output(
            [sys.executable, "-c", helper, str(bin_path), self.tmp],
            text=True,
            timeout=30,
        )
        res = json.loads(out)
        self.assertGreater(res["parent_kib"], 40 * 1024)
        self.assertFalse(res["mem_limit_exceeded"])
        self.assertGreaterEqual(res["total_files"], 25)


class TestSqlitePolicyLimits(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.mkdtemp(prefix="diskos_v71_sqlite_")
        self.db_path = os.path.join(self.tmp, "app_state.sqlite")
        conn = sqlite3.connect(self.db_path)
        conn.execute("CREATE TABLE t (id INTEGER PRIMARY KEY)")
        conn.commit()
        conn.close()

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _load_policy(self, raw: dict) -> Policy:
        pol_path = os.path.join(self.tmp, "policy.json")
        _write(pol_path, json.dumps(raw))
        return Policy.load(pol_path)

    def test_policy_parses_and_validates_sqlite_limits(self) -> None:
        pol = self._load_policy({
            "sqlite_watches": [self.db_path],
            "sqlite_limits": {self.db_path: 12.5},
        })
        self.assertEqual(pol.sqlite_limit_bytes(self.db_path), int(12.5 * (1024**3)))
        self.assertEqual(pol.sqlite_limit_bytes(os.path.join(self.tmp, "other.sqlite")), 2 * (1024**3))

        for bad in ({"sqlite_limits": [1]}, {"sqlite_limits": {self.db_path: 0}}, {"sqlite_limits": {self.db_path: True}}):
            with self.assertRaises(ValueError):
                self._load_policy(bad)

    def test_optimize_audit_and_doctor_honor_sqlite_limits_and_bloat_guards(self) -> None:
        pol = self._load_policy({
            "scan_roots": [self.tmp],
            "sqlite_watches": [self.db_path],
            "sqlite_limits": {self.db_path: 10.0},
        })
        healthy_large = {
            "path": self.db_path,
            "main_bytes": 5 * (1024**3),
            "wal_bytes": 64 * (1024**2),
            "shm_bytes": 0,
            "freelist_bytes": 1024 * 1024,
        }
        with mock.patch("disk_os.autopilot.inspect_sqlite_db", return_value=healthy_large), \
             mock.patch("disk_os.autopilot.audit_duplicate_repos", return_value={"duplicate_clones": [], "rogue_primary_worktrees": []}):
            audit = autopilot.optimize_audit(pol, budget_s=2.0)
        sqlite_fps = [f["fingerprint"] for f in audit["findings"] if f["fingerprint"].startswith("sqlite:")]
        self.assertEqual(sqlite_fps, [])

        # High freelist or oversized WAL must still trigger even below the configured total limit.
        bloated = dict(healthy_large, freelist_bytes=300 * (1024**2))
        with mock.patch("disk_os.autopilot.inspect_sqlite_db", return_value=bloated), \
             mock.patch("disk_os.autopilot.audit_duplicate_repos", return_value={"duplicate_clones": [], "rogue_primary_worktrees": []}):
            audit2 = autopilot.optimize_audit(pol, budget_s=2.0)
        sqlite_fps2 = [f["fingerprint"] for f in audit2["findings"] if f["fingerprint"].startswith("sqlite:")]
        self.assertEqual(sqlite_fps2, ["sqlite:oversized:app_state.sqlite"])

        wal_stalled = dict(healthy_large, wal_bytes=600 * (1024**2))
        with mock.patch("disk_os.autopilot.inspect_sqlite_db", return_value=wal_stalled), \
             mock.patch("disk_os.autopilot.audit_duplicate_repos", return_value={"duplicate_clones": [], "rogue_primary_worktrees": []}):
            audit3 = autopilot.optimize_audit(pol, budget_s=2.0)
        sqlite_fps3 = [f["fingerprint"] for f in audit3["findings"] if f["fingerprint"].startswith("sqlite:")]
        self.assertEqual(sqlite_fps3, ["sqlite:oversized:app_state.sqlite"])

        # Doctor also honors sqlite_limits for healthy large DBs and flags bloated WAL.
        with mock.patch("disk_os.scanner.inspect_sqlite_db", return_value=healthy_large), \
             mock.patch.object(cli, "inspect_sqlite_db", return_value=healthy_large, create=True):
            doc_ok, _ = cli._cmd_doctor(pol, os.path.join(self.tmp, "idx.sqlite"))
        self.assertFalse(any(f.get("code") == "large-sqlite-db" for f in doc_ok["findings"]))

        with mock.patch("disk_os.scanner.inspect_sqlite_db", return_value=wal_stalled), \
             mock.patch.object(cli, "inspect_sqlite_db", return_value=wal_stalled, create=True):
            doc_warn, _ = cli._cmd_doctor(pol, os.path.join(self.tmp, "idx.sqlite"))
        self.assertTrue(any(f.get("code") == "large-sqlite-db" for f in doc_warn["findings"]))


class TestScratchAutoResolveAndGlobDupRepos(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.mkdtemp(prefix="diskos_v71_scratch_")
        self.store = LeaseStore(os.path.join(self.tmp, "state.sqlite"))
        self.issues = os.path.join(self.tmp, "issues.jsonl")

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_scratch_auto_resolves_only_cleared_complete_house(self) -> None:
        alpha_root = os.path.join(self.tmp, "Alpha_Workspace", "_data", "scratch")
        beta_root = os.path.join(self.tmp, "Beta_Workspace", "_data", "scratch")
        alpha_entry = os.path.join(alpha_root, "notes-a")
        beta_entry = os.path.join(beta_root, "notes-b")
        _write(os.path.join(alpha_entry, "memo.md"), "alpha\n")
        _write(os.path.join(beta_entry, "memo.md"), "beta\n")
        _age_tree(alpha_entry, 8 * 24)
        _age_tree(beta_entry, 8 * 24)

        pol = Policy(
            scan_roots=(self.tmp,),
            scratch_roots=(os.path.realpath(alpha_root), os.path.realpath(beta_root)),
            scratch_idle_days=3.0,
        )

        # First pass opens unbacked issues for both alpha and beta.
        scratch_mod.sweep_scratch(
            pol, self.store, apply=True, max_entries=50, file_issues=True,
            issues_path=self.issues, live_paths=set(), service_refs=set(),
        )
        open_fps = {i["fingerprint"] for i in tracker.list_issues(status="open", local_path=self.issues)}
        self.assertEqual(open_fps, {"scratch:unbacked:alpha", "scratch:unbacked:beta"})

        # Adopt alpha's entry into archive; partial pass (max_entries=1) only sees beta, so alpha must still resolve
        # because alpha has 0 entries left (0 >= 0) while beta remains open.
        pins_path = _write(os.path.join(self.tmp, "move-pins.md"), "# move-pins\n")
        with mock.patch.dict(os.environ, {"SISO_MOVE_GUARD_DECISIONS": pins_path, "SISO_MOVE_GUARD_ROOTS": self.tmp}):
            scratch_mod.adopt_scratch(alpha_entry, pol, self.store, archive=True)
        scratch_mod.sweep_scratch(
            pol, self.store, apply=True, max_entries=50, file_issues=True,
            issues_path=self.issues, live_paths=set(), service_refs=set(),
        )
        open_fps2 = {i["fingerprint"] for i in tracker.list_issues(status="open", local_path=self.issues)}
        self.assertEqual(open_fps2, {"scratch:unbacked:beta"})

        # Partial pass that skips entries in beta must NOT resolve beta's open issue.
        beta_entry2 = os.path.join(beta_root, "notes-b2")
        _write(os.path.join(beta_entry2, "memo.md"), "beta2\n")
        _age_tree(beta_entry2, 8 * 24)
        shutil.rmtree(beta_entry)
        # With max_entries=0 nothing is examined, so beta (total=1, examined=0) stays open.
        scratch_mod.sweep_scratch(
            pol, self.store, apply=True, max_entries=0, file_issues=True,
            issues_path=self.issues, live_paths=set(), service_refs=set(),
        )
        open_fps3 = {i["fingerprint"] for i in tracker.list_issues(status="open", local_path=self.issues)}
        self.assertEqual(open_fps3, {"scratch:unbacked:beta"})

    def test_dup_repos_expands_glob_worktree_roots(self) -> None:
        env = {
            **os.environ,
            "GIT_AUTHOR_NAME": "Example Dev",
            "GIT_AUTHOR_EMAIL": "dev@example.com",
            "GIT_COMMITTER_NAME": "Example Dev",
            "GIT_COMMITTER_EMAIL": "dev@example.com",
            "GIT_TERMINAL_PROMPT": "0",
        }
        c1 = os.path.join(self.tmp, "providers", "seat-a", "worktrees", "repo-a")
        c2 = os.path.join(self.tmp, "providers", "seat-b", "worktrees", "repo-b")
        for path in (c1, c2):
            os.makedirs(path, exist_ok=True)
            subprocess.run(["git", "init", "-q", "-b", "main", path], check=True, env=env)
            subprocess.run(["git", "-C", path, "remote", "add", "origin", "https://github.com/example/demo.git"], check=True, env=env)
            _write(os.path.join(path, "README.md"), "hi\n")
            subprocess.run(["git", "-C", path, "add", "README.md"], check=True, env=env)
            subprocess.run(["git", "-C", path, "commit", "-q", "-m", "init"], check=True, env=env)

        pol = Policy(worktree_roots=(os.path.join(self.tmp, "providers", "*", "worktrees"),))
        rep = dup_repos.audit_duplicate_repos(pol)
        self.assertEqual(len(rep["duplicate_clones"]), 1)
        self.assertEqual(rep["duplicate_clones"][0]["remote"], "github.com/example/demo")

    def test_adopt_scratch_handles_same_btrfs_subvol_and_refuses_foreign_dev(self) -> None:
        from disk_os.mutator import SafetyRefusal

        root = os.path.join(self.tmp, "Alpha_Workspace", "_data", "scratch")
        archive_root = os.path.join(self.tmp, "Alpha_Workspace", "_data", "archive")
        entry = os.path.join(root, "subvol-note")
        _write(os.path.join(entry, "memo.txt"), "hello subvol\n")
        os.makedirs(archive_root, exist_ok=True)
        pol = Policy(scan_roots=(self.tmp,), scratch_roots=(os.path.realpath(root),))
        pins_path = _write(os.path.join(self.tmp, "move-pins.md"), "# move-pins\n")

        real_lstat = os.lstat
        real_archive = os.path.realpath(archive_root)
        archive_aliases = {archive_root, real_archive}

        def fake_lstat(p, *args, **kwargs):
            res = real_lstat(p, *args, **kwargs)
            if not args and not kwargs and str(p) in archive_aliases:
                return os.stat_result((
                    res.st_mode, res.st_ino, res.st_dev + 999, res.st_nlink,
                    res.st_uid, res.st_gid, res.st_size, res.st_atime, res.st_mtime, res.st_ctime,
                ))
            return res

        # Different st_dev without matching Btrfs fsid must still fail closed with EXDEV.
        with mock.patch.dict(os.environ, {"SISO_MOVE_GUARD_DECISIONS": pins_path, "SISO_MOVE_GUARD_ROOTS": self.tmp}), \
             mock.patch("disk_os.scratch.os.lstat", side_effect=fake_lstat), \
             mock.patch("disk_os.scratch._btrfs_fsid", side_effect=[b"\x01" * 16, b"\x02" * 16]):
            with self.assertRaises(SafetyRefusal):
                scratch_mod.adopt_scratch(entry, pol, self.store, archive=True)
        self.assertTrue(os.path.isdir(entry))

        # Matching Btrfs fsid across different virtual st_dev adopts cleanly and preserves content.
        # On macOS BSD cp lacks --reflink=auto, so mock _move_across_btrfs_subvol only if non-Linux.
        if sys.platform == "linux":
            with mock.patch.dict(os.environ, {"SISO_MOVE_GUARD_DECISIONS": pins_path, "SISO_MOVE_GUARD_ROOTS": self.tmp}), \
                 mock.patch("disk_os.scratch.os.lstat", side_effect=fake_lstat), \
                 mock.patch("disk_os.scratch._btrfs_fsid", return_value=b"\xab" * 16):
                res = scratch_mod.adopt_scratch(entry, pol, self.store, archive=True)
            self.assertFalse(os.path.exists(entry))
            self.assertEqual(Path(res["archived_to"], "memo.txt").read_text(encoding="utf-8"), "hello subvol\n")


if __name__ == "__main__":
    unittest.main()
