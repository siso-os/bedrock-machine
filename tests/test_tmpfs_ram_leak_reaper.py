"""Planted-fault regression tests for tmpfs RAM-leak reaping (os-ci-*, agency-os-pg16-*, ci-trace-*)."""
from __future__ import annotations

import os
import socket
import tempfile
import time
import unittest
from unittest import mock

from disk_os import catalog, fleet, tmpwatch
from disk_os.policy import Policy


def _write(path: str, data: bytes) -> str:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as fh:
        fh.write(data)
    return path


def _age_dir(path: str, seconds: float) -> None:
    ts = time.time() - seconds
    for cur, dirs, files in os.walk(path, followlinks=False):
        for name in dirs + files:
            os.utime(os.path.join(cur, name), (ts, ts), follow_symlinks=False)
        os.utime(path if cur == path else cur, (ts, ts), follow_symlinks=False)


class TmpfsRamLeakReaperTests(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory(prefix="disk-os-tmpfs-leak-")
        self.addCleanup(self._td.cleanup)
        self.base = os.path.realpath(self._td.name)
        self.tmp_root = os.path.join(self.base, "tmp")
        self.shm_root = os.path.join(self.base, "shm")
        self.outside = os.path.join(self.base, "outside")
        for d in (self.tmp_root, self.shm_root, self.outside):
            os.makedirs(d, exist_ok=True)

    def _minimal_legacy_policy(self) -> Policy:
        """Simulate an older host policy.json that lacks the new RAM-leak prefixes."""
        return Policy(tmp_roots=(self.tmp_root, self.shm_root), tmp_classes=(), policy_source="test")

    def test_defaults_declare_ram_leak_prefixes_and_dev_shm(self) -> None:
        linux = fleet.build_profile_policy("linux-workstation", "/home/example")
        self.assertIn("/dev/shm", linux["tmp_roots"])
        for prefix in ("os-ci-", "agency-os-pg16-", "ci-trace-"):
            self.assertIn(prefix, linux["tmp_classes"]["ephemeral_harness"])
            self.assertIn(prefix, catalog.default_tmp_classes(1000)["ephemeral_harness"])

    def test_dry_run_counts_and_apply_reaps_dead_dirs_older_than_30m(self) -> None:
        os_ci = os.path.join(self.tmp_root, "os-ci-42")
        pg16 = os.path.join(self.shm_root, "agency-os-pg16-deadbeef")
        ci_trace = os.path.join(self.shm_root, "ci-trace-pr99")
        _write(os.path.join(os_ci, "scratch.bin"), b"x" * 2048)
        _write(os.path.join(pg16, "postmaster.pid"), b"99999999\n")
        _write(os.path.join(pg16, "test.db"), b"d" * 2048)
        sock_path = os.path.join(pg16, ".s.PGSQL.5432")
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            s.bind(sock_path)
        finally:
            s.close()
        _write(os.path.join(ci_trace, "trace.zip"), b"z" * 2048)

        # Backdate all three strictly past 30 minutes (35m = 2100s).
        for d in (os_ci, pg16, ci_trace):
            _age_dir(d, 2100.0)

        pol = self._minimal_legacy_policy()

        dry = tmpwatch.sweep_tmp(pol, None, apply=False, entry_cap=100, live_paths=(set(), True))
        self.assertTrue(dry["dry_run"])
        self.assertEqual(dry["reaped_count"], 3, dry)
        for d in (os_ci, pg16, ci_trace):
            self.assertTrue(os.path.exists(d))

        applied = tmpwatch.sweep_tmp(pol, None, apply=True, entry_cap=100, live_paths=(set(), True))
        self.assertFalse(applied["dry_run"])
        self.assertEqual(applied["reaped_count"], 3, applied)
        for d in (os_ci, pg16, ci_trace):
            self.assertFalse(os.path.exists(d), f"expected {d} to be reaped: {applied}")

    def test_fresh_dirs_under_30m_and_fresh_descendant_are_held_by_age_gate(self) -> None:
        fresh_ci = os.path.join(self.tmp_root, "os-ci-fresh1")
        fresh_pg = os.path.join(self.shm_root, "agency-os-pg16-fresh2")
        fresh_trace = os.path.join(self.shm_root, "ci-trace-fresh3")
        old_root_fresh_child = os.path.join(self.shm_root, "agency-os-pg16-childfresh")

        for d in (fresh_ci, fresh_pg, fresh_trace):
            _write(os.path.join(d, "data.bin"), b"a" * 512)
            _age_dir(d, 1200.0)  # 20 min < 30 min

        child = _write(os.path.join(old_root_fresh_child, "active.wal"), b"w" * 512)
        _age_dir(old_root_fresh_child, 3600.0)
        now = time.time() - 600.0  # 10 min < 30 min
        os.utime(child, (now, now))

        pol = self._minimal_legacy_policy()
        res = tmpwatch.sweep_tmp(pol, None, apply=True, live_paths=(set(), True))
        self.assertEqual(res["reaped_count"], 0, res)
        self.assertEqual(res["held_reasons"].get("age-gate"), 4, res)
        for d in (fresh_ci, fresh_pg, fresh_trace, old_root_fresh_child):
            self.assertTrue(os.path.exists(d))

    def test_live_postmaster_pid_eperm_and_open_handle_hold_with_live_process(self) -> None:
        live_pid_dir = os.path.join(self.shm_root, "agency-os-pg16-livepid")
        eperm_dir = os.path.join(self.shm_root, "agency-os-pg16-eperm")
        open_fd_dir = os.path.join(self.tmp_root, "os-ci-openfd")
        symlink_pid_dir = os.path.join(self.shm_root, "agency-os-pg16-sympid")

        _write(os.path.join(live_pid_dir, "postmaster.pid"), f"{os.getpid()}\n".encode())
        _write(os.path.join(eperm_dir, "postmaster.pid"), b"424242\n")
        open_file = _write(os.path.join(open_fd_dir, "build.lock"), b"lock")
        os.makedirs(symlink_pid_dir, exist_ok=True)
        outside_pid = _write(os.path.join(self.outside, "dead.pid"), b"99999999\n")
        os.symlink(outside_pid, os.path.join(symlink_pid_dir, "postmaster.pid"))

        for d in (live_pid_dir, eperm_dir, open_fd_dir, symlink_pid_dir):
            _age_dir(d, 3600.0)

        real_kill = os.kill

        def _fake_kill(pid: int, sig: int) -> None:
            if pid == 424242 and sig == 0:
                raise PermissionError(1, "Operation not permitted")
            real_kill(pid, sig)

        pol = self._minimal_legacy_policy()
        with mock.patch.dict(os.environ, {"SISO_DISK_NATIVE_DISABLE": "1"}), \
             mock.patch("disk_os.tmpwatch.os.kill", side_effect=_fake_kill):
            res = tmpwatch.sweep_tmp(pol, None, apply=True, live_paths=({open_file}, True))

        self.assertEqual(res["reaped_count"], 0, res)
        held_by_path = {os.path.realpath(h["path"]): h["reason"] for h in res["held"]}
        for d in (live_pid_dir, eperm_dir, open_fd_dir, symlink_pid_dir):
            self.assertTrue(os.path.exists(d), f"expected {d} to be held")
            self.assertEqual(held_by_path.get(os.path.realpath(d)), "live-process", held_by_path)

    def test_proc_cmdline_reference_holds_dir(self) -> None:
        cmd_dir = os.path.join(self.shm_root, "ci-trace-cmdline1")
        _write(os.path.join(cmd_dir, "trace.log"), b"trace")
        _age_dir(cmd_dir, 3600.0)

        fake_proc_root = os.path.join(self.base, "fakeproc", "987654")
        os.makedirs(fake_proc_root, exist_ok=True)
        fake_cmdline = _write(
            os.path.join(fake_proc_root, "cmdline"),
            f"python3\x00worker.py\x00--trace-dir={cmd_dir}\x00".encode(),
        )

        real_glob = tmpwatch.glob.glob

        def _fake_glob(pattern: str) -> list[str]:
            if pattern == "/proc/[0-9]*/cmdline":
                return [fake_cmdline]
            return real_glob(pattern)

        with mock.patch("disk_os.tmpwatch.glob.glob", side_effect=_fake_glob):
            found = tmpwatch._proc_cmdline_paths((self.shm_root + os.sep,))
        self.assertIn(cmd_dir, found)

        pol = self._minimal_legacy_policy()
        res = tmpwatch.sweep_tmp(pol, None, apply=True, live_paths=(found, True))
        self.assertEqual(res["reaped_count"], 0, res)
        self.assertTrue(os.path.exists(cmd_dir))
        self.assertEqual(res["held_reasons"].get("live-process"), 1, res)

    def test_symlinks_pointing_outside_root_are_never_followed_or_deleted(self) -> None:
        outside_target = _write(os.path.join(self.outside, "keep.txt"), b"sacred")
        top_link = os.path.join(self.tmp_root, "os-ci-escape")
        dangle_link = os.path.join(self.shm_root, "ci-trace-dangle")
        os.symlink(self.outside, top_link)
        os.symlink("/nonexistent/outside/target", dangle_link)

        # Nested symlink inside an otherwise dead harness dir must leave target intact.
        nested_dir = os.path.join(self.shm_root, "agency-os-pg16-nestedlink")
        os.makedirs(nested_dir, exist_ok=True)
        os.symlink(outside_target, os.path.join(nested_dir, "escape-file"))

        old = time.time() - 3600.0
        os.utime(top_link, (old, old), follow_symlinks=False)
        os.utime(dangle_link, (old, old), follow_symlinks=False)
        _age_dir(nested_dir, 3600.0)

        pol = self._minimal_legacy_policy()
        res = tmpwatch.sweep_tmp(pol, None, apply=True, live_paths=(set(), True))

        # Top-level escaping symlinks stay untouched and held.
        self.assertTrue(os.path.islink(top_link))
        self.assertTrue(os.path.islink(dangle_link))
        self.assertEqual(res["held_reasons"].get("symlink-outside-root"), 2, res)
        # Dead directory containing an internal symlink is reaped without touching outside target.
        self.assertFalse(os.path.exists(nested_dir))
        self.assertTrue(os.path.isfile(outside_target))
        with open(outside_target, "rb") as fh:
            self.assertEqual(fh.read(), b"sacred")


if __name__ == "__main__":
    unittest.main()
