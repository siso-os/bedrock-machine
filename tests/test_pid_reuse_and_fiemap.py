"""Planted-fault regression tests for PID-reuse-safe reapers, fork-safe gate watch, and FIEMAP pagination."""
from __future__ import annotations

import builtins
import errno
import io
import os
import signal
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from disk_os import clones, gate, reapers
from disk_os.capacity import Workload


def _proc_stat_line(pid: int, comm: str, start_ticks: int) -> str:
    """Build a valid Linux /proc/<pid>/stat line with field 22 (index 19 after ')') set to `start_ticks`."""
    # Fields after (comm): state(3) ppid(4) ... field21(21) starttime(22) vsize(23) rss(24)
    before_start = ["S", "1"] + ["0"] * 17  # 19 fields -> index 0..18
    return f"{pid} ({comm}) {' '.join(before_start)} {start_ticks} 4096 100\n"


def _orphan_row(pid: int, *, start_identity: str | None = None, ppid: int = 1, extra: str = "") -> dict:
    row = {
        "pid": pid,
        "ppid": ppid,
        "rss_kb": 40960,
        "etime": "01:00:00",
        "age_s": 3600,
        "args": f"/usr/bin/chromium --headless=new --user-data-dir=/tmp/playwright_orphan_{pid} {extra}".strip(),
    }
    if start_identity is not None:
        row["start_identity"] = start_identity
    return row


def _pack_fiemap_reply(buf: bytearray, extents: list[tuple[int, int, int, int]]) -> int:
    hdr, ext = clones._FIEMAP_HDR, clones._FIEMAP_EXT
    start, length, flags, _, count, _ = hdr.unpack_from(buf)
    hdr.pack_into(buf, 0, start, length, flags, len(extents), count, 0)
    for i, (logical, physical, elen, eflags) in enumerate(extents):
        ext.pack_into(buf, hdr.size + i * ext.size, logical, physical, elen, 0, 0, eflags, 0, 0, 0)
    return 0


class ReaperPidReuseTests(unittest.TestCase):
    def test_planted_fault_recycled_pid_never_signaled_before_sigterm_or_sigkill(self) -> None:
        """Planted fault 1: PID recycled before SIGTERM or during the 1s grace window must never be signaled."""
        # 50001: recycled BEFORE SIGTERM (discovered at ticks=100, now ticks=999).
        # 50002: valid at SIGTERM (ticks=200), exits & recycled (ticks=888) during grace window before SIGKILL.
        # 50003: unrecycled stubborn orphan (ticks=300 throughout) -> receives SIGTERM and SIGKILL.
        ticks_by_pid = {50001: 999, 50002: 200, 50003: 300}
        sent: list[tuple[int, int]] = []
        now = [100.0]
        real_open = builtins.open

        def fake_open(path, *args, **kwargs):
            if isinstance(path, str) and path.startswith("/proc/") and path.endswith("/stat"):
                pid = int(path.split("/")[2])
                if pid in ticks_by_pid:
                    return io.StringIO(_proc_stat_line(pid, "chrome (main)", ticks_by_pid[pid]))
                raise FileNotFoundError(errno.ENOENT, "gone", path)
            return real_open(path, *args, **kwargs)

        def fake_kill(pid: int, sig: int) -> None:
            sent.append((pid, sig))
            if pid == 50002 and sig == signal.SIGTERM:
                # Original browser exits and an unrelated process immediately reuses PID 50002.
                ticks_by_pid[50002] = 888

        def fake_monotonic() -> float:
            return now[0]

        def fake_sleep(dt: float) -> None:
            now[0] += dt

        procs = [
            _orphan_row(50001, start_identity="linux:100"),
            _orphan_row(50002, start_identity="linux:200"),
            _orphan_row(50003, start_identity="linux:300"),
        ]
        with mock.patch.object(reapers.platform, "system", return_value="Linux"), \
                mock.patch.object(reapers.os, "pidfd_open", side_effect=OSError(errno.ENOSYS, "no pidfd"), create=True), \
                mock.patch("builtins.open", side_effect=fake_open), \
                mock.patch.object(reapers.os, "kill", side_effect=fake_kill), \
                mock.patch.object(reapers.time, "monotonic", side_effect=fake_monotonic), \
                mock.patch.object(reapers.time, "sleep", side_effect=fake_sleep):
            result = reapers.reap_orphaned_headless_browsers(
                procs=procs, dry_run=False, has_cdp_client=lambda _: False
            )

        # Recycled before SIGTERM -> zero signals sent.
        self.assertNotIn((50001, signal.SIGTERM), sent)
        self.assertNotIn((50001, signal.SIGKILL), sent)
        self.assertNotIn(50001, result["stopped_pids"])

        # Valid at SIGTERM, recycled during grace window -> SIGTERM sent, SIGKILL NEVER sent.
        self.assertIn((50002, signal.SIGTERM), sent)
        self.assertNotIn((50002, signal.SIGKILL), sent)

        # Unrecycled stubborn orphan -> receives both SIGTERM and SIGKILL.
        self.assertIn((50003, signal.SIGTERM), sent)
        self.assertIn((50003, signal.SIGKILL), sent)
        self.assertIn(50003, result["stopped_pids"])

        # Both recycled PIDs are recorded in skipped_recycled.
        self.assertIn(50001, result["skipped_recycled"])
        self.assertIn(50002, result["skipped_recycled"])
        self.assertNotIn(50003, result["skipped_recycled"])

    def test_planted_fault_recycled_right_before_sigkill_after_poll_loop(self) -> None:
        """If a PID survives polling and is recycled right before final SIGKILL, SIGKILL must still be refused."""
        # Advance clock past deadline on the very first poll check so 50008 reaches the final SIGKILL loop,
        # and recycle its identity right as the poll check runs.
        ident = {50008: "linux:600"}
        sent: list[tuple[int, int]] = []
        clock = iter([10.0, 10.0, 12.0, 12.0])

        def fake_kill(pid: int, sig: int) -> None:
            sent.append((pid, sig))
            if pid == 50008 and sig == 0:
                ident[50008] = "linux:777"

        procs = [_orphan_row(50008, start_identity="linux:600")]
        with mock.patch.object(reapers.platform, "system", return_value="Linux"), \
                mock.patch.object(reapers.os, "pidfd_open", side_effect=OSError(errno.ENOSYS, "no pidfd"), create=True), \
                mock.patch.object(reapers, "_proc_identity", side_effect=lambda p: ident.get(p)), \
                mock.patch.object(reapers.os, "kill", side_effect=fake_kill), \
                mock.patch.object(reapers.time, "monotonic", side_effect=lambda: next(clock, 12.0)), \
                mock.patch.object(reapers.time, "sleep"):
            result = reapers.reap_orphaned_headless_browsers(
                procs=procs, dry_run=False, has_cdp_client=lambda _: False
            )

        self.assertIn((50008, signal.SIGTERM), sent)
        self.assertNotIn((50008, signal.SIGKILL), sent)
        self.assertIn(50008, result["skipped_recycled"])

    def test_planted_fault_recycled_helper_pid_skipped_while_main_orphan_signaled(self) -> None:
        """A recycled helper PID must never be signaled even when the parent orphan browser is still valid."""
        ident = {50041: "linux:1000", 50042: "linux:9999"}  # helper 50042 was recycled (discovered at 1001)
        sent: list[tuple[int, int]] = []

        def fake_kill(pid: int, sig: int) -> None:
            sent.append((pid, sig))
            if sig == signal.SIGTERM:
                ident.pop(pid, None)

        procs = [
            _orphan_row(50041, start_identity="linux:1000"),
            {
                "pid": 50042,
                "ppid": 50041,
                "rss_kb": 10240,
                "etime": "01:00:00",
                "age_s": 3600,
                "args": "/usr/bin/chromium --type=renderer --user-data-dir=/tmp/playwright_orphan_50041",
                "start_identity": "linux:1001",
            },
        ]
        with mock.patch.object(reapers.platform, "system", return_value="Linux"), \
                mock.patch.object(reapers.os, "pidfd_open", side_effect=OSError(errno.ENOSYS, "no pidfd"), create=True), \
                mock.patch.object(reapers, "_proc_identity", side_effect=lambda p: ident.get(p)), \
                mock.patch.object(reapers.os, "kill", side_effect=fake_kill), \
                mock.patch.object(reapers.time, "sleep"):
            result = reapers.reap_orphaned_headless_browsers(
                procs=procs, dry_run=False, has_cdp_client=lambda _: False
            )

        self.assertIn((50041, signal.SIGTERM), sent)
        self.assertFalse(any(pid == 50042 for pid, _ in sent))
        self.assertEqual(result["stopped_pids"], [50041])
        self.assertEqual(result["skipped_recycled"], [50042])

    def test_planted_fault_darwin_lstart_identity_blocks_recycled_pid(self) -> None:
        """On Darwin, ps lstart mismatch must block SIGTERM/SIGKILL while matching lstart is signaled."""
        lstarts = {
            50021: "Sun Dec 27 02:00:00 2026\n",  # recycled (was 01:00:00)
            50022: "Sun Dec 27 01:00:00 2026\n",  # still the discovered browser
        }
        sent: list[tuple[int, int]] = []

        def fake_run(cmd, **kwargs):
            self.assertEqual(cmd[:2], ["ps", "-p"])
            pid = int(cmd[2])
            if pid in lstarts:
                return subprocess.CompletedProcess(cmd, 0, stdout=lstarts[pid], stderr="")
            return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="")

        def fake_kill(pid: int, sig: int) -> None:
            sent.append((pid, sig))
            if sig == signal.SIGTERM:
                lstarts.pop(pid, None)  # exited cleanly on SIGTERM

        procs = [
            _orphan_row(50021, start_identity="darwin:Sun Dec 27 01:00:00 2026"),
            _orphan_row(50022, start_identity="darwin:Sun Dec 27 01:00:00 2026"),
        ]
        with mock.patch.object(reapers.platform, "system", return_value="Darwin"), \
                mock.patch.object(reapers.subprocess, "run", side_effect=fake_run), \
                mock.patch.object(reapers.os, "kill", side_effect=fake_kill), \
                mock.patch.object(reapers.time, "sleep"):
            result = reapers.reap_orphaned_headless_browsers(
                procs=procs, dry_run=False, has_cdp_client=lambda _: False
            )

        self.assertNotIn((50021, signal.SIGTERM), sent)
        self.assertNotIn((50021, signal.SIGKILL), sent)
        self.assertIn((50022, signal.SIGTERM), sent)
        self.assertIn(50021, result["skipped_recycled"])
        self.assertEqual(result["stopped_pids"], [50022])

    def test_planted_fault_linux_pidfd_send_signal_and_toctou_close_in_finally(self) -> None:
        """Planted fault 2: Linux path signals via pidfd_send_signal (not os.kill), verifies post-open identity, and closes pidfds."""
        # 50031: matches identity after pidfd_open -> signaled exclusively through pidfd 77.
        # 50032: TOCTOU race -> recycled before pidfd_open returned pidfd 78 -> closed immediately, never signaled.
        ticks = {50031: 400, 50032: 9999}
        opened: dict[int, int] = {50031: 77, 50032: 78}
        pidfd_signals: list[tuple[int, int]] = []
        closed_fds: list[int] = []
        now = [0.0]
        real_open = builtins.open

        def fake_open(path, *args, **kwargs):
            if isinstance(path, str) and path.startswith("/proc/") and path.endswith("/stat"):
                pid = int(path.split("/")[2])
                if pid in ticks:
                    return io.StringIO(_proc_stat_line(pid, "chromium", ticks[pid]))
                raise FileNotFoundError(errno.ENOENT, "gone", path)
            return real_open(path, *args, **kwargs)

        def fake_pidfd_open(pid: int) -> int:
            return opened[pid]

        def fake_pidfd_send(pfd: int, sig: int) -> None:
            pidfd_signals.append((pfd, sig))

        def fake_close(fd: int) -> None:
            closed_fds.append(fd)

        def fake_sleep(dt: float) -> None:
            now[0] += dt

        procs = [
            _orphan_row(50031, start_identity="linux:400"),
            _orphan_row(50032, start_identity="linux:500"),
        ]
        with mock.patch.object(reapers.platform, "system", return_value="Linux"), \
                mock.patch("builtins.open", side_effect=fake_open), \
                mock.patch.object(reapers.os, "pidfd_open", side_effect=fake_pidfd_open, create=True), \
                mock.patch.object(reapers.signal, "pidfd_send_signal", side_effect=fake_pidfd_send, create=True), \
                mock.patch.object(reapers.os, "close", side_effect=fake_close), \
                mock.patch.object(reapers.os, "kill") as raw_kill, \
                mock.patch.object(reapers.time, "monotonic", side_effect=lambda: now[0]), \
                mock.patch.object(reapers.time, "sleep", side_effect=fake_sleep):
            result = reapers.reap_orphaned_headless_browsers(
                procs=procs, dry_run=False, has_cdp_client=lambda _: False
            )

        raw_kill.assert_not_called()
        self.assertIn((77, signal.SIGTERM), pidfd_signals)
        self.assertIn((77, signal.SIGKILL), pidfd_signals)
        self.assertFalse(any(pfd == 78 for pfd, _ in pidfd_signals))
        self.assertIn(77, closed_fds)
        self.assertIn(78, closed_fds)
        self.assertEqual(result["stopped_pids"], [50031])
        self.assertEqual(result["skipped_recycled"], [50032])

        # Verify pidfds are still closed in finally even if signaling raises unexpectedly.
        closed_fds.clear()
        with mock.patch.object(reapers.platform, "system", return_value="Linux"), \
                mock.patch("builtins.open", side_effect=fake_open), \
                mock.patch.object(reapers.os, "pidfd_open", side_effect=fake_pidfd_open, create=True), \
                mock.patch.object(reapers.signal, "pidfd_send_signal", side_effect=RuntimeError("boom"), create=True), \
                mock.patch.object(reapers.os, "close", side_effect=fake_close), \
                mock.patch.object(reapers.os, "kill"):
            with self.assertRaises(RuntimeError):
                reapers.reap_orphaned_headless_browsers(
                    procs=[_orphan_row(50031, start_identity="linux:400")],
                    dry_run=False,
                    has_cdp_client=lambda _: False,
                )
        self.assertEqual(closed_fds, [77])

    def test_proc_identity_handles_parens_in_comm_and_fails_closed(self) -> None:
        real_open = builtins.open

        def fake_open(path, *args, **kwargs):
            if path == "/proc/4444/stat":
                return io.StringIO(_proc_stat_line(4444, "chrome (gpu) worker", 987654321))
            if path == "/proc/4445/stat":
                return io.StringIO("malformed-stat-without-paren\n")
            return real_open(path, *args, **kwargs)

        with mock.patch.object(reapers.platform, "system", return_value="Linux"), \
                mock.patch("builtins.open", side_effect=fake_open):
            self.assertEqual(reapers._proc_identity(4444), "linux:987654321")
            self.assertIsNone(reapers._proc_identity(4445))
            self.assertIsNone(reapers._proc_identity(0))
            self.assertIsNone(reapers._proc_identity(-1))

    def test_real_subprocess_verified_signal_and_mismatch_refusal(self) -> None:
        """End-to-end live OS check: mismatched identity spares a real subprocess; matching identity terminates it."""
        proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
        try:
            real_id = reapers._proc_identity(proc.pid)
            self.assertIsNotNone(real_id)
            prefix = "linux:" if reapers.platform.system() == "Linux" else "darwin:"
            self.assertTrue(real_id.startswith(prefix), real_id)

            # Wrong identity must refuse to signal the live subprocess.
            self.assertFalse(reapers._signal_verified(proc.pid, signal.SIGTERM, expected_identity=f"{prefix}wrong"))
            self.assertIsNone(proc.poll())

            # Reap with matching identity terminates it cleanly (via real pidfd on Linux or lstart on Darwin).
            res = reapers.reap_orphaned_headless_browsers(
                procs=[_orphan_row(proc.pid, start_identity=real_id)],
                dry_run=False,
                has_cdp_client=lambda _: False,
            )
            proc.wait(timeout=5)
            self.assertEqual(res["stopped_pids"], [proc.pid])
            self.assertEqual(res["skipped_recycled"], [])
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)


class GatePostForkPidReuseTests(unittest.TestCase):
    JOB = Workload(1, 1 << 20, 1 << 20, 0, 1000)
    KEY = ("default", "wait", "/tmp", "unit-tests", "")

    def test_planted_fault_keep_preserves_inherited_pidfd_and_never_reopens_pid(self) -> None:
        """Planted fault 3 (Linux): keep() keeps both claim fd and pidfd open across closerange and never reopens raw pid."""
        for claim_fd, pidfd in ((9, 5), (7, 11)):
            with self.subTest(claim_fd=claim_fd, pidfd=pidfd):
                closed_ranges: list[tuple[int, int]] = []
                closed_fds: list[int] = []
                select_calls: list[list[int]] = []

                def fake_closerange(lo: int, hi: int) -> None:
                    closed_ranges.append((lo, hi))

                def fake_select(rlist, wlist, xlist, timeout):
                    select_calls.append(list(rlist))
                    # First call (non-blocking check) -> alive; second call -> exited.
                    return (list(rlist), [], []) if len(select_calls) >= 2 else ([], [], [])

                fake_watch = mock.Mock()
                with mock.patch.object(gate.os, "setsid"), \
                        mock.patch.object(gate.os, "chdir"), \
                        mock.patch.object(gate.os, "open", return_value=15), \
                        mock.patch.object(gate.os, "dup2"), \
                        mock.patch.object(gate.os, "closerange", side_effect=fake_closerange), \
                        mock.patch.object(gate.os, "close", side_effect=closed_fds.append), \
                        mock.patch.object(gate.signal, "signal"), \
                        mock.patch.object(gate.signal, "setitimer"), \
                        mock.patch.object(gate.select, "select", side_effect=fake_select), \
                        mock.patch.object(gate.telemetry, "Watch", return_value=fake_watch), \
                        mock.patch.object(gate, "ending", side_effect=AssertionError("must not reopen raw integer pid")), \
                        mock.patch.object(gate.os, "pidfd_open", side_effect=AssertionError("must not call pidfd_open in keep"), create=True):
                    gate.keep(claim_fd, 42424, self.JOB, "/tmp", self.KEY, 60.0, None, pidfd=pidfd)

                # Neither claim_fd nor pidfd may fall inside any closed range.
                for lo, hi in closed_ranges:
                    self.assertFalse(lo <= claim_fd < hi, f"claim_fd {claim_fd} closed by ({lo}, {hi})")
                    self.assertFalse(lo <= pidfd < hi, f"pidfd {pidfd} closed by ({lo}, {hi})")
                # Inherited pidfd was waited on directly and both fds were closed cleanly.
                self.assertTrue(select_calls)
                self.assertTrue(all(r == [pidfd] for r in select_calls))
                self.assertIn(claim_fd, closed_fds)
                self.assertIn(pidfd, closed_fds)
                fake_watch.record.assert_called_once_with(self.KEY, 0, None)

    def test_planted_fault_main_opens_pidfd_before_fork_and_closes_in_parent(self) -> None:
        """main() pins pidfd before wait()/fork(), closes it in parent, and hands it to keep() in child."""
        with tempfile.TemporaryDirectory() as td:
            argv = ["--pid", "42424", "--task-class", "units", "--path", td]

            # 1) Parent branch (os.fork() returns child pid): pidfd opened pre-fork, closed in parent.
            events: list[str] = []
            closed_parent: list[int] = []

            def fake_pidfd_open(pid: int) -> int:
                events.append(f"pidfd_open:{pid}")
                return 17

            def fake_wait(*args):
                events.append("wait")
                return 23

            def fake_fork() -> int:
                events.append("fork")
                return 9999

            with mock.patch.dict(os.environ, {}, clear=False), \
                    mock.patch.object(gate.os, "pidfd_open", side_effect=fake_pidfd_open, create=True), \
                    mock.patch.object(gate, "wait", side_effect=fake_wait), \
                    mock.patch.object(gate.os, "fork", side_effect=fake_fork), \
                    mock.patch.object(gate.os, "close", side_effect=closed_parent.append), \
                    mock.patch.object(gate, "keep") as mock_keep, \
                    mock.patch.object(gate, "say_when_full"), \
                    mock.patch.object(gate.telemetry, "recent", return_value=(None, None, None)), \
                    mock.patch.object(gate.signal, "signal"), \
                    mock.patch.object(gate.signal, "setitimer"):
                os.environ.pop("SISO_DISK_JOB", None)
                self.assertEqual(gate.main(argv), 0)

            self.assertEqual(events, ["pidfd_open:42424", "wait", "fork"])
            self.assertIn(17, closed_parent)
            mock_keep.assert_not_called()

            # 2) Child branch (os.fork() returns 0): keep() receives the exact pre-fork pidfd=17.
            with mock.patch.object(gate.os, "pidfd_open", return_value=17, create=True), \
                    mock.patch.object(gate, "wait", return_value=23), \
                    mock.patch.object(gate.os, "fork", return_value=0), \
                    mock.patch.object(gate, "keep") as mock_keep_child, \
                    mock.patch.object(gate.os, "_exit", side_effect=SystemExit(0)), \
                    mock.patch.object(gate, "say_when_full"), \
                    mock.patch.object(gate.telemetry, "recent", return_value=(None, None, None)), \
                    mock.patch.object(gate.signal, "signal"), \
                    mock.patch.object(gate.signal, "setitimer"):
                with self.assertRaises(SystemExit):
                    gate.main(argv)

            mock_keep_child.assert_called_once()
            self.assertEqual(mock_keep_child.call_args.kwargs.get("pidfd"), 17)

    def test_planted_fault_darwin_lstart_mismatch_exits_immediately_without_holding_claim(self) -> None:
        """Planted fault 3 (Darwin): if PID lstart changes across fork(), keep() releases claim immediately without watching."""
        closed_fds: list[int] = []
        ended_fn = mock.Mock(return_value=False)
        fake_watch = mock.Mock()

        def fake_ps(cmd, **kwargs):
            self.assertEqual(cmd, ["ps", "-p", "42424", "-o", "lstart="])
            # New unrelated process now holds PID 42424 with a different start timestamp.
            return subprocess.CompletedProcess(cmd, 0, stdout="Sun Dec 27 01:05:00 2026\n", stderr="")

        with mock.patch.object(gate.sys, "platform", "darwin"), \
                mock.patch("subprocess.run", side_effect=fake_ps), \
                mock.patch.object(gate.os, "setsid"), \
                mock.patch.object(gate.os, "chdir"), \
                mock.patch.object(gate.os, "open", return_value=12), \
                mock.patch.object(gate.os, "dup2"), \
                mock.patch.object(gate.os, "closerange"), \
                mock.patch.object(gate.os, "close", side_effect=closed_fds.append), \
                mock.patch.object(gate.signal, "signal"), \
                mock.patch.object(gate.signal, "setitimer"), \
                mock.patch.object(gate, "ending", return_value=ended_fn) as mock_ending, \
                mock.patch.object(gate.telemetry, "Watch", return_value=fake_watch) as mock_watch_cls:
            gate.keep(
                8,
                42424,
                self.JOB,
                "/tmp",
                self.KEY,
                60.0,
                None,
                pidfd=None,
                expected_identity="darwin:Sun Dec 27 01:00:00 2026",
            )

        # Attached kqueue first, then verified lstart and bailed immediately without waiting or holding the claim.
        mock_ending.assert_called_once_with(42424)
        ended_fn.assert_not_called()
        mock_watch_cls.assert_not_called()
        fake_watch.look.assert_not_called()
        self.assertIn(8, closed_fds)

    def test_darwin_matching_lstart_watches_and_dead_releases_and_records_short(self) -> None:
        """Unrecycled Darwin PID is watched normally; exited (non-recycled) PID releases claim and records short run."""
        # 1) Matching lstart -> watches until ended returns True.
        closed_fds: list[int] = []
        calls = iter([False, False, True])  # ended(0)->False, ended(1)->False, ended(1)->True
        fake_watch = mock.Mock()

        def ps_match(cmd, **kwargs):
            return subprocess.CompletedProcess(cmd, 0, stdout="Sun Dec 27 01:00:00 2026\n", stderr="")

        with mock.patch.object(gate.sys, "platform", "darwin"), \
                mock.patch("subprocess.run", side_effect=ps_match), \
                mock.patch.object(gate.os, "setsid"), \
                mock.patch.object(gate.os, "chdir"), \
                mock.patch.object(gate.os, "open", return_value=12), \
                mock.patch.object(gate.os, "dup2"), \
                mock.patch.object(gate.os, "closerange"), \
                mock.patch.object(gate.os, "close", side_effect=closed_fds.append), \
                mock.patch.object(gate.signal, "signal"), \
                mock.patch.object(gate.signal, "setitimer"), \
                mock.patch.object(gate, "ending", return_value=lambda _s: next(calls)), \
                mock.patch.object(gate.telemetry, "Watch", return_value=fake_watch):
            gate.keep(
                8, 42424, self.JOB, "/tmp", self.KEY, 60.0, None,
                pidfd=None, expected_identity="darwin:Sun Dec 27 01:00:00 2026",
            )
        fake_watch.look.assert_called_once_with(42424)
        fake_watch.record.assert_called_once_with(self.KEY, 0, None)
        self.assertIn(8, closed_fds)

        # 2) Dead (ps returns exit 1 / empty) -> releases claim immediately and records short job without looking at pid.
        closed_fds.clear()
        fake_watch_dead = mock.Mock()
        ended_dead = mock.Mock(return_value=False)

        def ps_dead(cmd, **kwargs):
            return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="")

        with mock.patch.object(gate.sys, "platform", "darwin"), \
                mock.patch("subprocess.run", side_effect=ps_dead), \
                mock.patch.object(gate.os, "setsid"), \
                mock.patch.object(gate.os, "chdir"), \
                mock.patch.object(gate.os, "open", return_value=12), \
                mock.patch.object(gate.os, "dup2"), \
                mock.patch.object(gate.os, "closerange"), \
                mock.patch.object(gate.os, "close", side_effect=closed_fds.append), \
                mock.patch.object(gate.signal, "signal"), \
                mock.patch.object(gate.signal, "setitimer"), \
                mock.patch.object(gate, "ending", return_value=ended_dead), \
                mock.patch.object(gate.telemetry, "Watch", return_value=fake_watch_dead) as mock_watch_dead_cls:
            gate.keep(
                8, 42424, self.JOB, "/tmp", self.KEY, 60.0, None,
                pidfd=None, expected_identity="darwin:Sun Dec 27 01:00:00 2026",
            )
        ended_dead.assert_not_called()
        mock_watch_dead_cls.assert_called_once_with(8, "/tmp", self.JOB, 60.0, 0)
        fake_watch_dead.look.assert_not_called()
        fake_watch_dead.record.assert_called_once_with(self.KEY, 0, None)
        self.assertIn(8, closed_fds)

    def test_darwin_main_captures_start_identity_before_fork(self) -> None:
        """When pidfd_open is unavailable (Darwin), main() captures lstart before fork() and passes it to keep()."""
        with tempfile.TemporaryDirectory() as td:
            argv = ["--pid", "42424", "--task-class", "units", "--path", td]
            events: list[str] = []

            def fake_identity(pid: int) -> str:
                events.append(f"identity:{pid}")
                return "darwin:Sun Dec 27 01:00:00 2026"

            def fake_wait(*args):
                events.append("wait")
                return 23

            def fake_fork() -> int:
                events.append("fork")
                return 0

            with mock.patch.dict(os.environ, {}, clear=False), \
                    mock.patch.object(gate, "hasattr", side_effect=lambda obj, name: False if name == "pidfd_open" else hasattr(obj, name), create=True), \
                    mock.patch.object(gate, "ending", return_value=lambda _s: False), \
                    mock.patch.object(gate, "_proc_start_identity", side_effect=fake_identity), \
                    mock.patch.object(gate, "wait", side_effect=fake_wait), \
                    mock.patch.object(gate.os, "fork", side_effect=fake_fork), \
                    mock.patch.object(gate, "keep") as mock_keep, \
                    mock.patch.object(gate.os, "_exit", side_effect=SystemExit(0)), \
                    mock.patch.object(gate, "say_when_full"), \
                    mock.patch.object(gate.telemetry, "recent", return_value=(None, None, None)), \
                    mock.patch.object(gate.signal, "signal"), \
                    mock.patch.object(gate.signal, "setitimer"):
                os.environ.pop("SISO_DISK_JOB", None)
                with self.assertRaises(SystemExit):
                    gate.main(argv)

            self.assertEqual(events, ["identity:42424", "wait", "fork"])
            mock_keep.assert_called_once()
            self.assertIsNone(mock_keep.call_args.kwargs.get("pidfd"))
            self.assertEqual(
                mock_keep.call_args.kwargs.get("expected_identity"),
                "darwin:Sun Dec 27 01:00:00 2026",
            )
    def test_ending_backwards_compatible_with_optional_pidfd(self) -> None:
        with mock.patch.object(gate.select, "select", return_value=([99], [], [])) as sel, \
                mock.patch.object(gate.os, "pidfd_open", side_effect=AssertionError("should use passed pidfd"), create=True):
            fn = gate.ending(42424, pidfd=99)
            self.assertTrue(fn(0))
        sel.assert_called_once_with([99], [], [], 0)


class FiemapMultiExtentRegressionTests(unittest.TestCase):
    def test_linux_layout_distinguishes_shared_extent0_diverging_extent1(self) -> None:
        """FIEMAP regression: two files sharing extent 0 (physical=1000) but diverging on extent 1 (2000 vs 3000)."""
        with tempfile.TemporaryFile() as fa, tempfile.TemporaryFile() as fb:
            fa.truncate(8192)
            fb.truncate(8192)
            fd_a, fd_b = fa.fileno(), fb.fileno()
            starts_by_fd: dict[int, list[int]] = {fd_a: [], fd_b: []}

            def fake_ioctl(fd: int, op: int, buf: bytearray, mutate: bool) -> int:
                self.assertEqual(op, clones.FS_IOC_FIEMAP)
                self.assertTrue(mutate)
                start = clones._FIEMAP_HDR.unpack_from(buf)[0]
                starts_by_fd[fd].append(start)
                if start == 0:
                    return _pack_fiemap_reply(buf, [(0, 1000, 4096, clones.FIEMAP_EXTENT_SHARED)])
                self.assertEqual(start, 4096)
                phys = 2000 if fd == fd_a else 3000
                return _pack_fiemap_reply(buf, [(4096, phys, 4096, clones.FIEMAP_EXTENT_LAST)])

            with mock.patch.object(clones, "_SYSTEM", "Linux"), \
                    mock.patch.object(clones.fcntl, "ioctl", side_effect=fake_ioctl):
                layout_a = clones._linux_layout(fd_a)
                layout_b = clones._linux_layout(fd_b)

        self.assertIsNotNone(layout_a)
        self.assertIsNotNone(layout_b)
        self.assertNotEqual(layout_a, layout_b)
        self.assertEqual(layout_a.extents, ((0, 1000, 4096, True), (4096, 2000, 4096, False)))
        self.assertEqual(layout_b.extents, ((0, 1000, 4096, True), (4096, 3000, 4096, False)))
        self.assertEqual(layout_a.shared_bytes, 4096)
        self.assertEqual(layout_b.shared_bytes, 4096)
        self.assertFalse(layout_a.is_fully_cloned)
        self.assertFalse(layout_b.is_fully_cloned)
        self.assertEqual(starts_by_fd[fd_a], [0, 4096])
        self.assertEqual(starts_by_fd[fd_b], [0, 4096])

    def test_linux_layout_paginates_across_multiple_full_pages_until_extent_last(self) -> None:
        """FIEMAP pagination walks multiple 64-extent pages until FIEMAP_EXTENT_LAST and catches tail divergence."""
        page_sz = clones._FIEMAP_PAGE_SIZE
        total_extents = page_sz * 2 + 3  # 131 extents -> 3 ioctl pages
        file_size = total_extents * 4096

        def make_extents(tail_physical: int) -> list[tuple[int, int, int, int]]:
            out = []
            for i in range(total_extents):
                logical = i * 4096
                physical = tail_physical if i == total_extents - 1 else 100_000 + i * 4096
                flags = clones.FIEMAP_EXTENT_SHARED
                if i == total_extents - 1:
                    flags |= clones.FIEMAP_EXTENT_LAST
                out.append((logical, physical, 4096, flags))
            return out

        with tempfile.TemporaryFile() as fa, tempfile.TemporaryFile() as fb, tempfile.TemporaryFile() as fc:
            for fh in (fa, fb, fc):
                fh.truncate(file_size)
            fd_a, fd_b, fd_c = fa.fileno(), fb.fileno(), fc.fileno()
            extents_by_fd = {
                fd_a: make_extents(900_000),
                fd_b: make_extents(999_000),
                fd_c: make_extents(900_000),
            }
            starts_by_fd: dict[int, list[int]] = {fd_a: [], fd_b: [], fd_c: []}

            def fake_ioctl(fd: int, op: int, buf: bytearray, mutate: bool) -> int:
                self.assertEqual(op, clones.FS_IOC_FIEMAP)
                start = clones._FIEMAP_HDR.unpack_from(buf)[0]
                starts_by_fd[fd].append(start)
                idx = start // 4096
                chunk = extents_by_fd[fd][idx : idx + page_sz]
                return _pack_fiemap_reply(buf, chunk)

            with mock.patch.object(clones, "_SYSTEM", "Linux"), \
                    mock.patch.object(clones.fcntl, "ioctl", side_effect=fake_ioctl):
                la = clones._linux_layout(fd_a)
                lb = clones._linux_layout(fd_b)
                lc = clones._linux_layout(fd_c)

        self.assertIsNotNone(la)
        self.assertIsNotNone(lb)
        self.assertNotEqual(la, lb)
        self.assertEqual(la, lc)
        self.assertEqual(len(la.extents), total_extents)
        self.assertTrue(la.is_fully_cloned)
        expected_starts = [0, page_sz * 4096, page_sz * 2 * 4096]
        self.assertEqual(starts_by_fd[fd_a], expected_starts)
        self.assertEqual(starts_by_fd[fd_b], expected_starts)


if __name__ == "__main__":
    unittest.main()
