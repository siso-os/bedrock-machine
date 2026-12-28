"""Admission races, owner death, rolling estimates and planted service faults."""
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "core"))

from disk_os.cgroup_swap_guard import verify_cgroup, verify_service
from ops.cpu_pool import CapacityError, CpuPool
from ops.turn_scheduler import TurnScheduler


class Reservations(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name)
        self.scheduler = TurnScheduler(self.path, 4, 512)
        self.cli = [sys.executable, str(ROOT / "ops/turn_scheduler.py"), "--state", tmp.name,
                    "--budget-cpu", "4", "--budget-ram", "512"]

    def test_exact_fit_and_independent_limits(self):
        first = self.scheduler.acquire("build", 2, 128)
        with self.assertRaises(CapacityError):
            self.scheduler.acquire("test", 3, 1)
        with self.assertRaises(CapacityError):
            self.scheduler.acquire("test", 1, 385)
        self.scheduler.acquire("test", 2, 384)
        self.assertEqual(self.scheduler.status()["used_cpu"], 4)
        self.assertEqual(self.scheduler.status()["used_ram"], 512)
        self.assertTrue(self.scheduler.release(first))
        self.assertFalse(self.scheduler.release(first))
        self.scheduler.acquire("build", 2, 128)

    def test_competing_processes_cannot_overbook(self):
        def attempt(_):
            return subprocess.run([*self.cli, "acquire", "--cpu", "2", "--ram", "256", "test"],
                                  capture_output=True, text=True, timeout=30)

        with ThreadPoolExecutor(4) as workers:
            results = list(workers.map(attempt, range(4)))
        self.assertEqual(sorted(r.returncode for r in results), [0, 0, 4, 4], [r.stderr for r in results])
        status = json.loads(subprocess.check_output([*self.cli, "status"]))
        self.assertEqual(len(status["jobs"]), 2)
        for result in results:
            if result.returncode == 0:
                subprocess.check_call([*self.cli, "release", result.stdout.strip()])
        self.assertEqual(self.scheduler.status()["jobs"], [])

    def test_budget_mismatch_and_invalid_requests(self):
        for value in (False, 0, -1, 0.5):
            with self.assertRaises(ValueError):
                self.scheduler.acquire("test", value, 1)
        with self.assertRaises(CapacityError):
            self.scheduler.acquire("test", 5, 1)
        self.scheduler.acquire("test", 1, 1)
        with self.assertRaises(CapacityError):
            TurnScheduler(self.path, 8, 512).acquire("test", 1, 1)

    def test_estimates_age_out_after_five_per_kind(self):
        for n in range(6):
            lease = self.scheduler.acquire("build", 1, 1)
            self.scheduler.release(lease, elapsed=n + 0.5, peak_cpu=4 if not n else 2, peak_ram=300 - 10*n)
            if n == 4:
                self.assertEqual(self.scheduler.status()["p95"]["build"]["peak_cpu"], 4)
        status = self.scheduler.status()
        self.assertEqual(len(status["history"]["build"]), 5)
        self.assertEqual(status["p95"]["build"], {"elapsed": 5.5, "peak_cpu": 2, "peak_ram": 290})
        self.scheduler.acquire("build")
        self.scheduler.acquire("test", 2, 222)
        self.assertEqual(self.scheduler.status()["used_ram"], 512)
        self.assertNotIn("test", status["history"])

    def test_nearest_rank_is_not_always_the_maximum(self):
        scheduler = TurnScheduler(self.path, 4, 512, window=20)
        for n in range(1, 21):
            scheduler.release(scheduler.acquire("sample"), elapsed=n, peak_cpu=1, peak_ram=n)
        self.assertEqual(scheduler.status()["p95"]["sample"]["peak_ram"], 19)

    def test_invalid_sample_rolls_back_release(self):
        lease = self.scheduler.acquire("test")
        with self.assertRaises(ValueError):
            self.scheduler.release(lease, elapsed=float("nan"), peak_cpu=1, peak_ram=2)
        self.assertEqual(self.scheduler.status()["used_cpu"], 4)
        self.assertEqual(self.scheduler.status()["history"], {})

    def test_dead_pid_reaped_in_both_allocators(self):
        program = """
import sys
from pathlib import Path
from ops.cpu_pool import CpuPool
from ops.turn_scheduler import TurnScheduler
path = Path(sys.argv[1])
TurnScheduler(path, 4, 512).acquire("build")
with CpuPool(path, 2).acquire(2) as lanes:
    print(lanes, flush=True)
    sys.stdin.read()
"""
        pool = CpuPool(self.path, 2)
        with subprocess.Popen([sys.executable, "-c", program, str(self.path)], cwd=ROOT,
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as owner:
            try:
                self.assertEqual(owner.stdout.readline().strip(), "0-1")
                with self.assertRaises(CapacityError):
                    self.scheduler.acquire("test")
                with self.assertRaises(CapacityError), pool.acquire(1):
                    self.fail("overlap")
            finally:
                owner.kill()
        self.scheduler.acquire("test")
        with pool.acquire(2) as lanes:
            self.assertEqual(lanes, "0-1")

    def test_exited_owner_is_reaped_before_parent_waits(self):
        with subprocess.Popen([sys.executable, "-c", "input()"], stdin=subprocess.PIPE) as owner:
            self.scheduler.acquire("build", pid=owner.pid)
            owner.kill()
            deadline = time.monotonic() + 5
            while self.scheduler.status()["jobs"] and time.monotonic() < deadline:
                time.sleep(0.02)
            self.assertEqual(self.scheduler.status()["jobs"], [])

    def test_supervisor_crash_keeps_running_command_reserved(self):
        program = "import sys; print('started', flush=True); sys.stdin.read(1)"
        with subprocess.Popen([*self.cli, "run", "build", "--", sys.executable, "-c", program],
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as runner:
            try:
                self.assertEqual(runner.stdout.readline().strip(), "started")
                runner.kill()
                runner.wait(timeout=5)
                with self.assertRaises(CapacityError):
                    self.scheduler.acquire("test")
            finally:
                runner.stdin.close()
                runner.stdout.read()
        deadline = time.monotonic() + 5
        while self.scheduler.status()["jobs"] and time.monotonic() < deadline:
            time.sleep(0.02)
        self.assertEqual(self.scheduler.status()["jobs"], [])

    def test_pid_reuse_and_failed_probe(self):
        self.scheduler.acquire("build")
        with patch("ops.turn_scheduler.os.kill", side_effect=PermissionError):
            with self.assertRaises(OSError):
                self.scheduler.status()
        with patch("ops.turn_scheduler._identity", return_value="later"):
            self.assertEqual(self.scheduler.status()["jobs"], [])

    def test_damaged_state_refuses_work(self):
        (self.path / "turns.sqlite").write_bytes(b"invalid database")
        with self.assertRaises(sqlite3.DatabaseError):
            self.scheduler.acquire("test")

    def test_run_preserves_exit_and_learns_without_arguments(self):
        code = subprocess.call([*self.cli, "run", "build", "--", sys.executable, "-c", "raise SystemExit(7)"])
        self.assertEqual(code, 7)
        status = self.scheduler.status()
        self.assertEqual(status["jobs"], [])
        self.assertNotIn("SystemExit", json.dumps(status))
        for value in status["p95"]["build"].values():
            self.assertGreater(value, 0)

    def test_refused_run_never_starts(self):
        self.scheduler.acquire("test")
        with self.assertRaises(CapacityError):
            self.scheduler.run("build", [sys.executable, "-c", "raise SystemExit(1)"])

    def test_disjoint_lanes_exhaustion_and_reuse(self):
        pool = CpuPool(self.path, 4)
        with pool.acquire(2) as left, pool.acquire(2) as right:
            self.assertEqual((left, right), ("0-1", "2-3"))
            with self.assertRaises(CapacityError), pool.acquire(1):
                self.fail("overlap")
        with pool.acquire(4) as all_cpus:
            self.assertEqual(all_cpus, "0-3")

    def test_fragmentation_releases_partial_reservations(self):
        pool = CpuPool(self.path, 3)
        with CpuPool(self.path, 1, first=1).acquire(1):
            with self.assertRaises(CapacityError), pool.acquire(2):
                self.fail("noncontiguous range")
            with pool.acquire(1) as first, pool.acquire(1) as last:
                self.assertEqual((first, last), ("0", "2"))
        with self.assertRaises(CapacityError), pool.acquire(4):
            self.fail("oversubscribed")
        with self.assertRaises(ValueError), pool.acquire(0):
            self.fail("empty range")


class SwapGuard(unittest.TestCase):
    unit = "[Service]\nMemoryMax=1G\nMemorySwapMax=0\nOOMScoreAdjust=900\n"

    def test_service_and_delegation(self):
        with tempfile.TemporaryDirectory() as directory:
            manager = Path(directory)
            self.assertFalse(verify_cgroup(self.unit, manager)["ok"])
            (manager / "cgroup.controllers").write_text("cpu memory pids\n")
            self.assertTrue(verify_cgroup(self.unit, manager)["ok"])
        self.assertTrue(verify_service(self.unit.replace("900", "500"), "memory pids")["ok"])

    def test_planted_service_faults(self):
        for old, new, hint in (
            ("MemorySwapMax=0", "", "MemorySwapMax=0"),
            ("MemorySwapMax=0", "SwapMax=0", "MemorySwapMax=0"),
            ("MemorySwapMax=0", "MemorySwapMax=1G", "MemorySwapMax=0"),
            ("900", "499", "OOMScoreAdjust=900"),
            ("900", "1001", "OOMScoreAdjust=900"),
            ("MemoryMax=1G", "", "MemoryMax=1G"),
            ("1G", "infinity", "MemoryMax=1G"),
            ("1G", "0", "MemoryMax=1G"),
        ):
            with self.subTest(old=old, new=new):
                result = verify_service(self.unit.replace(old, new), "memory pids")
                self.assertFalse(result["ok"])
                self.assertTrue(any(hint in f["fix"] for f in result["findings"] if not f["ok"]))

    def test_wrong_section_reset_and_override(self):
        for unit in (self.unit.replace("[Service]", "[Unit]"), self.unit + "MemoryMax=\n",
                     self.unit + "[Service]\nMemorySwapMax=infinity\n", self.unit + "OOMScoreAdjust=-500\n"):
            self.assertFalse(verify_service(unit, "memory pids")["ok"])

    def test_missing_controllers(self):
        for controllers in ("cpu memory", "pids", "memory_extra pids", ""):
            result = verify_service(self.unit, controllers)
            self.assertFalse(result["ok"])
            self.assertTrue(any("Delegate=memory pids" in f["fix"] for f in result["findings"]))
