"""ops/vm_admit.py: virtual machines may not take the memory their host needs."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "ops"))
import vm_admit  # noqa: E402

FAKE_LIMACTL = """#!/bin/sh
[ -f "$LIMA_HOME/list" ] && cat "$LIMA_HOME/list"
exit 0
"""


class Budget(unittest.TestCase):
    def test_a_start_that_would_pass_the_budget_is_deferred(self) -> None:
        vms = [{"name": "ci", "status": "Running", "memory_gib": 3.0}, {"name": "build", "status": "Running", "memory_gib": 4.0},
               {"name": "image", "status": "Stopped", "memory_gib": 4.0}]
        over = vm_admit.evaluate_admission(vms, "image", None, 8.0)
        self.assertEqual((over["admit"], over["projected_gib"]), (False, 11.0))
        self.assertTrue(vm_admit.evaluate_admission(vms, "build", None, 8.0)["admit"], "it already runs")
        vms[1]["status"] = "Stopped"
        fits = vm_admit.evaluate_admission(vms, "image", None, 8.0)
        self.assertEqual((fits["admit"], fits["projected_gib"]), (True, 7.0))

    def test_an_unknown_machine_counts_as_four_gib(self) -> None:
        self.assertEqual(vm_admit.evaluate_admission([], "new", None, 8.0)["need_gib"], 4.0)
        self.assertFalse(vm_admit.evaluate_admission([], "new", None, 3.0)["admit"])

    def test_sizes_are_read_in_every_form(self) -> None:
        for text, gib in (("4GiB", 4.0), ("512MiB", 0.5), ("1.5 GB", 1.5), ("3", 3.0), ("?", 4.0)):
            self.assertEqual(vm_admit.parse_gib(text), gib, text)


class Settings(unittest.TestCase):
    def test_every_path_comes_from_the_environment(self) -> None:
        with mock.patch.dict(os.environ, {"HOME": "/srv/me"}, clear=True):
            self.assertEqual(vm_admit.default_lima_homes(), ["/srv/me/.lima"])
            self.assertEqual(vm_admit.lock_path(), Path("/srv/me/.local/state/siso/vm-admit.lock"))
            memory = os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES") / 1024 ** 3
            self.assertAlmostEqual(vm_admit.default_budget_gib(), memory / 2, delta=0.06)
        with mock.patch.dict(os.environ, {"HOME": "/srv/me", "LIMA_HOME": "/big/lima", "XDG_STATE_HOME": "/state",
                                          "SISO_VM_BUDGET_GIB": "6"}, clear=True):
            self.assertEqual(vm_admit.default_lima_homes(), ["/big/lima"])
            self.assertEqual(vm_admit.lock_path(), Path("/state/siso/vm-admit.lock"))
            self.assertEqual(vm_admit.default_budget_gib(), 6.0)
            os.environ["SISO_LIMA_HOMES"] = os.pathsep.join(("/a", "/b"))
            os.environ["SISO_VM_ADMIT_LOCK"] = "/run/vm.lock"
            self.assertEqual(vm_admit.default_lima_homes(), ["/a", "/b"])
            self.assertEqual(vm_admit.lock_path(), Path("/run/vm.lock"))


class Command(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        homes = []
        for home, name, status in (("a", "ci", "Running"), ("b", "build", "Running"), ("b", "image", "Stopped")):
            folder = self.tmp / home
            folder.mkdir(exist_ok=True)
            with open(folder / "list", "a") as out:
                out.write(json.dumps({"name": name, "status": status, "memory": 3 * 1024 ** 3, "cpus": 2}) + "\n")
            homes += [str(folder)] if str(folder) not in homes else []
        limactl = self.tmp / "bin/limactl"
        limactl.parent.mkdir()
        limactl.write_text(FAKE_LIMACTL)
        limactl.chmod(0o755)
        self.env = {**os.environ, "PATH": f"{limactl.parent}:{os.environ['PATH']}", "SISO_LIMA_HOMES": os.pathsep.join(homes),
                    "SISO_VM_ADMIT_LOCK": str(self.tmp / "lock")}

    def run_it(self, *args: str):
        return subprocess.run([str(ROOT / "bin/siso-vm-admit"), *args], env=self.env, capture_output=True, text=True, timeout=60)

    def test_status_adds_up_every_lima_home(self) -> None:
        got = json.loads(self.run_it("status", "--budget-gib", "8", "--json").stdout)
        self.assertEqual((got["running_gib"], len(got["vms"])), (6.0, 3))

    def test_check_answers_with_its_exit_code(self) -> None:
        self.assertEqual(self.run_it("check", "image", "--budget-gib", "9").returncode, 0)
        self.assertEqual(self.run_it("check", "image", "--budget-gib", "8").returncode, 4)

    def test_run_starts_the_command_only_when_it_fits(self) -> None:
        mark = self.tmp / "started"
        start = ("--", "sh", "-c", f"touch {mark}; exit 7")
        self.assertEqual(self.run_it("run", "image", "--budget-gib", "8", *start).returncode, 4)
        self.assertFalse(mark.exists())
        self.assertEqual(self.run_it("run", "image", "--need-gib", "1", "--budget-gib", "8", *start).returncode, 7)
        self.assertTrue(mark.exists())
        self.assertEqual(self.run_it("run", "image", "--budget-gib", "9").returncode, 2, "no command was given")


if __name__ == "__main__":
    unittest.main()
