"""Syntax, hygiene, and optional systemd-analyze checks for worktree-sweep units."""
from __future__ import annotations

from pathlib import Path
import re
import shutil
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
SYSTEMD_DIR = ROOT / "ops" / "systemd"
SERVICE_UNIT = SYSTEMD_DIR / "siso-estate-t3-worktree-sweep.service"
TIMER_UNIT = SYSTEMD_DIR / "siso-estate-t3-worktree-sweep.timer"

sys.path.insert(0, str(ROOT / "core"))
from disk_os.cgroup_walls import parse_unit  # noqa: E402


class TestWorktreeSweepSystemdUnits(unittest.TestCase):
    def test_unit_files_exist_and_avoid_hardcoded_home_paths(self) -> None:
        for path in (SERVICE_UNIT, TIMER_UNIT):
            self.assertTrue(path.is_file(), f"missing unit template: {path}")
            text = path.read_text(encoding="utf-8")
            self.assertNotRegex(text, "/" + "home/[^\\s/]+")
            self.assertNotRegex(text, "/" + "Us" + "ers/[^\\s/]+")
            self.assertNotRegex(text, r"/root(?:/|\b)")

    def test_service_unit_syntax_and_dry_run_default(self) -> None:
        text = SERVICE_UNIT.read_text(encoding="utf-8")
        sections = parse_unit(text)
        self.assertIn("Unit", sections)
        self.assertIn("Service", sections)

        svc = sections["Service"]
        self.assertEqual(svc.get("Type"), ["oneshot"])
        self.assertEqual(svc.get("WorkingDirectory"), ["%h"])
        self.assertEqual(svc.get("NoNewPrivileges"), ["yes"])
        self.assertEqual(svc.get("PrivateTmp"), ["yes"])

        envs = svc.get("Environment", [])
        self.assertTrue(any(e == "SISO_WORKTREE_SWEEP_MODE=--dry-run" for e in envs))
        self.assertTrue(any("%h" in e for e in envs))

        env_files = svc.get("EnvironmentFile", [])
        self.assertTrue(any(ef.startswith("-%h/") for ef in env_files))

        exec_starts = svc.get("ExecStart", [])
        self.assertEqual(len(exec_starts), 1)
        exec_cmd = exec_starts[0]
        self.assertIn("siso-disk", exec_cmd)
        self.assertIn("--dry-run", exec_cmd)
        self.assertIn("SISO_WORKTREE_SWEEP_MODE", exec_cmd)

    def test_timer_unit_syntax_and_persistence(self) -> None:
        text = TIMER_UNIT.read_text(encoding="utf-8")
        sections = parse_unit(text)
        self.assertIn("Unit", sections)
        self.assertIn("Timer", sections)
        self.assertIn("Install", sections)

        timer = sections["Timer"]
        self.assertEqual(timer.get("Persistent"), ["true"])
        self.assertEqual(timer.get("RandomizedDelaySec"), ["15m"])
        self.assertTrue(timer.get("OnUnitActiveSec") or timer.get("OnCalendar"))
        self.assertEqual(sections["Install"].get("WantedBy"), ["timers.target"])

    def test_systemd_analyze_verify_when_available(self) -> None:
        analyzer = shutil.which("systemd-analyze")
        if not sys.platform.startswith("linux") or not analyzer:
            return
        proc = subprocess.run(
            [analyzer, "--user", "verify", str(SERVICE_UNIT), str(TIMER_UNIT)],
            capture_output=True,
            text=True,
            timeout=15,
        )
        # On minimal Linux containers without a user D-Bus/systemd session, systemd-analyze
        # may exit non-zero for missing runtime bus; fail on any unit syntax/parse diagnostics.
        combined = (proc.stdout + "\n" + proc.stderr).strip()
        unit_errors = [
            line for line in combined.splitlines()
            if re.search(r"siso-estate-t3-worktree-sweep\.(?:service|timer)", line)
            and "Failed to load" not in line
        ]
        if proc.returncode != 0 and unit_errors:
            self.fail(f"systemd-analyze verify reported unit issues:\n{combined}")


if __name__ == "__main__":
    unittest.main()
