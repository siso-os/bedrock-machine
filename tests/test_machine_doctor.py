"""Tests for ops/machine_doctor.py and executable bin/siso-machine-doctor."""
from __future__ import annotations

from collections import namedtuple
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import tomllib
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "core"))
sys.path.insert(0, str(ROOT / "ops"))

from disk_os import release
import machine_doctor

DOCTOR_BIN = ROOT / "bin" / "siso-machine-doctor"
PYPROJECT = ROOT / "pyproject.toml"
_DiskUsage = namedtuple("_DiskUsage", ("total", "used", "free"))


class MachineDoctorUnitTests(unittest.TestCase):
    def test_executable_and_registered_in_pyproject_and_release(self) -> None:
        self.assertTrue(DOCTOR_BIN.is_file(), "bin/siso-machine-doctor must exist")
        self.assertTrue(os.access(DOCTOR_BIN, os.X_OK), "bin/siso-machine-doctor must be executable")
        self.assertIn("bin/siso-machine-doctor", release.PUBLIC_FILES)
        self.assertIn("ops/machine_doctor.py", release.PUBLIC_FILES)

        pyproject = tomllib.loads(PYPROJECT.read_text(encoding="utf-8"))
        self.assertEqual(
            pyproject["project"]["scripts"].get("siso-machine-doctor"),
            "ops.machine_doctor:main",
        )

    def test_bin_symlinks_clean_and_broken_detection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bin_dir = root / "bin"
            bin_dir.mkdir()
            real_target = root / "real-tool"
            real_target.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            os.symlink(real_target, bin_dir / "good-link")

            clean = machine_doctor.check_bin_symlinks(bin_dir)
            self.assertEqual(clean["status"], "ok")
            self.assertEqual(clean["detail"]["checked_symlinks"], 1)
            self.assertEqual(clean["detail"]["broken_count"], 0)
            self.assertIsNone(clean["fix"])

            os.symlink(root / "missing-target", bin_dir / "dangling-link")
            broken = machine_doctor.check_bin_symlinks(bin_dir)
            self.assertEqual(broken["status"], "fail")
            self.assertEqual(broken["detail"]["broken_count"], 1)
            self.assertEqual(broken["detail"]["broken"][0]["name"], "dangling-link")
            self.assertIn("rm --", broken["fix"])
            self.assertIn("dangling-link", broken["fix"])

    def test_bin_symlinks_absent_dir_is_ok(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / "does-not-exist"
            res = machine_doctor.check_bin_symlinks(missing)
            self.assertEqual(res["status"], "ok")
            self.assertFalse(res["detail"]["exists"])

    def test_native_overrides_fresh_vs_stale_detection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            off_dir = Path(tmp) / "off"
            off_dir.mkdir()
            now = 1_800_000_000.0

            fresh = off_dir / "fast-scan"
            fresh.write_text("temporary override\n", encoding="utf-8")
            os.utime(fresh, (now - 2 * 86400, now - 2 * 86400))

            ok_res = machine_doctor.check_native_overrides(off_dir, stale_days=7, now=now)
            self.assertEqual(ok_res["status"], "ok")
            self.assertEqual(ok_res["detail"]["active_count"], 1)
            self.assertEqual(ok_res["detail"]["stale_count"], 0)

            stale = off_dir / "old-kill-switch"
            stale.write_text("forgotten kill switch\n", encoding="utf-8")
            os.utime(stale, (now - 10 * 86400, now - 10 * 86400))

            warn_res = machine_doctor.check_native_overrides(off_dir, stale_days=7, now=now)
            self.assertEqual(warn_res["status"], "warn")
            self.assertEqual(warn_res["detail"]["stale_count"], 1)
            self.assertEqual(warn_res["detail"]["stale"][0]["name"], "old-kill-switch")
            self.assertGreater(warn_res["detail"]["stale"][0]["age_days"], 7.0)
            self.assertIn("rm --", warn_res["fix"])
            self.assertIn("old-kill-switch", warn_res["fix"])

    def test_disk_headroom_states(self) -> None:
        gib = 1024 ** 3
        ok_res = machine_doctor.check_disk_headroom(
            Path("."),
            floor_gib=10.0,
            usage_fn=lambda _p: _DiskUsage(100 * gib, 50 * gib, 50 * gib),
        )
        self.assertEqual(ok_res["status"], "ok")
        self.assertEqual(ok_res["detail"]["pressure_state"], "healthy")

        warn_res = machine_doctor.check_disk_headroom(
            Path("."),
            floor_gib=10.0,
            usage_fn=lambda _p: _DiskUsage(100 * gib, 89 * gib, 11 * gib),
        )
        self.assertEqual(warn_res["status"], "warn")
        self.assertIn("siso-disk", warn_res["fix"])

        fail_res = machine_doctor.check_disk_headroom(
            Path("."),
            floor_gib=10.0,
            usage_fn=lambda _p: _DiskUsage(100 * gib, 98 * gib, 2 * gib),
        )
        self.assertEqual(fail_res["status"], "fail")
        self.assertIn("siso-disk", fail_res["fix"])

    def test_systemd_units_macos_skip_bus_skip_and_failed_unit(self) -> None:
        # macOS gracefully skips.
        mac = machine_doctor.check_systemd_units(enabled=True, system="Darwin")
        self.assertEqual(mac["status"], "ok")
        self.assertTrue(mac["detail"]["skipped"])
        self.assertEqual(mac["detail"]["reason"], "non_linux_platform")

        # Missing systemctl gracefully skips.
        no_bin = machine_doctor.check_systemd_units(enabled=True, system="Linux", which_fn=lambda _c: None)
        self.assertEqual(no_bin["status"], "ok")
        self.assertTrue(no_bin["detail"]["skipped"])
        self.assertEqual(no_bin["detail"]["reason"], "systemctl_unavailable")

        # Unavailable user bus gracefully skips.
        def no_bus(*_args, **_kwargs):
            return subprocess.CompletedProcess(
                args=["systemctl"],
                returncode=1,
                stdout="",
                stderr="Failed to connect to bus: No medium found\n",
            )

        bus_skip = machine_doctor.check_systemd_units(
            enabled=True,
            system="Linux",
            which_fn=lambda _c: "/usr/bin/systemctl",
            run_fn=no_bus,
        )
        self.assertEqual(bus_skip["status"], "ok")
        self.assertTrue(bus_skip["detail"]["skipped"])
        self.assertEqual(bus_skip["detail"]["reason"], "systemd_user_bus_unavailable")

        # Failed unit triggers fail + actionable fix command.
        def failed_unit(*_args, **_kwargs):
            return subprocess.CompletedProcess(
                args=["systemctl"],
                returncode=0,
                stdout="● siso-backup.service loaded failed failed SISO Backup\n",
                stderr="",
            )

        failed = machine_doctor.check_systemd_units(
            enabled=True,
            system="Linux",
            which_fn=lambda _c: "/usr/bin/systemctl",
            run_fn=failed_unit,
        )
        self.assertEqual(failed["status"], "fail")
        self.assertEqual(failed["detail"]["failed_units"], ["siso-backup.service"])
        self.assertIn("journalctl --user -u siso-backup.service", failed["fix"])


class MachineDoctorCliTests(unittest.TestCase):
    def _run_cli(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [str(DOCTOR_BIN), *args],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            timeout=60,
        )

    def test_cli_json_with_run_drill_succeeds_cleanly(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bin_dir = root / "bin"
            off_dir = root / "off"
            bin_dir.mkdir()
            off_dir.mkdir()

            proc = self._run_cli(
                "--json",
                "--bin-dir",
                str(bin_dir),
                "--native-off-dir",
                str(off_dir),
                "--disk-path",
                str(root),
                "--disk-floor-gib",
                "0",
                "--run-drill",
                "--drill-rows",
                "24",
            )
            self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)
            payload = json.loads(proc.stdout)
            self.assertEqual(payload["schema"], "siso.machine-doctor/1")
            self.assertEqual(payload["status"], "ok")
            self.assertTrue(payload["ok"])
            self.assertEqual(payload["fixes"], [])

            by_name = {c["name"]: c for c in payload["checks"]}
            self.assertEqual(by_name["os_runtime"]["status"], "ok")
            self.assertEqual(by_name["disk_headroom"]["status"], "ok")
            self.assertEqual(by_name["bin_symlinks"]["status"], "ok")
            self.assertEqual(by_name["native_overrides"]["status"], "ok")
            self.assertEqual(by_name["sqlite_rollback_drill"]["status"], "ok")
            self.assertTrue(by_name["sqlite_rollback_drill"]["detail"]["planted_corruption_refused"])
            self.assertTrue(by_name["sqlite_rollback_drill"]["detail"]["rollback_verified"])
            self.assertTrue(by_name["sqlite_rollback_drill"]["detail"]["sha256_match"])

    def test_cli_broken_symlink_fails_nonzero_with_fix(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bin_dir = root / "bin"
            off_dir = root / "off"
            bin_dir.mkdir()
            off_dir.mkdir()
            os.symlink(root / "gone-binary", bin_dir / "broken-cmd")

            proc = self._run_cli(
                "--json",
                "--bin-dir",
                str(bin_dir),
                "--native-off-dir",
                str(off_dir),
                "--disk-path",
                str(root),
                "--disk-floor-gib",
                "0",
            )
            self.assertEqual(proc.returncode, 1)
            payload = json.loads(proc.stdout)
            self.assertEqual(payload["status"], "fail")
            self.assertFalse(payload["ok"])
            self.assertTrue(any("broken-cmd" in fix for fix in payload["fixes"]))

    def test_cli_stale_override_warns_and_strict_exits_nonzero(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bin_dir = root / "bin"
            off_dir = root / "off"
            bin_dir.mkdir()
            off_dir.mkdir()
            stale = off_dir / "legacy-off"
            stale.write_text("1\n", encoding="utf-8")
            old_ts = time.time() - 14 * 86400
            os.utime(stale, (old_ts, old_ts))

            warn_proc = self._run_cli(
                "--json",
                "--bin-dir",
                str(bin_dir),
                "--native-off-dir",
                str(off_dir),
                "--disk-path",
                str(root),
                "--disk-floor-gib",
                "0",
            )
            self.assertEqual(warn_proc.returncode, 0, warn_proc.stderr)
            warn_payload = json.loads(warn_proc.stdout)
            self.assertEqual(warn_payload["status"], "warn")
            self.assertTrue(any("legacy-off" in fix for fix in warn_payload["fixes"]))

            strict_proc = self._run_cli(
                "--json",
                "--strict",
                "--bin-dir",
                str(bin_dir),
                "--native-off-dir",
                str(off_dir),
                "--disk-path",
                str(root),
                "--disk-floor-gib",
                "0",
            )
            self.assertEqual(strict_proc.returncode, 2)
            strict_payload = json.loads(strict_proc.stdout)
            self.assertEqual(strict_payload["status"], "warn")
            self.assertFalse(strict_payload["ok"])


if __name__ == "__main__":
    unittest.main()
