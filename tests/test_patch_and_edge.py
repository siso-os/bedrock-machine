"""Cross-platform planted-fault tests for core/disk_os/patch_and_edge.py and bin/siso-patch-edge."""
from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "core"))

from disk_os import patch_and_edge as pe  # noqa: E402
from disk_os import release  # noqa: E402

CLI_BIN = ROOT / "bin" / "siso-patch-edge"
NOW_ISO = "2026-12-29T12:00:00Z"


def _healthy_patch_facts() -> dict:
    return {
        "os_family": "debian",
        "running_kernel": "6.8.0-50-generic",
        "installed_kernel": "6.8.0-50-generic",
        "running_kernel_modules_present": True,
        "reboot_required": False,
        "security_updates_count": 0,
        "security_updates_verified": True,
        "total_updates_count": 0,
        "auto_security_updates_enabled": True,
        "last_auto_patch_at": "2026-12-28T06:00:00Z",
        "package_index_refreshed_at": "2026-12-29T06:00:00Z",
    }


def _healthy_edge_facts() -> dict:
    return {
        "device": "pos-kiosk-01",
        "always_on": True,
        "thermal_zones": [{"name": "thermal_zone0", "type": "x86_pkg_temp", "temp_c": 52.0}],
        "throttled": False,
        "power": {
            "ac_online": True,
            "on_battery": False,
            "battery_charge_pct": 100.0,
            "ups_status": "OL",
        },
        "peripherals": [
            {"name": "usb_thermal_printer", "glob": "/dev/usb/lp*", "present": True, "required": True},
            {"name": "serial_scanner", "glob": "/dev/ttyACM*", "present": True, "required": True},
        ],
        "interfaces": [
            {"name": "eth0", "present": True, "operstate": "up", "carrier": True, "required": True},
        ],
        "required_interfaces": ["eth0"],
        "offline_spool": {
            "path": "/var/spool/edge",
            "present": True,
            "queue_depth": 3,
            "oldest_unsynced_age_seconds": 45.0,
        },
        "watchdog_enabled": True,
        "auto_restart_enabled": True,
        "ssh_reachable": True,
        "lan_reachable": True,
        "boot_target": "multi-user.target",
    }


class RegistrationAndCLI(unittest.TestCase):
    def test_registered_in_release_public_files(self) -> None:
        self.assertIn("core/disk_os/patch_and_edge.py", release.PUBLIC_FILES)
        self.assertIn("bin/siso-patch-edge", release.PUBLIC_FILES)
        self.assertTrue(CLI_BIN.is_file())
        self.assertTrue(os.access(CLI_BIN, os.X_OK))

    def test_cli_exit_0_on_clean_all(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            inp = Path(td) / "clean.json"
            inp.write_text(json.dumps({"patch": _healthy_patch_facts(), "edge": _healthy_edge_facts()}))
            proc = subprocess.run(
                [sys.executable, str(CLI_BIN), "all", "--input", str(inp), "--now", NOW_ISO, "--json", "--check"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            report = json.loads(proc.stdout)
            self.assertEqual(report["schema"], pe.SCHEMA)
            self.assertEqual(report["status"], "ok")
            self.assertEqual(report["exit_code"], 0)
            self.assertTrue(report["ok"])

    def test_cli_exit_1_on_warning_only(self) -> None:
        facts = _healthy_edge_facts()
        facts["thermal_zones"] = [{"name": "thermal_zone0", "type": "cpu", "temp_c": 84.0}]
        with tempfile.TemporaryDirectory() as td:
            inp = Path(td) / "warn.json"
            inp.write_text(json.dumps({"edge": facts}))
            proc = subprocess.run(
                [sys.executable, str(CLI_BIN), "edge", "--input", str(inp), "--now", NOW_ISO, "--json", "--check"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
            report = json.loads(proc.stdout)
            self.assertEqual(report["status"], "warn")
            self.assertEqual(report["exit_code"], 1)
            self.assertTrue(report["ok"])

    def test_cli_exit_2_on_critical_failure(self) -> None:
        facts = _healthy_patch_facts()
        facts["security_updates_count"] = 4
        facts["oldest_security_update_at"] = "2026-12-15T00:00:00Z"
        with tempfile.TemporaryDirectory() as td:
            inp = Path(td) / "fail.json"
            inp.write_text(json.dumps({"patch": facts}))
            proc = subprocess.run(
                [sys.executable, str(CLI_BIN), "patch", "--input", str(inp), "--now", NOW_ISO, "--json", "--check"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
            report = json.loads(proc.stdout)
            self.assertEqual(report["status"], "fail")
            self.assertEqual(report["exit_code"], 2)
            self.assertFalse(report["ok"])

    def test_cli_exit_2_on_invalid_json_or_missing_args(self) -> None:
        proc_missing = subprocess.run(
            [sys.executable, str(CLI_BIN), "patch", "--json"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc_missing.returncode, 2)

        with tempfile.TemporaryDirectory() as td:
            bad = Path(td) / "bad.json"
            bad.write_text("{not-json")
            proc_bad = subprocess.run(
                [sys.executable, str(CLI_BIN), "all", "--input", str(bad), "--json"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_bad.returncode, 2)

    def test_cli_live_all_smoke(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(CLI_BIN), "all", "--live", "--json"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertIn(proc.returncode, (0, 1, 2), proc.stderr)
        report = json.loads(proc.stdout)
        self.assertEqual(report["schema"], pe.SCHEMA)
        self.assertIn("patch", report["checks"])
        self.assertIn("edge", report["checks"])


class PatchingAuditorTests(unittest.TestCase):
    def test_clean_patching_passes(self) -> None:
        res = pe.audit_patching(_healthy_patch_facts(), now_iso=NOW_ISO)
        self.assertEqual(res["status"], "ok")
        self.assertEqual(res["exit_code"], 0)
        self.assertEqual(res["findings"], [])

    def test_stale_security_updates_fail_closed(self) -> None:
        facts = _healthy_patch_facts()
        facts["security_updates_count"] = 3
        facts["oldest_security_update_at"] = "2026-12-20T00:00:00Z"  # 9.5d > 7d
        res = pe.audit_patching(facts, now_iso=NOW_ISO)
        self.assertEqual(res["status"], "fail")
        self.assertEqual(res["exit_code"], 2)
        self.assertIn("security_patch_overdue", {f["code"] for f in res["failures"]})

    def test_security_updates_past_grace_period_fail_closed(self) -> None:
        facts = _healthy_patch_facts()
        facts["security_updates_count"] = 2
        facts["oldest_security_age_days"] = 1.5
        res = pe.audit_patching(facts, now_iso=NOW_ISO, security_grace_hours=24.0)
        self.assertEqual(res["status"], "fail")
        self.assertIn("security_updates_past_grace", {f["code"] for f in res["failures"]})

    def test_security_updates_with_unknown_age_fail_closed(self) -> None:
        facts = _healthy_patch_facts()
        facts["security_updates_count"] = 1
        res = pe.audit_patching(facts, now_iso=NOW_ISO)
        self.assertEqual(res["status"], "fail")
        self.assertIn("security_updates_pending_age_unknown", {f["code"] for f in res["failures"]})

    def test_missing_kernel_modules_fails_closed(self) -> None:
        facts = _healthy_patch_facts()
        facts["os_family"] = "arch"
        facts["running_kernel"] = "6.12.1-arch1-1"
        facts["installed_kernel"] = "6.12.2-arch1-1"
        facts["running_kernel_modules_present"] = False
        res = pe.audit_patching(facts, now_iso=NOW_ISO)
        self.assertEqual(res["status"], "fail")
        self.assertIn("kernel_modules_missing", {f["code"] for f in res["failures"]})

    def test_reboot_required_overdue_fails_and_within_sla_warns(self) -> None:
        facts_overdue = _healthy_patch_facts()
        facts_overdue["reboot_required"] = True
        facts_overdue["reboot_required_since"] = "2026-12-20T00:00:00Z"  # 9.5d > 7d
        res_fail = pe.audit_patching(facts_overdue, now_iso=NOW_ISO)
        self.assertEqual(res_fail["status"], "fail")
        self.assertIn("reboot_required_overdue", {f["code"] for f in res_fail["failures"]})

        facts_recent = _healthy_patch_facts()
        facts_recent["reboot_required"] = True
        facts_recent["reboot_required_since"] = "2026-12-27T00:00:00Z"  # 2.5d <= 7d
        res_warn = pe.audit_patching(facts_recent, now_iso=NOW_ISO)
        self.assertEqual(res_warn["status"], "warn")
        self.assertEqual(res_warn["exit_code"], 1)
        self.assertIn("reboot_required_pending", {f["code"] for f in res_warn["warnings"]})

    def test_stale_package_index_and_auto_patch_fail_closed(self) -> None:
        facts = _healthy_patch_facts()
        facts["package_index_refreshed_at"] = "2026-12-01T00:00:00Z"  # 28.5d > 14d
        facts["last_auto_patch_at"] = "2026-12-05T00:00:00Z"  # 24.5d > 14d
        res = pe.audit_patching(facts, now_iso=NOW_ISO)
        codes = {f["code"] for f in res["failures"]}
        self.assertIn("package_index_stale", codes)
        self.assertIn("auto_patch_stale", codes)

    def test_auto_updates_disabled_warns_or_fails_when_required(self) -> None:
        facts = _healthy_patch_facts()
        facts["auto_security_updates_enabled"] = False
        res_warn = pe.audit_patching(facts, now_iso=NOW_ISO)
        self.assertEqual(res_warn["status"], "warn")
        res_fail = pe.audit_patching(facts, now_iso=NOW_ISO, require_auto_updates=True)
        self.assertEqual(res_fail["status"], "fail")

    def test_collect_patch_facts_arch_fixture(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "etc").mkdir(parents=True)
            (root / "etc/os-release").write_text("ID=arch\nPRETTY_NAME='Arch Linux'\n")
            (root / "var/lib/pacman/sync").mkdir(parents=True)
            (root / "var/lib/pacman/sync/core.db").write_bytes(b"db")
            (root / "var/log").mkdir(parents=True)
            (root / "var/log/pacman.log").write_text(
                "[2026-12-28T09:00:00+0000] [PACMAN] starting full system upgrade\n"
            )
            (root / "usr/lib/modules/6.12.5-arch1-1").mkdir(parents=True)

            def fake_runner(cmd, _timeout):
                if cmd[:2] == ("pacman", "-Qu"):
                    return 0, "openssl 3.4.0-1 -> 3.4.1-1\n", ""
                if cmd[0] == "arch-audit":
                    return 0, json.dumps([{"name": "openssl"}]), ""
                return 127, "", "not found"

            facts = pe.collect_patch_facts(
                fs_root=root,
                platform_system="Linux",
                uname_release="6.12.4-arch1-1",
                runner=fake_runner,
                now_iso=NOW_ISO,
            )
            self.assertEqual(facts["os_family"], "arch")
            self.assertFalse(facts["running_kernel_modules_present"])
            self.assertTrue(facts["reboot_required"])
            self.assertEqual(facts["total_updates_count"], 1)
            self.assertEqual(facts["security_updates_count"], 1)

    def test_collect_patch_facts_debian_fixture(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "etc/apt/apt.conf.d").mkdir(parents=True)
            (root / "etc/os-release").write_text("ID=ubuntu\nID_LIKE=debian\nPRETTY_NAME='Ubuntu 24.04'\n")
            (root / "etc/apt/apt.conf.d/20auto-upgrades").write_text(
                'APT::Periodic::Unattended-Upgrade "1";\n'
            )
            (root / "var/run").mkdir(parents=True)
            (root / "var/run/reboot-required").write_text("*** System restart required ***\n")
            (root / "var/run/reboot-required.pkgs").write_text("linux-image-6.8.0-51-generic\n")
            (root / "var/lib/apt/lists").mkdir(parents=True)
            (root / "var/lib/apt/lists/archive.ubuntu.com_InRelease").write_text("ok")
            (root / "var/log/unattended-upgrades").mkdir(parents=True)
            (root / "var/log/unattended-upgrades/unattended-upgrades.log").write_text(
                "2026-12-28 06:00:00,123 INFO Starting unattended upgrades script\n"
            )

            def fake_runner(cmd, _timeout):
                if cmd[:3] == ("apt-get", "-s", "upgrade"):
                    return 0, (
                        "Inst openssl [3.0.13] (3.0.14 Ubuntu:24.04/noble-security [amd64])\n"
                        "Inst curl [8.5.0] (8.5.1 Ubuntu:24.04/noble-updates [amd64])\n"
                    ), ""
                return 127, "", "not found"

            facts = pe.collect_patch_facts(
                fs_root=root,
                platform_system="Linux",
                uname_release="6.8.0-50-generic",
                runner=fake_runner,
                now_iso=NOW_ISO,
            )
            self.assertEqual(facts["os_family"], "debian")
            self.assertTrue(facts["reboot_required"])
            self.assertEqual(facts["reboot_required_pkgs"], ["linux-image-6.8.0-51-generic"])
            self.assertTrue(facts["auto_security_updates_enabled"])
            self.assertEqual(facts["total_updates_count"], 2)
            self.assertEqual(facts["security_updates_count"], 1)

    def test_collect_patch_facts_macos_fixture(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            def fake_runner(cmd, _timeout):
                if cmd[:2] == ("softwareupdate", "--history"):
                    return 0, "macOS 15.2    15.2    2026-12-27 04:15:00 +0000\n", ""
                if cmd[:2] == ("softwareupdate", "-l"):
                    return 0, (
                        "Software Update found the following new or updated software:\n"
                        "* Label: macOS Sequoia 15.2.1 Security Update\n"
                        "    Title: macOS Sequoia 15.2.1, Recommended: YES\n"
                    ), ""
                return 127, "", "not found"

            facts = pe.collect_patch_facts(
                fs_root=td,
                platform_system="Darwin",
                uname_release="24.2.0",
                runner=fake_runner,
                now_iso=NOW_ISO,
            )
            self.assertEqual(facts["os_family"], "macos")
            self.assertEqual(facts["security_updates_count"], 1)
            self.assertEqual(facts["total_updates_count"], 1)
            self.assertIsNotNone(facts["last_auto_patch_at"])


class EdgeDeviceAuditorTests(unittest.TestCase):
    def test_clean_edge_device_passes(self) -> None:
        res = pe.audit_edge_devices(_healthy_edge_facts(), now_iso=NOW_ISO, expect_headless_target=True, require_watchdog=True)
        self.assertEqual(res["status"], "ok")
        self.assertEqual(res["exit_code"], 0)

    def test_thermal_critical_and_throttling_fail(self) -> None:
        facts = _healthy_edge_facts()
        facts["thermal_zones"] = [{"name": "thermal_zone0", "type": "cpu", "temp_c": 95.5}]
        facts["throttled"] = True
        facts["thermal_throttle_count"] = 12
        res = pe.audit_edge_devices(facts, now_iso=NOW_ISO)
        codes = {f["code"] for f in res["failures"]}
        self.assertEqual(res["status"], "fail")
        self.assertIn("thermal_critical", codes)
        self.assertIn("thermal_throttling", codes)

    def test_thermal_warning_returns_exit_1(self) -> None:
        facts = _healthy_edge_facts()
        facts["thermal_zones"] = [{"name": "thermal_zone0", "type": "cpu", "temp_c": 81.0}]
        res = pe.audit_edge_devices(facts, now_iso=NOW_ISO)
        self.assertEqual(res["status"], "warn")
        self.assertEqual(res["exit_code"], 1)
        self.assertIn("thermal_warning", {f["code"] for f in res["warnings"]})

    def test_ups_low_battery_and_ac_loss_on_always_on_fail(self) -> None:
        facts = _healthy_edge_facts()
        facts["always_on"] = True
        facts["power"] = {
            "ac_online": False,
            "on_battery": True,
            "battery_charge_pct": 18.0,
            "ups_status": "OB LB",
        }
        res = pe.audit_edge_devices(facts, now_iso=NOW_ISO)
        codes = {f["code"] for f in res["failures"]}
        self.assertIn("ac_power_lost", codes)
        self.assertIn("battery_low", codes)
        self.assertIn("ups_fault", codes)

    def test_missing_usb_printer_and_downed_lan_carrier_fail(self) -> None:
        facts = _healthy_edge_facts()
        facts["peripherals"] = [
            {"name": "usb_thermal_printer", "glob": "/dev/usb/lp*", "present": False, "required": True},
        ]
        facts["interfaces"] = [
            {"name": "eth0", "present": True, "operstate": "down", "carrier": False, "required": True},
        ]
        res = pe.audit_edge_devices(facts, now_iso=NOW_ISO)
        codes = {f["code"] for f in res["failures"]}
        self.assertIn("peripheral_missing", codes)
        self.assertIn("lan_carrier_down", codes)

    def test_stuck_offline_spool_depth_and_age_fail(self) -> None:
        facts = _healthy_edge_facts()
        facts["offline_spool"] = {
            "path": "/var/spool/edge",
            "present": True,
            "queue_depth": 250,
            "oldest_unsynced_age_seconds": 7200.0,
        }
        res = pe.audit_edge_devices(facts, now_iso=NOW_ISO)
        codes = {f["code"] for f in res["failures"]}
        self.assertIn("spool_depth_exceeded", codes)
        self.assertIn("spool_item_stale", codes)

    def test_watchdog_reachability_and_recovery_boot_target_fail(self) -> None:
        facts = _healthy_edge_facts()
        facts["watchdog_enabled"] = False
        facts["ssh_reachable"] = False
        facts["lan_reachable"] = False
        facts["boot_target"] = "rescue.target"
        res = pe.audit_edge_devices(facts, now_iso=NOW_ISO, require_watchdog=True)
        codes = {f["code"] for f in res["failures"]}
        self.assertIn("watchdog_disabled", codes)
        self.assertIn("ssh_unreachable", codes)
        self.assertIn("lan_unreachable", codes)
        self.assertIn("boot_target_recovery", codes)

    def test_collect_edge_facts_injectable_fs_root_cross_platform(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            tz = root / "sys/class/thermal/thermal_zone0"
            tz.mkdir(parents=True)
            (tz / "temp").write_text("94500\n")
            (tz / "type").write_text("soc-thermal\n")

            ps_ac = root / "sys/class/power_supply/AC"
            ps_ac.mkdir(parents=True)
            (ps_ac / "type").write_text("Mains\n")
            (ps_ac / "online").write_text("0\n")

            ps_bat = root / "sys/class/power_supply/BAT0"
            ps_bat.mkdir(parents=True)
            (ps_bat / "type").write_text("Battery\n")
            (ps_bat / "capacity").write_text("22\n")
            (ps_bat / "status").write_text("Discharging\n")

            net_eth = root / "sys/class/net/eth0"
            net_eth.mkdir(parents=True)
            (net_eth / "operstate").write_text("down\n")
            (net_eth / "carrier").write_text("0\n")

            spool = root / "var/spool/pos"
            spool.mkdir(parents=True)
            stale_item = spool / "txn-001.json"
            stale_item.write_text("{}")
            old_ts = 1798545600 - 7200  # 2h before 2026-12-29T12:00:00Z
            os.utime(stale_item, (old_ts, old_ts))

            facts = pe.collect_edge_facts(
                fs_root=root,
                platform_system="Linux",
                always_on=True,
                required_peripherals=[{"name": "printer", "glob": "/dev/usb/lp*"}],
                required_interfaces=["eth0"],
                spool_dir=spool,
                runner=lambda cmd, _t: (0, "graphical.target\n", "") if cmd[:2] == ("systemctl", "get-default") else (127, "", ""),
                now_iso=NOW_ISO,
            )
            res = pe.audit_edge_devices(facts, now_iso=NOW_ISO, expect_headless_target=True)
            codes = {f["code"] for f in res["failures"]}
            self.assertIn("thermal_critical", codes)
            self.assertIn("ac_power_lost", codes)
            self.assertIn("battery_low", codes)
            self.assertIn("peripheral_missing", codes)
            self.assertIn("lan_carrier_down", codes)
            self.assertIn("spool_item_stale", codes)
            self.assertIn("boot_target_not_headless", codes)

    def test_throttling_is_a_count_that_still_grows(self) -> None:
        # Pitt, 1 January 2027: 58,425,650 since boot, read as "active throttling" on every run.
        for later, throttled in ((58_425_650, False), (58_425_655, True)):
            with self.subTest(later=later), tempfile.TemporaryDirectory() as td:
                root = Path(td)
                count = root / "sys/devices/system/cpu/cpu0/thermal_throttle/core_throttle_count"
                count.parent.mkdir(parents=True)
                count.write_text("58425650\n")
                facts = pe.collect_edge_facts(
                    fs_root=root,
                    platform_system="Linux",
                    runner=lambda _cmd, _t: (127, "", ""),
                    now_iso=NOW_ISO,
                    sleep=lambda _s: count.write_text(f"{later}\n") and None,
                )
                self.assertEqual(facts["throttled"], throttled)
                self.assertEqual(facts["thermal_throttle_growth"], later - 58_425_650)
                codes = {f["code"] for f in pe.audit_edge_devices(facts, now_iso=NOW_ISO)["failures"]}
                self.assertEqual("thermal_throttling" in codes, throttled)

    def test_a_machine_that_never_throttled_is_not_kept_waiting(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            facts = pe.collect_edge_facts(
                fs_root=Path(td),
                platform_system="Linux",
                runner=lambda _cmd, _t: (127, "", ""),
                now_iso=NOW_ISO,
                sleep=lambda _s: self.fail("slept with nothing to measure"),
            )
        self.assertFalse(facts["throttled"])


if __name__ == "__main__":
    unittest.main()
