"""Tests for single-box systemd cgroup wall rendering and verification."""
from __future__ import annotations

from decimal import Decimal
from pathlib import Path
import stat
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "core"))

from disk_os.cgroup_walls import (
    REQUIRED_UNITS,
    parse_cpu_quota,
    parse_systemd_bytes,
    parse_systemd_duration_seconds,
    render_profile,
    verify_unit_dir,
    verify_units,
    write_profile,
)
from disk_os.release_receiver.errors import Refused


class ParserTests(unittest.TestCase):
    def test_parse_systemd_bytes(self):
        self.assertEqual(parse_systemd_bytes("512"), 512)
        self.assertEqual(parse_systemd_bytes("4K"), 4096)
        self.assertEqual(parse_systemd_bytes("2M"), 2 * 1024 ** 2)
        self.assertEqual(parse_systemd_bytes("2G"), 2 * 1024 ** 3)
        for bad in (None, "", "0", "0G", "-2G", "infinity", "abc"):
            self.assertIsNone(parse_systemd_bytes(bad), bad)

    def test_parse_cpu_quota(self):
        self.assertEqual(parse_cpu_quota("350%"), Decimal("350"))
        self.assertEqual(parse_cpu_quota("125.5%"), Decimal("125.5"))
        for bad in (None, "", "0%", "-10%", "350", "infinity"):
            self.assertIsNone(parse_cpu_quota(bad), bad)

    def test_parse_systemd_duration_seconds(self):
        self.assertEqual(parse_systemd_duration_seconds("60"), 60)
        self.assertEqual(parse_systemd_duration_seconds("90s"), 90)
        self.assertEqual(parse_systemd_duration_seconds("2min"), 120)
        self.assertEqual(parse_systemd_duration_seconds("1m30s"), 90)
        for bad in (None, "", "0", "0s", "infinity", "soon"):
            self.assertIsNone(parse_systemd_duration_seconds(bad), bad)


class CgroupWallsTests(unittest.TestCase):
    def test_default_profile_renders_and_verifies(self):
        units = render_profile()
        self.assertEqual(set(units), set(REQUIRED_UNITS))
        result = verify_units(units)
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["errors"], [])
        self.assertEqual(result["checked"], sorted(REQUIRED_UNITS))
        self.assertIn("CPUWeight=1000", units["live.slice"])
        self.assertIn("Slice=live.slice", units["live-browsers.slice"])
        self.assertIn("CPUQuota=350%", units["test.slice"])
        self.assertIn("Nice=-5", units["watch.service"])
        self.assertIn("OOMScoreAdjust=-500", units["watch.service"])

    def test_render_profile_rejects_invalid_overrides(self):
        bad_profiles = [
            {"live_cpu_weight": 500},
            {"live_memory_low": "infinity"},
            {"live_browsers_parent": "test.slice"},
            {"test_cpu_quota": "351%"},
            {"test_cpu_quota": "400%"},
            {"test_memory_max": "infinity"},
            {"watch_nice": -4},
            {"watch_oom_score_adjust": -400},
            {"watch_timeout_start_sec": 121},
            {"watch_timeout_start_sec": "0"},
            {"watch_slice": "test.slice"},
        ]
        for override in bad_profiles:
            with self.subTest(override=override):
                with self.assertRaises(Refused):
                    render_profile(override)

    def test_verify_units_catches_planted_faults(self):
        base = render_profile()

        cases = [
            ("missing_unit", {k: v for k, v in base.items() if k != "test.slice"}, "missing_unit:test.slice"),
            ("live_wrong_weight", {**base, "live.slice": base["live.slice"].replace("CPUWeight=1000", "CPUWeight=500")}, "live.slice:cpu_weight_must_be_1000"),
            ("live_no_mem_low", {**base, "live.slice": base["live.slice"].replace("MemoryLow=2G", "MemoryLow=infinity")}, "live.slice:memory_low_required"),
            ("browsers_under_test", {**base, "live-browsers.slice": base["live-browsers.slice"].replace("Slice=live.slice", "Slice=test.slice")}, "live-browsers.slice:parent_must_not_be_test_slice"),
            ("browsers_partof_test", {**base, "live-browsers.slice": base["live-browsers.slice"].replace("PartOf=live.slice", "PartOf=test.slice")}, "live-browsers.slice:references_test_slice"),
            ("test_quota_over_350", {**base, "test.slice": base["test.slice"].replace("CPUQuota=350%", "CPUQuota=400%")}, "test.slice:cpu_quota_exceeds_350"),
            ("test_quota_infinity", {**base, "test.slice": base["test.slice"].replace("CPUQuota=350%", "CPUQuota=infinity")}, "test.slice:cpu_quota_required"),
            ("test_no_mem_max", {**base, "test.slice": base["test.slice"].replace("MemoryMax=4G", "MemoryMax=infinity")}, "test.slice:memory_max_required"),
            ("watch_bad_nice", {**base, "watch.service": base["watch.service"].replace("Nice=-5", "Nice=0")}, "watch.service:nice_must_be_minus_5"),
            ("watch_bad_oom", {**base, "watch.service": base["watch.service"].replace("OOMScoreAdjust=-500", "OOMScoreAdjust=0")}, "watch.service:oom_score_adjust_must_be_minus_500"),
            ("watch_timeout_over_120", {**base, "watch.service": base["watch.service"].replace("TimeoutStartSec=60", "TimeoutStartSec=121")}, "watch.service:timeout_start_sec_exceeds_120"),
            ("watch_timeout_3min", {**base, "watch.service": base["watch.service"].replace("TimeoutStartSec=60", "TimeoutStartSec=3min")}, "watch.service:timeout_start_sec_exceeds_120"),
            ("watch_timeout_0", {**base, "watch.service": base["watch.service"].replace("TimeoutStartSec=60", "TimeoutStartSec=0")}, "watch.service:timeout_start_sec_required"),
            ("watch_in_test_slice", {**base, "watch.service": base["watch.service"].replace("Slice=live.slice", "Slice=test.slice")}, "watch.service:slice_must_not_be_test_slice"),
        ]
        for label, units, expected_error in cases:
            with self.subTest(label=label):
                result = verify_units(units)
                self.assertFalse(result["ok"], result)
                self.assertIn(expected_error, result["errors"])

    def test_verify_unit_dir_skips_dropin_dirs_and_dangling_symlinks(self):
        with tempfile.TemporaryDirectory() as tmp:
            unit_dir = Path(tmp)
            write_profile(unit_dir)
            self.assertEqual(stat.S_IMODE((unit_dir / "live.slice").stat().st_mode), 0o644)

            # Drop-in directories that must be safely skipped.
            (unit_dir / "watch.service.d").mkdir()
            (unit_dir / "watch.service.d" / "override.conf").write_text("[Service]\nNice=10\n", encoding="utf-8")
            (unit_dir / "other.service.d").mkdir()
            (unit_dir / "live.slice.d").mkdir()

            # Dangling symlink that must be safely skipped.
            dangling = unit_dir / "broken.service"
            dangling.symlink_to(unit_dir / "does-not-exist.service")

            result = verify_unit_dir(unit_dir)
            self.assertTrue(result["ok"], result)
            skipped = {entry["name"]: entry["reason"] for entry in result["skipped"]}
            self.assertEqual(skipped["watch.service.d"], "dropin_dir")
            self.assertEqual(skipped["other.service.d"], "dropin_dir")
            self.assertEqual(skipped["live.slice.d"], "dropin_dir")
            self.assertEqual(skipped["broken.service"], "dangling_symlink")

    def test_write_profile_refuses_symlink(self):
        with tempfile.TemporaryDirectory() as tmp:
            unit_dir = Path(tmp)
            target = unit_dir / "elsewhere"
            target.write_text("old", encoding="utf-8")
            (unit_dir / "live.slice").symlink_to(target)
            with self.assertRaises(Refused):
                write_profile(unit_dir)


if __name__ == "__main__":
    unittest.main()
