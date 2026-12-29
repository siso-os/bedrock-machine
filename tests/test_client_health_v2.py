"""Tests for siso.client-health/2 integers-only contract and PEP 621 pyproject.toml."""
from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import tomllib
import unittest

ROOT = Path(__file__).resolve().parents[1]
HEALTH_BIN = ROOT / "bin" / "siso-client-health"
PYPROJECT = ROOT / "pyproject.toml"

sys.path.insert(0, str(ROOT / "ops"))
import client_health  # noqa: E402


class TestClientHealthV2(unittest.TestCase):
    def _run_health(self, *args: str, stdin_bytes: bytes | None = None) -> subprocess.CompletedProcess[bytes]:
        return subprocess.run(
            [sys.executable, "-B", str(HEALTH_BIN), *args],
            input=stdin_bytes,
            capture_output=True,
            timeout=15,
            env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
        )

    def test_collect_and_validate_v2_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory(prefix="client-health-v2-") as td:
            status_dir = Path(td) / "status"
            status_dir.mkdir()
            (status_dir / "svc-a.status").write_text("healthy\n", encoding="utf-8")
            (status_dir / "svc-b.status").write_text("failed\n", encoding="utf-8")

            col = self._run_health(
                "--collect",
                "--schema",
                "siso.client-health/2",
                "--path",
                td,
                "--status-dir",
                str(status_dir),
                "--service",
                "svc-a",
                "--service",
                "svc-b",
            )
            self.assertEqual(col.returncode, 0, col.stderr.decode("utf-8", "replace"))
            raw = col.stdout.strip()
            self.assertLessEqual(len(raw), client_health.MAX_PAYLOAD_BYTES_V2)
            parsed = json.loads(raw.decode("utf-8"))
            self.assertEqual(parsed["schema"], "siso.client-health/2")
            self.assertEqual(set(parsed.keys()), client_health.REQUIRED_KEYS_V2)
            self.assertEqual(parsed["services_healthy"], 1)
            self.assertEqual(parsed["services_failed"], 1)
            for key in client_health.INT_KEYS_V2:
                self.assertIs(type(parsed[key]), int, f"{key} must be int")
                self.assertGreaterEqual(parsed[key], 0)
            self.assertLessEqual(parsed["cpu_percent"], 100)
            self.assertLessEqual(parsed["disk_free_mib"], parsed["disk_total_mib"])
            self.assertLessEqual(parsed["mem_avail_mib"], parsed["mem_total_mib"])
            self.assertLessEqual(parsed["swap_used_mib"], parsed["swap_total_mib"])

            val = self._run_health("--validate", "-", "--schema", "2", "--json", stdin_bytes=raw)
            self.assertEqual(val.returncode, 0, val.stdout.decode("utf-8", "replace"))
            val_doc = json.loads(val.stdout.decode("utf-8"))
            self.assertTrue(val_doc["ok"])
            self.assertEqual(val_doc["telemetry"], parsed)

    def test_v2_validator_rejects_adversarial_and_oversized_payloads(self) -> None:
        base = {
            "schema": "siso.client-health/2",
            "disk_free_mib": 1024,
            "disk_total_mib": 4096,
            "cpu_percent": 15,
            "services_healthy": 2,
            "services_failed": 0,
            "mem_avail_mib": 2048,
            "mem_total_mib": 8192,
            "swap_used_mib": 64,
            "swap_total_mib": 1024,
            "load_avg_1m_x100": 42,
            "uptime_seconds": 3600,
            "collected_at_unix": 1700000000,
        }
        ok, cleaned, errs = client_health.validate_telemetry_v2_bytes(json.dumps(base).encode("utf-8"))
        self.assertTrue(ok, errs)
        self.assertEqual(cleaned, base)

        bad_cases = [
            {**base, "schema": "siso.client-health/1"},
            {**base, "schema": 2},
            {**base, "hostname": "example-host"},
            {k: v for k, v in base.items() if k != "uptime_seconds"},
            {**base, "mem_avail_mib": 9999, "mem_total_mib": 8192},
            {**base, "swap_used_mib": 2048, "swap_total_mib": 1024},
            {**base, "load_avg_1m_x100": 1.25},
            {**base, "uptime_seconds": True},
            {**base, "collected_at_unix": -1},
            {**base, "cpu_percent": 101},
        ]
        for idx, bad in enumerate(bad_cases):
            with self.subTest(case=idx):
                ok, cleaned, errs = client_health.validate_telemetry_v2_bytes(json.dumps(bad).encode("utf-8"))
                self.assertFalse(ok)
                self.assertIsNone(cleaned)
                self.assertTrue(errs)

        oversized = ((" " * 900) + json.dumps(base)).encode("utf-8")
        self.assertGreater(len(oversized), 1024)
        ok, cleaned, errs = client_health.validate_telemetry_v2_bytes(oversized)
        self.assertFalse(ok)
        self.assertIsNone(cleaned)
        self.assertTrue(errs)

        proc = self._run_health("--validate", "-", "--schema", "2", "--json", stdin_bytes=oversized)
        self.assertEqual(proc.returncode, 1)
        self.assertFalse(json.loads(proc.stdout.decode("utf-8"))["ok"])


class TestPyprojectPackaging(unittest.TestCase):
    def test_pyproject_pep621_scripts_and_zero_deps(self) -> None:
        self.assertTrue(PYPROJECT.is_file())
        data = tomllib.loads(PYPROJECT.read_text(encoding="utf-8"))
        project = data["project"]
        self.assertEqual(project["name"], "bedrock-machine")
        self.assertEqual(project["dependencies"], [])
        scripts = project["scripts"]
        for cmd in ("siso-disk", "siso-disk-mcp", "siso-client-health", "siso-vm-admit", "siso-pg-plan"):
            self.assertIn(cmd, scripts)
            mod_name, attr = scripts[cmd].split(":", 1)
            self.assertTrue(mod_name and attr)
        # Verify the mapped packages exist on disk cleanly.
        pkg_dirs = data["tool"]["setuptools"]["package-dir"]
        for rel in pkg_dirs.values():
            self.assertTrue((ROOT / rel).is_dir(), f"missing package-dir {rel}")


if __name__ == "__main__":
    unittest.main()
