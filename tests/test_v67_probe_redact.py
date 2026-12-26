"""Regression coverage for read-only stdio tools, probes and diagnostic privacy."""
import ast
from contextlib import redirect_stdout
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

from disk_os import cli, probe, redact, spaces

ROOT = Path(__file__).resolve().parents[1]
CLI = ROOT / "bin/siso-disk"
PRIVATE = "opaque-fixture"
ROLE = "mac-client-local-only"






class Sandbox(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name).resolve()
        self.state = self.home / ".local/state/siso-disk"
        self.enterContext(patch.dict(os.environ, {"HOME": str(self.home), "SISO_DISK_POLICY": "",
                                                 "XDG_STATE_HOME": str(self.state.parent),
                                                 "XDG_CONFIG_HOME": str(self.home / ".config"),
                                                 "XDG_CACHE_HOME": str(self.home / ".cache")}))

    def restrict(self):
        self.state.mkdir(parents=True, exist_ok=True)
        (self.state / "machine.json").write_text(json.dumps({"profile": ROLE}))


class Redaction(Sandbox):
    def test_nested_structure_layout_and_keys(self):
        paths = [f"/{root}/{PRIVATE}/src" for root in ("Users", "home")]
        data = {"files": paths, "host": PRIVATE, "username": PRIVATE,
                "metrics": [0, 1.5, None, True, False], "user_count": 2,
                "map": {paths[0]: 1, "/" "Users/example/src": 2}}
        masked = redact.redact_obj(data)
        self.assertNotIn(PRIVATE, json.dumps(masked))
        self.assertEqual(masked["files"], ["/" "Users/<redacted>/src", "/home/<redacted>/src"])
        self.assertEqual(len(masked["map"]), 2)
        self.assertEqual(masked["metrics"], data["metrics"])
        self.assertEqual(masked["user_count"], 2)
        self.assertEqual(redact.redact_obj(masked), masked)
        self.assertEqual(redact.redact_text("a\nextra/word", ["extra"]), "a\n<redacted>/word")
        self.assertEqual(redact.redact_text("/home/<user>"), "/home/<user>")

    def test_address_boundaries(self):
        for subnet in (63, 64, 127, 128):
            ip = f"100.{subnet}.1.2"
            self.assertEqual(redact.redact_text(ip), "100.x.x.x" if 64 <= subnet < 128 else ip)
        for first, second in [(10, 1), (172, 16), (172, 31), (192, 168)]:
            ip = f"{first}.{second}.2.3"
            self.assertEqual(redact.redact_text(ip), ip)
            self.assertNotIn(ip, redact.redact_text(ip, private_ips=True))

    def test_tokens_pem_email_and_host(self):
        key = "PRIVATE KEY"
        tokens = [prefix + "a" * 32 for prefix in ("ghp_", "github_pat_", "sk-", "AIza")]
        tokens.extend([f"-----BEGIN {key}-----\n{PRIVATE}\n-----END {key}-----",
                       PRIVATE + "@example.org", PRIVATE + ".internal"])
        for token in tokens:
            self.assertEqual(redact.redact_text("before " + token + " after"), "before <redacted> after")
        with patch.dict(os.environ, USER="user"):
            self.assertEqual(redact.redact_payload({"user": PRIVATE, "note": "user logged in"}),
                             {"user": "<redacted>", "note": "<redacted> logged in"})


class Probe(Sandbox):
    def test_payload_and_cold_home(self):
        self.assertLessEqual(len(probe.PROBE_SCRIPT.encode()), 16384)
        ast.parse(probe.PROBE_SCRIPT, feature_version=(3, 9))
        for result in (probe.probe_local(), json.loads(subprocess.check_output(
                [CLI, "probe", "--local", "--json"], timeout=10))["data"]):
            self.assertEqual(set(result), {"os", "arch", "mounts", "mem", "cpu_count", "loadavg",
                                           "top_home_dirs", "disk_os_installed", "elapsed_ms"})
            self.assertTrue({"total", "available"} <= result["mem"].keys())
            self.assertEqual(len(result["loadavg"]), 3)
            self.assertIsInstance(result["disk_os_installed"], bool)
            mount = result["mounts"][0]
            self.assertEqual(mount["path"], "/")
            self.assertTrue({"free", "used", "size", "fstype"} <= mount.keys())
        self.assertEqual(list(self.home.iterdir()), [])

    def test_bounded_summary_and_links(self):
        root = self.home / PRIVATE
        root.mkdir()
        (root / "file").write_bytes(b"abc")
        (self.home / "link").symlink_to(root)
        (root / "link").symlink_to(root / "file")
        report = probe.probe_local()
        self.assertEqual(report["top_home_dirs"], [
            {"name": PRIVATE, "entries": 2, "direct_bytes": 3, "truncated": False}])
        self.assertNotIn(PRIVATE, json.dumps(redact.redact_payload(report)))

    def test_ssh_stdin_and_shared_cli(self):
        report = probe.probe_local()
        report["mounts"][0]["path"] = "/home/" + PRIVATE
        with patch("disk_os.probe.subprocess.run") as run:
            run.return_value.stdout = json.dumps(report)
            self.assertEqual(probe.probe_ssh(PRIVATE), report)
            self.assertEqual(run.call_args.args[0], [
                "ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=5", PRIVATE,
                "env", "PYTHONDONTWRITEBYTECODE=1", "PYTHONNOUSERSITE=1", "python3", "-"])
            self.assertEqual(run.call_args.kwargs["input"], probe.PROBE_SCRIPT)
            self.assertEqual(run.call_args.kwargs["timeout"], 10)
            with redirect_stdout(io.StringIO()) as out:
                self.assertEqual(cli.main(["probe", PRIVATE, "second", "--timeout", "7",
                                           "--share", "--json"]), 0)
            self.assertNotIn(PRIVATE, out.getvalue())
            self.assertEqual(len(json.loads(out.getvalue())["data"]["hosts"]), 2)
            self.assertEqual(run.call_args.kwargs["timeout"], 7)

    def test_remote_python_startup_does_not_cache_bytecode(self):
        with patch("disk_os.probe.subprocess.run") as run:
            run.return_value.stdout = "{}"
            probe.probe_ssh("fixture")
            command = run.call_args.args[0][6:]
        env = dict(os.environ, PYTHONPYCACHEPREFIX=str(self.home / "bytecode"))
        output = subprocess.check_output(command, input=probe.PROBE_SCRIPT, text=True, env=env, timeout=10)
        self.assertIn("mounts", json.loads(output))
        self.assertEqual(list(self.home.iterdir()), [])

    def test_options_timeouts_and_bad_output(self):
        with patch("disk_os.probe.subprocess.run") as run:
            for name in ("-V", "bad name", "bad\nname", "bad;name"):
                with self.assertRaises(ValueError):
                    probe.probe_ssh(name)
            run.assert_not_called()
            for output in ("{}", "[]", "bad"):
                run.return_value.stdout = output
                self.assertIn("error", probe.probe_ssh("fixture"))
            run.side_effect = subprocess.TimeoutExpired(PRIVATE, 1)
            self.assertEqual(probe.probe_ssh("fixture"), {"error": "probe timed out"})

    def test_local_only_both_ends(self):
        self.restrict()
        with patch("disk_os.probe.subprocess.run") as run:
            with self.assertRaises(ValueError):
                probe.probe_ssh("fixture")
            run.assert_not_called()
        remote = subprocess.check_output([sys.executable, "-"], input=probe.PROBE_SCRIPT, text=True)
        self.assertEqual(set(json.loads(remote)), {"error"})
        with redirect_stdout(io.StringIO()) as out:
            self.assertEqual(cli.main(["probe", "--local", "--share", "--json"]), 2)
        self.assertNotIn("mounts", out.getvalue())




if __name__ == "__main__":
    unittest.main()
