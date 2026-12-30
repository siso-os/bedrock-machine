"""The two Rust helpers, built from this tree and used through the commands people run."""
from __future__ import annotations

import http.server
import json
import os
from pathlib import Path
import pwd
import re
import signal
import subprocess
import sys
import tempfile
import threading
import tomllib
import unittest
import unittest.mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "core"))

from disk_os import release, rust_tools  # noqa: E402

SCRUB = ROOT / "bin/siso-log-scrub"
UPTIME = ROOT / "bin/siso-uptime-agent"
PLANTED = "planted-value-" + "7" * 12


def write_config(folder: Path, parts: list[dict]) -> Path:
    path = folder / "uptime.json"
    path.write_text(json.dumps({"env": "dev", "parts": parts}))
    return path


class Tools(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.folder = tempfile.TemporaryDirectory(prefix="rust-tools-")
        cls.addClassCleanup(cls.folder.cleanup)
        cls.env = {k: v for k, v in os.environ.items() if k not in ("SISO_NATIVE_DISABLE", "SISO_DISK_NATIVE_DISABLE", "SISO_DISK_NO_NATIVE")}
        cls.env["XDG_CACHE_HOME"] = str(Path(cls.folder.name) / "cache")
        # tests/run.py gives each part an empty home. A cargo from rustup finds its compiler through the real one.
        home = Path(pwd.getpwuid(os.getuid()).pw_dir)
        cls.env.setdefault("RUSTUP_HOME", str(home / ".rustup"))
        cls.env.setdefault("CARGO_HOME", str(home / ".cargo"))
        # Same build path, without the slow optimizing. The crate jobs in ci.yml build the optimized helpers.
        cls.env.update(CARGO_PROFILE_RELEASE_OPT_LEVEL="0", CARGO_PROFILE_RELEASE_LTO="off", CARGO_PROFILE_RELEASE_CODEGEN_UNITS="16")
        # The first use builds. Two at once, as two services starting together would.
        first = [subprocess.Popen([tool, "--version"], env=cls.env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                 for tool in (SCRUB, UPTIME)]
        cls.versions = []
        for proc in first:
            out, err = proc.communicate(timeout=500)
            if proc.returncode:
                raise AssertionError(err)
            cls.versions.append(out)

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="rust-tools-case-")
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)

    def run_tool(self, *args, **kwargs) -> subprocess.CompletedProcess:
        return subprocess.run([str(a) for a in args], env=kwargs.pop("env", self.env), capture_output=True, text=True,
                              timeout=60, check=False, **kwargs)

    def test_versions_match_the_manifests(self) -> None:
        for said, name in zip(self.versions, ("siso-log-scrub", "siso-uptime-agent"), strict=True):
            package = tomllib.loads((ROOT / "core/native" / rust_tools.CRATES[name] / "Cargo.toml").read_text())["package"]
            self.assertEqual(said, f"{name} {package['version']}\n")

    def test_a_built_helper_needs_no_compiler(self) -> None:
        env = {**self.env, "PATH": str(self.tmp)}
        done = self.run_tool(sys.executable, SCRUB, env=env, input=f"password={PLANTED}\nplain line\n")
        self.assertEqual((done.returncode, done.stdout, done.stderr), (0, "password=<redacted>\nplain line\n", ""))

    def test_without_a_helper_nothing_passes_through(self) -> None:
        cases = ({"XDG_CACHE_HOME": str(self.tmp / "empty"), "PATH": str(self.tmp)}, {"SISO_NATIVE_DISABLE": "1"})
        for change in cases:
            with self.subTest(change):
                done = self.run_tool(sys.executable, SCRUB, env={**self.env, **change}, input=f"password={PLANTED}\n")
                self.assertEqual((done.returncode, done.stdout), (rust_tools.UNAVAILABLE, ""))
                self.assertIn("siso-log-scrub: ", done.stderr)
                self.assertNotIn(PLANTED, done.stderr)

    def test_a_crashing_service_is_scrubbed_restarted_and_given_up_on(self) -> None:
        runs = self.tmp / "runs"
        service = ("import pathlib, sys; p = pathlib.Path(sys.argv[1]); p.open('a').write('x')\n"
                   "print('connect postgres://app:' + sys.argv[2] + '@db.test/app', flush=True)\n"
                   "print('Authorization: Bearer ' + sys.argv[2], file=sys.stderr); sys.exit(5)")
        done = self.run_tool(SCRUB, "supervise", "--min-uptime-ms", 0, "--max-restarts", 2, "--delay-ms", 10, "--",
                             sys.executable, "-c", service, runs, PLANTED)
        self.assertEqual(done.returncode, 5)
        self.assertEqual(runs.read_text(), "xxx")
        self.assertEqual(done.stdout, "connect postgres://<redacted>@db.test/app\n" * 3)
        self.assertEqual(done.stderr.count("Authorization: Bearer <redacted>\n"), 3)
        self.assertIn("restart 2 of 2", done.stderr)
        self.assertNotIn(PLANTED, done.stdout + done.stderr)

    def test_once_reports_a_healthy_and_a_failing_service(self) -> None:
        class Answer(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                self.send_response(200 if self.path == "/ok" else 503)
                self.end_headers()

            def log_message(self, *_args) -> None:
                pass

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Answer)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        url = f"http://127.0.0.1:{server.server_port}"
        config = write_config(self.tmp, [{"id": "app:api", "kind": "http", "target": f"{url}/ok"},
                                         {"id": "db:api", "kind": "http", "target": f"{url}/down"}])
        done = self.run_tool(UPTIME, "once", "--config", config)
        self.assertEqual(done.returncode, 0, done.stderr)
        status = json.loads(done.stdout)
        self.assertEqual((status["schema"], status["overall"], status["down"]),
                         ("siso-machine.watchdog-status/1", "red", ["db:api"]))
        [packet] = status["packets"]
        self.assertEqual((packet["schema"], packet["what"], packet["ownerHint"], packet["inspectCmd"]),
                         ("siso-machine/incident-packet@1", "503 (want 200)", "data", "ss -ltn"))

    def test_the_service_command_scrubs_and_stops_the_agent(self) -> None:
        """What ops/systemd/siso-uptime-agent.service starts, and how it is stopped there."""
        config = write_config(self.tmp, [{"id": f"token={PLANTED}", "kind": "stamp", "target": str(self.tmp / "never-written")}])
        proc = subprocess.Popen([SCRUB, "supervise", "--", UPTIME, "watch", "--config", config, "--interval-ms", "100"],
                                env=self.env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            packet = json.loads(proc.stdout.readline())
            proc.send_signal(signal.SIGTERM)
            # Both pipes end only when the agent itself has ended.
            out, err = proc.communicate(timeout=30)
        finally:
            proc.kill()
        self.assertEqual(packet["schema"], "siso-machine/incident-packet@1")
        self.assertEqual(out, "")
        self.assertIn("watchdog RED crit 1/1 down", err)
        self.assertNotIn(PLANTED, json.dumps(packet) + err)


class Wiring(unittest.TestCase):
    def test_a_release_carries_everything_the_build_reads(self) -> None:
        for name in rust_tools.CRATES:
            needed = {path.relative_to(ROOT).as_posix() for path in rust_tools.crate_files(name)}
            self.assertLessEqual(needed | {f"bin/{name}", "core/disk_os/rust_tools.py"}, set(release.PUBLIC_FILES))
            self.assertTrue(os.access(ROOT / "bin" / name, os.X_OK))

    def test_each_crate_has_no_dependency_and_forbids_unsafe_code(self) -> None:
        for name, folder in rust_tools.CRATES.items():
            crate = ROOT / "core/native" / folder
            manifest = tomllib.loads((crate / "Cargo.toml").read_text())
            lock = tomllib.loads((crate / "Cargo.lock").read_text())
            self.assertEqual([package["name"] for package in lock["package"]], [name])
            self.assertEqual(manifest["dependencies"], {})
            self.assertEqual(manifest["lints"]["rust"]["unsafe_code"], "forbid")
            for entry in ("lib.rs", "main.rs"):
                self.assertIn("#![forbid(unsafe_code)]", (crate / "src" / entry).read_text())

    def test_a_change_to_the_source_asks_for_a_new_build(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            crate = Path(tmp) / "log-scrub"
            (crate / "src").mkdir(parents=True)
            for name in ("Cargo.lock", "Cargo.toml", "src/main.rs"):
                (crate / name).write_text("a")
            with unittest.mock.patch.object(rust_tools, "NATIVE_DIR", Path(tmp)):
                before = rust_tools.tool_path("siso-log-scrub")
                self.assertEqual(before, rust_tools.tool_path("siso-log-scrub"))
                (crate / "src/main.rs").write_text("b")
                self.assertNotEqual(before, rust_tools.tool_path("siso-log-scrub"))

    def test_the_service_runs_the_agent_behind_the_scrubber(self) -> None:
        unit = (ROOT / "ops/systemd/siso-uptime-agent.service").read_text()
        [command] = re.findall(r"^ExecStart=(.+)$", unit, re.M)
        self.assertRegex(command, r"^%h/\.local/bin/siso-log-scrub supervise -- %h/\.local/bin/siso-uptime-agent watch ")
        self.assertIn("\nKillMode=process\n", unit)


if __name__ == "__main__":
    unittest.main()
