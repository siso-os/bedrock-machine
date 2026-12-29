"""Exercise the real offline emitter and plant drift in a disposable Git checkout."""
import datetime
from hashlib import sha256
import importlib.util
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = "bin/emit-site-facts.py"
RECEIPT = "docs/receipts/machine-timings.json"
OUTPUTS = ("AGENTS.md", "ECOSYSTEM.json", "site-facts.json")


class SiteFacts(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temporary = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temporary.cleanup)
        cls.root = Path(temporary.name).resolve()
        files = subprocess.check_output(["git", "ls-files", "-z"], cwd=ROOT).decode()
        for name in files.rstrip("\0").split("\0"):
            path = cls.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(ROOT / name, path)
        subprocess.run(["git", "init", "-q"], cwd=cls.root, check=True)
        subprocess.run(["git", "add", "-f", "."], cwd=cls.root, check=True)
        spec = importlib.util.spec_from_file_location("emitter", cls.root / SCRIPT)
        cls.emitter = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.emitter)

    def emit(self, *flags, expect=0):
        result = subprocess.run([sys.executable, "-B", SCRIPT, *flags], cwd=self.root,
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, expect, result.stderr or result.stdout)
        return result

    def read(self, name):
        return (self.root / name).read_bytes()

    def change(self, name, data):
        path = self.root / name
        if path.exists():
            self.addCleanup(path.write_bytes, path.read_bytes())
        else:
            self.addCleanup(path.unlink)
        path.write_bytes(data)

    def save_outputs(self):
        for name in OUTPUTS:
            self.addCleanup((self.root / name).write_bytes, self.read(name))

    def test_byte_drift_is_rejected_without_rewriting(self):
        for name in OUTPUTS + (RECEIPT,):
            with self.subTest(name=name):
                original = self.read(name)
                self.change(name, original + b"\n")
                self.assertIn(name, self.emit("--check", expect=1).stderr)
                self.assertEqual(self.read(name), original + b"\n")
                (self.root / name).write_bytes(original)

    def test_wrong_domain_fails_even_in_canonical_json(self):
        document = json.loads(self.read("ECOSYSTEM.json"))
        self.assertEqual(document["inspection"]["domain"], "bedrock")
        document["inspection"]["domain"] = "bedrock-machine"
        self.change("ECOSYSTEM.json", self.emitter._canonical(document))
        self.assertIn("ECOSYSTEM.json", self.emit("--check", expect=1).stderr)

    def test_digest_alone_invalidates_the_receipt(self):
        original = self.read(RECEIPT)
        digest = json.loads(original)["inputsDigest"].encode()
        self.assertRegex(digest, rb"^[a-f0-9]{64}$")
        self.change(RECEIPT, original.replace(digest, b"0" * 64))
        self.assertIn("inputsDigest", self.emit("--check", expect=1).stderr)

    def test_implementation_commands_and_harness_are_bound_to_the_measurement(self):
        before = self.read(RECEIPT)
        for name in ("core/disk_os/mutator.py", "core/disk_os/release_receiver/engine.py",
                     "ops/client_health.py", "bin/siso-disk", "bin/siso-client-health",
                     "bin/siso-release-receive", SCRIPT):
            with self.subTest(name=name):
                original = self.read(name)
                self.change(name, original + b"\n")
                self.assertIn("inputsDigest", self.emit("--check", expect=1).stderr)
                self.assertEqual(self.read(RECEIPT), before)
                (self.root / name).write_bytes(original)

    def test_boot_limit_counts_utf8_bytes_including_final_newline(self):
        self.save_outputs()
        template = "docs/agents.in.md"
        page = ("é" * 2047 + "a\n").encode()
        self.assertEqual(len(page), 4096)
        self.change(template, page)
        self.emit()
        self.emit("--check")
        self.assertEqual(self.read("AGENTS.md"), page)
        self.assertEqual(json.loads(self.read("ECOSYSTEM.json"))["inspection"]["boot_bytes"], 4096)
        self.change(template, b"x" + page)
        for flags in ((), ("--check",)):
            self.assertIn("4097", self.emit(*flags, expect=1).stderr)
        self.assertEqual(self.read("AGENTS.md"), page)

    def test_two_dates_and_untracked_files_produce_identical_bytes(self):
        self.save_outputs()
        baseline = {name: self.read(name) for name in OUTPUTS + (RECEIPT,)}
        real_datetime = datetime.datetime
        for year in (2025, 2031):
            instant = real_datetime(year, 1, 2, tzinfo=datetime.timezone.utc)

            class Clock(real_datetime):
                @classmethod
                def now(cls, tz=None):
                    return cls.fromtimestamp(instant.timestamp(), tz)

            if year == 2031:
                self.change("bin/untracked", b"#!/bin/sh\nexit 1\n")
                self.change("tests/test_untracked.py", b"def test_extra(): pass\n")
                self.change("core/disk_os/untracked.py", b"import nonstandard\n")
            with patch.object(datetime, "datetime", Clock), patch.object(time, "time", return_value=instant.timestamp()):
                self.assertEqual(self.emitter.main([]), 0)
            self.assertEqual({name: self.read(name) for name in baseline}, baseline)
        self.emit("--check")

    def test_check_never_starts_measurements(self):
        # Only Git enumeration and the three kernel gates may run. Keep both real.
        popen = subprocess.Popen

        def audited(argv, *args, **kwargs):
            if argv[:2] != ["git", "ls-files"]:
                self.assertIn("unittest", argv)
                self.assertIn("test_boundary.Boundary.test_only_the_standard_library", argv)
            return popen(argv, *args, **kwargs)

        with patch.object(subprocess, "Popen", side_effect=audited), \
                patch.object(self.emitter, "measure_timings", side_effect=AssertionError("timing probe")) as probe:
            self.assertEqual(self.emitter.main(["--check"]), 0)
            with self.assertRaises(SystemExit) as rejected, patch.object(sys, "stderr"):
                self.emitter.main(["--check", "--measure-timings"])
            self.assertEqual(rejected.exception.code, 2)
            probe.assert_not_called()

    def test_canonical_inventory_matches_git_layers_commands_and_sources(self):
        raw = self.read("ECOSYSTEM.json")
        document = json.loads(raw)
        self.assertEqual(raw, (json.dumps(document, sort_keys=True, ensure_ascii=False,
                                          separators=(",", ":")) + "\n").encode())
        self.assertEqual(document["schema"], "siso.ecosystem/1")
        record = document["inspection"]
        self.assertEqual((record["schema"], record["id"], record["domain"], record["status"]),
                         ("siso.inspection/1", "bedrock-machine", "bedrock", "verified"))
        self.assertEqual(record["boot_bytes"], len(self.read("AGENTS.md")))
        self.assertEqual(record["outputs"], list(OUTPUTS))
        digest = sha256()
        entries = subprocess.check_output(["git", "ls-files", "-sz"], cwd=self.root)
        for entry in entries.rstrip(b"\0").split(b"\0"):
            meta, name = entry.split(b"\t", 1)
            if name.decode() not in OUTPUTS:
                content = sha256(self.read(name.decode())).hexdigest().encode()
                digest.update(b"\0".join((name, meta.split()[0], content)) + b"\n")
        self.assertEqual(record["inputsSha256"], digest.hexdigest())
        layers = json.loads(self.read("layers.json"))["layers"]
        self.assertEqual({row["path"] for row in record["components"]}, set(layers))
        self.assertEqual(record["counts"]["edges"], sum(len(layer["mayUse"]) for layer in layers.values()))
        commands = {row["id"] for row in record["capabilities"]}
        self.assertTrue({"siso-disk", "siso-release-receive", "pg_recovery", "erp_switch"} <= commands)
        sources = {s["id"]: s for s in record["sources"]}
        for source in json.loads(self.read("SOURCES.json"))["sources"]:
            row = sources[source["name"]]
            self.assertEqual(row["pin"], "git:" + source["commit"])
            if source["mode"] == "parameterized":
                self.assertEqual(row["kind"], source["mode"])
                self.assertEqual(set(row["into"]), {f["to"] for f in source["files"] if f.get("to")})

    def test_native_facts_retain_parity_and_kernel_evidence(self):
        native = json.loads(self.emit("--native").stdout)
        facts = json.loads(self.read("site-facts.json"))
        self.assertEqual(native["timings"].pop("measured_at"), json.loads(self.read(RECEIPT))["measured_at"])
        self.assertEqual(native, facts)
        self.assertNotIn("commit", facts)
        self.assertNotIn("generated_at", facts)
        self.assertEqual(facts["schema"], "siso.site-facts/2")
        counts = facts["counts"]
        self.assertGreaterEqual(counts["tests"], 783)
        self.assertEqual(counts["tests"], facts["parity"]["total_tests"])
        self.assertGreaterEqual(counts["mcpServers"], 1)
        self.assertGreaterEqual(counts["systemdUnits"], 2)
        self.assertEqual(counts["rustCrates"], 1)
        self.assertGreater(counts["rustTests"], 0)
        self.assertEqual(facts["schemas"]["site_facts"], "siso.site-facts/2")
        self.assertIn("siso.client-health/2", facts["schemas"]["client_health"])
        self.assertTrue(facts["packaging"]["pep621"])
        self.assertTrue({"siso-disk", "siso-disk-mcp", "siso-client-health", "siso-vm-admit", "siso-pg-plan"}
                        <= set(facts["packaging"]["scripts"]))
        self.assertEqual((counts["runtimeDependencies"], counts["agentImportsInKernel"], counts["layerViolations"]),
                         (0, 0, 0))
        self.assertEqual(facts["parity"]["ci_os_matrix"], ["ubuntu-latest", "macos-15-intel"])
        workflow = self.read(".github/workflows/ci.yml").decode()
        self.assertIn("runs-on: ${{ matrix.os }}", workflow)
        self.assertRegex(workflow, r"(?m)^      - name: [^\n]+\n        run: python3 -B bin/emit-site-facts\.py --check$")
