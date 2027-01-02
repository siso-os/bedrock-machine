"""Unit and planted-fault tests for .github/frontdoor-counts.mjs."""
from __future__ import annotations

import importlib.util
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / ".github" / "frontdoor-counts.mjs"


def run_cli(*args: str, script: Path = SCRIPT, cwd: Path = ROOT) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["node", str(script), *args],
        cwd=str(cwd),
        capture_output=True,
        text=True,
        timeout=60,
    )


def copy_repo_fixture(dst: Path) -> Path:
    """Copy tracked repo files (without .git, __pycache__, or Rust target/) into a disposable directory."""
    tracked = subprocess.check_output(["git", "ls-files", "-z"], cwd=ROOT).decode().rstrip("\0").split("\0")
    for rel in tracked:
        if not rel:
            continue
        src = ROOT / rel
        if not src.is_file():
            continue
        target = dst / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, target)
    # Include the new script and README even if untracked before staging.
    for extra in (".github/frontdoor-counts.mjs", "README.md", "tests/test_frontdoor_counts.py"):
        src = ROOT / extra
        if src.is_file():
            target = dst / extra
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, target)
    return dst


class FrontdoorCountsLiveTests(unittest.TestCase):
    def test_live_repo_check_passes(self) -> None:
        proc = run_cli("--check")
        self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)
        self.assertIn("README.md OK", proc.stdout)
        self.assertIn("0 broken links", proc.stdout)

    def test_live_json_matches_site_facts_and_configs(self) -> None:
        proc = run_cli("--json")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        live = json.loads(proc.stdout)

        # A live render: the committed copies may be older than this tree until a release.
        spec = importlib.util.spec_from_file_location("emitter", ROOT / "bin/emit-site-facts.py")
        emitter = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(emitter)
        site_facts, _, outputs = emitter._render(fresh=False)
        ecosystem = json.loads(outputs["ECOSYSTEM.json"])
        wiring = json.loads((ROOT / "wiring-gate.config.json").read_text(encoding="utf-8"))
        bedrock_ci = json.loads((ROOT / "bedrock-ci.json").read_text(encoding="utf-8"))

        self.assertEqual(live["version"], (ROOT / "VERSION").read_text(encoding="utf-8").strip())
        self.assertEqual(live["pythonTests"]["total"], site_facts["counts"]["tests"])
        self.assertEqual(live["pythonTests"]["testFiles"], site_facts["counts"]["testFiles"])
        self.assertEqual(live["pythonTests"]["shared"], site_facts["parity"]["shared_tests"])
        self.assertEqual(live["pythonTests"]["linuxOnly"], site_facts["parity"]["linux_only_tests"])
        self.assertEqual(live["pythonTests"]["macosOnly"], site_facts["parity"]["macos_only_tests"])

        self.assertEqual(live["plantedFaults"]["total"], site_facts["counts"]["plantedBugs"])
        self.assertEqual(live["plantedFaults"]["receiver"], site_facts["counts"]["plantedReceiverBugs"])
        self.assertEqual(live["plantedFaults"]["enroll"], site_facts["counts"]["plantedEnrollBugs"])
        self.assertEqual(live["plantedFaults"]["postgres"], site_facts["counts"]["plantedPostgresBugs"])
        self.assertEqual(live["plantedFaults"]["agency"], site_facts["counts"]["plantedAgencyBugs"])

        self.assertEqual(live["commands"]["bin"], site_facts["counts"]["commands"])
        self.assertEqual(live["commands"]["totalCapabilities"], ecosystem["inspection"]["counts"]["capabilities"])

        self.assertEqual([crate["name"] for crate in live["rust"]["crates"]], ["siso-log-scrub", "siso-uptime-agent"])
        self.assertGreater(live["rust"]["tests"], 0)

        self.assertEqual(live["bedrockPin"]["commit"], wiring["pins"]["latest"])
        self.assertEqual(live["bedrockPin"]["consumers"], len(wiring["pins"]["consumers"]))
        self.assertEqual(live["bedrockPin"]["maxDrift"], wiring["pins"]["max_drift"])
        self.assertRegex(live["bedrockPin"]["version"], r"^v\d+\.\d+\.\d+")

        self.assertEqual(live["gates"]["clocks"], list(bedrock_ci["clocks"].keys()))
        self.assertEqual(live["gates"]["clockCount"], 3)
        self.assertIn(".github/frontdoor-counts.mjs", live["gates"]["scripts"])
        self.assertIn("bin/emit-site-facts.py", live["gates"]["scripts"])

    def test_symlink_invocation_works_without_root_flag_and_with_root_flag(self) -> None:
        with tempfile.TemporaryDirectory(prefix="frontdoor-symlink-") as td:
            link = Path(td) / "frontdoor-gate.mjs"
            os.symlink(SCRIPT, link)

            # Invoking via symlink from a different cwd still locates the real repository root.
            proc = run_cli("--check", script=link, cwd=Path(td))
            self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)
            self.assertIn("README.md OK", proc.stdout)

            # Also verify --root overrides cleanly through a symlink.
            fixture = copy_repo_fixture(Path(td) / "repo")
            proc_root = run_cli("--check", "--root", str(fixture), script=link, cwd=Path(td))
            self.assertEqual(proc_root.returncode, 0, proc_root.stderr or proc_root.stdout)

    def test_esm_import_does_not_autorun_cli(self) -> None:
        script_url = SCRIPT.resolve().as_uri()
        probe = (
            f"import * as mod from {json.dumps(script_url)};\n"
            "const ok = typeof mod.collectCounts === 'function'"
            " && typeof mod.checkReadmeLinks === 'function'"
            " && typeof mod.updateReadmeContent === 'function'"
            " && mod.isDirectInvocation() === false;\n"
            "if (!ok) process.exit(2);\n"
            "process.stdout.write('IMPORT_OK');\n"
        )
        proc = subprocess.run(
            ["node", "--input-type=module", "-e", probe],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout, "IMPORT_OK")


class FrontdoorCountsPlantedFaultTests(unittest.TestCase):
    def make_fixture(self) -> Path:
        td = tempfile.TemporaryDirectory(prefix="frontdoor-fault-")
        self.addCleanup(td.cleanup)
        fixture = copy_repo_fixture(Path(td.name) / "repo")
        # Ensure fixture README is fresh relative to copied files before planting faults.
        prep = run_cli("--write", "--root", str(fixture))
        self.assertEqual(prep.returncode, 0, prep.stderr or prep.stdout)
        return fixture

    def test_planted_stale_count_fails_check_and_write_recovers_idempotently(self) -> None:
        fixture = self.make_fixture()
        readme = fixture / "README.md"
        original = readme.read_text(encoding="utf-8")

        # Plant a stale count inside the primary delimited block.
        drifted = original.replace("tests across", "tests across (stale)", 1)
        self.assertNotEqual(drifted, original)
        readme.write_text(drifted, encoding="utf-8")

        check_fail = run_cli("--check", "--root", str(fixture))
        self.assertNotEqual(check_fail.returncode, 0)
        self.assertIn("out of date", check_fail.stderr)
        # --check must not modify README.md.
        self.assertEqual(readme.read_text(encoding="utf-8"), drifted)

        # --write recovers drift cleanly.
        recovered = run_cli("--write", "--root", str(fixture))
        self.assertEqual(recovered.returncode, 0, recovered.stderr or recovered.stdout)
        after_first_write = readme.read_text(encoding="utf-8")
        self.assertEqual(after_first_write, original)

        # Subsequent --check passes and second --write is byte-for-byte idempotent.
        self.assertEqual(run_cli("--check", "--root", str(fixture)).returncode, 0)
        self.assertEqual(run_cli("--write", "--root", str(fixture)).returncode, 0)
        self.assertEqual(readme.read_text(encoding="utf-8"), after_first_write)

    def test_planted_disk_drift_fails_check_until_write_refreshes(self) -> None:
        fixture = self.make_fixture()
        extra_test = fixture / "tests" / "test_planted_extra_case.py"
        extra_test.write_text(
            "import unittest\n\nclass Extra(unittest.TestCase):\n    def test_one(self):\n        pass\n",
            encoding="utf-8",
        )

        # README is now stale because disk gained 1 test file and 1 test function.
        check_fail = run_cli("--check", "--root", str(fixture))
        self.assertNotEqual(check_fail.returncode, 0)
        self.assertIn("default", check_fail.stderr)
        self.assertIn("architecture", check_fail.stderr)

        # --write updates counts to match disk and --check passes again.
        self.assertEqual(run_cli("--write", "--root", str(fixture)).returncode, 0)
        self.assertEqual(run_cli("--check", "--root", str(fixture)).returncode, 0)

    def test_planted_dead_relative_markdown_and_anchor_links_fail_check(self) -> None:
        cases = (
            ("missing file", "\nSee [missing guide](docs/DOES_NOT_EXIST.md).\n", "DOES_NOT_EXIST.md"),
            ("root escape", "\nSee [outside](../outside-repo.md).\n", "escapes repository root"),
            ("broken self anchor", "\nJump to [nowhere](#definitely-not-a-heading).\n", "broken anchor"),
            ("broken cross-file anchor", "\nRead [bad](docs/ARCHITECTURE.md#not-a-real-section).\n", "broken anchor"),
            ("broken reference link", "\n[broken-ref]: docs/NO_SUCH_DOC.md\n", "NO_SUCH_DOC.md"),
        )
        for label, snippet, expected_err in cases:
            with self.subTest(label=label):
                fixture = self.make_fixture()
                readme = fixture / "README.md"
                readme.write_text(readme.read_text(encoding="utf-8") + snippet, encoding="utf-8")
                proc = run_cli("--check", "--root", str(fixture))
                self.assertNotEqual(proc.returncode, 0, f"expected failure for {label}")
                self.assertIn(expected_err, proc.stderr)

    def test_planted_dead_relative_html_links_fail_check(self) -> None:
        cases = (
            ("html href", '\n<a href="docs/MISSING_HTML_LINK.md">broken</a>\n', "MISSING_HTML_LINK.md"),
            ("html img src", '\n<img src="docs/missing-diagram.png" alt="x">\n', "missing-diagram.png"),
            ("html srcset", '\n<source srcset="docs/missing-hero.webp 2x">\n', "missing-hero.webp"),
        )
        for label, snippet, expected_err in cases:
            with self.subTest(label=label):
                fixture = self.make_fixture()
                readme = fixture / "README.md"
                readme.write_text(readme.read_text(encoding="utf-8") + snippet, encoding="utf-8")
                proc = run_cli("--check", "--root", str(fixture))
                self.assertNotEqual(proc.returncode, 0, f"expected failure for {label}")
                self.assertIn(expected_err, proc.stderr)

    def test_links_inside_code_blocks_and_inline_code_do_not_false_positive(self) -> None:
        fixture = self.make_fixture()
        readme = fixture / "README.md"
        safe_code = (
            "\nInline `[not a link](docs/fake-inline.md)` and `<a href=\"docs/fake.md\">x</a>`.\n\n"
            "```markdown\n[fenced](docs/fake-fenced.md)\n<img src=\"docs/fake.png\">\n```\n"
        )
        readme.write_text(readme.read_text(encoding="utf-8") + safe_code, encoding="utf-8")
        proc = run_cli("--check", "--root", str(fixture))
        self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)

    def test_missing_or_unclosed_delimiters_fail_check(self) -> None:
        fixture = self.make_fixture()
        readme = fixture / "README.md"
        text = readme.read_text(encoding="utf-8")
        readme.write_text(text.replace("<!-- frontdoor-counts:end -->", ""), encoding="utf-8")
        proc = run_cli("--check", "--root", str(fixture))
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("unclosed or mismatched", proc.stderr)


if __name__ == "__main__":
    unittest.main()
