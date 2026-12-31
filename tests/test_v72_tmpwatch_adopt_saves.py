"""Regression tests for cache temp root age gates, default scratch adoption,
safe git archive ref slugs, shallow-clone preservation, and broken-gitfile reporting."""
from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from disk_os import archive, saves, scratch, tmpwatch
from disk_os.leases import LeaseStore
from disk_os.mutator import SafetyRefusal
from disk_os.policy import Policy


def _write(path: str | Path, text: str = "x\n") -> str:
    p = str(path)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w", encoding="utf-8") as fh:
        fh.write(text)
    return p


def _age(path: str, hours: float) -> None:
    ts = time.time() - hours * 3600.0
    for cur, dirs, files in os.walk(path, topdown=False):
        for name in files + dirs:
            os.utime(os.path.join(cur, name), (ts, ts), follow_symlinks=False)
    os.utime(path, (ts, ts))


def _git(cwd: str | Path, *args: str) -> str:
    env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "Example Dev",
        "GIT_AUTHOR_EMAIL": "dev@example.com",
        "GIT_COMMITTER_NAME": "Example Dev",
        "GIT_COMMITTER_EMAIL": "dev@example.com",
        "GIT_TERMINAL_PROMPT": "0",
    }
    r = subprocess.run(["git", "-C", str(cwd), *args], env=env, capture_output=True, text=True, check=True)
    return r.stdout.strip()


class TestCacheTempRootAgeGates(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.mkdtemp(prefix="diskos_v72_tmp_")
        self.home = os.path.realpath(self.tmp)
        self.store = LeaseStore(os.path.join(self.home, "state.sqlite"), os.path.join(self.home, "ledgers"))
        for patcher in (
            mock.patch.dict(os.environ, {"HOME": self.home}),
            mock.patch.object(tmpwatch, "root_kind", return_value="persistent"),
            mock.patch.object(tmpwatch, "discover_service_referenced_paths", return_value=set()),
            mock.patch.object(tmpwatch, "discover_live_proc_paths", return_value=set()),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_cache_tmp_root_uses_volatile_age_gates_while_persistent_keeps_72h(self) -> None:
        cache_root = os.path.join(self.home, ".cache", "agent-tmp")
        var_root = os.path.join(self.home, "var-tmp")
        cache_fix = os.path.join(cache_root, "tmp.AbCd1234")
        var_fix = os.path.join(var_root, "tmp.XyZw5678")
        _write(os.path.join(cache_fix, "node_modules", "a.js"), "console.log(1)\n")
        _write(os.path.join(var_fix, "node_modules", "a.js"), "console.log(2)\n")
        # 10 hours old: exceeds AGE_GATES_H['fixture'] (4h) but well under PERSISTENT_GATE_H (72h).
        _age(cache_fix, 10.0)
        _age(var_fix, 10.0)

        pol = Policy(
            tmp_roots=(cache_root, var_root),
            tmp_classes=(("fixture", ("tmp.",)),),
            sacred_paths=(),
            tmp_rescue_house=os.path.join(self.home, "rescue"),
        )
        res = tmpwatch.sweep_tmp(pol, self.store, apply=True, short=False)
        self.assertFalse(os.path.exists(cache_fix), f"~/.cache/* temp root should use 4h fixture gate: {res}")
        self.assertTrue(os.path.exists(var_fix), "non-cache persistent root must keep 72h gate")
        # Unknown/named directories under ~/.cache/* still stay untouched when short=False.
        named = os.path.join(cache_root, "chosen-name-run")
        _write(os.path.join(named, "node_modules", "b.js"), "x" * 2048)
        _age(named, 10.0)
        tmpwatch.sweep_tmp(pol, self.store, apply=True, short=False)
        self.assertTrue(os.path.exists(named))


class TestDefaultScratchAdopt(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.mkdtemp(prefix="diskos_v72_adopt_")
        self.root = os.path.realpath(self.tmp)
        self.store = LeaseStore(os.path.join(self.root, "state.sqlite"))
        self.pins = _write(os.path.join(self.root, "move-pins.md"), "# pins\n")

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_adopt_scratch_supports_non_workspace_default_root_and_clears_issue(self) -> None:
        tool_scratch = os.path.join(self.root, ".demo-tool", "scratch")
        entry = os.path.join(tool_scratch, "notes-2026")
        _write(os.path.join(entry, "draft.md"), "keep me\n")
        _age(entry, 8 * 24)
        pol = Policy(
            scan_roots=(self.root,),
            scratch_roots=(tool_scratch,),
            scratch_idle_days=3.0,
        )
        issues = os.path.join(self.root, "issues.jsonl")
        res1 = scratch.sweep_scratch(
            pol, self.store, apply=True, max_entries=50, file_issues=True,
            issues_path=issues, live_paths=set(), service_refs=set(),
        )
        self.assertEqual(res1["unbacked"], {"default": 1})

        env = {"SISO_MOVE_GUARD_DECISIONS": self.pins, "SISO_MOVE_GUARD_ROOTS": self.root}
        with mock.patch.dict(os.environ, env), \
             mock.patch.object(scratch, "discover_live_proc_paths", return_value=set()):
            adopted = scratch.adopt_scratch(entry, pol, self.store, archive=True)

        expected_parent = os.path.join(self.root, ".demo-tool", "archive")
        self.assertEqual(os.path.dirname(adopted["archived_to"]), expected_parent)
        self.assertTrue(os.path.isfile(os.path.join(adopted["archived_to"], "draft.md")))
        self.assertFalse(os.path.exists(entry))

        res2 = scratch.sweep_scratch(
            pol, self.store, apply=True, max_entries=50, file_issues=True,
            issues_path=issues, live_paths=set(), service_refs=set(),
        )
        self.assertEqual(res2["unbacked"], {})

    def test_shed_scratch_regenerable_preserves_parent_dir_mtime(self) -> None:
        ws_scratch = os.path.join(self.root, "Alpha_Workspace", "_data", "scratch")
        entry = os.path.join(ws_scratch, "old-run")
        sub = os.path.join(entry, "app")
        _write(os.path.join(sub, "package-lock.json"), "{}\n")
        _write(os.path.join(sub, "node_modules", "pkg", "index.js"), "module.exports = 1;\n")
        _age(entry, 8 * 24)
        pol = Policy(
            scan_roots=(self.root,),
            scratch_roots=(ws_scratch,),
            scratch_idle_days=3.0,
        )
        res = scratch.sweep_scratch(
            pol, self.store, apply=True, max_entries=50, file_issues=False,
            live_paths=set(), service_refs=set(),
        )
        self.assertGreater(res["shed_bytes"], 0)
        self.assertFalse(os.path.exists(os.path.join(sub, "node_modules")))
        # Parent dir mtime must stay aged so subsequent passes do not misclassify it as recent-activity.
        cutoff = time.time() - 3 * 86400.0
        insp = scratch.inspect_entry(entry, os.lstat(ws_scratch).st_dev, cutoff)
        self.assertIsNone(insp["hold"])

    def test_adopt_scratch_refuses_symlink_archive_root(self) -> None:
        tool_scratch = os.path.join(self.root, ".demo-tool", "scratch")
        entry = os.path.join(tool_scratch, "item")
        _write(os.path.join(entry, "a.txt"), "hello\n")
        outside = os.path.join(self.root, "outside")
        os.makedirs(outside)
        os.symlink(outside, os.path.join(self.root, ".demo-tool", "archive"))
        pol = Policy(scan_roots=(self.root,), scratch_roots=(tool_scratch,))
        env = {"SISO_MOVE_GUARD_DECISIONS": self.pins, "SISO_MOVE_GUARD_ROOTS": self.root}
        with mock.patch.dict(os.environ, env), \
             mock.patch.object(scratch, "discover_live_proc_paths", return_value=set()):
            with self.assertRaisesRegex(SafetyRefusal, "symlink"):
                scratch.adopt_scratch(entry, pol, self.store, archive=True)


class TestArchiveRefSlugShallowAndBrokenGitfile(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.mkdtemp(prefix="diskos_v72_arc_")
        self.root = Path(os.path.realpath(self.tmp))
        self.store = LeaseStore(str(self.root / "state" / "state.sqlite"))
        self.policy = Policy(worktree_roots=(str(self.root),), tenant="siso")

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_safe_ref_slug_sanitizes_leading_dots_double_dots_and_lock(self) -> None:
        for raw, expected in (
            (".dot-lane", "dot-lane"),
            ("..a..b.lock.", "a-b"),
            ("foo.lock", "foo"),
            ("...", "lane"),
            ("proof", "proof"),
        ):
            got = archive._safe_ref_slug(raw)
            self.assertEqual(got, expected)
            subprocess.run(
                ["git", "check-ref-format", f"refs/archive/host123/{got}/1"],
                check=True,
                capture_output=True,
            )

    def test_preserve_succeeds_for_dot_prefixed_worktree_and_shallow_clone_to_vault(self) -> None:
        origin = self.root / "origin.git"
        vault = self.root / "vault.git"
        seed = self.root / "seed"
        _git(self.root, "init", "-q", "--bare", "-b", "main", str(origin))
        _git(self.root, "init", "-q", "--bare", "-b", "main", str(vault))
        _git(self.root, "init", "-q", "-b", "main", str(seed))
        _git(seed, "remote", "add", "origin", str(origin))
        _write(seed / "README.md", "v1\n")
        _git(seed, "add", ".")
        _git(seed, "commit", "-qm", "c1")
        _write(seed / "README.md", "v2\n")
        _git(seed, "commit", "-qam", "c2")
        _git(seed, "push", "-q", "origin", "main")

        # 1. Dot-prefixed worktree directory (e.g. `.suite-kit`) must generate a valid git ref.
        dot_wt = self.root / ".dot-suite-kit"
        _git(seed, "worktree", "add", "-q", "--detach", str(dot_wt), "HEAD")
        _write(dot_wt / "README.md", "dot-edit\n")
        res_dot = archive.preserve(str(dot_wt), self.policy, self.store, "siso", [])
        self.assertIn("/dot-suite-kit/", res_dot["archive_ref"])
        self.assertEqual(_git(origin, "show", f"{res_dot['archive_ref']}:README.md"), "dot-edit")

        # 2. Shallow clone with a local commit pushed to a separate saves vault must not fail on missing shallow parent.
        shallow_clone = self.root / "shallow-copy"
        subprocess.run(
            ["git", "clone", "-q", "--no-local", "--depth=1", f"file://{origin}", str(shallow_clone)],
            check=True,
            capture_output=True,
        )
        self.assertTrue((shallow_clone / ".git" / "shallow").is_file())
        _write(shallow_clone / "README.md", "shallow-local\n")
        _git(shallow_clone, "commit", "-qam", "local-on-shallow")
        res_sh = archive.preserve(str(shallow_clone), self.policy, self.store, "siso", [], to=str(vault))
        self.assertEqual(_git(vault, "show", f"{res_sh['archive_ref']}:README.md"), "shallow-local")

        # 3. Push refusal includes the remote stderr detail instead of an opaque message.
        hook = origin / "hooks" / "pre-receive"
        _write(hook, "#!/bin/sh\necho 'custom-reject-reason' >&2\nexit 1\n")
        os.chmod(hook, 0o755)
        _write(dot_wt / "README.md", "dot-edit-2\n")
        with self.assertRaisesRegex(archive.ArchiveError, "expected-absent archive push failed.*custom-reject-reason"):
            archive.preserve(str(dot_wt), self.policy, self.store, "siso", [])

    def test_saves_look_reports_broken_gitfile_clearly(self) -> None:
        orphan = self.root / "dangling-wt"
        orphan.mkdir()
        (orphan / ".git").write_text(f"gitdir: {self.root / 'gone.git' / 'worktrees' / 'dangling-wt'}\n")
        with self.assertRaisesRegex(saves.NotSaved, "broken-gitfile:"):
            saves.look(str(orphan))


if __name__ == "__main__":
    unittest.main()
