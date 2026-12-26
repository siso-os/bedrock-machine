"""The move guard (disk_os/move_guard.py): a decision-pinned path and a path holding a worktree's git store are
refused, a plain path is allowed, and Disk OS's own moves call it. On 16 Dec 2026 23:50Z `app/app-runtime-1`
(the git store of 5 live worktrees, pinned by two decisions) was moved to the Vault and broke them.

  PYTHONPATH=. python3 -m unittest tests/test_v31_move_guard.py
"""
from __future__ import annotations

import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "core"))

from disk_os import cli, move_guard  # noqa: E402
from disk_os.mutator import SafetyRefusal  # noqa: E402

REGISTER = """# Decisions
| 21 | Cold owned state goes to the vault. `app-runtime-1` stays on the server's disk | ... |
| 126 | The git store of `live` stays on the server's own disk: ~/app/live-store; `worktrees/app/app-runtime-1` too | ... |
| 200 | Logs rotate daily; caches are rebuilt from origin/main | ... |
"""


def git(*args: str, cwd: Path) -> None:
    subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True,
                   env={**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_SYSTEM": os.devnull,
                        "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t", "GIT_COMMITTER_NAME": "t",
                        "GIT_COMMITTER_EMAIL": "t@t"})


class MoveGuardTests(unittest.TestCase):
    def setUp(self) -> None:
        self.d = Path(tempfile.mkdtemp(prefix="move-guard-")).resolve()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.home = self.d / "home"
        self.register = self.home / ".config/siso-disk/move-pins.md"
        self.register.parent.mkdir(parents=True)
        self.register.write_text(REGISTER)
        self.worktrees = self.home / "SISO_Workspace/_data/worktrees"
        self.worktrees.mkdir(parents=True)
        env = {"HOME": str(self.home), "SISO_MOVE_GUARD_DECISIONS": str(self.register),
               "SISO_MOVE_GUARD_ROOTS": os.pathsep.join([str(self.worktrees), str(self.home / "Projects")])}
        patch = mock.patch.dict(os.environ, env)
        patch.start()
        self.addCleanup(patch.stop)
        move_guard._cache.clear()
        self.addCleanup(move_guard._cache.clear)

    def store_with_worktree(self, store: Path, wt: Path) -> None:
        store.mkdir(parents=True)
        git("init", "-q", "-b", "main", cwd=store)
        (store / "f").write_text("x")
        git("add", "f", cwd=store)
        git("commit", "-q", "-m", "x", cwd=store)
        wt.parent.mkdir(parents=True, exist_ok=True)
        git("worktree", "add", "-q", "-b", "lane", str(wt), cwd=store)

    def test_a_decision_pinned_path_is_refused(self) -> None:
        pinned = self.home / "app/app-runtime-1"
        pinned.mkdir(parents=True)
        v = move_guard.check(str(pinned))
        self.assertFalse(v.ok)
        self.assertEqual(len(v.refused), 1)
        self.assertIn("move-pins.md line 2", v.refused[0])
        by_path = self.home / "app/live-store"
        by_path.mkdir(parents=True)
        self.assertIn("line 3", move_guard.check(str(by_path)).refused[0], "~/app/live-store is named by its path")
        self.assertFalse(move_guard.check(str(self.home / "app")).ok, "a parent of a pinned path moves it too")
        with self.assertRaises(SafetyRefusal) as cm:
            move_guard.require(str(pinned))
        self.assertEqual(cm.exception.exit_code, 4)

    def test_a_path_holding_a_worktrees_gitdir_is_refused(self) -> None:
        store = self.home / "runtime-store"
        wt = self.worktrees / "runtime/feature"
        self.store_with_worktree(store, wt)
        v = move_guard.check(str(store))
        self.assertFalse(v.ok)
        self.assertEqual(v.refused, [f"worktree {wt} keeps its git in here ({store}/.git/worktrees/feature)"])
        self.assertTrue(move_guard.check(str(wt)).ok, "the worktree itself holds no store")

    def test_a_gitdir_seen_only_from_the_roots_is_refused(self) -> None:
        # A .git file under the roots whose store no longer lists it (pruned registry): only the root scan sees it.
        store = self.home / "bare-ish"
        (store / "gitdirs/x").mkdir(parents=True)
        wt = self.home / "Projects/thing"
        wt.mkdir(parents=True)
        (wt / ".git").write_text(f"gitdir: {store}/gitdirs/x\n")
        v = move_guard.check(str(store))
        self.assertEqual(v.refused, [f"worktree {wt} keeps its git in here ({store}/gitdirs/x)"])

    def test_a_plain_path_is_allowed(self) -> None:
        plain = self.home / "Downloads/old-videos-2025"
        plain.mkdir(parents=True)
        (plain / "a.mp4").write_bytes(b"0")
        caches = self.home / "caches"  # a plain word the register uses only in prose
        caches.mkdir()
        for p in (plain, caches):
            v = move_guard.check(str(p))
            self.assertTrue(v.ok, v.refused)
            self.assertEqual(v.as_dict()["verdict"], "MOVE-OK")

    def test_the_register_is_found_in_the_home_folder(self) -> None:
        os.environ.pop("SISO_MOVE_GUARD_DECISIONS")
        shutil.rmtree(self.home / ".config/siso-disk")
        live = self.home / ".config/siso-disk/move-pins.md"
        live.parent.mkdir(parents=True)
        live.write_text(REGISTER)
        pinned = self.home / "worktrees/app/app-runtime-1"
        pinned.mkdir(parents=True)
        self.assertEqual(move_guard.check(str(pinned)).refused,
                         [f"pinned by {live} line 2, 3: it names app-runtime-1 or its path"])

    def test_no_register_anywhere_refuses(self) -> None:
        os.environ.pop("SISO_MOVE_GUARD_DECISIONS")
        shutil.rmtree(self.home / ".config/siso-disk")
        plain = self.home / "plain"
        plain.mkdir()
        tried = move_guard.registers()
        self.assertEqual(len(tried), 2)
        self.assertEqual(move_guard.check(str(plain)).refused,
                         [f"no readable pin register (move-pins.md); tried: {', '.join(tried)}"])

    def test_the_env_register_wins(self) -> None:
        pinned = self.home / "app-runtime-1"
        pinned.mkdir()
        other = self.d / "other.md"
        other.write_text("| 1 | nothing pinned |\n")
        with mock.patch.dict(os.environ, {"SISO_MOVE_GUARD_DECISIONS": str(other)}):
            self.assertTrue(move_guard.check(str(pinned)).ok, "the default register is not read")
        with mock.patch.dict(os.environ, {"SISO_MOVE_GUARD_DECISIONS": str(self.d / "gone.md")}):
            self.assertIn("no readable pin register", move_guard.check(str(pinned)).refused[0])

    def test_cli_exit_codes(self) -> None:
        pinned = self.home / "app-runtime-1"
        pinned.mkdir()
        plain = self.home / "plain"
        plain.mkdir()
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(cli.main(["move-guard", str(pinned)]), 4)
            self.assertEqual(cli.main(["move-guard", str(plain), "--json"]), 0)
        text = out.getvalue()
        self.assertIn(f"DO-NOT-MOVE {pinned}", text)
        self.assertEqual(json.loads(text[text.index("{"):])["data"]["verdict"], "MOVE-OK")

    def test_disk_os_moves_call_the_guard(self) -> None:
        from disk_os import mutator, scratch, tiering
        for mod, fn in ((mutator, "quarantine_worktree"), (scratch, "adopt_scratch"), (tiering, "offload")):
            src = Path(mod.__file__).read_text()
            body = src[src.index(f"def {fn}("):]
            body = body[:body.index("safe_rename(")]
            self.assertIn("move_guard.require(", body, f"{mod.__name__}.{fn} moves without the guard")


if __name__ == "__main__":
    unittest.main()
