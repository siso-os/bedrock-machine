"""ops/can-move on throwaway repositories: what may leave its folder, and what breaks git elsewhere if it does."""
from __future__ import annotations

import os
import subprocess
import tempfile
import unittest
from pathlib import Path

CAN_MOVE = Path(__file__).resolve().parents[1] / "bin/can-move"


class CanMove(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name).resolve()
        self.roots = self.tmp / "roots"
        self.roots.mkdir()
        self.env = {**os.environ, "HOME": str(self.tmp / "home"), "GIT_CONFIG_NOSYSTEM": "1"}
        self.remote = self.tmp / "remote.git"
        self.git("init", "-q", "--bare", self.remote)
        self.pushed = self.clone("pushed")
        self.commit(self.pushed)
        self.git("push", "-q", "origin", "HEAD:main", at=self.pushed)
        self.git("fetch", "-q", "origin", at=self.pushed)

    def git(self, *args, at=None) -> None:
        subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", "-c", "init.defaultBranch=main", *map(str, args)],
                       cwd=at, env=self.env, check=True, capture_output=True)

    def clone(self, name: str) -> Path:
        self.git("clone", "-q", self.remote, self.roots / name)
        return self.roots / name

    def commit(self, repo: Path) -> None:
        (repo / "file").write_text(repo.name)
        self.git("add", "file", at=repo)
        self.git("commit", "-q", "-m", repo.name, at=repo)

    def verdict(self, folder: Path, root=None, says: str = "") -> str:
        run = subprocess.run([str(CAN_MOVE), str(folder), str(root or self.roots)], env=self.env, capture_output=True, text=True)
        verdict = run.stdout.splitlines()[-1]
        self.assertEqual(run.returncode, 0 if verdict == "MOVE-OK" else 1)
        self.assertIn(says, run.stdout)
        return verdict

    def test_a_repo_with_everything_pushed_may_move(self) -> None:
        self.assertEqual(self.verdict(self.pushed), "MOVE-OK")

    def test_a_commit_no_remote_has_stays(self) -> None:
        repo = self.clone("unpushed")
        self.commit(repo)
        self.assertEqual(self.verdict(repo, says="1 commit(s) on local branches"), "DO-NOT-MOVE")
        (repo / "plain/sub").mkdir(parents=True)
        self.assertEqual(self.verdict(repo / "plain"), "MOVE-OK", "a plain folder inside a repo is not that repo")

    def test_a_store_of_a_worktree_elsewhere_stays(self) -> None:
        store = self.clone("store")
        self.git("worktree", "add", "-q", "-b", "wt", self.roots / "wt", at=store)
        self.assertEqual(self.verdict(store, says="worktree stored here"), "DO-NOT-MOVE")
        self.assertEqual(self.verdict(self.roots / "wt"), "MOVE-OK")
        (self.roots / "wt/new").write_text("x")
        self.assertEqual(self.verdict(self.roots / "wt", says="uncommitted"), "DO-NOT-MOVE")

    def test_a_bare_repo_with_a_branch_of_its_own_stays(self) -> None:
        bare = self.roots / "bare.git"
        self.git("clone", "-q", "--bare", self.remote, bare)
        self.git("remote", "add", "up", self.remote, at=bare)
        self.git("fetch", "-q", "up", at=bare)
        self.assertEqual(self.verdict(bare), "MOVE-OK")
        repo = self.clone("other")
        self.commit(repo)
        self.git("push", "-q", bare, "HEAD:refs/heads/only-here", at=repo)
        self.assertEqual(self.verdict(bare, says="bare repo"), "DO-NOT-MOVE")

    def test_guarded_home_folders_are_never_searched(self) -> None:
        home = self.tmp / "home"
        for folder in ("Music/m", "code"):
            (home / folder).mkdir(parents=True)
        self.git("clone", "-q", self.remote, home / "mine")
        pointer = f"gitdir: {home}/mine/.git/modules/x"
        (home / "Music/m/.git").write_text(pointer)
        self.assertEqual(self.verdict(home / "mine", home), "MOVE-OK")
        (home / "code/.git").write_text(pointer)
        self.assertEqual(self.verdict(home / "mine", home, says="points in"), "DO-NOT-MOVE")

    def test_a_folder_that_is_not_there_is_no_yes(self) -> None:
        self.assertEqual(self.verdict(self.roots / "gone"), "DO-NOT-MOVE")


if __name__ == "__main__":
    unittest.main()
