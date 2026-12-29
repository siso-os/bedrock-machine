"""The cloned PostgreSQL folders and the forked test runner give the same answers as the slow way."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from tests.pg_fixture import primary, template
from disk_os.pg_recovery import pg as tools
from disk_os.pg_recovery.pg import disposable, fast_copytree

RUN = Path(__file__).with_name("run.py")


def listing(root: Path) -> dict:
    """Every path with its kind, mode, whole-second time and bytes."""
    out = {}
    for path in [root, *root.rglob("*")]:
        info = path.lstat()
        body = os.readlink(path) if path.is_symlink() else path.read_bytes() if path.is_file() else None
        when = 0 if path.is_symlink() else int(info.st_mtime)
        out[str(path.relative_to(root))] = (stat.S_IFMT(info.st_mode), stat.S_IMODE(info.st_mode), when, body)
    return out


class FastCopy(unittest.TestCase):
    def setUp(self) -> None:
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.src = self.root / "-source"  # a name that cp could read as an option
        (self.src / "base/empty").mkdir(parents=True)
        (self.src / "base/1").write_bytes(os.urandom(300_000))
        (self.src / "base/none").touch(mode=0o600)
        (self.src / "base/1").chmod(0o640)
        (self.src / "link").symlink_to("base/1")
        (self.src / "dangling").symlink_to("nowhere")
        os.utime(self.src / "base/1", (1_600_000_000, 1_600_000_000))
        self.src.chmod(0o700)
        self.want = listing(self.src)

    def cp(self, body: str) -> list[str]:
        script = self.root / "cp"
        script.write_text(f"#!/bin/sh\n{body}\n")
        script.chmod(0o700)
        return [str(script)]

    def test_the_clone_is_identical_without_the_fallback(self) -> None:
        with patch.object(tools.shutil, "copytree", side_effect=AssertionError("fell back")):
            fast_copytree(self.src, self.root / "copy")
        self.assertEqual(listing(self.root / "copy"), self.want)

    def test_a_write_to_the_clone_leaves_the_source_alone(self) -> None:
        fast_copytree(self.src, self.root / "copy")
        with open(self.root / "copy/base/1", "r+b") as file:
            file.write(b"changed")
        self.assertEqual(listing(self.src), self.want)

    def test_every_cp_failure_falls_back_to_an_identical_copy(self) -> None:
        partial = 'for last; do :; done; mkdir -p "$last/base"; echo torn > "$last/base/1"; echo extra > "$last/extra"; exit 1'
        for name, command in (("none", None), ("missing", [str(self.root / "absent")]), ("partial", self.cp(partial))):
            with self.subTest(name), patch.object(tools, "_clone_command", return_value=command):
                fast_copytree(self.src, self.root / name)
                self.assertEqual(listing(self.root / name), self.want)

    def test_an_existing_target_or_missing_source_is_refused(self) -> None:
        (self.root / "taken").mkdir()
        with self.assertRaises(FileExistsError):
            fast_copytree(self.src, self.root / "taken")
        self.assertEqual(list((self.root / "taken").iterdir()), [])
        with self.assertRaises(NotADirectoryError):
            fast_copytree(self.root / "absent", self.root / "copy")
        self.assertFalse((self.root / "copy").exists())


class Template(unittest.TestCase):
    def test_clusters_from_one_template_are_separate_and_keep_fsync(self) -> None:
        before = listing(template())
        with primary() as (one, _), primary() as (two, _):
            one.sql("INSERT INTO public.items VALUES (7, NULL)")
            self.assertEqual([pg.sql("SELECT count(*) FROM public.items WHERE id = 7") for pg in (one, two)], ["1", "0"])
            for setting in ("fsync", "full_page_writes", "synchronous_commit"):
                self.assertEqual(one.sql(f"SHOW {setting}"), "on")
        self.assertEqual(listing(template()), before)
        with self.assertRaises(ValueError), disposable(Path("/"), "operator", base=Path("/a"), template=Path("/b")):
            pass


PARTS = {
    "good": "def test_it(self): print('fine')",
    "bad": "def test_it(self): self.fail('planted')",
    "skips": "def test_it(self): self.skipTest('planted')",
    "empty": "pass",
    "dies": "def test_it(self): os.kill(os.getpid(), 9)",
    "exits": "def test_it(self): os._exit(3)",
    "hangs": "def test_it(self): time.sleep(60)",
    "thread_hangs": "def test_it(self): threading.Thread(target=time.sleep, args=(60,)).start()",
    "away": "@only_on(False)\n    def test_it(self): self.fail('wrong system')",
    # Each of these two would fail if it saw what the other did to its process.
    "clean1": "def test_it(self): self.assertFalse(hasattr(json, 'mark')); json.mark = 1; os.environ['MARK'] = '1'; os.chdir('/')",
    "clean2": "def test_it(self): self.assertFalse(hasattr(json, 'mark') or 'MARK' in os.environ); json.mark = 1; os.environ['MARK'] = '1'",
    "world": """def test_it(self):
        root = os.getcwd()
        self.assertEqual(sys.path[:3], [root, root + '/core', root])
        self.assertNotIn(root + '/tests', sys.path)
        self.assertEqual(os.listdir(os.environ['HOME']), ['.cache'])
        self.assertEqual((os.path.expanduser('~'), time.tzname[0], sys.dont_write_bytecode), (os.environ['HOME'], 'UTC', True))
        self.assertFalse([k for k in os.environ if k.startswith(('SISO_', 'XDG_')) and k != 'XDG_CACHE_HOME'])
        self.assertFalse([m for m in sys.modules if m.startswith('disk_os')])
        atexit.register(open(os.environ['MARKER'], 'w').write, 'ran')""",
}
FAILS = {"bad", "skips", "empty", "dies", "exits", "hangs", "thread_hangs"}


class Runner(unittest.TestCase):
    def outcomes(self, **env: str) -> tuple[int, dict, str]:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            (root / "tests").mkdir()
            (root / "core").mkdir()
            (root / "tmp").mkdir()
            shutil.copy2(RUN.with_name("only_on.py"), root / "tests")
            text = RUN.read_text()
            self.assertEqual(text.count("TIMEOUT_S = 600"), 1)
            (root / "tests/run.py").write_text(text.replace("TIMEOUT_S = 600", "TIMEOUT_S = 15"))
            for name, body in PARTS.items():
                (root / f"tests/test_{name}.py").write_text(
                    "import atexit, json, os, sys, threading, time, unittest\nfrom tests.only_on import only_on\n\n\n"
                    f"class T(unittest.TestCase):\n    {body}\n")
            done = subprocess.run([sys.executable, "-B", "tests/run.py"], cwd=root, capture_output=True, text=True, timeout=240,
                                  env={**os.environ, "TEST_JOBS": "4", "TEST_SHARD": "", "TZ": "Asia/Tokyo", "TMPDIR": str(root / "tmp"),
                                       "MARKER": str(root / "marker"), "SISO_SECRET": "x", **env})
            self.assertEqual((root / "marker").read_text(), "ran", done.stdout + done.stderr)  # exit handlers ran
            self.assertEqual(list((root / "tmp").iterdir()), [])  # no home or template left
            found = {n: (state, int(ran), int(skipped)) for state, n, ran, skipped in
                     re.findall(r"^(ok|FAIL)\s+test_(\w+): (\d+) run, (\d+) skipped", done.stdout, re.M)}
            return done.returncode, found, done.stdout

    def test_forks_and_fresh_interpreters_agree_on_every_outcome(self) -> None:
        with ThreadPoolExecutor(2) as pool:
            forked, fresh = pool.map(lambda mode: self.outcomes(SISO_PY_ZYGOTE=mode), "10")
        self.assertEqual(forked[:2], fresh[:2])
        self.assertEqual({n for n, row in forked[1].items() if row[0] == "FAIL"}, FAILS, forked[2])
        self.assertEqual((forked[0], set(forked[1])), (1, set(PARTS)))
        for text in (forked[2], fresh[2]):
            self.assertIn("not for this machine: test_away.T.test_it", text)

    def test_the_shards_hold_every_part_once(self) -> None:
        def listed(*args: str) -> list[str]:
            env = {k: v for k, v in os.environ.items() if k != "TEST_SHARD"}
            return subprocess.run([sys.executable, "-B", str(RUN), "--list", *args], env=env, capture_output=True, text=True,
                                  check=True, timeout=60).stdout.split()
        for total in (3, 6):
            parts = [unit for k in range(1, total + 1) for unit in listed("--shard", f"{k}/{total}")]
            self.assertEqual(sorted(parts), sorted(listed()))


if __name__ == "__main__":
    unittest.main()
