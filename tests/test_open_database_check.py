"""On macOS a database is rewritten only when lsof proves that nobody else has it open.

lsof exits 1 when any file it was asked about is not open, also when it lists somebody who holds another one of them.
"""
from __future__ import annotations

import os
import subprocess
import tempfile
import unittest
from unittest import mock

from disk_os import kernels

ISDIR = os.path.isdir


class OpenDatabase(unittest.TestCase):
    def ask(self, code: int, out: str = "", err: str = ""):
        with tempfile.TemporaryDirectory() as tmp:
            db = os.path.join(tmp, "app.sqlite")
            with open(db, "w"):
                pass
            os.chmod(db, 0o600)
            answer = subprocess.CompletedProcess([], code, out, err)
            # A Mac has no /proc. Hidden here, so that this runs on Linux too.
            with mock.patch.object(kernels.platform, "system", return_value="Darwin"), \
                 mock.patch.object(kernels.os.path, "isdir", lambda p: p != "/proc" and ISDIR(p)), \
                 mock.patch.object(kernels.subprocess, "run", return_value=answer):
                return kernels._open_holders_for_sqlite(db, os.lstat(db))

    def test_somebody_else_is_seen_with_either_exit_code(self) -> None:
        for code in (0, 1):
            self.assertEqual(self.ask(code, "p1\nf3\n"), (False, ["pid:1"]))

    def test_only_this_program_or_nobody_is_fine(self) -> None:
        self.assertEqual(self.ask(1, f"p{os.getpid()}\nf3\n"), (True, []))
        self.assertEqual(self.ask(1), (True, []))

    def test_an_error_is_never_a_yes(self) -> None:
        self.assertEqual(self.ask(1, "", "lsof: cannot read"), (False, ["lsof-rc:1"]))
        self.assertEqual(self.ask(1, f"p{os.getpid()}\n", "lsof: cannot read"), (False, ["lsof-rc:1"]))
        self.assertEqual(self.ask(2, f"p{os.getpid()}\n"), (False, ["lsof-rc:2"]))


if __name__ == "__main__":
    unittest.main()
