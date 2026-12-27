"""A database is rewritten only when it is proved that nobody else has it open: by lsof on macOS, by /proc on Linux.

lsof exits 1 when any file it was asked about is not open, also when it lists somebody who holds another one of them.
"""
from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from tests.only_on import LINUX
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


@LINUX
class OpenDatabaseOnLinux(unittest.TestCase):
    def test_a_process_that_ended_is_no_holder_and_hides_none(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = os.path.join(tmp, "app.sqlite")
            with open(db, "w"):
                pass
            os.chmod(db, 0o600)
            ended = subprocess.Popen(["true"])
            os.waitid(os.P_PID, ended.pid, os.WEXITED | os.WNOWAIT)  # it ended, and stays until wait() below
            try:
                self.assertTrue(kernels._has_ended(f"/proc/{ended.pid}"))
                self.assertFalse(kernels._has_ended(f"/proc/{os.getpid()}"))
                # Some kernels leave a readable, empty fd directory on a zombie.
                # Exercise the real kernel and the permission-denied path on both.
                directory = f"/proc/{ended.pid}/fd"
                try:
                    self.assertEqual(os.listdir(directory), [])
                except PermissionError:
                    self.assertNotEqual(os.getuid(), 0)
                self.assertEqual(kernels._open_holders_for_sqlite(db, os.lstat(db)), (True, []))
                listdir = os.listdir

                def inaccessible(path):
                    if path == directory:
                        raise PermissionError
                    return listdir(path)

                with mock.patch.object(os, "listdir", inaccessible):
                    self.assertEqual(kernels._open_holders_for_sqlite(db, os.lstat(db)), (True, []))
                readlink = os.readlink

                def readable_dir_unreadable_fd(path):
                    if path == directory:
                        return ["0"]
                    return listdir(path)

                def denied_readlink(path):
                    if path == os.path.join(directory, "0"):
                        raise PermissionError
                    return readlink(path)

                with mock.patch.object(os, "listdir", readable_dir_unreadable_fd), \
                     mock.patch.object(os, "readlink", denied_readlink):
                    self.assertEqual(kernels._open_holders_for_sqlite(db, os.lstat(db)), (True, []))
                with subprocess.Popen([sys.executable, "-c", "import sys; f = open(sys.argv[1]); print(1, flush=True); input()", db],
                                      stdin=subprocess.PIPE, stdout=subprocess.PIPE) as holder:
                    holder.stdout.readline()
                    self.assertEqual(kernels._open_holders_for_sqlite(db, os.lstat(db)),
                                     (False, [f"pid:{holder.pid}:fd:app.sqlite"]))
                    holder.communicate(b"\n")
            finally:
                ended.wait()


if __name__ == "__main__":
    unittest.main()
