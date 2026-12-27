"""Regression tests for rendering skipped large-file scans in `siso-disk guard` output."""
from __future__ import annotations

import io
import sys
import unittest
from contextlib import redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "core"))

from disk_os.cli import _anywhere_lines, _print_human  # noqa: E402


class GuardOutputTests(unittest.TestCase):
    def test_skipped_large_file_scan(self) -> None:
        for reason, gib in (("mac-client", 40), ("free-gt-100gib", 120)):
            with self.subTest(reason=reason):
                free = gib * 1024**3
                data = {
                    "free_bytes": free,
                    "floor_bytes": 20 * 1024**3,
                    "action": "none",
                    "share_anywhere": {"skipped": reason, "free_bytes": free},
                }
                with redirect_stdout(io.StringIO()) as output:
                    _print_human("guard", data, [], 0)
                self.assertIn(f"  LARGE FILES: skipped ({reason})", output.getvalue().splitlines())

    def test_incomplete_skip_report(self) -> None:
        for report in ({"free_bytes": 1}, {"skipped": None}, {"skipped": 1}):
            with self.subTest(report=report):
                self.assertEqual(_anywhere_lines(report), [])

    def test_completed_scan_keeps_skip_counts(self) -> None:
        report = {
            "mode": "apply",
            "shared": 0,
            "shared_bytes": 0,
            "already": 0,
            "files": 4,
            "skipped": {"busy": 1, "changed": 3},
            "stopped": False,
            "most": [],
        }
        self.assertIn("Left alone: 3 changed, 1 busy.", _anywhere_lines(report)[0])


if __name__ == "__main__":
    unittest.main()
