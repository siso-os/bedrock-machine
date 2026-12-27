"""Tests for share.sqlite state isolation, DB headroom guard, and local JSON pin register."""
from __future__ import annotations

import errno
import json
import os
import shutil
import sys
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "core"))

from disk_os import move_guard, share  # noqa: E402
from disk_os.leases import LeaseStore  # noqa: E402
from disk_os.policy import Policy  # noqa: E402


class LocalPinRegisterTests(unittest.TestCase):
    def setUp(self) -> None:
        self.d = Path(tempfile.mkdtemp(prefix="pin-reg-")).resolve()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.home = self.d / "home"
        self.home.mkdir()
        self.env = {
            "HOME": str(self.home),
            "SISO_MOVE_GUARD_ROOTS": str(self.home / "worktrees"),
        }
        self._patch = mock.patch.dict(os.environ, self.env, clear=False)
        self._patch.start()
        self.addCleanup(self._patch.stop)
        for key in ("SISO_MOVE_GUARD_DECISIONS", "SISO_DISK_PINS"):
            os.environ.pop(key, None)
        move_guard._cache.clear()
        self.addCleanup(move_guard._cache.clear)

    def test_fresh_host_with_local_pins_allows_unpinned_and_blocks_pinned_and_parent(self) -> None:
        pin_file = self.home / ".config/siso-disk/pins.json"
        pin_file.parent.mkdir(parents=True)
        pinned = self.home / "stores/runtime-2026"
        pinned.mkdir(parents=True)
        child = pinned / "data"
        child.mkdir()
        plain = self.home / "scratch/disposable"
        plain.mkdir(parents=True)
        pin_file.write_text(json.dumps({"pins": [str(pinned)]}), encoding="utf-8")

        v_plain = move_guard.check(str(plain))
        self.assertTrue(v_plain.ok, v_plain.refused)

        v_pinned = move_guard.check(str(pinned))
        self.assertFalse(v_pinned.ok)
        self.assertIn(str(pin_file), v_pinned.refused[0])

        v_child = move_guard.check(str(child))
        self.assertFalse(v_child.ok, "moving a child of a pinned path must be refused")

        v_parent = move_guard.check(str(self.home / "stores"))
        self.assertFalse(v_parent.ok, "moving a parent of a pinned path must be refused")

    def test_fresh_host_empty_pins_allows_move_without_markdown_register(self) -> None:
        pin_file = self.home / ".config/siso-disk/pins.json"
        pin_file.parent.mkdir(parents=True)
        pin_file.write_text('{"pins": []}\n', encoding="utf-8")
        plain = self.home / "tmp-lane"
        plain.mkdir()
        v = move_guard.check(str(plain))
        self.assertTrue(v.ok, v.refused)

    def test_malformed_or_symlinked_local_pins_fails_closed(self) -> None:
        pin_file = self.home / ".config/siso-disk/pins.json"
        pin_file.parent.mkdir(parents=True)
        plain = self.home / "tmp-lane"
        plain.mkdir()

        pin_file.write_text("{not-json", encoding="utf-8")
        v_bad = move_guard.check(str(plain))
        self.assertFalse(v_bad.ok)
        self.assertIn("invalid local pin register", v_bad.refused[0])

        real = self.d / "real-pins.json"
        real.write_text('{"pins": []}', encoding="utf-8")
        pin_file.unlink()
        pin_file.symlink_to(real)
        v_link = move_guard.check(str(plain))
        self.assertFalse(v_link.ok)
        self.assertIn("non-symlink", v_link.refused[0])

    def test_local_pins_union_with_markdown_register_when_both_exist(self) -> None:
        reg = self.home / ".config/siso-disk/move-pins.md"
        reg.parent.mkdir(parents=True)
        reg.write_text("| 1 | `store-alpha-1` stays local |\n", encoding="utf-8")
        pin_file = self.home / ".config/siso-disk/pins.json"
        beta = self.home / "store-beta-2"
        beta.mkdir()
        alpha = self.home / "store-alpha-1"
        alpha.mkdir()
        pin_file.write_text(json.dumps({"pins": [str(beta)]}), encoding="utf-8")

        self.assertFalse(move_guard.check(str(alpha)).ok)
        self.assertFalse(move_guard.check(str(beta)).ok)

    def test_env_pins_override_unions_with_explicit_markdown_register(self) -> None:
        reg = self.d / "custom-pins.md"
        reg.write_text("| 1 | nothing pinned |\n", encoding="utf-8")
        override = self.d / "override-pins.json"
        target = self.home / "vault-target"
        target.mkdir()
        override.write_text(json.dumps([str(target)]), encoding="utf-8")
        with mock.patch.dict(os.environ, {"SISO_MOVE_GUARD_DECISIONS": str(reg), "SISO_DISK_PINS": str(override)}):
            v = move_guard.check(str(target))
            self.assertFalse(v.ok)
            self.assertIn(str(override), v.refused[0])


class ShareStateIsolationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.d = Path(tempfile.mkdtemp(prefix="share-iso-")).resolve()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.state_dir = self.d / "state"
        self.cache_dir = self.d / "cache"
        self.state_dir.mkdir()
        self.cache_dir.mkdir()
        self.store = LeaseStore(str(self.state_dir / "state.sqlite"))
        self.env_patch = mock.patch.dict(os.environ, {"XDG_CACHE_HOME": str(self.cache_dir)}, clear=False)
        self.env_patch.start()
        self.addCleanup(self.env_patch.stop)
        for key in ("SISO_DISK_SHARE_DB", "SISO_DISK_ISOLATE_SHARE_DB"):
            os.environ.pop(key, None)

    def test_default_keeps_share_sqlite_adjacent_for_back_compat(self) -> None:
        book = share.Book(self.store)
        with closing(book.db):
            self.assertEqual(book.db_path, str(self.state_dir / "share.sqlite"))

    def test_isolate_db_moves_share_sqlite_off_state_dir(self) -> None:
        policy = Policy(share={"isolate_db": True})
        book = share.Book(self.store, policy=policy)
        with closing(book.db):
            expected = str(self.cache_dir / "siso-disk" / "share.sqlite")
            self.assertEqual(book.db_path, expected)
            self.assertTrue(os.path.isfile(expected))
            self.assertFalse((self.state_dir / "share.sqlite").exists())
            mode = book.db.execute("PRAGMA journal_mode").fetchone()[0]
            self.assertEqual(mode.lower(), "wal")

    def test_explicit_db_path_and_symlink_or_traversal_rejection(self) -> None:
        custom = self.d / "isolated" / "hints.sqlite"
        policy = Policy(share={"db": str(custom)})
        book = share.Book(self.store, policy=policy)
        with closing(book.db):
            self.assertEqual(book.db_path, str(custom))
            self.assertTrue(custom.is_file())
            self.assertFalse((self.state_dir / "share.sqlite").exists())

        link_dir = self.d / "link-dir"
        link_dir.symlink_to(self.cache_dir)
        with self.assertRaises(ValueError):
            share.book_path(self.store, Policy(share={"db": str(link_dir / "share.sqlite")}))

        with self.assertRaises(ValueError):
            share.book_path(self.store, Policy(share={"db": str(self.cache_dir) + "/../escape.sqlite"}))

    def test_db_headroom_enforces_2_2x_plus_16mib_and_blocks_writes_not_previews(self) -> None:
        db_file = self.cache_dir / "share.sqlite"
        db_file.write_bytes(b"x" * (10 * 1024 * 1024))  # 10 MiB -> requires 22 + 16 = 38 MiB
        with self.assertRaises(OSError) as cm:
            share.ensure_db_headroom(str(db_file), free_bytes=37 * 1024 * 1024)
        self.assertEqual(cm.exception.errno, errno.ENOSPC)
        ok_avail = share.ensure_db_headroom(str(db_file), free_bytes=39 * 1024 * 1024)
        self.assertEqual(ok_avail, 39 * 1024 * 1024)

        book = share.Book(self.store, policy=Policy(share={"isolate_db": True}))
        with closing(book.db):
            low = mock.Mock(f_bavail=1, f_frsize=4096)  # 4 KiB free -> below 16 MiB floor
            with mock.patch("disk_os.share.os.statvfs", return_value=low):
                book.learn({"oid-dry": "/tmp/a"}, keep=False)  # dry-run preview stays read-only
                with self.assertRaises(OSError) as learn_err:
                    book.learn({"oid-write": "/tmp/b"}, keep=True)
                self.assertEqual(learn_err.exception.errno, errno.ENOSPC)
                with self.assertRaises(OSError) as fin_err:
                    book.finish("/tmp/copy", "1:1")
                self.assertEqual(fin_err.exception.errno, errno.ENOSPC)


if __name__ == "__main__":
    unittest.main()
