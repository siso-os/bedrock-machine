"""Tests for weekly throwaway PG16+ restore drill."""
from __future__ import annotations

import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "core"))

from disk_os.release_receiver.errors import Refused
from disk_os.restore_drill import (
    IN_PROGRESS_RECEIPT,
    MAX_SUN_PATH_BYTES,
    choose_socket_dir,
    count_user_tables,
    run_restore_drill,
    sun_path_length,
)
from tests.pg_fixture import primary


def _make_dump(pg, out_path: Path) -> Path:
    pg.command("pg_dump", "--format=custom", "--file", out_path)
    return out_path


class RestoreDrillUnitTests(unittest.TestCase):
    def test_fail_closed_receipt_written_before_any_work(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            receipt = root / "receipt.json"
            dump = root / "backup.dump"
            dump.write_bytes(b"fake")
            # Seed a stale ok:true receipt to prove it is overwritten immediately.
            receipt.write_text(json.dumps({"ok": True, "why": "stale"}), encoding="utf-8")

            observed = {}

            def fail_discover():
                observed["receipt"] = json.loads(receipt.read_text(encoding="utf-8"))
                raise RuntimeError("boom")

            with patch("disk_os.restore_drill.find_pg_binaries", side_effect=fail_discover):
                result = run_restore_drill(dump, receipt)

            self.assertEqual(observed["receipt"], IN_PROGRESS_RECEIPT)
            self.assertEqual(stat.S_IMODE(receipt.stat().st_mode), 0o600)
            self.assertFalse(result["ok"])
            self.assertEqual(result["why"], "RuntimeError")
            self.assertEqual(json.loads(receipt.read_text(encoding="utf-8"))["ok"], False)

    def test_socket_path_limit_and_private_short_fallback(self):
        with tempfile.TemporaryDirectory() as tmp:
            long_parent = Path(tmp) / ("a" * 40) / ("b" * 40) / ("c" * 30)
            sock_dir, used_fallback = choose_socket_dir(long_parent, port=5432)
            try:
                self.assertTrue(used_fallback)
                self.assertEqual(stat.S_IMODE(sock_dir.stat().st_mode), 0o700)
                self.assertLessEqual(sun_path_length(sock_dir, 5432), MAX_SUN_PATH_BYTES)
            finally:
                import shutil

                shutil.rmtree(sock_dir, ignore_errors=True)

        with tempfile.TemporaryDirectory(prefix="s-", dir="/tmp") as short_tmp:
            sock_dir, used_fallback = choose_socket_dir(Path(short_tmp), port=5432)
            try:
                self.assertFalse(used_fallback)
                self.assertEqual(stat.S_IMODE(sock_dir.stat().st_mode), 0o700)
                self.assertLessEqual(sun_path_length(sock_dir, 5432), MAX_SUN_PATH_BYTES)
            finally:
                import shutil

                shutil.rmtree(sock_dir, ignore_errors=True)

        # Impossible fallback fails closed.
        with tempfile.TemporaryDirectory() as tmp:
            impossible = Path(tmp) / ("x" * 95)
            impossible.mkdir(parents=True)
            with self.assertRaises(Refused):
                choose_socket_dir(impossible, port=5432, fallback_bases=(impossible,))

    def test_sun_path_length_counts_utf8_bytes(self):
        path = Path("/tmp") / ("é" * 5)
        # 5 two-byte UTF-8 chars + "/tmp/" (5) + "/.s.PGSQL.5432" (14) = 29 bytes
        self.assertEqual(sun_path_length(path, 5432), 29)

    def test_count_user_tables_ignores_migration_tables(self):
        count, user_tables, ignored = count_user_tables([
            "public.schema_migrations",
            "public.alembic_version",
            "app.flyway_schema_history",
            "public.bedrock_switch_control",
            "public.bedrock_recovery_probe",
        ])
        self.assertEqual(count, 0)
        self.assertEqual(user_tables, [])
        self.assertEqual(len(ignored), 5)

        count2, user_tables2, ignored2 = count_user_tables([
            "public.schema_migrations",
            "public.orders",
            "app.invoices",
        ])
        self.assertEqual(count2, 2)
        self.assertEqual(user_tables2, ["app.invoices", "public.orders"])
        self.assertEqual(ignored2, ["public.schema_migrations"])


class RestoreDrillLiveTests(unittest.TestCase):
    def test_valid_backup_with_long_socket_parent_succeeds_and_cleans_up(self):
        with primary() as (pg, root):
            dump = _make_dump(pg, root / "valid.dump")
            receipt = root / "receipt.json"
            long_sock_parent = root / ("s" * 45) / ("p" * 45)
            work_parent = root / "work"
            work_parent.mkdir()
            before_tmp = set(os.listdir("/tmp"))

            result = run_restore_drill(
                dump,
                receipt,
                socket_parent=long_sock_parent,
                work_parent=work_parent,
            )
            self.assertTrue(result["ok"], result)
            self.assertGreaterEqual(result["user_tables"], 1)
            self.assertIn("public.items", result["tables"])
            self.assertTrue(result["used_socket_fallback"])
            self.assertLessEqual(result["socket_path_bytes"], MAX_SUN_PATH_BYTES)
            self.assertEqual(json.loads(receipt.read_text(encoding="utf-8")), result)
            # Both work_dir and short fallback socket dir must be completely removed.
            self.assertEqual(list(work_parent.iterdir()), [])
            leaked = [name for name in set(os.listdir("/tmp")) - before_tmp if name.startswith("pg")]
            self.assertEqual(leaked, [])

    def test_empty_and_migrations_only_backups_are_rejected_and_cleaned_up(self):
        with primary() as (pg, root):
            pg.sql("DROP TABLE public.items")
            pg.sql("DROP TABLE public.bedrock_recovery_probe")
            empty_dump = _make_dump(pg, root / "empty.dump")

            work_parent = root / "work_empty"
            work_parent.mkdir()
            receipt_empty = root / "receipt_empty.json"
            res_empty = run_restore_drill(empty_dump, receipt_empty, work_parent=work_parent)
            self.assertFalse(res_empty["ok"])
            self.assertEqual(res_empty["why"], "empty_backup")
            self.assertEqual(list(work_parent.iterdir()), [])

            # Migrations-only backup must still be rejected as empty_backup.
            pg.sql("CREATE TABLE public.schema_migrations (version text PRIMARY KEY)")
            pg.sql("INSERT INTO public.schema_migrations VALUES ('20260101000001')")
            pg.sql("CREATE TABLE public.alembic_version (version_num text PRIMARY KEY)")
            mig_dump = _make_dump(pg, root / "mig_only.dump")

            receipt_mig = root / "receipt_mig.json"
            res_mig = run_restore_drill(mig_dump, receipt_mig, work_parent=work_parent)
            self.assertFalse(res_mig["ok"])
            self.assertEqual(res_mig["why"], "empty_backup")
            self.assertEqual(
                sorted(res_mig["detail"]["ignored_tables"]),
                ["public.alembic_version", "public.schema_migrations"],
            )
            self.assertEqual(list(work_parent.iterdir()), [])

    def test_cleanup_runs_unconditionally_when_restore_fails(self):
        with primary() as (pg, root):
            bad_dump = root / "corrupt.dump"
            bad_dump.write_bytes(b"not a postgres custom dump")
            work_parent = root / "work_bad"
            work_parent.mkdir()
            sock_parent = root / "sock_bad"
            receipt = root / "receipt_bad.json"

            result = run_restore_drill(
                bad_dump,
                receipt,
                socket_parent=sock_parent,
                work_parent=work_parent,
            )
            self.assertFalse(result["ok"])
            self.assertEqual(result["stage"], "restore")
            self.assertEqual(list(work_parent.iterdir()), [])
            if sock_parent.exists():
                self.assertEqual(list(sock_parent.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
