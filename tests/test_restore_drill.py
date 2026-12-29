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
    SQLITE_DRILL_SCHEMA,
    choose_socket_dir,
    count_user_tables,
    run_restore_drill,
    run_sqlite_rollback_drill,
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


class SqliteRollbackDrillTests(unittest.TestCase):
    def test_sqlite_rollback_drill_passes_with_full_parity_and_cleans_up(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            work_parent = root / "work"
            work_parent.mkdir()
            receipt_path = root / "sqlite-drill-receipt.json"

            result = run_sqlite_rollback_drill(
                row_count=48,
                receipt_path=receipt_path,
                work_parent=work_parent,
            )
            self.assertTrue(result["ok"], result)
            self.assertEqual(result["schema"], SQLITE_DRILL_SCHEMA)
            self.assertEqual(result["mode"], "sqlite_rollback")
            self.assertGreaterEqual(result["duration_ms"], 0.0)
            self.assertTrue(result["planted_corruption_refused"])
            self.assertTrue(result["broken_migration_refused"])
            self.assertTrue(result["bitflip_corruption_refused"])
            self.assertTrue(result["rollback_verified"])
            self.assertEqual(result["integrity_check"], "ok")
            self.assertEqual(result["row_count"], 48)
            self.assertTrue(result["sha256_match"])
            self.assertEqual(result["baseline_sha256"], result["restored_sha256"])
            self.assertEqual(stat.S_IMODE(receipt_path.stat().st_mode), 0o600)
            self.assertEqual(json.loads(receipt_path.read_text(encoding="utf-8")), result)
            self.assertEqual(list(work_parent.iterdir()), [])

    def test_sqlite_rollback_drill_deterministic_conservation_hash(self) -> None:
        first = run_sqlite_rollback_drill(row_count=32)
        second = run_sqlite_rollback_drill(row_count=32)
        self.assertTrue(first["ok"])
        self.assertTrue(second["ok"])
        self.assertEqual(first["baseline_sha256"], second["baseline_sha256"])
        self.assertEqual(first["amount_sum"], second["amount_sum"])
        self.assertEqual(first["row_count"], 32)

    def test_sqlite_rollback_drill_fails_closed_on_planted_post_rollback_tamper(self) -> None:
        import sqlite3

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            work_parent = root / "work_tamper"
            work_parent.mkdir()
            receipt_path = root / "tamper-receipt.json"

            def tamper(stage: str, db_path: Path) -> None:
                if stage == "after_atomic_rollback":
                    conn = sqlite3.connect(str(db_path))
                    try:
                        conn.execute("UPDATE ledger_entries SET delta_cents = delta_cents + 1 WHERE id = 1")
                        conn.commit()
                    finally:
                        conn.close()

            result = run_sqlite_rollback_drill(
                row_count=20,
                receipt_path=receipt_path,
                work_parent=work_parent,
                _fault_hook=tamper,
            )
            self.assertFalse(result["ok"])
            self.assertEqual(result["why"], "post_rollback_verification_failed")
            self.assertEqual(result["stage"], "post_rollback_conservation")
            self.assertFalse(result["rollback_verified"])
            self.assertFalse(result["sha256_match"])
            self.assertEqual(json.loads(receipt_path.read_text(encoding="utf-8"))["ok"], False)
            self.assertEqual(list(work_parent.iterdir()), [])

    def test_sqlite_rollback_drill_direct_script_cli_json_and_nonzero_on_invalid(self) -> None:
        import subprocess

        script = ROOT / "core" / "disk_os" / "restore_drill.py"
        ok_proc = subprocess.run(
            [sys.executable, "-B", str(script), "--json", "--rows", "24"],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertEqual(ok_proc.returncode, 0, ok_proc.stderr or ok_proc.stdout)
        payload = json.loads(ok_proc.stdout)
        self.assertEqual(payload["schema"], "siso.restore-drill/1")
        self.assertTrue(payload["ok"])
        self.assertTrue(payload["planted_corruption_refused"])
        self.assertTrue(payload["rollback_verified"])
        self.assertTrue(payload["sha256_match"])
        self.assertEqual(payload["row_count"], 24)

        bad_proc = subprocess.run(
            [sys.executable, "-B", str(script), "--json", "--rows", "0"],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertNotEqual(bad_proc.returncode, 0)
        bad_payload = json.loads(bad_proc.stdout)
        self.assertFalse(bad_payload["ok"])
        self.assertEqual(bad_payload["why"], "invalid_row_count")


if __name__ == "__main__":
    unittest.main()
