"""Tests for read-only pg_plan pre-flight planner and out-of-band disk-full alerts."""
from __future__ import annotations

import hashlib
import io
import json
import os
from pathlib import Path
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "core"))

from disk_os.pg_plan import (
    LOCKS_QUERY,
    PLAN_SCHEMA,
    build_alert,
    build_store_plan,
    check_archiver_lag,
    check_capacity,
    check_locks,
    check_wal_and_settings,
    collect_facts,
    emit_alert,
    emit_disk_full_alert,
    plan_bytes,
    plan_digest,
    write_plan,
)
from disk_os.pg_plan.out_of_band_alert import write_file_sink, write_socket_sink
from disk_os.pg_plan.planner import _read_only_sql
from disk_os.release_receiver.errors import Refused
from disk_os.release_receiver.trust import strict_json
from tests.pg_fixture import primary


def _base_facts(**overrides):
    facts = {
        "database": "app",
        "system_identifier": "1234567890123456789",
        "timeline": 1,
        "settings": {
            "fsync": "on",
            "full_page_writes": "on",
            "archive_mode": "on",
            "external_tablespaces": [],
            "target_isolated_from_data_dir": True,
        },
        "capacity": {
            "free_bytes": 1000,
            "db_bytes": 100,
            "candidate_bytes": 50,
            "restore_bytes": 100,
            "wal_backlog_bytes": 200,
            "wal_dir_bytes": 64,
            "wal_segment_bytes": 16,
        },
        "archiver": {
            "archived_count": 5,
            "failed_count": 0,
            "last_archived_wal": "000000010000000000000005",
            "last_failed_wal": None,
            "last_failed_after_archived": False,
            "lag_seconds": 12,
        },
        "locks": [],
    }
    facts.update(overrides)
    return facts


class PlannerUnitTests(unittest.TestCase):
    def test_deterministic_store_plan_and_digest_match_written_file(self):
        facts_a = _base_facts()
        facts_b = _base_facts()
        # Reverse lock order and tablespace order to ensure canonicalization.
        facts_a["locks"] = [
            {"database": "other_db", "pid": 99, "locktype": "relation", "mode": "AccessExclusiveLock", "granted": True, "relation": "x"},
        ]
        facts_b["locks"] = [
            {"database": "third_db", "pid": 100, "locktype": "relation", "mode": "AccessExclusiveLock", "granted": False, "relation": "y"},
        ]
        plan_a = build_store_plan(facts_a)
        plan_b = build_store_plan(facts_b)
        self.assertEqual(plan_a["schema"], PLAN_SCHEMA)
        self.assertTrue(plan_a["ok"])
        self.assertTrue(plan_a["read_only"])
        self.assertEqual(plan_bytes(plan_a), plan_bytes(plan_b))
        self.assertEqual(plan_digest(plan_a), plan_digest(plan_b))

        # Round-trips through strict_json (no floats, no duplicate keys).
        parsed = strict_json(plan_bytes(plan_a))
        self.assertEqual(parsed["schema"], PLAN_SCHEMA)

        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "store_plan.json"
            written_digest = write_plan(out, plan_a)
            self.assertEqual(stat.S_IMODE(out.stat().st_mode), 0o600)
            self.assertEqual(written_digest, plan_digest(plan_a))
            self.assertEqual(hashlib.sha256(out.read_bytes()).hexdigest(), written_digest)

    def test_capacity_formula_and_boundary(self):
        # 2 * 100 + 50 + 100 + (200 + 64 + 4*16) = 678
        ok = check_capacity(
            free_bytes=678,
            db_bytes=100,
            candidate_bytes=50,
            wal_backlog_bytes=200,
            wal_dir_bytes=64,
            wal_segment_bytes=16,
        )
        self.assertTrue(ok["ok"])
        self.assertEqual(ok["required_bytes"], 678)
        self.assertEqual(ok["shortfall_bytes"], 0)

        short = check_capacity(
            free_bytes=677,
            db_bytes=100,
            candidate_bytes=50,
            wal_backlog_bytes=200,
            wal_dir_bytes=64,
            wal_segment_bytes=16,
        )
        self.assertFalse(short["ok"])
        self.assertEqual(short["reason"], "insufficient_capacity")
        self.assertEqual(short["shortfall_bytes"], 1)

        for bad in (False, -1, 0):
            with self.assertRaises(Refused):
                check_capacity(free_bytes=100, db_bytes=bad, candidate_bytes=1, wal_backlog_bytes=1)

    def test_wal_and_durability_settings_reject_planted_faults(self):
        for key in ("fsync", "full_page_writes", "archive_mode"):
            settings = {"fsync": "on", "full_page_writes": "on", "archive_mode": "on", "external_tablespaces": []}
            settings[key] = "off"
            checks = {c["name"]: c for c in check_wal_and_settings(settings)}
            self.assertFalse(checks[f"setting_{key}"]["ok"])
            self.assertEqual(checks[f"setting_{key}"]["reason"], f"{key}_not_on")

        ext = check_wal_and_settings({
            "fsync": "on",
            "full_page_writes": "on",
            "archive_mode": "on",
            "external_tablespaces": ["slow_tbs"],
        })
        self.assertFalse({c["name"]: c for c in ext}["tablespaces_local"]["ok"])

    def test_archiver_lag_checks(self):
        good = check_archiver_lag({
            "archived_count": 3,
            "failed_count": 0,
            "last_archived_wal": "000000010000000000000003",
            "last_failed_wal": None,
            "last_failed_after_archived": False,
            "lag_seconds": 300,
        }, max_archive_lag_seconds=300)
        self.assertTrue(good["ok"])

        lagging = check_archiver_lag({
            "archived_count": 3,
            "failed_count": 0,
            "last_archived_wal": "000000010000000000000003",
            "last_failed_wal": None,
            "last_failed_after_archived": False,
            "lag_seconds": 301,
        }, max_archive_lag_seconds=300)
        self.assertFalse(lagging["ok"])
        self.assertEqual(lagging["reason"], "archiver_lag_exceeded")

        failed_after = check_archiver_lag({
            "archived_count": 3,
            "failed_count": 1,
            "last_archived_wal": "000000010000000000000003",
            "last_failed_wal": "000000010000000000000004",
            "last_failed_after_archived": True,
            "lag_seconds": 10,
        })
        self.assertFalse(failed_after["ok"])
        self.assertEqual(failed_after["reason"], "archiver_failure_after_last_archive")

        never = check_archiver_lag({
            "archived_count": 0,
            "failed_count": 0,
            "last_archived_wal": None,
            "last_failed_wal": None,
            "last_failed_after_archived": False,
            "lag_seconds": None,
        })
        self.assertFalse(never["ok"])
        self.assertEqual(never["reason"], "no_archived_wal_yet")

    def test_locks_strictly_filtered_by_current_database(self):
        self.assertIn("current_database()", LOCKS_QUERY)
        rows = [
            {"database": "other_db", "pid": 1, "locktype": "relation", "mode": "AccessExclusiveLock", "granted": False, "relation": "t"},
            {"database": "app", "pid": 2, "locktype": "relation", "mode": "AccessShareLock", "granted": True, "relation": "items"},
        ]
        ok = check_locks(rows, current_database="app")
        self.assertTrue(ok["ok"])
        self.assertEqual(ok["ignored_other_database_count"], 1)
        self.assertEqual(ok["waiting_count"], 0)
        self.assertEqual(ok["exclusive_count"], 0)

        rows.append({"database": "app", "pid": 3, "locktype": "relation", "mode": "AccessExclusiveLock", "granted": True, "relation": "items"})
        blocked = check_locks(rows, current_database="app")
        self.assertFalse(blocked["ok"])
        self.assertEqual(blocked["exclusive_count"], 1)
        self.assertEqual(blocked["reason"], "exclusive_locks_present")

    def test_target_inside_data_dir_blocked(self):
        facts = _base_facts()
        facts["settings"]["target_isolated_from_data_dir"] = False
        plan = build_store_plan(facts)
        self.assertFalse(plan["ok"])
        self.assertIn("target_inside_data_directory", plan["blocking_reasons"])


class OutOfBandAlertTests(unittest.TestCase):
    def test_file_sink_durable_and_handles_torn_line(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "alerts.ndjson"
            path.write_bytes(b'{"partial":true')  # no trailing newline
            alert = build_alert("disk_full", free_bytes=10, required_bytes=500, path=tmp)
            res = emit_alert(alert, file_path=path, stderr=False)
            self.assertTrue(res["ok"])
            self.assertTrue(res["all_ok"])
            lines = path.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(lines), 2)
            decoded = json.loads(lines[1])
            self.assertEqual(decoded["event"], "disk_full")
            self.assertEqual(decoded["free_bytes"], 10)
            self.assertEqual(decoded["required_bytes"], 500)

            sym = Path(tmp) / "sym.ndjson"
            sym.symlink_to(path)
            sym_res = write_file_sink(sym, b"{}\n")
            self.assertFalse(sym_res["ok"])
            self.assertEqual(sym_res["error"], "symlink_refused")

    def test_socket_sink_stream_and_dgram(self):
        with tempfile.TemporaryDirectory(prefix="oob-", dir="/tmp") as tmp:
            stream_path = Path(tmp) / "s.sock"
            received = []
            srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            srv.bind(str(stream_path))
            srv.listen(1)

            def accept_one():
                conn, _ = srv.accept()
                with conn:
                    received.append(conn.recv(4096))

            t = threading.Thread(target=accept_one, daemon=True)
            t.start()
            res = write_socket_sink(stream_path, b'{"event":"disk_full"}\n')
            t.join(timeout=3)
            srv.close()
            self.assertTrue(res["ok"])
            self.assertEqual(res["mode"], "stream")
            self.assertEqual(received, [b'{"event":"disk_full"}\n'])

            dgram_path = Path(tmp) / "d.sock"
            dsrv = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
            dsrv.bind(str(dgram_path))
            dsrv.settimeout(3)
            dres = write_socket_sink(dgram_path, b'{"event":"disk_full"}\n')
            data, _ = dsrv.recvfrom(4096)
            dsrv.close()
            self.assertTrue(dres["ok"])
            self.assertEqual(dres["mode"], "dgram")
            self.assertEqual(data, b'{"event":"disk_full"}\n')

    def test_broken_socket_never_blocks_file_or_stderr_sink(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "alerts.ndjson"
            missing_sock = Path(tmp) / "missing.sock"
            buf = io.StringIO()
            res = emit_disk_full_alert(
                free_bytes=123,
                required_bytes=999,
                path=tmp,
                file_path=log,
                socket_path=missing_sock,
                stderr=True,
                stream=buf,
            )
            self.assertTrue(res["ok"])
            self.assertFalse(res["all_ok"])
            by_sink = {item["sink"]: item for item in res["sinks"]}
            self.assertTrue(by_sink["file"]["ok"])
            self.assertFalse(by_sink["socket"]["ok"])
            self.assertTrue(by_sink["stderr"]["ok"])
            self.assertEqual(json.loads(log.read_text(encoding="utf-8"))["event"], "disk_full")
            self.assertEqual(json.loads(buf.getvalue())["event"], "disk_full")

    def test_cli_alert_works_without_postgres(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "alert.ndjson"
            proc = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "bin/siso-pg-plan"),
                    "alert",
                    "--event", "disk_full",
                    "--free-bytes", "10",
                    "--required-bytes", "100",
                    "--alert-file", str(log),
                    "--json",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            payload = json.loads(proc.stdout)
            self.assertTrue(payload["ok"])
            self.assertEqual(json.loads(log.read_text(encoding="utf-8"))["event"], "disk_full")


class LivePgPlanTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.pg, cls.root = cls.enterClassContext(primary())
        cls.pg.sql("SELECT pg_switch_wal()")
        # Wait briefly for archive_command to complete so pg_stat_archiver records a segment.
        import time

        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            count = int(cls.pg.sql("SELECT archived_count FROM pg_stat_archiver"))
            if count >= 1:
                break
            time.sleep(0.1)
        cls.pg.sql("CREATE DATABASE other_db")

    def test_read_only_enforcement_blocks_writes(self):
        with self.assertRaises(Refused):
            _read_only_sql(self.pg, "CREATE TABLE public.should_fail (id int)")

    def test_pg_locks_ignores_other_database_exclusive_lock(self):
        target_dir = self.root / "plan_out"
        target_dir.mkdir(exist_ok=True)
        # Hold an AccessExclusiveLock in other_db while planning against postgres.
        env = dict(
            os.environ,
            PGHOST=str(self.pg.socket),
            PGPORT=str(self.pg.port),
            PGUSER=self.pg.user,
            PGDATABASE="other_db",
        )
        holder = subprocess.Popen(
            [
                "psql",
                "--no-password",
                "-XqAt",
                "-v", "ON_ERROR_STOP=1",
                "-c", "CREATE TABLE IF NOT EXISTS other_tbl (id int); BEGIN; LOCK TABLE other_tbl IN ACCESS EXCLUSIVE MODE; SELECT pg_sleep(5);",
            ],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        try:
            import time

            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                locked = self.pg.sql(
                    "SELECT count(*) FROM pg_locks WHERE mode = 'AccessExclusiveLock' "
                    "AND database = (SELECT oid FROM pg_database WHERE datname = 'other_db')"
                )
                if int(locked) >= 1:
                    break
                time.sleep(0.05)

            facts = collect_facts(
                self.pg,
                target_dir=target_dir,
                candidate_bytes=1024,
                wal_backlog_bytes=1024,
            )
            plan = build_store_plan(facts)
            self.assertTrue(plan["ok"], plan)
            self.assertEqual(plan["locks"]["database"], "postgres")
            self.assertEqual(plan["locks"]["exclusive_count"], 0)
            self.assertEqual(plan["locks"]["waiting_count"], 0)

            from disk_os.pg_recovery.pg import Pg

            other_pg = Pg(self.pg.socket, self.pg.user, "other_db", self.pg.port)
            other_facts = collect_facts(
                other_pg,
                target_dir=target_dir,
                candidate_bytes=1024,
                wal_backlog_bytes=1024,
            )
            other_plan = build_store_plan(other_facts)
            self.assertFalse(other_plan["ok"])
            self.assertGreaterEqual(other_plan["locks"]["exclusive_count"], 1)
            self.assertIn("exclusive_locks_present", other_plan["blocking_reasons"])
        finally:
            holder.terminate()
            holder.communicate(timeout=10)

    def test_cli_plan_emits_stable_digest_and_out_of_band_alert_when_short(self):
        out_path = self.root / "store_plan.json"
        alert_log = self.root / "disk_alert.ndjson"
        proc_1 = subprocess.run(
            [
                sys.executable,
                str(ROOT / "bin/siso-pg-plan"),
                "plan",
                "--socket", str(self.pg.socket),
                "--user", self.pg.user,
                "--database", self.pg.database,
                "--target-dir", str(self.root / "backup_dest"),
                "--candidate-bytes", "1024",
                "--wal-backlog-bytes", "1024",
                "--output", str(out_path),
                "--json",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc_1.returncode, 0, proc_1.stdout + proc_1.stderr)
        res_1 = json.loads(proc_1.stdout)
        self.assertTrue(res_1["ok"])
        self.assertEqual(hashlib.sha256(out_path.read_bytes()).hexdigest(), res_1["store_plan_digest"])

        # Trigger capacity failure and verify out-of-band alert fires.
        huge = 1 << 60
        proc_2 = subprocess.run(
            [
                sys.executable,
                str(ROOT / "bin/siso-pg-plan"),
                "plan",
                "--socket", str(self.pg.socket),
                "--user", self.pg.user,
                "--database", self.pg.database,
                "--target-dir", str(self.root / "backup_dest"),
                "--candidate-bytes", str(huge),
                "--wal-backlog-bytes", "1024",
                "--alert-file", str(alert_log),
                "--json",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc_2.returncode, 1)
        res_2 = json.loads(proc_2.stdout)
        self.assertFalse(res_2["ok"])
        self.assertIn("insufficient_capacity", res_2["store_plan"]["blocking_reasons"])
        self.assertTrue(res_2["alert"]["ok"])
        alert_entry = json.loads(alert_log.read_text(encoding="utf-8"))
        self.assertEqual(alert_entry["event"], "disk_full")

        # Stopped/unreachable PG must still emit out-of-band disk-full alert.
        dead_alert = self.root / "dead_pg_alert.ndjson"
        proc_3 = subprocess.run(
            [
                sys.executable,
                str(ROOT / "bin/siso-pg-plan"),
                "plan",
                "--socket", str(self.root / "no_such_socket"),
                "--user", self.pg.user,
                "--database", self.pg.database,
                "--target-dir", str(self.root),
                "--candidate-bytes", str(huge),
                "--wal-backlog-bytes", "1024",
                "--alert-file", str(dead_alert),
                "--json",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc_3.returncode, 1)
        res_3 = json.loads(proc_3.stdout)
        self.assertFalse(res_3["ok"])
        self.assertTrue(res_3["alert"]["ok"])
        self.assertEqual(json.loads(dead_alert.read_text(encoding="utf-8"))["event"], "disk_full")


if __name__ == "__main__":
    unittest.main()
