"""Automated restore and rollback drills with fail-closed receipts.

Provides two drills sharing the same zero-dependency standard-library kernel:
1. Weekly throwaway PostgreSQL 16+ restore drill (``run_restore_drill``):
   - Writes ``{"ok": false, "why": "started and not finished"}`` before any work.
   - Enforces Unix socket ``sun_path <= 90`` bytes with a private ``0700`` short
     socket directory fallback.
   - Rejects empty backups (``user_tables == 0``; migration tables ignored).
   - Tears down the throwaway cluster and directories unconditionally.
2. Automated ``release_receiver`` SQLite backup/rollback drill
   (``run_sqlite_rollback_drill`` and CLI ``python3 -B core/disk_os/restore_drill.py --json``):
   - Seeds a deterministic WAL-mode SQLite ledger with SHA-256 and integer-sum
     conservation checks.
   - Exercises backup -> planted broken migration (fail-closed refusal + live
     overwrite rollback) -> planted raw bit-flip page corruption (fail-closed
     ``PRAGMA integrity_check`` refusal + atomic snapshot rollback) -> 100%
     row, integer-sum, and SHA-256 parity verification.
   - Emits a deterministic ``siso.restore-drill/1`` JSON receipt and exits
     non-zero if any step or invariant fails.
"""
from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import stat
import subprocess
import sys
import tempfile
import time
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple

if __package__ in (None, ""):
    _CORE_DIR = str(Path(__file__).resolve().parents[1])
    if _CORE_DIR not in sys.path:
        sys.path.insert(0, _CORE_DIR)
    from disk_os.pg_recovery.pg import MIN_MAJOR
    from disk_os.release_receiver import database as receiver_db
    from disk_os.release_receiver.disk import Disk, sha256_file
    from disk_os.release_receiver.errors import Refused
    from disk_os.release_receiver.trust import NAME, whole
else:
    from .pg_recovery.pg import MIN_MAJOR
    from .release_receiver import database as receiver_db
    from .release_receiver.disk import Disk, sha256_file
    from .release_receiver.errors import Refused
    from .release_receiver.trust import NAME, whole

MAX_SUN_PATH_BYTES = 90
IN_PROGRESS_RECEIPT: Dict[str, Any] = {"ok": False, "why": "started and not finished"}
DRILL_TOOLS = ("initdb", "postgres", "pg_ctl", "pg_restore", "psql")
SQLITE_DRILL_SCHEMA = "siso.restore-drill/1"
DEFAULT_SQLITE_ROWS = 64
MAX_SQLITE_ROWS = 100_000

MIGRATION_TABLES = frozenset((
    "schema_migrations",
    "schema_migration",
    "alembic_version",
    "flyway_schema_history",
    "knex_migrations",
    "knex_migrations_lock",
    "prisma_migrations",
    "_prisma_migrations",
    "django_migrations",
    "liquibase_databasechangelog",
    "databasechangelog",
    "databasechangeloglock",
    "goose_db_version",
    "ar_internal_metadata",
    "migrations",
    "migration_history",
    "drizzle_migrations",
    "__drizzle_migrations",
    "bedrock_recovery_probe",
    "bedrock_switch_control",
))

USER_TABLES_QUERY = """
SELECT coalesce(
  json_agg(format('%s.%s', n.nspname, c.relname) ORDER BY n.nspname, c.relname),
  '[]'::json
)
FROM pg_class c
JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE c.relkind IN ('r', 'p')
  AND n.nspname !~ '^pg_'
  AND n.nspname <> 'information_schema'
"""


def _version_key(folder: Path) -> Tuple[int, ...]:
    return tuple(map(int, re.findall(r"\d+", folder.parent.name)))


def find_pg_binaries() -> Tuple[Path, int]:
    """Locate a PostgreSQL 16+ toolchain, respecting PATH first."""
    dirs = [Path(p) for p in os.get_exec_path() if os.path.isabs(p)]
    roots = [
        (folder.parent / "installs/postgres", "[0-9]*.[0-9]*/bin")
        for folder in dirs
        if folder.name == "shims"
    ]
    roots.extend([
        (Path("/usr/lib/postgresql"), "[0-9]*/bin"),
        (Path("/opt/homebrew/opt"), "postgresql@*/bin"),
        (Path("/usr/local/opt"), "postgresql@*/bin"),
    ])
    for root, pattern in roots:
        dirs.extend(sorted(root.glob(pattern), key=_version_key, reverse=True))
    for folder in dict.fromkeys(dirs):
        if not all(os.access(folder / tool, os.X_OK) for tool in DRILL_TOOLS):
            continue
        version = subprocess.run([folder / "initdb", "--version"], capture_output=True, timeout=10)
        match = re.match(rb"initdb \(PostgreSQL\) (\d+)\.", version.stdout)
        if version.returncode == 0 and match and int(match[1]) >= MIN_MAJOR:
            return folder, int(match[1])
    raise Refused("postgresql_16_or_newer_tools_required")


def write_receipt(path: Path, receipt: Dict[str, Any]) -> None:
    """Atomically write a mode-0600 JSON receipt with fsync."""
    target = Path(path)
    if target.is_symlink():
        raise Refused("symlink_refused")
    target.parent.mkdir(parents=True, exist_ok=True)
    raw = (json.dumps(receipt, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode("utf-8")
    temp = target.with_name(f".{target.name}.new")
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        view = memoryview(raw)
        while view:
            view = view[os.write(fd, view):]
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(temp, target)
    dir_fd = os.open(target.parent, os.O_RDONLY)
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)


def sun_path_length(socket_dir: Path, port: int = 5432) -> int:
    """Return the exact encoded byte length of PostgreSQL's Unix domain socket path."""
    return len(os.fsencode(str(socket_dir / f".s.PGSQL.{port}")))


def choose_socket_dir(
    preferred: Optional[Path] = None,
    port: int = 5432,
    *,
    fallback_bases: Tuple[Path, ...] = (Path("/tmp"),),
) -> Tuple[Path, bool]:
    """Create a private ``0700`` socket directory whose ``sun_path`` is ``<= 90`` bytes.

    Uses ``preferred`` when supplied and short enough; otherwise falls back to a
    short private directory under ``fallback_bases``.
    """
    if not whole(port, 1, 65535):
        raise Refused("invalid_port")

    if preferred is not None:
        base = Path(preferred).resolve()
        base.mkdir(parents=True, exist_ok=True)
        sock_dir = Path(tempfile.mkdtemp(prefix="pg-", dir=base)).resolve()
        os.chmod(sock_dir, 0o700)
        if sun_path_length(sock_dir, port) <= MAX_SUN_PATH_BYTES:
            return sock_dir, False
        shutil.rmtree(sock_dir, ignore_errors=True)

    for fallback in fallback_bases:
        if not fallback.is_dir():
            continue
        sock_dir = Path(tempfile.mkdtemp(prefix="pg", dir=fallback)).resolve()
        os.chmod(sock_dir, 0o700)
        mode = stat.S_IMODE(sock_dir.stat().st_mode)
        if mode == 0o700 and sun_path_length(sock_dir, port) <= MAX_SUN_PATH_BYTES:
            return sock_dir, True
        shutil.rmtree(sock_dir, ignore_errors=True)

    raise Refused("socket_path_too_long", max_bytes=MAX_SUN_PATH_BYTES)


def count_user_tables(
    table_names: Iterable[str],
    *,
    extra_ignored_tables: Iterable[str] = (),
) -> Tuple[int, List[str], List[str]]:
    """Classify tables into user tables vs. migration/control tables."""
    ignored_set = MIGRATION_TABLES | {name.strip().lower() for name in extra_ignored_tables if name.strip()}
    user_tables: List[str] = []
    ignored_tables: List[str] = []
    for raw_name in sorted(table_names):
        name = str(raw_name).strip()
        if not name:
            continue
        bare = name.rsplit(".", 1)[-1].lower()
        if bare in ignored_set or name.lower() in ignored_set:
            ignored_tables.append(name)
        else:
            user_tables.append(name)
    return len(user_tables), user_tables, ignored_tables


def _run_pg(bindir: Path, tool: str, *args: Any, env: Optional[Dict[str, str]] = None, timeout: int = 300) -> bytes:
    clean = {k: v for k, v in os.environ.items() if not k.startswith("PG")}
    clean.update(LC_ALL="C", TZ="UTC", PGCONNECT_TIMEOUT="5", **(env or {}))
    result = subprocess.run(
        [str(bindir / tool), *(str(a) for a in args)],
        env=clean,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=timeout,
    )
    if result.returncode != 0:
        raise Refused("postgres_command_failed", tool=tool)
    return result.stdout


def _setting(value: Any) -> str:
    return "'" + str(value).replace("\\", "\\\\").replace("'", "''") + "'"


def run_restore_drill(
    dump_path: Path,
    receipt_path: Path,
    *,
    user: str = "drill",
    database: str = "drill",
    port: int = 5432,
    socket_parent: Optional[Path] = None,
    work_parent: Optional[Path] = None,
    extra_ignored_tables: Iterable[str] = (),
) -> Dict[str, Any]:
    """Restore a custom-format backup into a throwaway PG16+ cluster and prove it non-empty.

    Always writes ``{"ok": false, "why": "started and not finished"}`` before any
    work starts, and always tears down the cluster, data directory, and socket
    directory in ``finally``.
    """
    # 1. Fail-closed receipt BEFORE any validation, allocation, or subprocess work.
    write_receipt(receipt_path, dict(IN_PROGRESS_RECEIPT))

    work_dir: Optional[Path] = None
    data_dir: Optional[Path] = None
    sock_dir: Optional[Path] = None
    bindir: Optional[Path] = None
    started = False
    stage = "validate"
    final_receipt: Optional[Dict[str, Any]] = None
    cleanup_errors: List[str] = []

    try:
        if not whole(port, 1, 65535) or not all(NAME.fullmatch(v) for v in (user, database)):
            raise Refused("invalid_drill_options")
        dump = Path(dump_path)
        if dump.is_symlink() or not dump.is_file():
            raise Refused("dump_missing_or_invalid")

        stage = "discover_postgres"
        bindir, major = find_pg_binaries()

        stage = "prepare_dirs"
        if work_parent is not None:
            Path(work_parent).mkdir(parents=True, exist_ok=True)
        work_dir = Path(tempfile.mkdtemp(prefix="restore-drill-", dir=work_parent)).resolve()
        os.chmod(work_dir, 0o700)
        data_dir = work_dir / "cluster"
        sock_dir, used_socket_fallback = choose_socket_dir(socket_parent, port)
        sock_len = sun_path_length(sock_dir, port)

        stage = "initdb"
        _run_pg(bindir, "initdb", "-D", data_dir, "--no-locale", "-E", "UTF8", "-A", "trust", "-U", user)

        config = {
            "listen_addresses": "",
            "unix_socket_directories": str(sock_dir),
            "port": port,
            "hba_file": str(data_dir / "pg_hba.conf"),
            "data_directory": str(data_dir),
            "ssl": "off",
        }
        (data_dir / "pg_hba.conf").write_text("local all all trust\n", encoding="utf-8")
        (data_dir / "postgresql.auto.conf").write_text("", encoding="utf-8")
        (data_dir / "postgresql.conf").write_text(
            "".join(f"{k} = {_setting(v)}\n" for k, v in config.items()),
            encoding="utf-8",
        )

        stage = "start"
        _run_pg(bindir, "pg_ctl", "-D", data_dir, "-l", work_dir / "server.log", "-w", "-t", "45", "start", timeout=55)
        started = True

        pg_env = {
            "PGHOST": str(sock_dir),
            "PGPORT": str(port),
            "PGUSER": user,
            "PGDATABASE": "postgres",
            "PGCLIENTENCODING": "UTF8",
            "PGOPTIONS": "-c search_path=pg_catalog",
        }

        stage = "create_database"
        _run_pg(
            bindir,
            "psql",
            "--no-password",
            "-XqAt",
            "-v",
            "ON_ERROR_STOP=1",
            "-c",
            f'CREATE DATABASE "{database}"',
            env=pg_env,
        )

        stage = "restore"
        _run_pg(
            bindir,
            "pg_restore",
            "--no-password",
            "--exit-on-error",
            "--no-owner",
            "--no-privileges",
            f"--dbname={database}",
            dump,
            env=pg_env,
            timeout=600,
        )

        stage = "inspect_tables"
        db_env = dict(pg_env, PGDATABASE=database)
        raw_tables = _run_pg(
            bindir,
            "psql",
            "--no-password",
            "-XqAt",
            "-v",
            "ON_ERROR_STOP=1",
            "-c",
            USER_TABLES_QUERY,
            env=db_env,
        ).decode("utf-8").strip()
        table_names = json.loads(raw_tables)
        user_count, user_tables, ignored_tables = count_user_tables(
            table_names,
            extra_ignored_tables=extra_ignored_tables,
        )
        if user_count == 0:
            raise Refused("empty_backup", user_tables=0, ignored_tables=ignored_tables)

        final_receipt = {
            "ok": True,
            "why": "restored_and_verified",
            "pg_major": major,
            "user_tables": user_count,
            "tables": user_tables,
            "ignored_tables": ignored_tables,
            "socket_path_bytes": sock_len,
            "used_socket_fallback": used_socket_fallback,
        }
    except Refused as exc:
        final_receipt = {
            "ok": False,
            "why": exc.code,
            "stage": stage,
            "detail": exc.detail,
        }
    except Exception as exc:  # noqa: BLE001 — fail closed on any unexpected error
        final_receipt = {
            "ok": False,
            "why": type(exc).__name__,
            "stage": stage,
        }
    finally:
        if bindir is not None and data_dir is not None and (started or (data_dir / "postmaster.pid").exists()):
            try:
                _run_pg(bindir, "pg_ctl", "-D", data_dir, "-w", "-m", "fast", "stop", timeout=45)
            except Exception:  # noqa: BLE001
                try:
                    _run_pg(bindir, "pg_ctl", "-D", data_dir, "-w", "-m", "immediate", "stop", timeout=30)
                except Exception as exc:  # noqa: BLE001
                    cleanup_errors.append(f"stop_failed:{type(exc).__name__}")
        if sock_dir is not None and sock_dir.exists():
            try:
                shutil.rmtree(sock_dir)
            except Exception as exc:  # noqa: BLE001
                cleanup_errors.append(f"socket_cleanup_failed:{type(exc).__name__}")
        if work_dir is not None and work_dir.exists():
            try:
                shutil.rmtree(work_dir)
            except Exception as exc:  # noqa: BLE001
                cleanup_errors.append(f"work_cleanup_failed:{type(exc).__name__}")

        if cleanup_errors:
            final_receipt = {
                "ok": False,
                "why": "cleanup_failed",
                "stage": stage,
                "cleanup_errors": cleanup_errors,
            }
        elif final_receipt is None:
            final_receipt = dict(IN_PROGRESS_RECEIPT)

        write_receipt(receipt_path, final_receipt)

    return final_receipt


def _seed_sqlite_ledger(db_path: Path, row_count: int) -> None:
    """Create a deterministic WAL-mode SQLite ledger database with ``row_count`` rows."""
    with contextlib.closing(receiver_db.connect(db_path, "mode=rwc")) as conn:
        mode = str(conn.execute("PRAGMA journal_mode=WAL").fetchone()[0]).lower()
        if mode != "wal":
            raise Refused("wal_mode_unavailable", mode=mode)
        conn.execute("PRAGMA synchronous=FULL")
        conn.execute("PRAGMA user_version=1")
        conn.execute("BEGIN")
        conn.execute(
            """
            CREATE TABLE ledger_entries (
                id INTEGER PRIMARY KEY,
                account TEXT NOT NULL,
                delta_cents INTEGER NOT NULL,
                memo TEXT NOT NULL
            )
            """
        )
        rows = [
            (
                i,
                f"acct-{i % 8:02d}",
                ((i * 37) % 1000) - 400,
                f"entry-{i:04d}",
            )
            for i in range(1, row_count + 1)
        ]
        # Insert in two transactions so active WAL frames are exercised during online backup.
        split = max(1, row_count // 2)
        conn.executemany(
            "INSERT INTO ledger_entries (id, account, delta_cents, memo) VALUES (?, ?, ?, ?)",
            rows[:split],
        )
        conn.execute("COMMIT")
        if split < row_count:
            conn.execute("BEGIN")
            conn.executemany(
                "INSERT INTO ledger_entries (id, account, delta_cents, memo) VALUES (?, ?, ?, ?)",
                rows[split:],
            )
            conn.execute("COMMIT")


def compute_ledger_conservation(db_path: Path) -> Dict[str, Any]:
    """Compute integrity status, row count, integer conservation sum, and canonical SHA-256."""
    with contextlib.closing(receiver_db.connect(db_path, "mode=ro")) as conn:
        integrity_rows = [str(r[0]) for r in conn.execute("PRAGMA integrity_check").fetchall()]
        journal_mode = str(conn.execute("PRAGMA journal_mode").fetchone()[0]).lower()
        user_version = int(conn.execute("PRAGMA user_version").fetchone()[0])
        digest = hashlib.sha256()
        row_count = 0
        amount_sum = 0
        for row_id, account, delta_cents, memo in conn.execute(
            "SELECT id, account, delta_cents, memo FROM ledger_entries ORDER BY id"
        ):
            row_count += 1
            amount_sum += int(delta_cents)
            digest.update(f"{row_id}|{account}|{int(delta_cents)}|{memo}\n".encode("utf-8"))
        sql_sum = int(conn.execute("SELECT COALESCE(SUM(delta_cents), 0) FROM ledger_entries").fetchone()[0])
        if sql_sum != amount_sum:
            raise Refused("conservation_sum_diverged")
    return {
        "integrity_check": integrity_rows,
        "integrity_ok": integrity_rows == ["ok"],
        "journal_mode": journal_mode,
        "user_version": user_version,
        "row_count": row_count,
        "amount_sum": amount_sum,
        "rows_sha256": digest.hexdigest(),
    }


def verify_sqlite_ledger(
    db_path: Path,
    expected: Dict[str, Any],
) -> Tuple[bool, str, Optional[Dict[str, Any]]]:
    """Fail-closed verifier checking PRAGMA integrity_check, schema version, count, sum & SHA-256."""
    try:
        observed = compute_ledger_conservation(db_path)
    except (sqlite3.DatabaseError, OSError, Refused) as exc:
        return False, f"database_error:{type(exc).__name__}", None

    if not observed["integrity_ok"]:
        return False, "integrity_check_failed", observed
    if observed["user_version"] != expected["user_version"]:
        return False, "schema_version_mismatch", observed
    if observed["row_count"] != expected["row_count"]:
        return False, "row_count_mismatch", observed
    if observed["amount_sum"] != expected["amount_sum"]:
        return False, "conservation_sum_mismatch", observed
    if observed["rows_sha256"] != expected["rows_sha256"]:
        return False, "checksum_mismatch", observed
    return True, "ok", observed


def _plant_broken_migration(db_path: Path) -> None:
    """Simulate a bad release migration that mutates schema version and breaks conservation."""
    with contextlib.closing(receiver_db.connect(db_path, "mode=rw")) as conn:
        conn.execute("BEGIN IMMEDIATE")
        conn.execute("PRAGMA user_version=2")
        conn.execute("UPDATE ledger_entries SET delta_cents = delta_cents + 99999 WHERE id = 1")
        conn.execute("DELETE FROM ledger_entries WHERE id = (SELECT MAX(id) FROM ledger_entries)")
        conn.execute("COMMIT")


def _plant_bitflip_corruption(db_path: Path) -> None:
    """Checkpoint WAL to disk and flip bytes inside B-tree page data to corrupt the database file."""
    with contextlib.closing(receiver_db.connect(db_path, "mode=rw")) as conn:
        conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    data = bytearray(db_path.read_bytes())
    if len(data) < 256:
        raise Refused("database_too_small_for_bitflip")
    # Flip bytes across the final page and past the 100-byte header so PRAGMA integrity_check fails.
    offsets = [120, 128, 136, max(160, len(data) - 64), max(164, len(data) - 32)]
    for pos in offsets:
        if 0 <= pos < len(data):
            data[pos] ^= 0xFF
    db_path.write_bytes(bytes(data))


def _atomic_snapshot_rollback(
    live_db: Path,
    backup_db: Path,
    expected: Dict[str, Any],
    expected_backup_sha256: str,
    disk: Disk,
) -> None:
    """Atomically restore ``live_db`` from a verified last-known-good snapshot."""
    if sha256_file(backup_db) != expected_backup_sha256:
        raise Refused("backup_snapshot_digest_mismatch")
    ok_snap, reason_snap, _ = verify_sqlite_ledger(backup_db, expected)
    if not ok_snap:
        raise Refused("backup_snapshot_invalid", reason=reason_snap)

    staged = live_db.with_name(f".{live_db.name}.rollback.new")
    for part in receiver_db.sides(staged):
        part.unlink(missing_ok=True)
    with contextlib.closing(receiver_db.connect(backup_db, "mode=ro")) as source:
        receiver_db.copy_to(source, staged)
    os.chmod(staged, 0o600)
    disk.sync_path(staged)

    ok_staged, reason_staged, _ = verify_sqlite_ledger(staged, expected)
    if not ok_staged:
        staged.unlink(missing_ok=True)
        raise Refused("staged_rollback_invalid", reason=reason_staged)

    # Remove corrupted sidecar files before atomic rename so SQLite cannot replay damaged WAL frames.
    for side in receiver_db.sides(live_db)[1:]:
        side.unlink(missing_ok=True)
    os.replace(staged, live_db)
    disk.sync_path(live_db.parent)

    with contextlib.closing(receiver_db.connect(live_db, "mode=rw")) as restored:
        mode = str(restored.execute("PRAGMA journal_mode=WAL").fetchone()[0]).lower()
        if mode != "wal":
            raise Refused("post_rollback_wal_failed", mode=mode)
        restored.execute("PRAGMA synchronous=FULL")


def run_sqlite_rollback_drill(
    *,
    row_count: int = DEFAULT_SQLITE_ROWS,
    receipt_path: Optional[Path] = None,
    work_parent: Optional[Path] = None,
    _fault_hook: Optional[Callable[[str, Path], None]] = None,
) -> Dict[str, Any]:
    """Run an automated WAL-mode SQLite backup, planted-corruption refusal, and atomic rollback drill.

    Emits a deterministic ``siso.restore-drill/1`` receipt. Always cleans up its
    private disposable work directory in ``finally``.
    """
    t0 = time.perf_counter()
    if receipt_path is not None:
        write_receipt(receipt_path, dict(IN_PROGRESS_RECEIPT))

    work_dir: Optional[Path] = None
    stage = "validate"
    steps: List[Dict[str, Any]] = []
    cleanup_errors: List[str] = []
    final_receipt: Optional[Dict[str, Any]] = None

    broken_migration_refused = False
    bitflip_corruption_refused = False
    rollback_verified = False
    baseline_sha256: Optional[str] = None
    restored_sha256: Optional[str] = None
    amount_sum: Optional[int] = None
    observed_rows = 0

    try:
        if not whole(row_count, 2, MAX_SQLITE_ROWS):
            raise Refused("invalid_row_count", min_rows=2, max_rows=MAX_SQLITE_ROWS)

        stage = "prepare_dirs"
        if work_parent is not None:
            Path(work_parent).mkdir(parents=True, exist_ok=True)
        work_dir = Path(tempfile.mkdtemp(prefix="sqlite-restore-drill-", dir=work_parent)).resolve()
        os.chmod(work_dir, 0o700)

        live_db = work_dir / "ledger.sqlite"
        backup_db = work_dir / "ledger.snapshot.sqlite"
        scratch_db = work_dir / "scratch.sqlite"
        disk = Disk(full_sync=False)

        stage = "seed_wal_ledger"
        _seed_sqlite_ledger(live_db, row_count)
        baseline = compute_ledger_conservation(live_db)
        if not baseline["integrity_ok"] or baseline["journal_mode"] != "wal" or baseline["row_count"] != row_count:
            raise Refused("seed_verification_failed")
        baseline_sha256 = baseline["rows_sha256"]
        amount_sum = baseline["amount_sum"]
        observed_rows = baseline["row_count"]
        steps.append({"name": "seed_wal_ledger", "ok": True})

        stage = "snapshot_backup"
        snap_meta = receiver_db.snapshot(live_db, backup_db, disk)
        snap_sha = snap_meta.get("pre_flip_db_sha256")
        snap_content = snap_meta.get("content")
        if not snap_sha or not snap_content:
            raise Refused("snapshot_metadata_incomplete")
        ok_snap, snap_reason, _ = verify_sqlite_ledger(backup_db, baseline)
        if not ok_snap:
            raise Refused("snapshot_verification_failed", reason=snap_reason)
        steps.append({"name": "snapshot_backup", "ok": True})

        stage = "planted_broken_migration"
        _plant_broken_migration(live_db)
        if _fault_hook is not None:
            _fault_hook("after_broken_migration", live_db)
        mig_ok, mig_reason, _ = verify_sqlite_ledger(live_db, baseline)
        if mig_ok:
            raise Refused("planted_broken_migration_not_refused")
        broken_migration_refused = True
        steps.append({"name": "planted_broken_migration_refused", "ok": True, "reason": mig_reason})

        stage = "live_overwrite_rollback"
        with receiver_db.hold(live_db) as held:
            receiver_db.overwrite(held, backup_db, snap_content, scratch_db, disk)
        ok_mid, mid_reason, _ = verify_sqlite_ledger(live_db, baseline)
        if not ok_mid:
            raise Refused("live_overwrite_rollback_failed", reason=mid_reason)
        steps.append({"name": "live_overwrite_rollback", "ok": True})

        stage = "planted_bitflip_corruption"
        _plant_bitflip_corruption(live_db)
        if _fault_hook is not None:
            _fault_hook("after_bitflip", live_db)
        flip_ok, flip_reason, _ = verify_sqlite_ledger(live_db, baseline)
        if flip_ok:
            raise Refused("planted_bitflip_not_refused")
        bitflip_corruption_refused = True
        steps.append({"name": "planted_bitflip_refused", "ok": True, "reason": flip_reason})

        stage = "atomic_snapshot_rollback"
        _atomic_snapshot_rollback(live_db, backup_db, baseline, snap_sha, disk)
        if _fault_hook is not None:
            _fault_hook("after_atomic_rollback", live_db)
        steps.append({"name": "atomic_snapshot_rollback", "ok": True})

        stage = "post_rollback_conservation"
        post_ok, post_reason, post_obs = verify_sqlite_ledger(live_db, baseline)
        if not post_ok or post_obs is None:
            raise Refused("post_rollback_verification_failed", reason=post_reason)
        restored_sha256 = post_obs["rows_sha256"]
        observed_rows = post_obs["row_count"]
        sha256_match = restored_sha256 == baseline_sha256
        if not sha256_match or post_obs["amount_sum"] != amount_sum or not post_obs["integrity_ok"]:
            raise Refused("post_rollback_parity_failed")
        rollback_verified = True
        steps.append({"name": "post_rollback_conservation", "ok": True})

        duration_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        final_receipt = {
            "schema": SQLITE_DRILL_SCHEMA,
            "mode": "sqlite_rollback",
            "ok": True,
            "duration_ms": duration_ms,
            "planted_corruption_refused": bool(broken_migration_refused and bitflip_corruption_refused),
            "broken_migration_refused": broken_migration_refused,
            "bitflip_corruption_refused": bitflip_corruption_refused,
            "rollback_verified": rollback_verified,
            "integrity_check": "ok",
            "row_count": observed_rows,
            "amount_sum": amount_sum,
            "baseline_sha256": baseline_sha256,
            "restored_sha256": restored_sha256,
            "sha256_match": sha256_match,
            "steps": steps,
        }
    except Refused as exc:
        duration_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        final_receipt = {
            "schema": SQLITE_DRILL_SCHEMA,
            "mode": "sqlite_rollback",
            "ok": False,
            "why": exc.code,
            "stage": stage,
            "detail": exc.detail,
            "duration_ms": duration_ms,
            "planted_corruption_refused": bool(broken_migration_refused and bitflip_corruption_refused),
            "broken_migration_refused": broken_migration_refused,
            "bitflip_corruption_refused": bitflip_corruption_refused,
            "rollback_verified": rollback_verified,
            "row_count": observed_rows,
            "sha256_match": False,
            "steps": steps,
        }
    except Exception as exc:  # noqa: BLE001 — fail closed on any unexpected error
        duration_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        final_receipt = {
            "schema": SQLITE_DRILL_SCHEMA,
            "mode": "sqlite_rollback",
            "ok": False,
            "why": type(exc).__name__,
            "stage": stage,
            "duration_ms": duration_ms,
            "planted_corruption_refused": bool(broken_migration_refused and bitflip_corruption_refused),
            "broken_migration_refused": broken_migration_refused,
            "bitflip_corruption_refused": bitflip_corruption_refused,
            "rollback_verified": rollback_verified,
            "row_count": observed_rows,
            "sha256_match": False,
            "steps": steps,
        }
    finally:
        if work_dir is not None and work_dir.exists():
            try:
                shutil.rmtree(work_dir)
            except Exception as exc:  # noqa: BLE001
                cleanup_errors.append(f"work_cleanup_failed:{type(exc).__name__}")

        if cleanup_errors:
            duration_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            final_receipt = {
                "schema": SQLITE_DRILL_SCHEMA,
                "mode": "sqlite_rollback",
                "ok": False,
                "why": "cleanup_failed",
                "stage": stage,
                "cleanup_errors": cleanup_errors,
                "duration_ms": duration_ms,
                "planted_corruption_refused": bool(broken_migration_refused and bitflip_corruption_refused),
                "rollback_verified": False,
                "row_count": observed_rows,
                "sha256_match": False,
                "steps": steps,
            }
        elif final_receipt is None:
            final_receipt = dict(IN_PROGRESS_RECEIPT)

        if receipt_path is not None:
            write_receipt(receipt_path, final_receipt)

    return final_receipt


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="restore-drill",
        description="Automated release_receiver SQLite backup/rollback drill.",
        allow_abbrev=False,
    )
    parser.add_argument("--json", action="store_true", help="Emit siso.restore-drill/1 JSON receipt to stdout.")
    parser.add_argument(
        "--rows",
        type=int,
        default=DEFAULT_SQLITE_ROWS,
        help=f"Deterministic synthetic ledger row count (default: {DEFAULT_SQLITE_ROWS}).",
    )
    parser.add_argument(
        "--receipt",
        type=Path,
        default=None,
        help="Optional path for atomic mode-0600 fail-closed receipt JSON.",
    )
    parser.add_argument(
        "--work-parent",
        type=Path,
        default=None,
        help="Optional parent directory for the disposable drill workspace.",
    )
    args = parser.parse_args(argv)

    receipt = run_sqlite_rollback_drill(
        row_count=args.rows,
        receipt_path=args.receipt,
        work_parent=args.work_parent,
    )
    if args.json:
        print(json.dumps(receipt, indent=2, sort_keys=True, allow_nan=False))
    else:
        status = "PASS" if receipt.get("ok") else f"FAIL ({receipt.get('why', 'unknown')})"
        print(
            f"restore-drill: {status} "
            f"(rows={receipt.get('row_count')}, "
            f"planted_corruption_refused={receipt.get('planted_corruption_refused')}, "
            f"rollback_verified={receipt.get('rollback_verified')}, "
            f"sha256_match={receipt.get('sha256_match')}, "
            f"duration_ms={receipt.get('duration_ms')})"
        )
    return 0 if receipt.get("ok") is True else 1


if __name__ == "__main__":
    raise SystemExit(main())
