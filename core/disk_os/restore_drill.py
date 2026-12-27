"""Weekly throwaway PostgreSQL 16+ restore drill with fail-closed receipts.

Guarantees:
1. Writes ``{"ok": false, "why": "started and not finished"}`` to the receipt
   BEFORE any restore work begins.
2. Enforces Unix socket ``sun_path <= 90`` bytes with a private ``0700`` short
   socket directory fallback.
3. Rejects empty backups (``user_tables == 0``; migration tracking tables do not
   count as user tables).
4. Stops the throwaway server and removes both the socket directory and data
   directory unconditionally in ``finally``.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tempfile
from typing import Any, Dict, Iterable, List, Optional, Tuple

from .pg_recovery.pg import MIN_MAJOR
from .release_receiver.errors import Refused
from .release_receiver.trust import NAME, whole

MAX_SUN_PATH_BYTES = 90
IN_PROGRESS_RECEIPT: Dict[str, Any] = {"ok": False, "why": "started and not finished"}
DRILL_TOOLS = ("initdb", "postgres", "pg_ctl", "pg_restore", "psql")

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
