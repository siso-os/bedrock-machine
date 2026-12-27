"""Read-only PostgreSQL pre-flight planner producing deterministic store_plan JSON.

The canonical JSON bytes written by ``write_plan`` hash directly to
``store_plan_digest`` (SHA-256 hex), matching ``erp_switch``'s verification of
``sha256_file(store_plan)``.
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import shutil
import subprocess
from typing import Any, Dict, Iterable, List, Optional

from ..pg_recovery.logical import canonical
from ..pg_recovery.pg import Pg, run as pg_run
from ..release_receiver.errors import Refused
from ..release_receiver.trust import strict_json, whole

PLAN_SCHEMA = "siso.pg-store-plan/1"
DEFAULT_MAX_ARCHIVE_LAG_SECONDS = 300
DEFAULT_WAL_SEGMENT_RESERVE = 4

SETTINGS_QUERY = """
SELECT json_build_object(
  'system_identifier', (SELECT system_identifier::text FROM pg_control_system()),
  'timeline', (SELECT timeline_id FROM pg_control_checkpoint()),
  'database', current_database(),
  'fsync', current_setting('fsync'),
  'full_page_writes', current_setting('full_page_writes'),
  'archive_mode', current_setting('archive_mode'),
  'data_directory', current_setting('data_directory'),
  'external_tablespaces', coalesce(
    (SELECT json_agg(spcname ORDER BY spcname) FROM pg_tablespace
     WHERE spcname NOT IN ('pg_default', 'pg_global')),
    '[]'::json
  )
)
"""

CAPACITY_QUERY = """
SELECT json_build_object(
  'db_bytes', (SELECT coalesce(sum(pg_database_size(oid)), 0) FROM pg_database)::bigint,
  'wal_dir_bytes', (SELECT coalesce(sum(size), 0) FROM pg_ls_waldir())::bigint,
  'wal_segment_bytes', pg_size_bytes(current_setting('wal_segment_size'))::bigint
)
"""

ARCHIVER_QUERY = """
SELECT json_build_object(
  'archived_count', archived_count::bigint,
  'failed_count', failed_count::bigint,
  'last_archived_wal', last_archived_wal,
  'last_failed_wal', last_failed_wal,
  'last_failed_after_archived', (
    last_failed_time IS NOT NULL AND (last_archived_time IS NULL OR last_failed_time >= last_archived_time)
  ),
  'lag_seconds', CASE
    WHEN last_archived_time IS NULL THEN NULL
    ELSE greatest(0, extract(epoch FROM (now() - last_archived_time))::bigint)
  END
) FROM pg_stat_archiver
"""

LOCKS_QUERY = """
SELECT coalesce(
  json_agg(row_to_json(l) ORDER BY l.pid, l.locktype, l.mode, l.granted, coalesce(l.relation, '')),
  '[]'::json
)
FROM (
  SELECT
    current_database() AS database,
    pid::int AS pid,
    locktype,
    mode,
    granted,
    relation::regclass::text AS relation
  FROM pg_locks
  WHERE database = (SELECT oid FROM pg_database WHERE datname = current_database())
    AND (NOT granted OR mode = 'AccessExclusiveLock')
    AND pid <> pg_backend_pid()
) l
"""


def _read_only_sql(pg: Pg, statement: str) -> str:
    """Execute a strictly read-only SQL query via psql with no password prompts."""
    env = dict(
        PGHOST=str(pg.socket),
        PGPORT=str(pg.port),
        PGUSER=pg.user,
        PGDATABASE=pg.database,
        PGCLIENTENCODING="UTF8",
        PGOPTIONS="-c search_path=pg_catalog -c default_transaction_read_only=on",
    )
    raw = pg_run(
        "psql",
        "--no-password",
        "-XqAt",
        "-v",
        "ON_ERROR_STOP=1",
        "-c",
        statement,
        env=env,
        output=subprocess.PIPE,
    )
    return raw.decode("utf-8").strip() if raw is not None else ""


def _read_only_json(pg: Pg, statement: str) -> Any:
    import json

    raw = _read_only_sql(pg, statement)
    return json.loads(raw)


def _require_nonneg_int(value: Any, name: str) -> int:
    if not whole(value):
        raise Refused("invalid_plan_number", field=name)
    return value


def check_capacity(
    *,
    free_bytes: int,
    db_bytes: int,
    candidate_bytes: int,
    wal_backlog_bytes: int,
    restore_bytes: Optional[int] = None,
    wal_dir_bytes: int = 0,
    wal_segment_bytes: int = 0,
    wal_segment_reserve: int = DEFAULT_WAL_SEGMENT_RESERVE,
) -> Dict[str, Any]:
    """Require space for 2x copies + candidate + isolated restore + WAL backlog."""
    free_b = _require_nonneg_int(free_bytes, "free_bytes")
    db_b = _require_nonneg_int(db_bytes, "db_bytes")
    cand_b = _require_nonneg_int(candidate_bytes, "candidate_bytes")
    backlog_b = _require_nonneg_int(wal_backlog_bytes, "wal_backlog_bytes")
    wal_dir_b = _require_nonneg_int(wal_dir_bytes, "wal_dir_bytes")
    wal_seg_b = _require_nonneg_int(wal_segment_bytes, "wal_segment_bytes")
    reserve_count = _require_nonneg_int(wal_segment_reserve, "wal_segment_reserve")
    rest_b = db_b if restore_bytes is None else _require_nonneg_int(restore_bytes, "restore_bytes")
    if db_b == 0:
        raise Refused("invalid_plan_number", field="db_bytes")

    effective_wal_bytes = backlog_b + wal_dir_b + reserve_count * wal_seg_b
    required_bytes = 2 * db_b + cand_b + rest_b + effective_wal_bytes
    shortfall_bytes = max(0, required_bytes - free_b)
    ok = free_b >= required_bytes
    return {
        "name": "capacity",
        "ok": ok,
        "reason": "" if ok else "insufficient_capacity",
        "db_bytes": db_b,
        "copies_bytes": 2 * db_b,
        "candidate_bytes": cand_b,
        "restore_bytes": rest_b,
        "wal_backlog_bytes": backlog_b,
        "wal_dir_bytes": wal_dir_b,
        "wal_segment_bytes": wal_seg_b,
        "effective_wal_bytes": effective_wal_bytes,
        "required_bytes": required_bytes,
        "free_bytes": free_b,
        "shortfall_bytes": shortfall_bytes,
    }


def check_wal_and_settings(
    settings: Dict[str, Any],
) -> List[Dict[str, Any]]:
    """Verify fsync=on, full_page_writes=on, archive_mode=on, and no external tablespaces."""
    checks: List[Dict[str, Any]] = []
    for key in ("archive_mode", "fsync", "full_page_writes"):
        raw = settings.get(key)
        value = str(raw).lower() if isinstance(raw, str) else ""
        ok = value == "on"
        checks.append({
            "name": f"setting_{key}",
            "ok": ok,
            "reason": "" if ok else f"{key}_not_on",
            "expected": "on",
            "actual": value,
        })
    external = settings.get("external_tablespaces") or []
    if not isinstance(external, list):
        raise Refused("invalid_tablespace_list")
    external_sorted = sorted(str(name) for name in external)
    ok = len(external_sorted) == 0
    checks.append({
        "name": "tablespaces_local",
        "ok": ok,
        "reason": "" if ok else "external_tablespaces_present",
        "external_tablespaces": external_sorted,
    })
    return checks


def check_archiver_lag(
    archiver: Dict[str, Any],
    *,
    max_archive_lag_seconds: int = DEFAULT_MAX_ARCHIVE_LAG_SECONDS,
    require_archived_wal: bool = True,
) -> Dict[str, Any]:
    """Verify pg_stat_archiver shows healthy, low-lag WAL archiving."""
    max_lag = _require_nonneg_int(max_archive_lag_seconds, "max_archive_lag_seconds")
    archived_count = _require_nonneg_int(archiver.get("archived_count", 0), "archived_count")
    failed_count = _require_nonneg_int(archiver.get("failed_count", 0), "failed_count")
    last_archived_wal = archiver.get("last_archived_wal")
    last_failed_wal = archiver.get("last_failed_wal")
    last_failed_after = bool(archiver.get("last_failed_after_archived", False))
    lag_seconds = archiver.get("lag_seconds")
    if lag_seconds is not None:
        lag_seconds = _require_nonneg_int(lag_seconds, "lag_seconds")

    reason = ""
    if last_failed_after:
        reason = "archiver_failure_after_last_archive"
    elif archived_count == 0 and failed_count > 0:
        reason = "archiver_failed_with_no_success"
    elif lag_seconds is None and require_archived_wal:
        reason = "no_archived_wal_yet"
    elif lag_seconds is not None and lag_seconds > max_lag:
        reason = "archiver_lag_exceeded"

    return {
        "name": "archiver_lag",
        "ok": reason == "",
        "reason": reason,
        "archived_count": archived_count,
        "failed_count": failed_count,
        "last_archived_wal": None if last_archived_wal is None else str(last_archived_wal),
        "last_failed_wal": None if last_failed_wal is None else str(last_failed_wal),
        "last_failed_after_archived": last_failed_after,
        "lag_seconds": lag_seconds,
        "max_archive_lag_seconds": max_lag,
        "require_archived_wal": bool(require_archived_wal),
    }


def check_locks(
    locks: Iterable[Dict[str, Any]],
    *,
    current_database: str,
    max_waiting_locks: int = 0,
    max_exclusive_locks: int = 0,
) -> Dict[str, Any]:
    """Evaluate pg_locks strictly filtered to ``current_database``."""
    if not isinstance(current_database, str) or not current_database:
        raise Refused("invalid_database_name")
    max_wait = _require_nonneg_int(max_waiting_locks, "max_waiting_locks")
    max_excl = _require_nonneg_int(max_exclusive_locks, "max_exclusive_locks")

    scoped: List[Dict[str, Any]] = []
    ignored_other_db = 0
    for row in locks:
        if not isinstance(row, dict):
            raise Refused("invalid_lock_row")
        row_db = row.get("database")
        if row_db is not None and row_db != current_database:
            ignored_other_db += 1
            continue
        scoped.append({
            "database": current_database,
            "pid": int(row["pid"]) if row.get("pid") is not None else 0,
            "locktype": str(row.get("locktype", "")),
            "mode": str(row.get("mode", "")),
            "granted": bool(row.get("granted", False)),
            "relation": None if row.get("relation") is None else str(row.get("relation")),
        })

    waiting = [r for r in scoped if not r["granted"]]
    exclusive = [r for r in scoped if r["mode"] == "AccessExclusiveLock"]
    blocking = sorted(
        {
            (r["pid"], r["locktype"], r["mode"], r["granted"], r["relation"] or ""): r
            for r in waiting + exclusive
        }.values(),
        key=lambda r: (r["pid"], r["locktype"], r["mode"], r["granted"], r["relation"] or ""),
    )

    reason = ""
    if len(waiting) > max_wait:
        reason = "waiting_locks_present"
    elif len(exclusive) > max_excl:
        reason = "exclusive_locks_present"

    return {
        "name": "locks",
        "ok": reason == "",
        "reason": reason,
        "database": current_database,
        "waiting_count": len(waiting),
        "exclusive_count": len(exclusive),
        "ignored_other_database_count": ignored_other_db,
        "max_waiting_locks": max_wait,
        "max_exclusive_locks": max_excl,
        "blocking": blocking,
    }


def _existing_ancestor(path: Path) -> Path:
    candidate = path.resolve()
    while not candidate.exists():
        parent = candidate.parent
        if parent == candidate:
            raise Refused("target_path_missing")
        candidate = parent
    return candidate


def collect_facts(
    pg: Pg,
    *,
    target_dir: Path,
    candidate_bytes: int,
    wal_backlog_bytes: int,
    restore_bytes: Optional[int] = None,
) -> Dict[str, Any]:
    """Read live cluster facts strictly in read-only transactions."""
    _require_nonneg_int(candidate_bytes, "candidate_bytes")
    _require_nonneg_int(wal_backlog_bytes, "wal_backlog_bytes")
    if restore_bytes is not None:
        _require_nonneg_int(restore_bytes, "restore_bytes")

    settings = _read_only_json(pg, SETTINGS_QUERY)
    capacity = _read_only_json(pg, CAPACITY_QUERY)
    archiver = _read_only_json(pg, ARCHIVER_QUERY)
    locks = _read_only_json(pg, LOCKS_QUERY)

    probe_dir = _existing_ancestor(target_dir)
    data_dir = Path(settings["data_directory"]).resolve()
    isolated = not probe_dir.is_relative_to(data_dir)
    free_bytes = shutil.disk_usage(probe_dir).free

    return {
        "database": settings["database"],
        "system_identifier": str(settings["system_identifier"]),
        "timeline": int(settings["timeline"]),
        "settings": {
            "fsync": settings["fsync"],
            "full_page_writes": settings["full_page_writes"],
            "archive_mode": settings["archive_mode"],
            "external_tablespaces": list(settings.get("external_tablespaces") or []),
            "target_isolated_from_data_dir": isolated,
        },
        "capacity": {
            "free_bytes": int(free_bytes),
            "db_bytes": int(capacity["db_bytes"]),
            "candidate_bytes": candidate_bytes,
            "restore_bytes": int(capacity["db_bytes"]) if restore_bytes is None else restore_bytes,
            "wal_backlog_bytes": wal_backlog_bytes,
            "wal_dir_bytes": int(capacity["wal_dir_bytes"]),
            "wal_segment_bytes": int(capacity["wal_segment_bytes"]),
        },
        "archiver": {
            "archived_count": int(archiver["archived_count"]),
            "failed_count": int(archiver["failed_count"]),
            "last_archived_wal": archiver["last_archived_wal"],
            "last_failed_wal": archiver["last_failed_wal"],
            "last_failed_after_archived": bool(archiver["last_failed_after_archived"]),
            "lag_seconds": None if archiver["lag_seconds"] is None else int(archiver["lag_seconds"]),
        },
        "locks": locks,
    }


def build_store_plan(
    facts: Dict[str, Any],
    *,
    max_archive_lag_seconds: int = DEFAULT_MAX_ARCHIVE_LAG_SECONDS,
    max_waiting_locks: int = 0,
    max_exclusive_locks: int = 0,
    require_archived_wal: bool = True,
) -> Dict[str, Any]:
    """Build a deterministic, read-only ``store_plan`` dict from collected facts."""
    database = str(facts["database"])
    if not database:
        raise Refused("invalid_database_name")
    system_identifier = str(facts.get("system_identifier", ""))
    timeline = int(facts.get("timeline", 0))

    raw_settings = facts["settings"]
    raw_cap = facts["capacity"]
    raw_arch = facts["archiver"]
    raw_locks = facts.get("locks", [])

    cap_check = check_capacity(
        free_bytes=raw_cap["free_bytes"],
        db_bytes=raw_cap["db_bytes"],
        candidate_bytes=raw_cap["candidate_bytes"],
        wal_backlog_bytes=raw_cap["wal_backlog_bytes"],
        restore_bytes=raw_cap.get("restore_bytes"),
        wal_dir_bytes=raw_cap.get("wal_dir_bytes", 0),
        wal_segment_bytes=raw_cap.get("wal_segment_bytes", 0),
    )
    settings_checks = check_wal_and_settings(raw_settings)
    isolated = bool(raw_settings.get("target_isolated_from_data_dir", True))
    isolation_check = {
        "name": "target_isolated",
        "ok": isolated,
        "reason": "" if isolated else "target_inside_data_directory",
    }
    arch_check = check_archiver_lag(
        raw_arch,
        max_archive_lag_seconds=max_archive_lag_seconds,
        require_archived_wal=require_archived_wal,
    )
    lock_check = check_locks(
        raw_locks,
        current_database=database,
        max_waiting_locks=max_waiting_locks,
        max_exclusive_locks=max_exclusive_locks,
    )

    checks = sorted(
        [cap_check, *settings_checks, isolation_check, arch_check, lock_check],
        key=lambda item: item["name"],
    )
    blocking_reasons = sorted(item["reason"] for item in checks if not item["ok"])

    return {
        "schema": PLAN_SCHEMA,
        "read_only": True,
        "database": database,
        "system_identifier": system_identifier,
        "timeline": timeline,
        "ok": len(blocking_reasons) == 0,
        "blocking_reasons": blocking_reasons,
        "settings": {
            "fsync": str(raw_settings.get("fsync", "")).lower(),
            "full_page_writes": str(raw_settings.get("full_page_writes", "")).lower(),
            "archive_mode": str(raw_settings.get("archive_mode", "")).lower(),
            "external_tablespaces": sorted(str(t) for t in (raw_settings.get("external_tablespaces") or [])),
            "target_isolated_from_data_dir": isolated,
        },
        "capacity": {
            "db_bytes": cap_check["db_bytes"],
            "copies_bytes": cap_check["copies_bytes"],
            "candidate_bytes": cap_check["candidate_bytes"],
            "restore_bytes": cap_check["restore_bytes"],
            "wal_backlog_bytes": cap_check["wal_backlog_bytes"],
            "wal_dir_bytes": cap_check["wal_dir_bytes"],
            "wal_segment_bytes": cap_check["wal_segment_bytes"],
            "effective_wal_bytes": cap_check["effective_wal_bytes"],
            "required_bytes": cap_check["required_bytes"],
            "free_bytes": cap_check["free_bytes"],
            "shortfall_bytes": cap_check["shortfall_bytes"],
        },
        "archiver": {
            "archived_count": arch_check["archived_count"],
            "failed_count": arch_check["failed_count"],
            "last_archived_wal": arch_check["last_archived_wal"],
            "last_failed_wal": arch_check["last_failed_wal"],
            "last_failed_after_archived": arch_check["last_failed_after_archived"],
            "lag_seconds": arch_check["lag_seconds"],
            "max_archive_lag_seconds": arch_check["max_archive_lag_seconds"],
        },
        "locks": {
            "database": lock_check["database"],
            "waiting_count": lock_check["waiting_count"],
            "exclusive_count": lock_check["exclusive_count"],
            "ignored_other_database_count": lock_check["ignored_other_database_count"],
            "blocking": lock_check["blocking"],
        },
        "checks": checks,
    }


def plan_bytes(plan: Dict[str, Any]) -> bytes:
    """Canonical deterministic UTF-8 JSON bytes for a ``store_plan``."""
    raw = canonical(plan)
    # Confirm strict_json round-trip compatibility (no floats, no duplicates).
    strict_json(raw)
    return raw


def plan_digest(plan: Dict[str, Any]) -> str:
    """Stable SHA-256 hex digest over ``plan_bytes(plan)``."""
    return hashlib.sha256(plan_bytes(plan)).hexdigest()


def write_plan(path: Path, plan: Dict[str, Any]) -> str:
    """Atomically persist canonical ``store_plan`` bytes and return its SHA-256 digest."""
    target = Path(path)
    if target.is_symlink():
        raise Refused("symlink_refused")
    raw = plan_bytes(plan)
    digest = hashlib.sha256(raw).hexdigest()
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
    return digest
