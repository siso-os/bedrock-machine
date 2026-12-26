"""Prove recovery from a physical base plus an unbroken, identified WAL range."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
import secrets
import struct
import time

from ..release_receiver.disk import Disk, sha256_file
from ..release_receiver.errors import Refused
from ..release_receiver.trust import whole
from .pg import Pg, disposable, run, transfer_command

PROBE_TABLE = """CREATE TABLE public.bedrock_recovery_probe (
    restore_point text PRIMARY KEY, payload bytea NOT NULL
)"""


def position(lsn: str) -> int:
    if not re.fullmatch(r"[0-9A-F]{1,8}/[0-9A-F]{1,8}", lsn):
        raise Refused("invalid_lsn")
    high, low = lsn.split("/")
    return (int(high, 16) << 32) + int(low, 16)


def segments(record: dict) -> list[str]:
    size, timeline = record["segment_bytes"], record["timeline"]
    if not whole(size, 1 << 20, 1 << 30) or size & (size - 1) or not whole(timeline, 1, 0xffffffff):
        raise Refused("invalid_wal_geometry")
    start, end, target, through = (position(record[key]) for key in ("start_lsn", "end_lsn", "lsn", "wal_through"))
    if not start < end < target <= through:
        raise Refused("invalid_wal_range")
    per_log = (1 << 32) // size
    first, last = start // size, (through - 1) // size
    if last - first > 1_000_000:
        raise Refused("wal_range_too_large")
    return [f"{timeline:08X}{i // per_log:08X}{i % per_log:08X}" for i in range(first, last + 1)]


def segment_hash(path: Path, record: dict) -> str:
    size = record["segment_bytes"]
    if path.is_symlink() or not path.is_file() or path.stat().st_size != size:
        raise Refused("wal_length_or_gap")
    with path.open("rb") as handle:
        # XLogLongPageHeaderData on little-endian, 64-bit PostgreSQL 16.
        flags, timeline, address, system, segment_size = struct.unpack("<2xHIQ8xQI", handle.read(36))
    offset = (int(path.name[8:16], 16) << 32) + int(path.name[16:], 16) * size
    if (not flags & 2 or timeline != record["timeline"] or address != offset
            or str(system) != record["system_identifier"] or segment_size != size):
        raise Refused("wrong_wal_header")
    return sha256_file(path)


def base_range(base: Path, timeline: int) -> dict:
    manifest = base / "backup_manifest"
    ranges = json.loads(manifest.read_bytes())["WAL-Ranges"]
    if len(ranges) != 1 or ranges[0]["Timeline"] != timeline:
        raise Refused("wrong_backup_timeline")
    return {"start_lsn": ranges[0]["Start-LSN"], "end_lsn": ranges[0]["End-LSN"],
            "manifest_sha256": sha256_file(manifest)}


def verify_physical(folder: Path, record: dict) -> None:
    base, wal = folder / "base", folder / "wal"
    if not base_range(base, record["timeline"]).items() <= record.items():
        raise Refused("wrong_physical_base")
    expected = segments(record)
    if sorted(record["wal"]) != expected:
        raise Refused("wal_range_differs")
    for name in expected:
        if segment_hash(wal / name, record) != record["wal"][name]:
            raise Refused("wal_digest_differs")
    run("pg_verifybackup", "--wal-directory", wal, base)


def replay(pg: Pg, folder: Path, record: dict, payload: bytes) -> None:
    limits = pg.record("""
        SELECT json_object_agg(name, setting) FROM pg_settings
        WHERE name IN ('max_connections', 'max_worker_processes', 'max_wal_senders',
                       'max_prepared_transactions', 'max_locks_per_transaction')
    """)
    limits.update(restore_command=transfer_command(folder / "wal", "restore"),
                  recovery_target_name=record["restore_point"], recovery_target_action="pause",
                  recovery_target_timeline=record["timeline"], hot_standby="on", archive_mode="off")
    with disposable(folder, pg.user, pg.database, base=folder / "base", settings=limits) as restored:
        deadline = time.monotonic() + 45
        while restored.sql("SELECT pg_get_wal_replay_pause_state()") != "paused":
            if time.monotonic() >= deadline:
                raise Refused("target_not_reached")
            time.sleep(0.05)
        actual = restored.sql(f"""
            SELECT encode(payload, 'hex') FROM public.bedrock_recovery_probe, pg_control_system()
            WHERE restore_point = '{record["restore_point"]}' AND pg_is_in_recovery()
              AND system_identifier::text = '{record["system_identifier"]}'
              AND pg_last_wal_replay_lsn() = '{record["lsn"]}'::pg_lsn
        """)
        if actual != payload.hex():
            raise Refused("post_backup_transaction_missing")


def backup(pg: Pg, folder: Path, archive: Path, identity: dict, checkpoint_digest: str) -> dict:
    base, wal = folder / "base", folder / "wal"
    wal.mkdir(mode=0o700)
    pg.command("pg_basebackup", "--pgdata", base, "--wal-method=none", "--checkpoint=fast",
               "--manifest-checksums=SHA256")
    record = {**identity, **base_range(base, identity["timeline"]),
              "segment_bytes": int(pg.sql("SELECT pg_size_bytes(current_setting('wal_segment_size'))"))}
    # Separate sessions force a committed row strictly after the base and
    # before the named restore point. The payload also pins the side files.
    point = "proof_" + secrets.token_hex(12)
    payload = secrets.token_bytes(32) + bytes.fromhex(checkpoint_digest)
    pg.sql(f"INSERT INTO public.bedrock_recovery_probe VALUES ('{point}', decode('{payload.hex()}', 'hex'))")
    record.update(restore_point=point, lsn=pg.sql(f"SELECT pg_create_restore_point('{point}')"),
                  wal_through=pg.sql("SELECT pg_switch_wal()"), payload_sha256=hashlib.sha256(payload).hexdigest())
    deadline = time.monotonic() + 60
    record["wal"] = {}
    for name in segments(record):
        source = archive / name
        while not source.exists():
            if time.monotonic() >= deadline:
                raise Refused("archive_gap")
            time.sleep(0.05)
        digest = segment_hash(source, record)
        Disk().copy_file(source, wal / name)
        record["wal"][name] = digest
    Disk().sync_path(wal)
    verify_physical(folder, record)
    replay(pg, folder, record, payload)
    return record
