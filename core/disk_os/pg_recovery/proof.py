"""RecoverySet.v1 binds one verified logical dump, base, WAL and immutable side files."""
from __future__ import annotations

import hashlib
from pathlib import Path
import re
import shutil

from ..release_receiver.disk import Disk, sha256_file
from ..release_receiver.errors import Refused
from ..release_receiver.trust import NAME, strict_json, whole
from .logical import canonical, publish, snapshot
from .pg import Pg
from .physical import backup, verify_physical

SHA = re.compile("[0-9a-f]{64}")
NAME_OF_SET = "RecoverySet.v1.json"


def digest(data: dict) -> str:
    return hashlib.sha256(canonical(data)).hexdigest()


def checkpoint(root: Path) -> dict:
    doc = strict_json((root / "checkpoint.json").read_bytes())
    if set(doc) != {"objects", "sidecars"} or not all(isinstance(v, dict) and v for v in doc.values()):
        raise Refused("incomplete_checkpoint")
    for kind, entries in doc.items():
        for name, info in entries.items():
            path = root / kind / name
            if not NAME.fullmatch(name) or path.is_symlink() or (root / kind).is_symlink():
                raise Refused("invalid_checkpoint_path")
            if kind == "objects":
                if (not isinstance(info, dict) or set(info) != {"version", "sha256"}
                        or not isinstance(info["version"], str) or not NAME.fullmatch(info["version"])):
                    raise Refused("object_version_missing")
                path, info = path / info["version"], info["sha256"]
            if path.is_symlink() or not path.is_file() or sha256_file(path) != info:
                raise Refused("checkpoint_bytes_differ")
    return doc


def capacity(free: int, size: int, candidate: int, backlog: int) -> int:
    if not all(whole(n) for n in (free, size, candidate, backlog)) or not size:
        raise Refused("invalid_capacity")
    required = 2 * size + candidate + size + backlog
    if free < required:
        raise Refused("insufficient_capacity", required_bytes=required)
    return required


def preflight(pg: Pg, folder: Path, archive: Path, candidate: int, backlog: int, synchronous: bool):
    # This verifier proves local replay only. A replication claim needs
    # independent evidence for the synchronous peers and their flush positions.
    if synchronous is not False:
        raise Refused("synchronous_durability_unverified")
    if folder.exists() or not archive.is_dir() or not folder.parent.is_dir():
        raise Refused("fresh_destination_and_archive_required")
    facts = pg.record("""
        SELECT json_build_object(
          'size', (SELECT sum(pg_database_size(oid)) FROM pg_database)::bigint,
          'wal', (SELECT coalesce(sum(size),0) FROM pg_ls_waldir())::bigint,
          'segment', pg_size_bytes(current_setting('wal_segment_size')),
          'data', current_setting('data_directory'))
        WHERE current_setting('archive_mode') = 'on' AND current_setting('fsync') = 'on'
          AND current_setting('full_page_writes') = 'on'
          AND NOT EXISTS (SELECT FROM pg_tablespace WHERE spcname NOT IN ('pg_default','pg_global'))
          AND to_regclass('public.bedrock_recovery_probe') IS NOT NULL
    """)
    data = Path(facts["data"]).resolve()
    if any(path.resolve().is_relative_to(data) for path in (folder, archive)) or folder.resolve().is_relative_to(archive.resolve()):
        raise Refused("isolated_destination_required")
    required = capacity(shutil.disk_usage(folder.parent).free, facts["size"], candidate,
                        backlog + facts["wal"] + 4 * facts["segment"])
    return {"required_bytes": required, **pg.identity()}


def capture(pg: Pg, folder: Path, archive: Path, files: Path, *, candidate: int, backlog: int,
            synchronous=False, dry_run=False) -> dict:
    plan = preflight(pg, folder, archive, candidate, backlog, synchronous)
    bound = checkpoint(files)
    if dry_run:
        return {"action": "would_prove", **plan}
    plan.pop("required_bytes")
    folder.mkdir(mode=0o700)
    Disk().sync_path(folder.parent)
    logical = snapshot(pg, folder)
    physical = backup(pg, folder, archive, plan, digest(bound))
    if pg.identity() != plan or checkpoint(files) != bound:
        raise Refused("checkpoint_changed")
    record = {"schema": "RecoverySet.v1", "durability": "local", "logical": logical, **physical,
              "checkpoint": bound, "checkpoint_sha256": digest(bound)}
    receipt = publish(folder / NAME_OF_SET, record)
    return {"action": "proved", "recovery_set_digest": receipt, **plan,
            "restore_point": record["restore_point"], "lsn": record["lsn"], "wal_through": record["wal_through"]}


def verify_binding(pg: Pg, record: dict, files: Path):
    if (record["schema"] != "RecoverySet.v1" or record["durability"] != "local"
            or not pg.identity().items() <= record.items()):
        raise Refused("wrong_recovery_primary")
    if record["checkpoint"] != checkpoint(files) or record["checkpoint_sha256"] != digest(record["checkpoint"]):
        raise Refused("checkpoint_changed")
    point = record["restore_point"]
    if not re.fullmatch("proof_[0-9a-f]{24}", point):
        raise Refused("invalid_restore_point")
    payload = bytes.fromhex(pg.sql(f"""
        SELECT encode(payload,'hex') FROM public.bedrock_recovery_probe WHERE restore_point = '{point}'
    """))
    if (len(payload) != 64 or hashlib.sha256(payload).hexdigest() != record["payload_sha256"]
            or payload[32:].hex() != record["checkpoint_sha256"]):
        raise Refused("checkpoint_not_on_primary")


def verify_set(pg: Pg, folder: Path, files: Path, expected: str) -> dict:
    raw = (folder / NAME_OF_SET).read_bytes()
    record = strict_json(raw)
    if raw != canonical(record) or digest(record) != expected:
        raise Refused("wrong_recovery_set")
    verify_binding(pg, record, files)
    for name, key in (("logical.dump", "dump"), ("inventory.json", "inventory"), ("contents.json", "contents")):
        if sha256_file(folder / name) != record["logical"][key + "_sha256"]:
            raise Refused("logical_digest_differs")
    verify_physical(folder, record)
    return record
