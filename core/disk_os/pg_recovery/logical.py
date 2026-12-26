"""Custom-format snapshot and independent logical readback."""
from __future__ import annotations

from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import tempfile

from ..release_receiver.disk import Disk, sha256_file
from ..release_receiver.errors import Refused
from .pg import Pg, disposable


@contextmanager
def partial(path: Path):
    with tempfile.NamedTemporaryFile(dir=path.parent, suffix=".partial", delete=False) as out:
        try:
            yield out
            out.flush()
            os.fsync(out.fileno())
            Disk().rename(Path(out.name), path)
        finally:
            Path(out.name).unlink(missing_ok=True)


def canonical(record) -> bytes:
    return json.dumps(record, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def publish(path: Path, record: dict) -> str:
    with partial(path) as out:
        out.write(canonical(record))
    return sha256_file(path)


def inventory(pg: Pg):
    # Deliberately exclude password verifiers and connection settings.
    return pg.record("""
        SELECT json_build_object(
          'roles', (SELECT json_agg(r ORDER BY rolname) FROM
            (SELECT rolname, rolsuper, rolinherit, rolcreaterole, rolcreatedb, rolcanlogin,
                    rolreplication, rolbypassrls FROM pg_roles) r),
          'memberships', (SELECT json_agg(m ORDER BY parent, child) FROM
            (SELECT pg_get_userbyid(roleid) AS parent, pg_get_userbyid(member) AS child,
                    admin_option, inherit_option, set_option FROM pg_auth_members) m),
          'databases', (SELECT json_agg(datname ORDER BY datname) FROM pg_database),
          'tablespaces', (SELECT json_agg(spcname ORDER BY spcname) FROM pg_tablespace),
          'schemas', (SELECT json_agg(nspname ORDER BY nspname) FROM pg_namespace
                      WHERE nspname !~ '^pg_temp_|^pg_toast_temp_'))
    """)


def fingerprints(pg: Pg, scratch: Path) -> dict:
    schema = pg.command("pg_dump", "--schema-only", "--no-owner", "--no-privileges")
    # Recent pg_dump versions choose a fresh psql restriction key on each run.
    schema = re.sub(rb"(?m)^\\(?:un)?restrict [A-Za-z0-9]+$", b"", schema)
    names = pg.sql("""
        SELECT coalesce(json_agg(format('%I.%I', nspname, relname) ORDER BY nspname, relname), '[]')
        FROM pg_class JOIN pg_namespace ON relnamespace = pg_namespace.oid
        WHERE relkind IN ('r','m') AND nspname !~ '^pg_' AND nspname <> 'information_schema'
    """)
    tables = {}
    for name in json.loads(names):
        # One escaped COPY line per tuple. ONLY avoids counting inherited rows
        # twice. Ordering the entire value preserves duplicates without a key.
        with tempfile.TemporaryFile(dir=scratch) as rows:
            pg.sql(f'COPY (SELECT t::text AS value FROM ONLY {name} t ORDER BY t::text COLLATE "C") TO STDOUT',
                   output=rows)
            rows.seek(0)
            digest, count = hashlib.sha256(), 0
            for block in iter(lambda: rows.read(1 << 20), b""):
                count += block.count(b"\n")
                digest.update(block)
            tables[name] = {"rows": count, "sha256": digest.hexdigest()}
    return {"schema_sha256": hashlib.sha256(schema).hexdigest(), "tables": tables}


def snapshot(pg: Pg, folder: Path) -> dict:
    globals_before = inventory(pg)
    before = fingerprints(pg, folder)
    path = folder / "logical.dump"
    with partial(path) as out:
        pg.command("pg_dump", "--format=custom", output=out)
    digest = sha256_file(path)
    with disposable(folder, pg.user) as empty:
        empty.command("pg_restore", "--exit-on-error", "--no-owner", "--no-privileges",
                      "--dbname=postgres", path)
        if fingerprints(empty, folder) != before or inventory(pg) != globals_before or sha256_file(path) != digest:
            raise Refused("logical_readback_differs")
    return {"dump_sha256": digest, "inventory_sha256": publish(folder / "inventory.json", globals_before),
            "contents_sha256": publish(folder / "contents.json", before)}
