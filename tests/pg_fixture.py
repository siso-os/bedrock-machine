"""Real PostgreSQL 16 or newer, isolated by a private temporary Unix socket."""
import atexit
from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "core"))
from disk_os.pg_recovery.pg import binaries, disposable, init_cluster, transfer_command
from disk_os.pg_recovery.physical import PROBE_TABLE
from disk_os.pg_recovery.proof import capture


def side_files(folder):
    obj = folder / "objects/blob/v1"
    side = folder / "sidecars/index"
    for path in (obj, side):
        path.parent.mkdir(parents=True)
        path.write_bytes(path.name.encode())
    doc = {"objects": {"blob": {"version": "v1", "sha256": hashlib.sha256(obj.read_bytes()).hexdigest()}},
           "sidecars": {"index": hashlib.sha256(side.read_bytes()).hexdigest()}}
    (folder / "checkpoint.json").write_text(json.dumps(doc))


_own_templates = None


def template(user="operator") -> Path:
    """One initialized, never started cluster to clone. tests/run.py names a folder that all its parts share."""
    global _own_templates
    shared = os.environ.get("BEDROCK_TEST_PG_TEMPLATES") or _own_templates
    if not shared:
        shared = _own_templates = tempfile.mkdtemp(prefix="pg-templates-")
        atexit.register(shutil.rmtree, shared, ignore_errors=True)
    key = hashlib.sha256(f"{binaries()}\0{user}".encode()).hexdigest()[:16]
    ready = Path(shared) / key
    with open(Path(shared) / f"{key}.lock", "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if not ready.exists():
            building = Path(shared) / f"{key}.building"
            shutil.rmtree(building, ignore_errors=True)
            init_cluster(building, user)
            building.rename(ready)  # only a finished cluster gets the name
    return ready


@contextmanager
def primary():
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp).resolve()
        archive = root / "archive"
        archive.mkdir(mode=0o700)
        side_files(root / "files")
        settings = {"archive_mode": "on", "archive_command": transfer_command(archive, "archive")}
        with disposable(root, "operator", template=template(), settings=settings) as pg:
            pg.sql(PROBE_TABLE)
            pg.sql("""CREATE TABLE public.items (id int, value bytea);
                      INSERT INTO public.items VALUES (1, decode('00ff', 'hex')), (1, NULL), (1, NULL)""")
            yield pg, root


def proof(pg, root):
    return capture(pg, root / "proof", root / "archive", root / "files",
                   candidate=1024, backlog=1024)["recovery_set_digest"]
