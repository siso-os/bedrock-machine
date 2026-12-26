"""Real PostgreSQL 16 or newer, isolated by a private temporary Unix socket."""
from contextlib import contextmanager
import hashlib
import json
from pathlib import Path
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "core"))
from disk_os.pg_recovery.pg import disposable, transfer_command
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


@contextmanager
def primary():
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp).resolve()
        archive = root / "archive"
        archive.mkdir(mode=0o700)
        side_files(root / "files")
        settings = {"archive_mode": "on", "archive_command": transfer_command(archive, "archive")}
        with disposable(root, "operator", settings=settings) as pg:
            pg.sql(PROBE_TABLE)
            pg.sql("""CREATE TABLE public.items (id int, value bytea);
                      INSERT INTO public.items VALUES (1, decode('00ff', 'hex')), (1, NULL), (1, NULL)""")
            yield pg, root


def proof(pg, root):
    return capture(pg, root / "proof", root / "archive", root / "files",
                   candidate=1024, backlog=1024)["recovery_set_digest"]
