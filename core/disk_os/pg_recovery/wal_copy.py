"""PostgreSQL archive_command / restore_command helper, also usable without a package install."""
import os
from pathlib import Path
import shutil
import sys
import tempfile


def transfer(action, folder, name, path):
    if Path(name).name != name or name in ("", ".", ".."):
        raise ValueError("invalid archive name")
    if action == "restore":
        shutil.copyfile(folder / name, path)
        return
    if action != "archive":
        raise ValueError("invalid action")
    # Never replace a segment already protected, even after an archiver restart.
    with tempfile.NamedTemporaryFile(dir=folder) as partial:
        with path.open("rb") as source:
            shutil.copyfileobj(source, partial)
        partial.flush()
        os.fsync(partial.fileno())
        try:
            os.link(partial.name, folder / name)
        except FileExistsError:
            import filecmp
            if not filecmp.cmp(partial.name, folder / name, shallow=False):
                raise
        fd = os.open(folder, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


if __name__ == "__main__":
    transfer(sys.argv[1], Path(sys.argv[2]), sys.argv[3], Path(sys.argv[4]))
