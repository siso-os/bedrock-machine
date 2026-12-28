"""Cooperative, contiguous CPU reservations for jobs on one host."""
from __future__ import annotations

from contextlib import contextmanager, ExitStack
import fcntl
import os
from pathlib import Path
import stat
from typing import Iterator


class CapacityError(RuntimeError):
    """The request cannot fit alongside existing reservations."""


def private_dir(path: Path) -> Path:
    path = Path(path)
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise ValueError("a private state directory is required")
    return path


@contextmanager
def locked(path: Path, *, blocking: bool = True) -> Iterator[None]:
    """Keep lock files in place. Unlinking one could let two owners lock different inodes."""
    fd = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.geteuid():
            raise ValueError("unsafe lock file")
        fcntl.flock(fd, fcntl.LOCK_EX | (0 if blocking else fcntl.LOCK_NB))
        yield
    finally:
        os.close(fd)


class CpuPool:
    """Reserve IDs from first through first + count - 1. The caller applies the cpuset."""

    def __init__(self, directory: Path, count: int, *, first: int = 0):
        if type(first) is not int or first < 0 or type(count) is not int or count < 1:
            raise ValueError("invalid CPU range")
        self.directory = private_dir(directory)
        self.cpus = range(first, first + count)

    @contextmanager
    def acquire(self, width: int) -> Iterator[str]:
        """Hold a whole range until context exit or process death, including SIGKILL."""
        if type(width) is not int or width < 1:
            raise ValueError("width must be a positive integer")
        if width > len(self.cpus):
            raise CapacityError("request exceeds pool size")
        with ExitStack() as lanes:
            with locked(self.directory / "pool.lock"):
                start = self.cpus.start
                for cpu in self.cpus:
                    try:
                        lanes.enter_context(locked(self.directory / f"cpu-{cpu}.lock", blocking=False))
                    except BlockingIOError:
                        lanes.close()
                        start = cpu + 1
                        continue
                    if cpu - start + 1 == width:
                        break
                else:
                    raise CapacityError("no contiguous CPU range available")
            yield str(start) if width == 1 else f"{start}-{cpu}"
