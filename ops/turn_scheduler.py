"""Nonblocking, per-host CPU and RAM admission. Units are whole cores and MiB."""
from __future__ import annotations

import argparse
from contextlib import closing, contextmanager
import json
import math
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import time
from typing import Iterator
from uuid import uuid4

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "core"))

from disk_os.telemetry import _p95, _tree

if __package__:
    from .cpu_pool import CapacityError, locked, private_dir
else:
    from cpu_pool import CapacityError, locked, private_dir


def _positive(*values: int) -> None:
    if any(type(n) is not int or not 0 < n < 2**63 for n in values):
        raise ValueError("expected positive integers")


def _identity(pid: int) -> str | None:
    """Distinguish a dead owner from an inaccessible one. Never reclaim on a probe error."""
    _positive(pid)
    try:
        os.kill(pid, 0)
        if sys.platform == "linux":
            # The name can itself contain spaces and parentheses. Field 3 is
            # state, field 22 is the start tick relative to this boot.
            stat = Path(f"/proc/{pid}/stat").read_bytes().rpartition(b")")[2].split()
            if len(stat) < 20 or not stat[19].isdigit():
                raise OSError("invalid process status")
            if stat[0] in (b"Z", b"X"):
                return None
            boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
            return f"{boot}:{int(stat[19])}"
        info = subprocess.run(["ps", "-p", str(pid), "-o", "state=", "-o", "lstart="],
                              capture_output=True, text=True, timeout=2,
                              env={**os.environ, "LC_ALL": "C", "TZ": "UTC"})
        fields = info.stdout.strip().split(maxsplit=1)
        if info.returncode == 0 and len(fields) == 2:
            return None if fields[0].startswith("Z") else fields[1]
    except ProcessLookupError:
        return None
    except FileNotFoundError:
        pass
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return None
    raise OSError("cannot identify lease owner")


class TurnScheduler:
    def __init__(self, directory: Path, budget_cpu: int, budget_ram: int, *, window: int = 5):
        _positive(budget_cpu, budget_ram, window)
        self.directory = private_dir(directory)
        self.budget_cpu, self.budget_ram = budget_cpu, budget_ram
        self.window = window

    @contextmanager
    def _state(self) -> Iterator[sqlite3.Connection]:
        # The flock covers just one decision. SQLite journals each change, including
        # the release and its history sample, as one crash-recoverable transaction.
        path = self.directory / "turns.sqlite"
        with locked(self.directory / "turns.lock"):
            if path.is_symlink() or (path.exists() and path.stat().st_nlink != 1):
                raise ValueError("unsafe scheduler database")
            with closing(sqlite3.connect(path)) as db, db:
                db.row_factory = sqlite3.Row
                db.execute("""CREATE TABLE IF NOT EXISTS jobs(
                    id TEXT PRIMARY KEY, kind TEXT, pid INTEGER, birth TEXT, cpu INTEGER, ram INTEGER,
                    child INTEGER, child_birth TEXT, budget_cpu INTEGER, budget_ram INTEGER)""")
                db.execute("""CREATE TABLE IF NOT EXISTS samples(
                    seq INTEGER PRIMARY KEY, kind TEXT, elapsed REAL, peak_cpu INTEGER, peak_ram INTEGER)""")
                db.execute("BEGIN IMMEDIATE")
                for row in db.execute("SELECT * FROM jobs").fetchall():
                    if _identity(row["pid"]) == row["birth"]:
                        continue
                    if row["child"] and _identity(row["child"]) == row["child_birth"]:
                        continue
                    db.execute("DELETE FROM jobs WHERE id=?", (row["id"],))
                yield db

    def _estimate(self, db: sqlite3.Connection, kind: str) -> dict:
        rows = db.execute("SELECT * FROM samples WHERE kind=? ORDER BY seq DESC LIMIT ?",
                          (kind, self.window)).fetchall()
        if not rows:
            return {}
        return {key: _p95([row[key] for row in rows]) for key in ("elapsed", "peak_cpu", "peak_ram")}

    def acquire(self, kind: str, cpu: int | None = None, ram: int | None = None, *, pid: int | None = None) -> str:
        """Reserve explicit amounts or the per-kind p95. Unknown jobs default to the full budget."""
        if not isinstance(kind, str) or not kind.strip():
            raise ValueError("missing job kind")
        pid = os.getpid() if pid is None else pid
        with self._state() as db:
            birth = _identity(pid)
            if birth is None:
                raise ValueError("owner has exited")
            estimate = self._estimate(db, kind)
            if cpu is None:
                cpu = estimate.get("peak_cpu", self.budget_cpu)
            if ram is None:
                ram = estimate.get("peak_ram", self.budget_ram)
            _positive(cpu, ram)
            jobs = db.execute("SELECT * FROM jobs").fetchall()
            if any((j["budget_cpu"], j["budget_ram"]) != (self.budget_cpu, self.budget_ram) for j in jobs):
                raise CapacityError("active jobs use a different budget")
            if (cpu + sum(j["cpu"] for j in jobs) > self.budget_cpu or
                    ram + sum(j["ram"] for j in jobs) > self.budget_ram):
                raise CapacityError("CPU or RAM budget exceeded")
            lease = uuid4().hex
            db.execute("INSERT INTO jobs VALUES(?,?,?,?,?,?,NULL,NULL,?,?)",
                       (lease, kind, pid, birth, cpu, ram, self.budget_cpu, self.budget_ram))
            return lease

    def release(self, lease: str, *, elapsed: float | None = None,
                peak_cpu: int | None = None, peak_ram: int | None = None) -> bool:
        """Optionally record a complete measurement. Repeated release cannot duplicate a sample."""
        with self._state() as db:
            row = db.execute("SELECT kind FROM jobs WHERE id=?", (lease,)).fetchone()
            if row is None:
                return False
            if any(x is not None for x in (elapsed, peak_cpu, peak_ram)):
                _positive(peak_cpu, peak_ram)
                if type(elapsed) not in (float, int) or not math.isfinite(elapsed) or elapsed < 0:
                    raise ValueError("expected nonnegative elapsed seconds")
                db.execute("INSERT INTO samples(kind,elapsed,peak_cpu,peak_ram) VALUES(?,?,?,?)",
                           (row["kind"], elapsed, peak_cpu, peak_ram))
                db.execute("""DELETE FROM samples WHERE kind=? AND seq NOT IN
                              (SELECT seq FROM samples WHERE kind=? ORDER BY seq DESC LIMIT ?)""",
                           (row["kind"], row["kind"], self.window))
            db.execute("DELETE FROM jobs WHERE id=?", (lease,))
            return True

    def status(self) -> dict:
        with self._state() as db:
            jobs = [dict(row) for row in db.execute("SELECT id,kind,pid,child,cpu,ram FROM jobs")]
            history = {}
            for row in db.execute("SELECT * FROM samples ORDER BY seq"):
                history.setdefault(row["kind"], []).append(
                    {k: row[k] for k in ("elapsed", "peak_cpu", "peak_ram")})
            return {"jobs": jobs, "used_cpu": sum(j["cpu"] for j in jobs), "used_ram": sum(j["ram"] for j in jobs),
                    "history": history, "p95": {k: self._estimate(db, k) for k in history}}

    def run(self, kind: str, command: list[str], cpu: int | None = None, ram: int | None = None) -> int:
        """Run in the foreground. The child cannot exec until its identity is durable."""
        if not command:
            raise ValueError("missing command")
        lease = self.acquire(kind, cpu, ram)
        sample = {}
        try:
            read_fd, write_fd = os.pipe()
            with os.fdopen(read_fd, "rb") as reader, os.fdopen(write_fd, "wb") as writer:
                bootstrap = ("import os,sys; fd=int(sys.argv[1]); go=os.read(fd,1); os.close(fd); "
                             "go and os.execvp(sys.argv[2],sys.argv[2:])")
                argv = [sys.executable, "-IS", "-c", bootstrap, str(read_fd), *command]
                with subprocess.Popen(argv, pass_fds=(read_fd,)) as child:
                    reader.close()
                    try:
                        with self._state() as db:
                            birth = _identity(child.pid)
                            if not birth or not db.execute("UPDATE jobs SET child=?,child_birth=? WHERE id=?",
                                                           (child.pid, birth, lease)).rowcount:
                                raise RuntimeError("lost job reservation")
                        writer.write(b"1")
                        writer.close()
                        sample = _measure(child)
                        return child.returncode
                    finally:
                        writer.close()
        finally:
            self.release(lease, **sample)


def _measure(child: subprocess.Popen) -> dict:
    """Sample the process tree and include wait4 high water RSS for very short jobs."""
    start = previous = time.monotonic()
    last_cpu = peak = 0.0
    memory = 0
    while True:
        pid, status, usage = os.wait4(child.pid, os.WNOHANG)
        if pid:
            child.returncode = os.waitstatus_to_exitcode(status)
            total = usage.ru_utime + usage.ru_stime
            held = usage.ru_maxrss * (1 if sys.platform == "darwin" else 1024)
        else:
            total, held = _tree(child.pid)
        now = time.monotonic()
        memory = max(memory, held)
        if now - previous >= 0.1 and total >= last_cpu:
            peak = max(peak, (total - last_cpu) / (now - previous))
            previous, last_cpu = now, total
        if pid:
            elapsed = max(now - start, 1e-9)
            return {"elapsed": elapsed, "peak_cpu": max(1, math.ceil(max(peak, total / elapsed))),
                    "peak_ram": max(1, math.ceil(memory / 2**20))}
        time.sleep(0.1)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state", type=Path, required=True)
    parser.add_argument("--budget-cpu", type=int, required=True)
    parser.add_argument("--budget-ram", type=int, required=True)
    parser.add_argument("--window", type=int, default=5)
    actions = parser.add_subparsers(dest="action", required=True)
    actions.add_parser("status")
    release = actions.add_parser("release")
    release.add_argument("lease")
    release.add_argument("--elapsed", type=float)
    release.add_argument("--peak-cpu", type=int)
    release.add_argument("--peak-ram", type=int)
    for name in ("acquire", "run"):
        action = actions.add_parser(name)
        action.add_argument("--cpu", type=int)
        action.add_argument("--ram", type=int)
        action.add_argument("kind")
        if name == "run":
            action.add_argument("command", nargs=argparse.REMAINDER)
        else:
            action.add_argument("--pid", type=int, default=os.getppid())
    args = parser.parse_args(argv)
    try:
        scheduler = TurnScheduler(args.state, args.budget_cpu, args.budget_ram, window=args.window)
        if args.action == "status":
            print(json.dumps(scheduler.status(), sort_keys=True))
        elif args.action == "release":
            return 0 if scheduler.release(args.lease, elapsed=args.elapsed, peak_cpu=args.peak_cpu,
                                          peak_ram=args.peak_ram) else 1
        elif args.action == "acquire":
            print(scheduler.acquire(args.kind, args.cpu, args.ram, pid=args.pid))
        else:
            code = scheduler.run(args.kind, args.command, args.cpu, args.ram)
            return code if code >= 0 else 128 - code
    except CapacityError as exc:
        print(exc, file=sys.stderr)
        return 4
    except (ValueError, OverflowError, OSError, sqlite3.Error, RuntimeError, subprocess.SubprocessError) as exc:
        parser.error(str(exc))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
