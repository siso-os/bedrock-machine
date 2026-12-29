"""Local Unix-socket PostgreSQL tools and private, disposable restore targets."""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
from functools import lru_cache
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys
import tempfile

from ..release_receiver.errors import Refused
from ..release_receiver.trust import NAME, strict_json, whole


MIN_MAJOR = 16
TOOLS = ("initdb", "postgres", "pg_ctl", "pg_dump", "pg_restore", "pg_basebackup", "pg_verifybackup", "pg_waldump", "psql")


def _version_key(folder: Path) -> tuple[int, ...]:
    return tuple(map(int, re.findall(r"\d+", folder.parent.name)))


@lru_cache
def _installation() -> tuple[Path, int]:
    """Respect PATH first. Use a complete toolchain from one installation for physical recovery."""
    dirs = [Path(p) for p in os.get_exec_path() if os.path.isabs(p)]
    roots = [(folder.parent / "installs/postgres", "[0-9]*.[0-9]*/bin") for folder in dirs if folder.name == "shims"]
    roots.extend([(Path("/usr/lib/postgresql"), "[0-9]*/bin"), (Path("/opt/homebrew/opt"), "postgresql@*/bin"),
                  (Path("/usr/local/opt"), "postgresql@*/bin")])
    for root, pattern in roots:
        dirs.extend(sorted(root.glob(pattern), key=_version_key, reverse=True))
    for folder in dict.fromkeys(dirs):
        if not all(os.access(folder / tool, os.X_OK) for tool in TOOLS):
            continue
        version = subprocess.run([folder / "initdb", "--version"], capture_output=True, timeout=10)
        match = re.match(rb"initdb \(PostgreSQL\) (\d+)\.", version.stdout)
        if version.returncode == 0 and match and int(match[1]) >= MIN_MAJOR:
            return folder, int(match[1])
    raise Refused("postgresql_16_or_newer_tools_required")


def binaries() -> Path:
    return _installation()[0]


def run(tool, *args, env=None, output=subprocess.PIPE, timeout=3600):
    # No service file, inherited PGHOSTADDR, password prompt or startup script.
    clean = {k: v for k, v in os.environ.items() if not k.startswith("PG")}
    clean.update(LC_ALL="C", TZ="UTC", PGCONNECT_TIMEOUT="5", **(env or {}))
    result = subprocess.run([binaries() / tool, *args], env=clean, stdin=subprocess.DEVNULL,
                            stdout=output, stderr=subprocess.PIPE, timeout=timeout)
    if result.returncode:
        raise Refused("postgres_command_failed", tool=tool)
    return result.stdout


@dataclass(frozen=True)
class Pg:
    socket: Path
    user: str
    database: str = "postgres"
    port: int = 5432

    def __post_init__(self):
        if (not self.socket.is_absolute() or "," in str(self.socket) or not whole(self.port, 1, 65535)
                or not all(NAME.fullmatch(v) for v in (self.user, self.database))):
            raise Refused("local_connection_required")

    def command(self, tool, *args, output=subprocess.PIPE):
        env = dict(PGHOST=str(self.socket), PGPORT=str(self.port), PGUSER=self.user, PGDATABASE=self.database,
                   PGCLIENTENCODING="UTF8", PGOPTIONS="-c search_path=pg_catalog -c synchronous_commit=on")
        return run(tool, "--no-password", *args, env=env, output=output)

    def sql(self, statement: str, output=subprocess.PIPE) -> str:
        raw = self.command("psql", "-XqAt", "-v", "ON_ERROR_STOP=1", "-c", statement, output=output)
        return raw.decode().strip() if raw is not None else ""

    def record(self, statement: str) -> dict:
        return strict_json(self.sql(statement).encode())

    def identity(self) -> dict:
        identity = self.record("""
            SELECT json_build_object('system_identifier', system_identifier::text,
                'timeline', timeline_id, 'database', current_database(),
                'major', current_setting('server_version_num')::int / 10000)
            FROM pg_control_system(), pg_control_checkpoint()
            WHERE NOT pg_is_in_recovery()
        """)
        if identity.pop("major") != _installation()[1]:
            raise Refused("postgresql_major_mismatch")
        return identity


def transfer_command(folder: Path, action: str) -> str:
    parts = [sys.executable, str(Path(__file__).with_name("wal_copy.py")), action, str(folder.resolve())]
    if any(any(c in word for c in "\n\r%") for word in parts):
        raise Refused("unsafe_archive_path")
    return shlex.join(parts) + " '%f' '%p'"


def _setting(value) -> str:
    return "'" + str(value).replace("\\", "\\\\").replace("'", "''") + "'"


def _clone_command() -> list[str] | None:
    """The system cp, by fixed path: a coreutils on PATH may not know the platform's clone flag."""
    cp = next((path for path in ("/bin/cp", "/usr/bin/cp") if os.access(path, os.X_OK)), None)
    if cp is None:
        return None
    if sys.platform == "linux":
        return [cp, "-a", "--reflink=auto", "--"]
    return [cp, "-cRp"] if sys.platform == "darwin" else None


def fast_copytree(src: Path, dst: Path) -> Path:
    """Copy a tree to a new path, sharing blocks where the filesystem can. The bytes are those of shutil.copytree.

    Links are copied as links. Like shutil.copytree this does not fsync. Any cp failure, such as a cp without the
    clone flag, removes the partial copy and starts again with shutil.copytree.
    """
    src, dst = Path(src).absolute(), Path(dst).absolute()  # never read as a cp option
    if not src.is_dir():
        raise NotADirectoryError(str(src))
    if os.path.lexists(dst):
        raise FileExistsError(str(dst))
    command = _clone_command()
    if command is not None:
        try:
            done = subprocess.run([*command, str(src), str(dst)], stdin=subprocess.DEVNULL,
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=3600)
            if done.returncode == 0:
                return dst
        except (OSError, subprocess.TimeoutExpired):
            pass
        if os.path.lexists(dst):
            shutil.rmtree(dst)
    shutil.copytree(src, dst, symlinks=True)
    return dst


def init_cluster(data: Path, user: str) -> None:
    """Create a throwaway cluster. --no-sync skips only the flush of the files initdb wrote: a power cut loses a
    directory that is deleted anyway. The server started on it still runs with fsync on."""
    run("initdb", "--no-sync", "-D", data, "--no-locale", "-E", "UTF8", "-A", "trust", "-U", user)


@contextmanager
def disposable(parent: Path, user: str, database="postgres", *, base=None, template=None, settings=None):
    """Only start our own new directory. Never start a backup with its source settings.

    `template` is a stopped cluster from init_cluster for the same user, cloned instead of running initdb. Its clones
    share one system identifier, so never use it for clusters that must be told apart.
    """
    if base is not None and template is not None:
        raise ValueError("base and template are exclusive")
    with (tempfile.TemporaryDirectory(dir=parent, prefix=".restore-") as work,
          tempfile.TemporaryDirectory(prefix="pg-") as sock):
        data = Path(work).resolve() / "cluster"
        client = Pg(Path(sock).resolve(), user, database)
        if template is not None:
            fast_copytree(template, data)
        elif base is None:
            init_cluster(data, user)
        else:
            if base.is_symlink() or any(p.is_symlink() for p in base.rglob("*")) or (base / "tablespace_map").exists():
                raise Refused("external_storage_refused")
            if any((base / name).exists() for name in ("postmaster.pid", "recovery.signal", "standby.signal")):
                raise Refused("unsafe_recovery_source")
            fast_copytree(base, data)
            (data / "recovery.signal").touch()
        # The socket's parent is private (0700). Disable TCP, archiving and all
        # source includes, preload hooks, standby settings and external paths.
        config = dict(settings or {})
        config.update(listen_addresses="", unix_socket_directories=client.socket, port=client.port,
                      hba_file=data / "pg_hba.conf", data_directory=data, ssl="off")
        (data / "pg_hba.conf").write_text("local all all trust\nlocal replication all trust\n")
        (data / "postgresql.auto.conf").write_text("")
        (data / "postgresql.conf").write_text("".join(f"{k} = {_setting(v)}\n" for k, v in config.items()))
        try:
            run("pg_ctl", "-D", data, "-l", Path(work) / "server.log", "-w", "-t", "45", "start", timeout=55)
            yield client
        finally:
            if (data / "postmaster.pid").exists():
                run("pg_ctl", "-D", data, "-w", "-m", "fast", "stop", timeout=70)
