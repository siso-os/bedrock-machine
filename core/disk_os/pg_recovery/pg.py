"""Local Unix-socket PostgreSQL tools and private, disposable restore targets."""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
from functools import lru_cache
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import sys
import tempfile

from ..release_receiver.errors import Refused
from ..release_receiver.trust import NAME, strict_json, whole


@lru_cache
def binaries() -> Path:
    dirs = [Path(p) for p in os.get_exec_path() if os.path.isabs(p)]
    for folder in list(dirs):
        if folder.name == "shims":
            dirs.extend(sorted((folder.parent / "installs/postgres").glob("16.*/bin"), reverse=True))
    dirs.extend([Path("/usr/lib/postgresql/16/bin"), Path("/opt/homebrew/opt/postgresql@16/bin"),
                 Path("/usr/local/opt/postgresql@16/bin")])
    for folder in dirs:
        if not (folder / "initdb").is_file():
            continue
        version = subprocess.run([folder / "initdb", "--version"], capture_output=True, timeout=10)
        if version.returncode == 0 and b"PostgreSQL) 16." in version.stdout:
            return folder
    raise Refused("postgresql_16_tools_required")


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
        return self.record("""
            SELECT json_build_object('system_identifier', system_identifier::text,
                'timeline', timeline_id, 'database', current_database())
            FROM pg_control_system(), pg_control_checkpoint()
            WHERE NOT pg_is_in_recovery() AND current_setting('server_version_num')::int / 10000 = 16
        """)


def transfer_command(folder: Path, action: str) -> str:
    parts = [sys.executable, str(Path(__file__).with_name("wal_copy.py")), action, str(folder.resolve())]
    if any(any(c in word for c in "\n\r%") for word in parts):
        raise Refused("unsafe_archive_path")
    return shlex.join(parts) + " '%f' '%p'"


def _setting(value) -> str:
    return "'" + str(value).replace("\\", "\\\\").replace("'", "''") + "'"


@contextmanager
def disposable(parent: Path, user: str, database="postgres", *, base=None, settings=None):
    """Only start our own new directory. Never start a backup with its source settings."""
    with (tempfile.TemporaryDirectory(dir=parent, prefix=".restore-") as work,
          tempfile.TemporaryDirectory(prefix="pg-") as sock):
        data = Path(work).resolve() / "cluster"
        client = Pg(Path(sock).resolve(), user, database)
        if base is None:
            run("initdb", "-D", data, "--no-locale", "-E", "UTF8", "-A", "trust", "-U", user)
        else:
            if base.is_symlink() or any(p.is_symlink() for p in base.rglob("*")) or (base / "tablespace_map").exists():
                raise Refused("external_storage_refused")
            if any((base / name).exists() for name in ("postmaster.pid", "recovery.signal", "standby.signal")):
                raise Refused("unsafe_recovery_source")
            shutil.copytree(base, data)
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
