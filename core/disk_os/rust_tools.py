"""Build the Rust helpers in core/native on this machine once, then run them in place of this process.

A helper is compiled from the source next to this file the first time it is used and kept in
`${XDG_CACHE_HOME:-~/.cache}/siso/native/v1`, under a name that holds the hash of that source. The
command then replaces itself with the helper, so Python is gone while the helper runs.

If a helper cannot be built the command stops with exit code 69. It never falls back: a log scrubber
that passes its input through would leak what it is there to hide.
"""
from __future__ import annotations

import fcntl
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

from . import native_fast

NATIVE_DIR = Path(__file__).resolve().parents[1] / "native"
CRATES = {"siso-log-scrub": "log-scrub", "siso-uptime-agent": "uptime-agent"}
UNAVAILABLE = 69  # EX_UNAVAILABLE
_BUILD_TIMEOUT_S = 600.0


class ToolUnavailable(RuntimeError):
    """The helper is not built and cannot be built here."""


def crate_files(name: str) -> list[Path]:
    """Everything the build reads. Tests and notes are left out, so they never cause a rebuild."""
    crate = NATIVE_DIR / CRATES[name]
    return [crate / "Cargo.lock", crate / "Cargo.toml", *sorted((crate / "src").rglob("*.rs"))]


def tool_path(name: str) -> Path:
    """Where the helper built from the present source belongs, whether or not it is there."""
    digest = hashlib.sha256()
    try:
        for path in crate_files(name):
            digest.update(path.relative_to(NATIVE_DIR).as_posix().encode() + b"\0")
            digest.update(hashlib.sha256(path.read_bytes()).digest())
    except OSError as exc:
        raise ToolUnavailable(f"source is incomplete: {exc.filename}") from exc
    tag = f"{native_fast._os_tag()}-{native_fast._arch_tag()}-{digest.hexdigest()[:16]}"
    return Path(native_fast._bin_dir()) / f"{name}-{tag}"


def ensure_tool(name: str) -> Path:
    """Return the helper for the present source, and build it first if needed."""
    if native_fast.is_native_disabled():
        raise ToolUnavailable("native helpers are switched off by SISO_NATIVE_DISABLE")
    target = tool_path(name)
    if native_fast._is_warm_binary(str(target)):
        return target
    cargo = shutil.which("cargo")
    if not cargo:
        raise ToolUnavailable("it is not built yet, and cargo (Rust 1.89 or newer) is not on PATH")
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        with open(target.parent / f".{target.name}.lock", "w") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            if not native_fast._is_warm_binary(str(target)):  # another process may have built it meanwhile
                _build(cargo, name, target)
    except (OSError, subprocess.SubprocessError) as exc:
        raise ToolUnavailable(f"build failed: {exc}") from exc
    return target


def _build(cargo: str, name: str, target: Path) -> None:
    print(f"{name}: building once from source", file=sys.stderr)
    # Beside the target, so that the last step is one atomic rename on the same disk.
    with tempfile.TemporaryDirectory(prefix=f".{name}-", dir=target.parent) as tmp:
        built = subprocess.run(
            ["nice", "-n", "10", cargo, "install", "--quiet", "--offline", "--locked", "--no-track",
             "--path", str(NATIVE_DIR / CRATES[name]), "--root", tmp, "--target-dir", f"{tmp}/target"],
            env={"CARGO_BUILD_JOBS": "2", **os.environ}, stdin=subprocess.DEVNULL,
            capture_output=True, text=True, timeout=_BUILD_TIMEOUT_S, check=False)
        if built.returncode != 0:
            raise ToolUnavailable(f"build failed:\n{built.stderr.strip()[-2000:]}")
        fresh = f"{tmp}/bin/{name}"
        said = subprocess.run([fresh, "--version"], capture_output=True, text=True, timeout=30, check=False)
        if said.returncode != 0 or not said.stdout.startswith(f"{name} "):
            raise ToolUnavailable("the built helper does not answer --version")
        os.replace(fresh, target)


def run(name: str, args: list[str]) -> int:
    """Become the helper. Returns only when that is impossible."""
    try:
        tool = str(ensure_tool(name))
        os.execv(tool, [tool, *args])
    except (ToolUnavailable, OSError) as exc:
        print(f"{name}: {exc}", file=sys.stderr)
    return UNAVAILABLE
