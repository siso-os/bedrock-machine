"""Move guard: never move a folder a decision pins, or one that holds the git store of a worktree elsewhere.

Moving a folder that is the git store of worktrees elsewhere breaks all of them at once. So every Disk OS move (offload,
quarantine, scratch adopt) calls `require()` first, and `siso-disk move-guard PATH` asks the same question for any other
tool. A move is refused when:

  (a) the pin register mentions the path (absolute, ~/ or home-relative, or a path inside it) or its folder name;
  (b) a `.git` file under the worktree roots has a `gitdir:` that points into the path, or a git store inside the path
      lists a worktree that lives outside it.

Read-only. The pin register is the first readable of SISO_MOVE_GUARD_DECISIONS (alone when set),
then DEFAULT_DECISIONS. None readable refuses every move.
SISO_MOVE_GUARD_ROOTS (os.pathsep-separated) names where worktree `.git` files live (default DEFAULT_ROOTS).
"""
from __future__ import annotations

import json
import os
import re
import stat
import time
from dataclasses import dataclass, field
from pathlib import Path

DEFAULT_DECISIONS = ("/etc/siso/move-pins.md", "~/.config/siso-disk/move-pins.md")
DEFAULT_LOCAL_PINS = "~/.config/siso-disk/pins.json"
DEFAULT_ROOTS = ("~/worktrees", "~/Projects")
# Folders the root scan never walks into: dependency trees and caches, never a worktree.
SKIP = frozenset({"node_modules", ".venv", "venv", "__pycache__", ".cache", "Library", "target", "dist", "build",
                  ".next", ".turbo", ".pnpm-store", ".siso-quarantine"})
ROOT_DEPTH = 6   # worktrees/<repo>/<branch with slashes...>
STORE_DEPTH = 3  # git stores looked for inside the path being moved
CACHE_S = 60.0   # one autopilot run quarantines many lanes: scan the roots once a minute at most
_NAME = r"A-Za-z0-9_\-"
_cache: dict[tuple[str, ...], tuple[float, list[tuple[str, str]]]] = {}


@dataclass
class Verdict:
    path: str
    refused: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.refused

    def as_dict(self) -> dict:
        return {"path": self.path, "ok": self.ok, "verdict": "MOVE-OK" if self.ok else "DO-NOT-MOVE",
                "refused": self.refused}


def _split(value: str) -> list[str]:
    return [os.path.expanduser(v) for v in value.split(os.pathsep) if v.strip()]


def registers() -> list[str]:
    """The pin registers to try, in order; the first readable one is used."""
    if os.environ.get("SISO_MOVE_GUARD_DECISIONS"):
        return [os.path.expanduser(os.environ["SISO_MOVE_GUARD_DECISIONS"])]
    return [os.path.expanduser(p) for p in DEFAULT_DECISIONS]


def local_pins_path() -> str:
    """Path to the local JSON pin register (SISO_DISK_PINS or ~/.config/siso-disk/pins.json)."""
    override = os.environ.get("SISO_DISK_PINS")
    if override:
        return os.path.expanduser(override)
    return os.path.expanduser(DEFAULT_LOCAL_PINS)


def _load_local_pins(path: str) -> tuple[list[str] | None, str | None]:
    """Load local JSON pins fail-closed. Returns (entries, error_message); (None, None) when absent."""
    if not os.path.lexists(path):
        return None, None
    try:
        st = os.lstat(path)
    except OSError as exc:
        return None, f"unreadable local pin register {path}: {exc}"
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        return None, f"local pin register {path} must be a regular non-symlink file"
    try:
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return None, f"invalid local pin register {path}: {exc}"
    if isinstance(raw, dict):
        items = raw.get("pins")
    elif isinstance(raw, list):
        items = raw
    else:
        return None, f"invalid local pin register {path}: expected list or {{\"pins\": [...]}}"
    if not isinstance(items, list) or not all(isinstance(x, str) and x.strip() for x in items):
        return None, f"invalid local pin register {path}: pins must be a list of non-empty strings"
    return [x.strip() for x in items], None


def _local_pin_hits(target: str, given: str, entries: list[str]) -> list[str]:
    """Return every local pin entry that protects target (exact match, ancestor, descendant, or token)."""
    hits: list[str] = []
    for entry in entries:
        if entry.startswith(("/", "~")):
            resolved = os.path.realpath(os.path.expanduser(entry))
            if _inside(target, resolved) or _inside(resolved, target):
                hits.append(entry)
                continue
        if pins(target, given, entry):
            hits.append(entry)
    return hits


def roots() -> list[str]:
    raw = os.environ.get("SISO_MOVE_GUARD_ROOTS")
    return _split(raw) if raw is not None else [os.path.expanduser(r) for r in DEFAULT_ROOTS]


def _inside(p: str, target: str) -> bool:
    return p == target or p.startswith(target.rstrip(os.sep) + os.sep)


def _forms(target: str, given: str) -> list[str]:
    """The ways a register may write the path: absolute (as given and resolved), ~/rel, and rel to home."""
    home = os.path.realpath(os.path.expanduser("~"))
    out = {target, os.path.abspath(given)}
    for p in list(out):
        if _inside(p, home) and p != home:
            rel = os.path.relpath(p, home)
            out.update({f"~/{rel}", f"$HOME/{rel}"})
            if os.sep in rel:  # "app/app-runtime-1"; a bare top-level name is the folder-name rule's job
                out.add(rel)
    return sorted(out, key=len, reverse=True)


def _name_pattern(name: str) -> re.Pattern:
    """A folder name as a token. A name with a digit, '.', '-' or '_' is distinctive and matches anywhere it stands
    alone; a plain word ("logs", "cache") matches only written as a path or code (`/logs`, `` `logs ``, `logs/`), so
    register prose does not pin every folder of that name."""
    n = re.escape(name)
    right = rf"(?![{_NAME}]|\.[A-Za-z0-9])"
    if re.search(r"[0-9._-]", name):
        return re.compile(rf"(?<![{_NAME}.]){n}{right}")
    return re.compile(rf"(?<=[/`~]){n}{right}|(?<![{_NAME}.]){n}/")


def pins(target: str, given: str, text: str) -> list[str]:
    """`line N` of each register line that mentions the path, a path inside it, or its folder name."""
    path_res = [re.compile(re.escape(f) + rf"(?![{_NAME}]|\.[A-Za-z0-9])") for f in _forms(target, given)]
    name_re = _name_pattern(os.path.basename(target.rstrip(os.sep)))
    hits = []
    for i, line in enumerate(text.splitlines(), 1):
        if any(r.search(line) for r in path_res) or name_re.search(line):
            hits.append(i)
    return hits


def gitdir_of(dotgit: str) -> str | None:
    """The resolved `gitdir:` of a `.git` file, or None."""
    try:
        with open(dotgit, encoding="utf-8", errors="replace") as f:
            first = f.readline().strip()
    except OSError:
        return None
    if not first.startswith("gitdir:"):
        return None
    to = first[len("gitdir:"):].strip()
    return os.path.realpath(os.path.join(os.path.dirname(dotgit), to))


def gitfiles(scan_roots: list[str], depth: int = ROOT_DEPTH) -> list[tuple[str, str]]:
    """(.git file, the gitdir it points to) for every worktree under the roots, plus the worktrees each repo found
    there registers (its .git/worktrees/*/gitdir), wherever they live. Stops at a checkout's top: its own worktrees
    are found through its registry."""
    key = tuple(scan_roots)
    hit = _cache.get(key)
    if hit and hit[0] > time.monotonic():
        return hit[1]
    found: dict[str, str] = {}

    def add(dotgit: str) -> None:
        to = gitdir_of(dotgit)
        if to:
            found[os.path.realpath(dotgit)] = to

    def registry(store: str) -> None:
        try:
            entries = os.scandir(os.path.join(store, "worktrees"))
        except OSError:
            return
        with entries:
            for e in entries:
                try:
                    with open(os.path.join(e.path, "gitdir"), encoding="utf-8", errors="replace") as f:
                        dotgit = f.readline().strip()
                except OSError:
                    continue
                if dotgit and os.path.isfile(dotgit):
                    add(dotgit)

    for root in scan_roots:
        stack = [(os.path.realpath(root), 0)]
        while stack:
            d, level = stack.pop()
            dg = os.path.join(d, ".git")
            if os.path.isfile(dg):
                add(dg)
                continue
            if os.path.isdir(dg):
                registry(dg)
                continue
            if level >= depth:
                continue
            try:
                with os.scandir(d) as it:
                    for e in it:
                        if e.name not in SKIP and e.is_dir(follow_symlinks=False):
                            stack.append((e.path, level + 1))
            except OSError:
                continue
    out = sorted(found.items())
    _cache[key] = (time.monotonic() + CACHE_S, out)
    return out


def _is_store(d: str) -> bool:
    return os.path.isfile(os.path.join(d, "HEAD")) and os.path.isdir(os.path.join(d, "objects")) \
        and os.path.isdir(os.path.join(d, "refs"))


def stores_inside(target: str, depth: int = STORE_DEPTH) -> list[str]:
    """Git stores (a .git folder, or a bare repository) at most `depth` levels inside the path."""
    out, stack = [], [(target, 0)]
    while stack:
        d, level = stack.pop()
        if _is_store(d):
            out.append(d)
            continue
        dg = os.path.join(d, ".git")
        if os.path.isdir(dg) and _is_store(dg):
            out.append(dg)
        if level >= depth:
            continue
        try:
            with os.scandir(d) as it:
                for e in it:
                    if e.name not in SKIP and e.name != ".git" and e.is_dir(follow_symlinks=False):
                        stack.append((e.path, level + 1))
        except OSError:
            continue
    return out


def check(path: str) -> Verdict:
    target = os.path.realpath(path)
    v = Verdict(target)
    tried, text, reg = registers(), None, ""
    for reg in tried:
        try:
            text = Path(reg).read_text(encoding="utf-8", errors="replace")
            break
        except OSError:
            continue
    lines = pins(target, path, text) if text is not None else []
    use_local = (not os.environ.get("SISO_MOVE_GUARD_DECISIONS")) or bool(os.environ.get("SISO_DISK_PINS"))
    pin_path = local_pins_path() if use_local else ""
    local_entries, local_err = _load_local_pins(pin_path) if use_local else (None, None)
    if local_err is not None:
        v.refused.append(local_err)
    elif local_entries is not None:
        matched = _local_pin_hits(target, path, local_entries)
        if matched:
            shown_local = ", ".join(matched[:8]) + (f" and {len(matched) - 8} more" if len(matched) > 8 else "")
            v.refused.append(f"pinned by {pin_path}: {shown_local}")
    if text is None and local_entries is None and local_err is None:
        v.refused.append(f"no readable pin register (move-pins.md); tried: {', '.join(tried)}")
    elif lines:
        shown = ", ".join(map(str, lines[:8])) + (f" and {len(lines) - 8} more" if len(lines) > 8 else "")
        v.refused.append(f"pinned by {reg} line {shown}: it names {os.path.basename(target)} or its path")
    pointing: dict[str, str] = {}  # worktree folder -> the gitdir in here it points to
    for dotgit, to in gitfiles(roots()):
        if _inside(to, target) and not _inside(dotgit, target):
            pointing[os.path.dirname(dotgit)] = to
    for store in stores_inside(target):
        try:
            entries = list(os.scandir(os.path.join(store, "worktrees")))
        except OSError:
            continue
        for e in entries:
            try:
                dotgit = Path(e.path, "gitdir").read_text(encoding="utf-8", errors="replace").strip()
            except OSError:
                continue
            if dotgit and os.path.isfile(dotgit) and not _inside(os.path.realpath(dotgit), target):
                pointing.setdefault(os.path.dirname(os.path.realpath(dotgit)), os.path.realpath(e.path))
    v.refused += [f"worktree {wt} keeps its git in here ({to})" for wt, to in sorted(pointing.items())]
    return v


def require(path: str) -> Verdict:
    """check(), raising SafetyRefusal (exit 4) on a refusal. Call before any move of an folder."""
    v = check(path)
    if not v.ok:
        from disk_os.mutator import SafetyRefusal
        raise SafetyRefusal(f"move guard: {v.path} must not move: " + "; ".join(v.refused), 4)
    return v
