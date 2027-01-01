"""Fail-closed autonomous cleanup engine (L1 cache + session scratch, L1.5 hibernate, expired L2 purge) & kernel optimizer."""
from __future__ import annotations

import contextlib
import ctypes
import fnmatch
import glob
import json
import math
import os
import platform
import re
import shlex
import socket
import sqlite3
import stat as stat_mod
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Iterable, Iterator
from typing import Any

from disk_os.native_fast import resolve_native_fn
from disk_os.archive import ArchiveError
from disk_os.btrfs import detect_engine
from disk_os.compress import compress_folders
from disk_os.dedupe import dedupe_policy_groups
from disk_os.ephemeral import hibernate_bulk_roots, prune_ephemeral_sessions
from disk_os.fs_ops import FsOpError, run_lock, safe_rmdir_beneath
from disk_os import finished, share, usage
from disk_os.holders import holders, in_words, nothing_to_free, too_big
from disk_os.leases import LeaseError, LeaseStore
from disk_os.mutator import (
    SafetyRefusal,
    _mutation_preflight,
    hibernate_worktree,
    lock_linked_worktree,
    purge_quarantine,
    quarantine_worktree,
    release_worktree_lock,
)
from disk_os.dup_repos import audit_duplicate_repos
from disk_os.optimize_audit import abandoned_backup_volume_findings, git_pack_churn_findings
from disk_os.packs import merge_small_packs
from disk_os.thin import thin_clones
from disk_os.policy import DEFAULT_SACRED_BASENAMES, Policy
from disk_os.pressure import collect_memory, memory_pressure_reasons
from disk_os.reapers import (
    _is_clean_readonly_git_cache,
    _running_browser_starts,
    clone_belongs_to_live_browser,
    file_watcher,
    prune_git_garbage,
    reap_orphaned_headless_browsers,
    restart_file_watcher,
    run_native_prunes,
)
from disk_os.scanner import (
    _bounded_tree_size,
    _git_mtime_sig,
    _git_ro,
    _has_allowlisted_build_dir,
    _is_db_file,
    _is_sensitive_ignored,
    _resolve_git_dir,
    discover_live_proc_paths,
    discover_service_referenced_paths,
    discover_worktrees,
    inspect_sqlite_db,
    inspect_worktree,
)
from disk_os.scratch import _present_locally, git_run, house_for_path, live_remote_oids, sweep_scratch
from disk_os.tmpwatch import (
    collect_live_and_mapped_paths,
    is_sensitive_filename,
    max_used_pct,
    sweep_tmp,
    tmpfs_roots_health,
)
from disk_os.tracker import (
    _read_jsonl,
    auto_resolve_cleared_fingerprints,
    default_runs_log_path,
    mark_reported,
    open_or_bump_issue,
    record_autopilot_run,
    unreported_issues,
)

_REAL_DISCOVER_LIVE = discover_live_proc_paths
_REAL_RUNNING_BROWSER_STARTS = _running_browser_starts

SKIP_COMPRESS_EXTENSIONS = frozenset({
    ".woff2", ".woff", ".png", ".jpg", ".jpeg", ".webp", ".avif",
    ".mp4", ".mov", ".mkv", ".webm",
    ".gz", ".zst", ".xz", ".bz2", ".zip", ".7z", ".br",
    ".pdf", ".dmg", ".pkg",
})
SHARE_ANYWHERE_SKIP_FREE_BYTES = 100 * 1024**3
_COMPRESS_FILTER_LOCK = threading.Lock()
_COMPRESS_FILTER_DEPTH = 0
_ORIG_COMPRESS_IN_FULL: Any = None
_ORIG_COMPRESS_LIES_BATCH: Any = None


def _ancestor_set(paths: Iterable[str]) -> set[str]:
    """Every normalized path plus all its directory ancestors for O(1) subtree checks."""
    ancestors: set[str] = set()
    for p in paths:
        if not p:
            continue
        cur = os.path.normpath(p)
        while cur and cur not in ancestors:
            ancestors.add(cur)
            parent = os.path.dirname(cur)
            if parent == cur:
                break
            cur = parent
    return ancestors


def _is_already_compressed_path(path: str) -> bool:
    _, ext = os.path.splitext(path)
    return ext.lower() in SKIP_COMPRESS_EXTENSIONS


@contextlib.contextmanager
def _skip_already_compressed_files():
    """Skip already-compressed extensions during `first_aid` and `compress_folders` passes."""
    global _COMPRESS_FILTER_DEPTH, _ORIG_COMPRESS_IN_FULL, _ORIG_COMPRESS_LIES_BATCH
    import disk_os.compress as _compress_mod

    with _COMPRESS_FILTER_LOCK:
        if _COMPRESS_FILTER_DEPTH == 0:
            orig_in_full = getattr(_compress_mod, "_in_full", None)
            orig_lies_batch = getattr(_compress_mod, "_lies_in_full_batch", None)
            _ORIG_COMPRESS_IN_FULL = orig_in_full
            _ORIG_COMPRESS_LIES_BATCH = orig_lies_batch
            if callable(orig_in_full):
                def _filtered_in_full(path: str, *args: Any, **kwargs: Any) -> bool:
                    if _is_already_compressed_path(path):
                        return False
                    return orig_in_full(path, *args, **kwargs)
                _compress_mod._in_full = _filtered_in_full
            if callable(orig_lies_batch):
                def _filtered_lies_batch(paths: list[str]) -> dict[str, bool]:
                    eligible = [p for p in paths if not _is_already_compressed_path(p)]
                    res = orig_lies_batch(eligible) if eligible else {}
                    for p in paths:
                        if p not in res:
                            res[p] = False
                    return res
                _compress_mod._lies_in_full_batch = _filtered_lies_batch
        _COMPRESS_FILTER_DEPTH += 1
    try:
        yield
    finally:
        with _COMPRESS_FILTER_LOCK:
            _COMPRESS_FILTER_DEPTH -= 1
            if _COMPRESS_FILTER_DEPTH == 0:
                if _ORIG_COMPRESS_IN_FULL is not None:
                    _compress_mod._in_full = _ORIG_COMPRESS_IN_FULL
                if _ORIG_COMPRESS_LIES_BATCH is not None:
                    _compress_mod._lies_in_full_batch = _ORIG_COMPRESS_LIES_BATCH
                _ORIG_COMPRESS_IN_FULL = None
                _ORIG_COMPRESS_LIES_BATCH = None


def _phase_lock(lock_path: str, apply: bool):
    return run_lock(lock_path) if apply else contextlib.nullcontext()


def _store_profile_role(policy: Policy, store: LeaseStore | None) -> str:
    role = (getattr(policy, "profile", "") or getattr(policy, "role", "") or "").strip().lower()
    if role:
        return role
    if store is None:
        return ""
    meta_path = os.path.join(os.path.dirname(store.db_path), "machine.json")
    try:
        with open(meta_path, "r", encoding="utf-8") as fh:
            raw = json.load(fh)
        if isinstance(raw, dict) and isinstance(raw.get("profile"), str):
            return raw["profile"].strip().lower()
    except (OSError, ValueError):
        pass
    return ""


def _infer_tenant_label(path: str) -> str:
    """Derive a clean per-workspace tenant tag from the top-level workspace dir (never mixes houses)."""
    real = os.path.realpath(path)
    home = os.path.realpath(os.path.expanduser("~"))
    rel = os.path.relpath(real, home) if real.startswith(home + os.sep) else real.lstrip(os.sep)
    parts = [p for p in rel.split(os.sep) if p and p != "."]
    if not parts:
        return "default"
    first = parts[0].lower().lstrip(".")
    if first.endswith("_workspace"):
        first = first[: -len("_workspace")]
    cleaned = "".join(ch if (ch.isalnum() or ch in ("-", "_")) else "-" for ch in first).strip("-")
    return cleaned or "default"


def _macos_vm_swap_bytes() -> int:
    """On macOS, sum /System/Volumes/VM/swapfile* sizes to spot RAM-overcommit disk drops."""
    if platform.system() != "Darwin":
        return 0
    vm_dir = "/System/Volumes/VM"
    if not os.path.isdir(vm_dir):
        return 0
    total = 0
    try:
        with os.scandir(vm_dir) as it:
            for entry in it:
                if entry.name.startswith("swapfile"):
                    try:
                        st = entry.stat(follow_symlinks=False)
                        total += int(getattr(st, "st_blocks", 0)) * 512 or st.st_size
                    except OSError:
                        pass
    except OSError:
        return 0
    return total


def _macos_external_spotlight_volumes(volumes_dir: str = "/Volumes") -> list[str]:
    """Return mounted external macOS volume paths that still have Spotlight indexing enabled."""
    if platform.system() != "Darwin" or not os.path.isdir(volumes_dir):
        return []
    enabled: list[str] = []
    try:
        entries = sorted(os.scandir(volumes_dir), key=lambda e: e.name)
    except OSError:
        return []
    for entry in entries:
        if entry.name.startswith(".") or entry.is_symlink() or not entry.is_dir(follow_symlinks=False):
            continue
        try:
            proc = subprocess.run(
                ["mdutil", "-s", entry.path],
                capture_output=True,
                text=True,
                timeout=3,
                check=False,
            )
        except (OSError, subprocess.SubprocessError):
            continue
        if "indexing enabled." in (proc.stdout or "").lower():
            enabled.append(entry.path)
    return enabled


def _macos_abandoned_backup_volumes(volumes_dir: str = "/Volumes") -> list[dict[str, Any]]:
    """Read-only macOS check for external APFS Backup-role volumes or Time Machine snapshots when TM has no destination."""
    if platform.system() != "Darwin" or not os.path.isdir(volumes_dir):
        return []
    try:
        tm_proc = subprocess.run(
            ["tmutil", "destinationinfo"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return []
    tm_output = "\n".join(part for part in (tm_proc.stdout, tm_proc.stderr) if part).strip()
    if "no destinations configured" not in tm_output.lower():
        return []
    try:
        entries = sorted(os.scandir(volumes_dir), key=lambda e: e.name)
    except OSError:
        return []
    volumes_info: list[dict[str, Any]] = []
    for entry in entries:
        if entry.name.startswith(".") or entry.is_symlink() or not entry.is_dir(follow_symlinks=False):
            continue
        role = ""
        try:
            info_proc = subprocess.run(
                ["diskutil", "info", entry.path],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            if info_proc.returncode == 0:
                match = re.search(r"^\s*(?:APFS Volume\s+)?Role:\s*(.+?)\s*$", info_proc.stdout or "", re.IGNORECASE | re.MULTILINE)
                if match:
                    role = match.group(1)
        except (OSError, subprocess.SubprocessError):
            role = ""
        snapshots: list[str] = []
        try:
            snap_proc = subprocess.run(
                ["diskutil", "apfs", "listSnapshots", entry.path],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            if snap_proc.returncode == 0:
                for line in (snap_proc.stdout or "").splitlines():
                    m_snap = re.search(r"Name:\s*(\S+)", line)
                    if m_snap:
                        snapshots.append(m_snap.group(1))
                    elif "com.apple.timemachine" in line.lower():
                        snapshots.append(line.strip())
        except (OSError, subprocess.SubprocessError):
            snapshots = []
        volumes_info.append({"path": entry.path, "role": role, "snapshots": snapshots})
    return abandoned_backup_volume_findings(tm_output, volumes_info)


def _read_first_line(path: str) -> str:
    with open(path, "r", encoding="utf-8", errors="ignore") as fh:
        return fh.readline().strip()


def _common_git_dir(gd: str) -> str:
    """Linked worktrees keep shared refs in `commondir`; a main checkout's git dir is its own common dir."""
    commondir_f = os.path.join(gd, "commondir")
    if os.path.isfile(commondir_f):
        try:
            cd_rel = _read_first_line(commondir_f)
        except OSError:
            return gd
        if cd_rel:
            return os.path.normpath(os.path.join(gd, cd_rel))
    return gd


def worktree_activity_ns(wt_path: str) -> tuple[int | None, str]:
    """INV-26: newest *worktree-scoped* git activity (stat only, never a shared common-dir file).

    `packed-refs`, `FETCH_HEAD` and `ORIG_HEAD` move whenever ANY lane of the repo fetches, packs or rebases,
    so reading them made every sibling lane look busy forever. Signals, in order: the worktree root, its own
    index and HEAD file, `<gitdir>/logs/HEAD`, the checked-out branch's reflog `<common>/logs/<ref>` and loose
    ref file. Only when none of the ref signals exist does it fall back to `git log -1 --format=%ct HEAD`.
    Returns (newest_ns, source); (None, "not-git") when the path is not a readable checkout.
    """
    sig = _git_mtime_sig(wt_path)
    gd = _resolve_git_dir(wt_path)
    if sig is None or not gd:
        return (None, "not-git")
    newest, source = sig[0], "worktree-root"
    for val, name in ((sig[1], "index"), (sig[2], "head-file")):
        if val > newest:
            newest, source = val, name
    candidates: list[tuple[str, str]] = [(os.path.join(gd, "logs", "HEAD"), "reflog-head")]
    try:
        head_txt = _read_first_line(os.path.join(gd, "HEAD"))
    except OSError:
        head_txt = ""
    if head_txt.startswith("ref:"):
        ref_rel = head_txt.split(":", 1)[1].strip()
        if ref_rel.startswith("refs/") and ".." not in ref_rel.split("/"):
            common = _common_git_dir(gd)
            candidates.append((os.path.join(common, "logs", ref_rel), "reflog-branch"))
            candidates.append((os.path.join(common, ref_rel), "loose-ref"))
    ref_seen = False
    for path, name in candidates:
        try:
            m = os.lstat(path).st_mtime_ns
        except OSError:
            continue
        ref_seen = True
        if m > newest:
            newest, source = m, name
    if not ref_seen:
        rc, out = _git_ro(wt_path, ["log", "-1", "--format=%ct", "HEAD"])
        if rc == 0 and out.strip().isdigit():
            ct_ns = int(out.strip()) * 1_000_000_000
            if ct_ns > newest:
                newest, source = ct_ns, "git-log"
    return (newest, source)


def _worktree_newest_activity(
    wt_path: str,
    policy: Policy,
    cutoff_ns: int,
    *,
    deadline: float | None = None,
) -> tuple[int | None, str]:
    """(newest activity ns, source) across worktree-scoped git signals and non-hibernation source files.

    Short-circuits as soon as anything newer than `cutoff_ns` is found. An unreadable walk or exceeded
    deadline fails closed as active so nothing is touched without a complete check.
    """
    newest, source = worktree_activity_ns(wt_path)
    if newest is None:
        return (None, source)
    if newest > cutoff_ns:
        return (newest, source)

    # Iterative os.scandir walk skips hibernation dirs and avoids per-file path.join + extra stat overhead.
    hib_skip = set(policy.hibernation_dirs) | {".git"}
    stack = [wt_path]
    checked = 0
    while stack:
        if deadline is not None and (checked & 255) == 0 and time.monotonic() > deadline:
            return (cutoff_ns + 1, "budget-exceeded")
        cur = stack.pop()
        try:
            dm = os.lstat(cur).st_mtime_ns
            if dm > newest:
                newest, source = dm, "file-walk"
                if newest > cutoff_ns:
                    return (newest, source)
            with os.scandir(cur) as it:
                for entry in it:
                    checked += 1
                    if deadline is not None and (checked & 255) == 0 and time.monotonic() > deadline:
                        return (cutoff_ns + 1, "budget-exceeded")
                    name = entry.name
                    try:
                        if entry.is_dir(follow_symlinks=False):
                            if name not in hib_skip:
                                stack.append(entry.path)
                            continue
                        fm = entry.stat(follow_symlinks=False).st_mtime_ns
                    except OSError:
                        return (cutoff_ns + 1, "walk-error")
                    if fm > newest:
                        newest, source = fm, "file-walk"
                        if newest > cutoff_ns:
                            return (newest, source)
        except OSError:
            return (cutoff_ns + 1, "walk-error")
    return (newest, source)


def _worktree_newest_activity_ns(wt_path: str, policy: Policy, cutoff_ns: int) -> int | None:
    """Backward-compatible wrapper: newest activity ns only (see `_worktree_newest_activity`)."""
    return _worktree_newest_activity(wt_path, policy, cutoff_ns)[0]


def _cache_entry_is_safe(
    entry_path: str,
    root_dev: int,
    policy: Policy,
    cutoff: float | None = None,
    max_entries: int = 50_000,
    allow_nested_symlinks: bool = False,
    deadline: float | None = None,
) -> tuple[bool, str, int, float]:
    """Fail-closed walk of a single L1 cache child entry: zero symlinks/mounts/.git/.env/L0 + true newest mtime."""
    if deadline is not None and time.monotonic() > deadline:
        return (False, "budget-exceeded", 0, time.time())
    try:
        st = os.lstat(entry_path)
    except OSError as exc:
        return (False, f"lstat-error:{exc}", 0, time.time())
    if os.path.islink(entry_path):
        return (False, "symlink-refused", 0, time.time())
    if st.st_dev != root_dev or os.path.ismount(entry_path):
        return (False, "mountpoint-or-xdev", 0, time.time())
    if policy.classify(entry_path)[0] != "L1":
        return (False, f"not-L1:{policy.classify(entry_path)[0]}", 0, time.time())

    # Never prune our own helper cache directory (~/.cache/siso-disk).
    own_cache = os.path.realpath(
        os.path.join(
            os.environ.get("XDG_CACHE_HOME", os.path.join(os.path.expanduser("~"), ".cache")),
            "siso-disk",
        )
    )
    real_entry = os.path.realpath(entry_path)
    if real_entry == own_cache or real_entry.startswith(own_cache + os.sep) or own_cache.startswith(real_entry + os.sep):
        return (False, "self-cache-protected", 0, time.time())

    newest_mtime = st.st_mtime
    if cutoff is not None and newest_mtime > cutoff:
        return (False, "recent-descendant-file", 0, newest_mtime)
    if not os.path.isdir(entry_path):
        if _is_sensitive_ignored(os.path.basename(entry_path)):
            return (False, "sensitive-file", 0, newest_mtime)
        return (True, "ok", st.st_size, newest_mtime)

    # Pre-filter L0 sacred paths (exact or glob) that match or could match beneath real_entry.
    sacred_inside = policy.sacred_inside(real_entry)
    if policy.classify(real_entry)[0] == "L0":
        return (False, "contains-L0", 0, newest_mtime)

    total = 0
    seen_entries = 0
    walk_failed = False

    def _on_err(_err: OSError) -> None:
        nonlocal walk_failed
        walk_failed = True

    for cur, dirs, files in os.walk(real_entry, topdown=True, followlinks=False, onerror=_on_err):
        if deadline is not None and time.monotonic() > deadline:
            return (False, "budget-exceeded", 0, time.time())
        if walk_failed:
            return (False, "unreadable-dir-fail-closed", 0, time.time())
        if ".git" in dirs or ".git" in files:
            return (False, "contains-git-checkout", 0, newest_mtime)
        for d in dirs:
            seen_entries += 1
            if seen_entries > max_entries:
                return (False, "exceeds-walk-cap-use-tool-prune", 0, time.time())
            if deadline is not None and (seen_entries & 63) == 0 and time.monotonic() > deadline:
                return (False, "budget-exceeded", 0, time.time())
            dp = os.path.join(cur, d)
            try:
                dst = os.lstat(dp)
            except OSError:
                return (False, "unreadable-subdir", 0, time.time())
            if os.path.islink(dp):
                if allow_nested_symlinks:
                    continue  # never followed: os.walk(followlinks=False) and the dirfd delete unlink the link itself
                return (False, "nested-mount-or-symlink", 0, newest_mtime)
            if dst.st_dev != root_dev or os.path.ismount(dp):
                return (False, "nested-mount-or-symlink", 0, newest_mtime)
            if sacred_inside and any(Policy._matches_sacred(dp, sp) for sp in sacred_inside):
                return (False, "contains-L0", 0, newest_mtime)
            if dst.st_mtime > newest_mtime:
                newest_mtime = dst.st_mtime
                if cutoff is not None and newest_mtime > cutoff:
                    return (False, "recent-descendant-file", 0, newest_mtime)
        for fn in files:
            seen_entries += 1
            if seen_entries > max_entries:
                return (False, "exceeds-walk-cap-use-tool-prune", 0, time.time())
            if deadline is not None and (seen_entries & 63) == 0 and time.monotonic() > deadline:
                return (False, "budget-exceeded", 0, time.time())
            fp = os.path.join(cur, fn)
            if _is_sensitive_ignored(fn):
                return (False, f"sensitive-file:{fn}", 0, newest_mtime)
            try:
                fst = os.lstat(fp)
            except OSError:
                return (False, "unreadable-file", 0, time.time())
            if os.path.islink(fp) and not allow_nested_symlinks:
                return (False, "nested-symlink-file", 0, newest_mtime)
            if sacred_inside and any(Policy._matches_sacred(fp, sp) for sp in sacred_inside):
                return (False, "contains-L0", 0, newest_mtime)
            total += fst.st_size
            if fst.st_mtime > newest_mtime:
                newest_mtime = fst.st_mtime
                if cutoff is not None and newest_mtime > cutoff:
                    return (False, "recent-descendant-file", 0, newest_mtime)
    if walk_failed:
        return (False, "unreadable-dir-fail-closed", 0, time.time())
    return (True, "ok", total, newest_mtime)


def _fetch_live_proc_paths(include_browsers: bool = False) -> tuple[set[str], list[float] | None, bool]:
    """Fetch live process paths (and optional macOS browser starts) via native_live_procs with safe fallback."""
    import disk_os.scanner as _scanner_mod

    if discover_live_proc_paths is not _REAL_DISCOVER_LIVE:
        return discover_live_proc_paths(), None, False
    if _scanner_mod.discover_live_proc_paths is not _REAL_DISCOVER_LIVE:
        return _scanner_mod.discover_live_proc_paths(), None, False

    native_live = resolve_native_fn("native_live_procs")
    if native_live is not None:
        try:
            data = native_live(
                include_fds=True,
                include_argv=(sys.platform == "darwin"),
                include_browsers=include_browsers and sys.platform == "darwin",
                exclude_self_pid=os.getpid(),
            )
        except Exception:
            data = None
        if isinstance(data, dict) and data.get("ok") and not data.get("truncated"):
            raw_paths = data.get("paths")
            if isinstance(raw_paths, list):
                paths = {p for p in raw_paths if isinstance(p, str) and p}
                if paths:
                    b_starts: list[float] | None = None
                    has_b = False
                    if include_browsers and sys.platform == "darwin" and isinstance(data.get("browser_starts"), list):
                        b_starts = []
                        for item in data["browser_starts"]:
                            if isinstance(item, (int, float)) and not isinstance(item, bool):
                                b_starts.append(float(item))
                            elif isinstance(item, dict):
                                val = item.get("start_ts", item.get("start", item.get("started_at")))
                                if isinstance(val, (int, float)) and not isinstance(val, bool):
                                    b_starts.append(float(val))
                        has_b = True
                    return paths, b_starts, has_b
    return discover_live_proc_paths(), None, False


def prune_l1_caches(
    policy: Policy,
    store: LeaseStore,
    min_age_hours: float = 24.0,
    dry_run: bool = True,
    budget_s: float = 45.0,
) -> dict[str, Any]:
    """Prune strictly declared >24h L1 cache children (never roots, never .git/.env/mounts/live)."""
    if not policy.cache_paths:
        return {
            "dry_run": dry_run,
            "pruned_count": 0,
            "reclaimed_bytes": 0,
            "pruned": [],
            "skipped": [],
            "truncated": False,
        }
    cutoff = time.time() - (min_age_hours * 3600.0)
    deadline = time.monotonic() + max(0.0, budget_s)
    my_uid = os.getuid()
    service_ancestors = _ancestor_set(discover_service_referenced_paths())

    pruned: list[dict[str, Any]] = []
    skipped: list[dict[str, str]] = []
    reclaimed = 0
    truncated = False

    has_clone_root = any(
        os.path.realpath(r).endswith(".code_sign_clone")
        for r in policy.cache_paths
        if os.path.isdir(r) and not os.path.islink(r)
    )
    live_now, native_browser_starts, has_native_browsers = _fetch_live_proc_paths(
        include_browsers=has_clone_root and _running_browser_starts is _REAL_RUNNING_BROWSER_STARTS
    )
    live_ancestors = _ancestor_set(live_now)
    live_ts = time.monotonic()
    leased: set[str] | None = store.active_paths() if store is not None and hasattr(store, "active_paths") else None
    browser_starts: list[float] | None = native_browser_starts if has_native_browsers else None
    browsers_checked = has_native_browsers

    for cache_root in policy.cache_paths:
        if time.monotonic() > deadline:
            truncated = True
            break
        if not os.path.isdir(cache_root) or os.path.islink(cache_root):
            continue
        real_root = os.path.realpath(cache_root)
        if policy.classify(real_root)[0] != "L1":
            skipped.append({"path": real_root, "reason": "cache-root-not-L1"})
            continue
        try:
            root_st = os.lstat(real_root)
        except OSError:
            continue
        # P2-11: Cache roots under /tmp or /private/tmp MUST be owned by current user.
        if (real_root.startswith("/tmp/") or real_root.startswith("/private/tmp/")) and root_st.st_uid != my_uid:
            skipped.append({"path": real_root, "reason": "cache-root-not-owned-by-uid"})
            continue
        try:
            entries = list(os.scandir(real_root))
        except OSError:
            continue

        root_pruned_paths: list[str] = []
        root_pruned_bytes = 0
        # Open directory fd once per cache root for safe TOCTOU file unlinks in apply mode.
        rfd: int | None = None
        if not dry_run:
            try:
                rfd = os.open(real_root, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0))
            except OSError as exc:
                skipped.append({"path": real_root, "reason": f"open-root-failed:{exc}"})
                continue

        try:
            for entry in entries:
                if time.monotonic() > deadline:
                    truncated = True
                    break
                cand = entry.path
                real_cand = os.path.normpath(os.path.join(real_root, entry.name))
                try:
                    est = entry.stat(follow_symlinks=False)
                except OSError:
                    continue
                if est.st_uid != my_uid:
                    skipped.append({"path": cand, "reason": "entry-not-owned-by-uid"})
                    continue
                if est.st_mtime > cutoff:
                    continue
                if real_cand in service_ancestors:
                    skipped.append({"path": cand, "reason": "service-referenced"})
                    continue

                # Browser code-sign clones (app bundles full of framework symlinks): keep a running browser's own.
                is_clone_root = real_root.endswith(".code_sign_clone")
                if is_clone_root:
                    if not browsers_checked:
                        browser_starts = _running_browser_starts()
                        browsers_checked = True
                    if clone_belongs_to_live_browser(est, browser_starts):
                        skipped.append({"path": cand, "reason": "live-browser-clone"})
                        continue
                safe, why, sz, newest_mtime = _cache_entry_is_safe(
                    cand,
                    root_st.st_dev,
                    policy,
                    cutoff=cutoff,
                    allow_nested_symlinks=is_clone_root,
                    deadline=deadline,
                )
                if not safe:
                    if why == "budget-exceeded":
                        truncated = True
                        break
                    skipped.append({"path": cand, "reason": why})
                    continue
                # P1-4: Judge age by the newest file INSIDE the folder, not only the top-level dir mtime!
                if newest_mtime > cutoff:
                    skipped.append({"path": cand, "reason": "recent-descendant-file"})
                    continue

                # Refresh live process map every ~5s in apply mode and look up in O(1) via ancestor set.
                if not dry_run and (time.monotonic() - live_ts) >= 5.0:
                    live_now, _, _ = _fetch_live_proc_paths(include_browsers=False)
                    live_ancestors = _ancestor_set(live_now)
                    live_ts = time.monotonic()
                if real_cand in live_ancestors:
                    skipped.append({"path": cand, "reason": "live-process"})
                    continue
                if (leased is None or any(real_cand == lp or real_cand.startswith(lp + os.sep) or lp.startswith(real_cand + os.sep) for lp in leased)) and store.active_owners_for_path(real_cand):
                    skipped.append({"path": cand, "reason": "active-lease"})
                    continue

                if not dry_run:
                    try:
                        if os.path.isdir(cand):
                            # P1-1: safe_rmdir_beneath dispatches cleanly to C11 openat2 (Linux) or dirfd O_NOFOLLOW (macOS).
                            safe_rmdir_beneath(real_root, entry.name, root_st.st_dev, est.st_ino)
                        else:
                            assert rfd is not None
                            st_check = os.lstat(entry.name, dir_fd=rfd)
                            if st_check.st_dev != root_st.st_dev or st_check.st_ino != est.st_ino:
                                raise FsOpError("inode changed before L1 cache unlink (TOCTOU)", 4)
                            os.unlink(entry.name, dir_fd=rfd)
                    except (OSError, FsOpError) as exc:
                        skipped.append({"path": cand, "reason": f"unlink-failed:{exc}"})
                        continue
                    root_pruned_paths.append(cand)
                    root_pruned_bytes += sz

                reclaimed += sz
                pruned.append({"path": cand, "bytes": sz})
        finally:
            if rfd is not None:
                os.close(rfd)

        if not dry_run and root_pruned_paths:
            store.record_receipt(
                tenant=_infer_tenant_label(real_root),
                action="PRUNE_L1_CACHE",
                level="L1",
                path=root_pruned_paths[0] if len(root_pruned_paths) == 1 else real_root,
                dest_kind="dropped-cache",
                dest_ref=real_root,
                proofs=[
                    {"check": "declared-L1-cache", "root": real_root},
                    {"check": "age-gt-hours", "hours": min_age_hours},
                    {
                        "check": "zero-git-env-mount",
                        "count": len(root_pruned_paths),
                        "bytes": root_pruned_bytes,
                        "sample": root_pruned_paths[:10],
                    },
                ],
            )

    return {
        "dry_run": dry_run,
        "pruned_count": len(pruned),
        "reclaimed_bytes": reclaimed,
        "pruned": pruned[:50],
        "skipped": skipped[:50],
        "truncated": truncated,
    }


def _versioned_cache_dir_is_safe(
    entry_path: str,
    root_dev: int,
    policy: Policy,
    max_entries: int = 50_000,
    deadline: float | None = None,
    allow_git_cache: bool = False,
) -> tuple[bool, str, int]:
    """Fail-closed walk of one versioned-cache child dir: no symlinks/mounts/L0/.git/sensitive files."""
    try:
        st = os.lstat(entry_path)
    except OSError as exc:
        return (False, f"lstat-error:{exc}", 0)
    if stat_mod.S_ISLNK(st.st_mode):
        return (False, "symlink-refused", 0)
    if not stat_mod.S_ISDIR(st.st_mode):
        return (False, "not-a-directory", 0)
    if st.st_dev != root_dev or os.path.ismount(entry_path):
        return (False, "mountpoint-or-xdev", 0)
    if policy.classify(entry_path)[0] == "L0":
        return (False, "sacred-L0", 0)

    own_cache = os.path.realpath(
        os.path.join(
            os.environ.get("XDG_CACHE_HOME", os.path.join(os.path.expanduser("~"), ".cache")),
            "siso-disk",
        )
    )
    real_entry = os.path.realpath(entry_path)
    if real_entry == own_cache or real_entry.startswith(own_cache + os.sep) or own_cache.startswith(real_entry + os.sep):
        return (False, "self-cache-protected", 0)

    sacred_inside = policy.sacred_inside(real_entry)
    if policy.classify(real_entry)[0] == "L0":
        return (False, "contains-L0", 0)
    sacred_dot_names = frozenset(n for n in DEFAULT_SACRED_BASENAMES if n.startswith("."))

    total = 0
    seen_entries = 0
    walk_failed = False

    def _on_err(_err: OSError) -> None:
        nonlocal walk_failed
        walk_failed = True

    for cur, dirs, files in os.walk(real_entry, topdown=True, followlinks=False, onerror=_on_err):
        if deadline is not None and time.monotonic() > deadline:
            return (False, "budget-exceeded", 0)
        if walk_failed:
            return (False, "unreadable-dir-fail-closed", 0)
        if ".git" in dirs or ".git" in files:
            if not allow_git_cache:
                return (False, "contains-git-checkout", 0)
            if not _is_clean_readonly_git_cache(cur):
                return (False, "dirty-git-cache", 0)
        for d in dirs:
            seen_entries += 1
            if seen_entries > max_entries:
                return (False, "exceeds-walk-cap", 0)
            if d in sacred_dot_names:
                return (False, "contains-L0", 0)
            dp = os.path.join(cur, d)
            try:
                dst = os.lstat(dp)
            except OSError:
                return (False, "unreadable-subdir", 0)
            if stat_mod.S_ISLNK(dst.st_mode):
                continue
            if dst.st_dev != root_dev or os.path.ismount(dp):
                return (False, "nested-mount-or-xdev", 0)
            if sacred_inside and any(Policy._matches_sacred(dp, sp) for sp in sacred_inside):
                return (False, "contains-L0", 0)
        for fn in files:
            seen_entries += 1
            if seen_entries > max_entries:
                return (False, "exceeds-walk-cap", 0)
            if is_sensitive_filename(fn):
                return (False, f"sensitive-file:{fn}", 0)
            fp = os.path.join(cur, fn)
            try:
                fst = os.lstat(fp)
            except OSError:
                return (False, "unreadable-file", 0)
            if sacred_inside and any(Policy._matches_sacred(fp, sp) for sp in sacred_inside):
                return (False, "contains-L0", 0)
            total += fst.st_size
    if walk_failed:
        return (False, "unreadable-dir-fail-closed", 0)
    return (True, "ok", total)


def _collect_pinned_symlink_targets(pin_dirs: Iterable[str]) -> set[str]:
    """Resolve realpaths of symlink targets inside `pin_dirs` (e.g. ~/.local/bin) so active version binaries stay pinned."""
    pinned: set[str] = set()
    for raw_dir in pin_dirs:
        d = os.path.normpath(os.path.expanduser(str(raw_dir)))
        if not os.path.isdir(d):
            continue
        try:
            with os.scandir(d) as it:
                for entry in it:
                    try:
                        if entry.is_symlink():
                            pinned.add(os.path.realpath(entry.path))
                    except OSError:
                        continue
        except OSError:
            continue
    return pinned


def prune_versioned_caches(
    policy: Policy,
    store: LeaseStore | None,
    dry_run: bool = True,
    budget_s: float = 60.0,
) -> dict[str, Any]:
    """Keep the newest `keep` (and optional `max_mib` byte-budget) direct children under each `cache_keep_latest` root."""
    deadline = time.monotonic() + max(0.0, budget_s)
    now = time.time()
    my_uid = os.getuid()
    removed: list[dict[str, Any]] = []
    removed_count = 0
    kept: list[dict[str, Any]] = []
    kept_count = 0
    skipped: list[dict[str, str]] = []
    skipped_reasons: dict[str, int] = {}
    reclaimed = 0
    truncated = False
    sacred_dot_names = frozenset(n for n in DEFAULT_SACRED_BASENAMES if n.startswith("."))

    def _skip(path: str, reason: str) -> None:
        key = reason.split(":", 1)[0]
        skipped_reasons[key] = skipped_reasons.get(key, 0) + 1
        if len(skipped) < 50:
            skipped.append({"path": path, "reason": reason})

    if not policy.cache_keep_latest:
        return {
            "dry_run": dry_run,
            "removed_count": 0,
            "kept_count": 0,
            "reclaimed_bytes": 0,
            "removed": [],
            "kept": [],
            "skipped": [],
            "skipped_reasons": {},
            "truncated": False,
        }

    expanded_rules: list[dict[str, Any]] = []
    for rule in policy.cache_keep_latest:
        if not isinstance(rule, dict) or not isinstance(rule.get("root"), str) or not rule["root"].strip():
            expanded_rules.append(rule)
            continue
        exp = os.path.normpath(os.path.expanduser(rule["root"].strip()))
        if any(ch in exp for ch in "*?["):
            for matched in sorted(glob.glob(exp)):
                expanded_rules.append({**rule, "root": matched})
        else:
            expanded_rules.append({**rule, "root": exp})

    open_roots = tuple(
        dict.fromkeys(
            os.path.realpath(str(rule["root"])) + os.sep
            for rule in expanded_rules
            if isinstance(rule, dict) and isinstance(rule.get("root"), str) and rule.get("skip_open", True)
            and os.path.isdir(str(rule["root"])) and not os.path.islink(str(rule["root"]))
        )
    )
    need_live = bool(open_roots)
    if need_live:
        live_now, live_ok = collect_live_and_mapped_paths(open_roots)
        service_refs = discover_service_referenced_paths()
    else:
        live_now, live_ok, service_refs = set(), True, set()
    live_ts = time.monotonic()
    leased: set[str] | None = store.active_paths() if store is not None and hasattr(store, "active_paths") else None

    for rule in expanded_rules:
        if time.monotonic() > deadline:
            truncated = True
            break
        if not isinstance(rule, dict):
            _skip("", "invalid-entry")
            continue
        raw_root = rule.get("root")
        keep = rule.get("keep")
        skip_open = rule.get("skip_open", True)
        allow_git_cache = rule.get("allow_git_cache", False)
        allow_files = rule.get("allow_files", False)
        min_age_hours = float(rule.get("min_age_hours", 0.0) or 0.0)
        raw_max_mib = rule.get("max_mib")
        max_bytes: int | None = None
        if raw_max_mib is not None:
            if (
                isinstance(raw_max_mib, bool)
                or not isinstance(raw_max_mib, (int, float))
                or not math.isfinite(float(raw_max_mib))
                or float(raw_max_mib) <= 0
            ):
                _skip(str(raw_root or ""), "invalid-entry")
                continue
            max_bytes = int(float(raw_max_mib) * 1024 * 1024)
        raw_pin_dirs = rule.get("pin_symlink_dirs")
        match_glob = rule.get("match_glob")
        raw_pin_names = rule.get("pin_names")
        pin_names = (
            [str(x) for x in raw_pin_names if isinstance(x, str) and x.strip()]
            if isinstance(raw_pin_names, list)
            else []
        )
        if (
            not isinstance(raw_root, str)
            or not raw_root.strip()
            or type(keep) is not int
            or (keep < 0 if max_bytes is not None else keep < 1)
            or not isinstance(skip_open, bool)
            or not isinstance(allow_git_cache, bool)
            or not isinstance(allow_files, bool)
        ):
            _skip(str(raw_root or ""), "invalid-entry")
            continue
        expanded_root = os.path.normpath(os.path.expanduser(raw_root.strip()))
        if not os.path.isdir(expanded_root) or os.path.islink(expanded_root):
            if os.path.islink(expanded_root):
                _skip(expanded_root, "root-symlink-refused")
            continue
        real_root = os.path.realpath(expanded_root)
        if policy.classify(real_root)[0] == "L0":
            _skip(real_root, "sacred-L0")
            continue
        try:
            root_st = os.lstat(real_root)
        except OSError:
            continue
        if (real_root.startswith("/tmp/") or real_root.startswith("/private/tmp/")) and root_st.st_uid != my_uid:
            _skip(real_root, "root-not-owned-by-uid")
            continue
        try:
            entries = list(os.scandir(real_root))
        except OSError:
            continue

        root_prefix = real_root + os.sep
        root_sacred = policy.sacred_inside(real_root)
        root_in_primary = any(real_root == p or real_root.startswith(p + os.sep) for p in policy.primary_repo_roots)
        fast_l0_check = not root_sacred and not root_in_primary

        def _scope_leases(lease_set: set[str] | None) -> tuple[bool, list[str]]:
            if store is None:
                return (False, [])
            if lease_set is None:
                return (True, [])
            hits = [
                lp for lp in lease_set
                if real_root == lp or real_root.startswith(lp + os.sep) or lp.startswith(root_prefix)
            ]
            return (bool(hits), hits)

        root_has_lease, root_leased = _scope_leases(leased)
        root_service_refs = [sp for sp in service_refs if sp.startswith(root_prefix)]
        root_service_set = set(root_service_refs)
        root_live_refs = [lp for lp in live_now if lp.startswith(root_prefix)]
        root_live_set = set(root_live_refs)

        pin_dirs = raw_pin_dirs if isinstance(raw_pin_dirs, list) else (
            [os.path.expanduser("~/.local/bin")] if allow_files else []
        )
        pinned_targets = _collect_pinned_symlink_targets(pin_dirs) if pin_dirs else set()
        age_cutoff = now - min_age_hours * 3600.0 if min_age_hours > 0 else None

        # Tuple: (mtime, name, real_cand, stat_result, logical_bytes, budget_bytes, is_dir)
        eligible: list[tuple[float, str, str, os.stat_result, int, int, bool]] = []
        for idx_entry, entry in enumerate(entries):
            if (idx_entry & 255) == 0 and time.monotonic() > deadline:
                truncated = True
                break
            ename = entry.name
            cand = entry.path
            real_cand = root_prefix + ename
            if isinstance(match_glob, str) and match_glob and not fnmatch.fnmatchcase(ename, match_glob):
                continue
            if pin_names and any(fnmatch.fnmatchcase(ename, pat) for pat in pin_names):
                _skip(cand, "name-pinned")
                continue
            try:
                est = entry.stat(follow_symlinks=False)
            except OSError:
                continue
            if stat_mod.S_ISLNK(est.st_mode):
                _skip(cand, "symlink-refused")
                continue
            is_dir = stat_mod.S_ISDIR(est.st_mode)
            is_reg = stat_mod.S_ISREG(est.st_mode)
            if not is_dir and not (allow_files and is_reg):
                _skip(cand, "not-a-directory")
                continue
            if est.st_uid != my_uid:
                _skip(cand, "entry-not-owned-by-uid")
                continue
            if est.st_dev != root_st.st_dev or (is_dir and os.path.ismount(cand)):
                _skip(cand, "mountpoint-or-xdev")
                continue
            if fast_l0_check:
                if ename in sacred_dot_names:
                    _skip(cand, "sacred-L0")
                    continue
            elif policy.classify(real_cand)[0] == "L0":
                _skip(cand, "sacred-L0")
                continue
            if pinned_targets and real_cand in pinned_targets:
                _skip(cand, "symlink-pinned")
                continue
            if root_has_lease:
                assert store is not None
                if (
                    not root_leased
                    or any(
                        real_cand == lp or real_cand.startswith(lp + os.sep) or lp.startswith(real_cand + os.sep)
                        for lp in root_leased
                    )
                ) and store.active_owners_for_path(real_cand):
                    _skip(cand, "active-lease")
                    continue
            if skip_open:
                if not live_ok:
                    _skip(cand, "live-probe-unavailable")
                    continue
                if is_reg:
                    if real_cand in root_service_set:
                        _skip(cand, "service-referenced")
                        continue
                    if real_cand in root_live_set:
                        _skip(cand, "live-process")
                        continue
                else:
                    if root_service_refs and any(
                        sp == real_cand or sp.startswith(real_cand + os.sep) for sp in root_service_refs
                    ):
                        _skip(cand, "service-referenced")
                        continue
                    if root_live_refs and any(
                        lp == real_cand or lp.startswith(real_cand + os.sep) for lp in root_live_refs
                    ):
                        _skip(cand, "live-process")
                        continue
            if is_dir:
                safe, why, sz = _versioned_cache_dir_is_safe(
                    cand,
                    root_st.st_dev,
                    policy,
                    deadline=deadline,
                    allow_git_cache=allow_git_cache,
                )
                if not safe:
                    if why == "budget-exceeded":
                        truncated = True
                        break
                    _skip(cand, why)
                    continue
                budget_sz = sz
            else:
                if is_sensitive_filename(ename):
                    _skip(cand, f"sensitive-file:{ename}")
                    continue
                sz = est.st_size
                budget_sz = max(sz, int(getattr(est, "st_blocks", 0)) * 512)
            eligible.append((est.st_mtime, ename, real_cand, est, sz, budget_sz, is_dir))

        eligible.sort(key=lambda row: (row[0], row[1]), reverse=True)
        if max_bytes is None:
            kept_rows = eligible[:keep]
            evict_rows = eligible[keep:]
        else:
            kept_rows = []
            evict_rows = []
            kept_bytes = 0
            budget_full = False
            for idx_row, row in enumerate(eligible):
                bsz = row[5]
                if idx_row < keep:
                    kept_rows.append(row)
                    kept_bytes += bsz
                elif not budget_full and kept_bytes + bsz <= max_bytes:
                    kept_rows.append(row)
                    kept_bytes += bsz
                else:
                    budget_full = True
                    evict_rows.append(row)
            # Evict oldest entries first so partial/budgeted runs always reclaim the stalest files first.
            evict_rows.reverse()

        for mtime, _name, real_cand, _est, sz, _bsz, _is_dir in kept_rows:
            kept_count += 1
            if len(kept) < 50:
                kept.append({"path": real_cand, "bytes": sz, "mtime": mtime})

        root_removed_count = 0
        root_removed_sample: list[str] = []
        root_removed_bytes = 0
        rfd: int | None = None
        if not dry_run and any(not row[6] for row in evict_rows):
            try:
                rfd = os.open(real_root, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0))
            except OSError as exc:
                _skip(real_root, f"open-root-failed:{exc}")
                continue
        try:
            for idx_evict, (mtime, name, real_cand, est, sz, _bsz, is_dir) in enumerate(evict_rows):
                if (idx_evict & 255) == 0 and time.monotonic() > deadline:
                    truncated = True
                    break
                if age_cutoff is not None and mtime > age_cutoff:
                    _skip(real_cand, "too-new")
                    continue
                if not dry_run:
                    if (skip_open or store is not None) and (idx_evict & 63) == 0 and (time.monotonic() - live_ts) >= 1.0:
                        if skip_open:
                            live_now, live_ok = collect_live_and_mapped_paths(open_roots)
                            root_live_refs = [lp for lp in live_now if lp.startswith(root_prefix)]
                            root_live_set = set(root_live_refs)
                        if store is not None and hasattr(store, "active_paths"):
                            leased = store.active_paths()
                            root_has_lease, root_leased = _scope_leases(leased)
                        live_ts = time.monotonic()
                    if skip_open and not live_ok:
                        _skip(real_cand, "live-probe-unavailable")
                        continue
                    if skip_open:
                        if not is_dir:
                            if real_cand in root_live_set:
                                _skip(real_cand, "live-process")
                                continue
                        elif root_live_refs and any(
                            lp == real_cand or lp.startswith(real_cand + os.sep) for lp in root_live_refs
                        ):
                            _skip(real_cand, "live-process")
                            continue
                    if root_has_lease:
                        assert store is not None
                        if (
                            not root_leased
                            or any(
                                real_cand == lp or real_cand.startswith(lp + os.sep) or lp.startswith(real_cand + os.sep)
                                for lp in root_leased
                            )
                        ) and store.active_owners_for_path(real_cand):
                            _skip(real_cand, "active-lease")
                            continue
                    try:
                        if is_dir:
                            safe_rmdir_beneath(real_root, name, root_st.st_dev, est.st_ino)
                        else:
                            assert rfd is not None
                            st_check = os.lstat(name, dir_fd=rfd)
                            if st_check.st_dev != root_st.st_dev or st_check.st_ino != est.st_ino:
                                raise FsOpError("inode changed before versioned file unlink (TOCTOU)", 4)
                            os.unlink(name, dir_fd=rfd)
                    except (OSError, FsOpError) as exc:
                        _skip(real_cand, f"rmdir-failed:{exc}")
                        continue
                    root_removed_count += 1
                    if len(root_removed_sample) < 10:
                        root_removed_sample.append(real_cand)
                    root_removed_bytes += sz
                reclaimed += sz
                removed_count += 1
                if len(removed) < 50:
                    removed.append({"path": real_cand, "bytes": sz, "mtime": mtime})
        finally:
            if rfd is not None:
                os.close(rfd)

        if not dry_run and root_removed_count and store is not None:
            proof_rule: dict[str, Any] = {
                "check": "cache-keep-latest",
                "root": real_root,
                "keep": keep,
                "skip_open": skip_open,
                "allow_files": allow_files,
            }
            if max_bytes is not None:
                proof_rule["max_mib"] = float(raw_max_mib)
            store.record_receipt(
                tenant=_infer_tenant_label(real_root),
                action="PRUNE_VERSIONED_CACHE",
                level="L1",
                path=root_removed_sample[0] if root_removed_count == 1 else real_root,
                dest_kind="dropped-versioned-cache",
                dest_ref=real_root,
                proofs=[
                    proof_rule,
                    {"check": "zero-git-sensitive-mount-L0", "count": root_removed_count,
                     "bytes": root_removed_bytes, "sample": root_removed_sample},
                ],
            )

    return {
        "dry_run": dry_run,
        "removed_count": removed_count,
        "kept_count": kept_count,
        "reclaimed_bytes": reclaimed,
        "removed": removed,
        "kept": kept,
        "skipped": skipped,
        "skipped_reasons": skipped_reasons,
        "truncated": truncated,
    }


def _plugin_active_tokens(plugins_root: str) -> tuple[bool, str, set[str]]:
    """Fail-closed read of `installed_plugins.json` + sibling `settings.json` returning active plugin tokens."""
    manifest_path = os.path.join(plugins_root, "installed_plugins.json")
    if not os.path.isfile(manifest_path) or os.path.islink(manifest_path):
        return (False, "missing-installed-plugins-manifest", set())
    try:
        with open(manifest_path, "r", encoding="utf-8") as fh:
            manifest = json.load(fh)
    except (OSError, ValueError):
        return (False, "unreadable-installed-plugins-manifest", set())
    if not isinstance(manifest, dict) or not isinstance(manifest.get("plugins"), dict):
        return (False, "invalid-installed-plugins-manifest", set())

    raw_keys: list[str] = [str(k) for k in manifest["plugins"].keys() if isinstance(k, str) and k.strip()]
    settings_path = os.path.join(os.path.dirname(plugins_root), "settings.json")
    if os.path.lexists(settings_path):
        if os.path.islink(settings_path) or not os.path.isfile(settings_path):
            return (False, "invalid-settings-json", set())
        try:
            with open(settings_path, "r", encoding="utf-8") as fh:
                settings = json.load(fh)
        except (OSError, ValueError):
            return (False, "unreadable-settings-json", set())
        if not isinstance(settings, dict):
            return (False, "invalid-settings-json", set())
        enabled = settings.get("enabledPlugins")
        if enabled is not None:
            if not isinstance(enabled, dict):
                return (False, "invalid-enabled-plugins", set())
            for k, v in enabled.items():
                if isinstance(k, str) and k.strip() and v is not False:
                    raw_keys.append(k)

    tokens: set[str] = set()
    for key in raw_keys:
        low = key.strip().lower()
        norm = re.sub(r"[^a-z0-9]+", "-", low).strip("-")
        if low:
            tokens.add(low)
        if norm:
            tokens.add(norm)
        for part in re.split(r"[@/:]+", low):
            pnorm = re.sub(r"[^a-z0-9]+", "-", part).strip("-")
            if len(pnorm) >= 3:
                tokens.add(pnorm)
    return (True, "ok", tokens)


def _plugin_dir_matches_active(dir_name: str, active_tokens: set[str]) -> bool:
    if not active_tokens:
        return False
    low = dir_name.strip().lower()
    norm = re.sub(r"[^a-z0-9]+", "-", low).strip("-")
    if low in active_tokens or norm in active_tokens:
        return True
    return any(tok and (tok == norm or tok in norm or norm in tok) for tok in active_tokens)


def _orphan_plugin_dir_is_safe(
    entry_path: str,
    root_dev: int,
    policy: Policy,
    cutoff: float,
    max_entries: int = 50_000,
    deadline: float | None = None,
) -> tuple[bool, str, int, float]:
    """Fail-closed walk of an uninstalled plugin's data dir (allows plugin's own offline .db/.sqlite, refuses secrets/.git/L0)."""
    try:
        st = os.lstat(entry_path)
    except OSError as exc:
        return (False, f"lstat-error:{exc}", 0, time.time())
    if stat_mod.S_ISLNK(st.st_mode):
        return (False, "symlink-refused", 0, time.time())
    if not stat_mod.S_ISDIR(st.st_mode):
        return (False, "not-a-directory", 0, time.time())
    if st.st_dev != root_dev or os.path.ismount(entry_path):
        return (False, "mountpoint-or-xdev", 0, time.time())
    if policy.classify(entry_path)[0] == "L0":
        return (False, "sacred-L0", 0, time.time())

    newest_mtime = st.st_mtime
    if newest_mtime > cutoff:
        return (False, "recent-activity", 0, newest_mtime)

    real_entry = os.path.realpath(entry_path)
    sacred_inside = policy.sacred_inside(real_entry)
    if policy.classify(real_entry)[0] == "L0":
        return (False, "sacred-L0", 0, newest_mtime)
    sacred_dot = frozenset(n for n in DEFAULT_SACRED_BASENAMES if n.startswith("."))

    total = 0
    seen = 0
    walk_failed = False

    def _on_err(_err: OSError) -> None:
        nonlocal walk_failed
        walk_failed = True

    for cur, dirs, files in os.walk(real_entry, topdown=True, followlinks=False, onerror=_on_err):
        if deadline is not None and time.monotonic() > deadline:
            return (False, "budget-exceeded", 0, newest_mtime)
        if walk_failed:
            return (False, "unreadable-dir-fail-closed", 0, newest_mtime)
        if ".git" in dirs or ".git" in files:
            return (False, "contains-git-checkout", 0, newest_mtime)
        for d in dirs:
            seen += 1
            if seen > max_entries:
                return (False, "exceeds-walk-cap", 0, newest_mtime)
            if d in sacred_dot:
                return (False, "contains-L0", 0, newest_mtime)
            dp = os.path.join(cur, d)
            try:
                dst = os.lstat(dp)
            except OSError:
                return (False, "unreadable-subdir", 0, newest_mtime)
            if stat_mod.S_ISLNK(dst.st_mode) or dst.st_dev != root_dev or os.path.ismount(dp):
                return (False, "nested-mount-or-symlink", 0, newest_mtime)
            if sacred_inside and any(Policy._matches_sacred(dp, sp) for sp in sacred_inside):
                return (False, "contains-L0", 0, newest_mtime)
            if dst.st_mtime > newest_mtime:
                newest_mtime = dst.st_mtime
                if newest_mtime > cutoff:
                    return (False, "recent-descendant-file", 0, newest_mtime)
        for fn in files:
            seen += 1
            if seen > max_entries:
                return (False, "exceeds-walk-cap", 0, newest_mtime)
            fp = os.path.join(cur, fn)
            low = fn.lower()
            is_plugin_db = _is_db_file(fn) or low.endswith((
                ".sqlite-wal", ".sqlite-shm", ".sqlite-journal",
                ".sqlite3-wal", ".sqlite3-shm", ".sqlite3-journal",
                ".db-wal", ".db-shm", ".db-journal",
            ))
            if _is_sensitive_ignored(fn) and not is_plugin_db:
                return (False, f"sensitive-secret:{fn}", 0, newest_mtime)
            try:
                fst = os.lstat(fp)
            except OSError:
                return (False, "unreadable-file", 0, newest_mtime)
            if stat_mod.S_ISLNK(fst.st_mode) or stat_mod.S_ISSOCK(fst.st_mode) or stat_mod.S_ISFIFO(fst.st_mode):
                return (False, "nested-special-or-symlink", 0, newest_mtime)
            if fst.st_dev != root_dev:
                return (False, "nested-mount-or-xdev", 0, newest_mtime)
            if sacred_inside and any(Policy._matches_sacred(fp, sp) for sp in sacred_inside):
                return (False, "contains-L0", 0, newest_mtime)
            total += int(getattr(fst, "st_blocks", 0)) * 512 or fst.st_size
            if fst.st_mtime > newest_mtime:
                newest_mtime = fst.st_mtime
                if newest_mtime > cutoff:
                    return (False, "recent-descendant-file", 0, newest_mtime)
    if walk_failed:
        return (False, "unreadable-dir-fail-closed", 0, newest_mtime)
    return (True, "ok", total, newest_mtime)


def prune_orphan_plugin_data(
    policy: Policy,
    store: LeaseStore | None,
    min_age_hours: float = 48.0,
    dry_run: bool = True,
    budget_s: float = 30.0,
) -> dict[str, Any]:
    """Reap idle `plugins/data/<plugin>` dirs whose plugin is absent from `installed_plugins.json` and `settings.json`."""
    deadline = time.monotonic() + max(0.0, budget_s)
    cutoff = time.time() - max(0.0, min_age_hours) * 3600.0
    my_uid = os.getuid()
    removed: list[dict[str, Any]] = []
    skipped: list[dict[str, str]] = []
    skipped_reasons: dict[str, int] = {}
    reclaimed = 0
    truncated = False

    def _skip(path: str, reason: str) -> None:
        key = reason.split(":", 1)[0]
        skipped_reasons[key] = skipped_reasons.get(key, 0) + 1
        skipped.append({"path": path, "reason": reason})

    if not policy.plugin_roots:
        return {
            "dry_run": dry_run,
            "removed_count": 0,
            "reclaimed_bytes": 0,
            "removed": [],
            "skipped": [],
            "skipped_reasons": {},
            "truncated": False,
        }

    expanded_roots: list[str] = []
    seen_roots: set[str] = set()
    for pat in policy.plugin_roots:
        matches = sorted(glob.glob(os.path.expanduser(pat)))
        for m in matches:
            if not os.path.isdir(m) or os.path.islink(m):
                continue
            rp = os.path.realpath(m)
            if rp not in seen_roots:
                seen_roots.add(rp)
                expanded_roots.append(rp)

    if not expanded_roots:
        return {
            "dry_run": dry_run,
            "removed_count": 0,
            "reclaimed_bytes": 0,
            "removed": [],
            "skipped": [],
            "skipped_reasons": {},
            "truncated": False,
        }

    data_prefixes = tuple(
        os.path.join(r, "data") + os.sep
        for r in expanded_roots
        if os.path.isdir(os.path.join(r, "data")) and not os.path.islink(os.path.join(r, "data"))
    )
    if not data_prefixes:
        return {
            "dry_run": dry_run,
            "removed_count": 0,
            "reclaimed_bytes": 0,
            "removed": [],
            "skipped": [],
            "skipped_reasons": {},
            "truncated": False,
        }

    live_now, live_ok = collect_live_and_mapped_paths(data_prefixes)
    live_ancestors = _ancestor_set(live_now)
    service_ancestors = _ancestor_set(discover_service_referenced_paths())
    leased: set[str] | None = store.active_paths() if store is not None and hasattr(store, "active_paths") else None

    for plugins_root in expanded_roots:
        if time.monotonic() > deadline:
            truncated = True
            break
        try:
            root_st = os.lstat(plugins_root)
        except OSError:
            continue
        if root_st.st_uid != my_uid:
            _skip(plugins_root, "root-not-owned-by-uid")
            continue
        ok_manifest, why_manifest, active_tokens = _plugin_active_tokens(plugins_root)
        if not ok_manifest:
            _skip(plugins_root, why_manifest)
            continue
        data_dir = os.path.join(plugins_root, "data")
        if not os.path.isdir(data_dir) or os.path.islink(data_dir):
            continue
        try:
            data_st = os.lstat(data_dir)
            entries = sorted(os.scandir(data_dir), key=lambda e: e.name)
        except OSError:
            continue
        if data_st.st_uid != my_uid or data_st.st_dev != root_st.st_dev:
            _skip(data_dir, "data-dir-owner-or-xdev")
            continue

        root_removed: list[str] = []
        root_bytes = 0
        for entry in entries:
            if time.monotonic() > deadline:
                truncated = True
                break
            cand = entry.path
            real_cand = os.path.join(data_dir, entry.name)
            try:
                est = entry.stat(follow_symlinks=False)
            except OSError:
                continue
            if est.st_uid != my_uid:
                _skip(cand, "entry-not-owned-by-uid")
                continue
            if _plugin_dir_matches_active(entry.name, active_tokens):
                _skip(cand, "plugin-installed-or-enabled")
                continue
            if not live_ok:
                _skip(cand, "live-probe-unavailable")
                continue
            if real_cand in live_ancestors:
                _skip(cand, "live-process")
                continue
            if real_cand in service_ancestors:
                _skip(cand, "service-referenced")
                continue
            if store is not None and (leased is None or any(real_cand == lp or real_cand.startswith(lp + os.sep) or lp.startswith(real_cand + os.sep) for lp in leased)) and store.active_owners_for_path(real_cand):
                _skip(cand, "active-lease")
                continue
            safe, why, sz, _newest = _orphan_plugin_dir_is_safe(
                cand, data_st.st_dev, policy, cutoff=cutoff, deadline=deadline
            )
            if not safe:
                if why == "budget-exceeded":
                    truncated = True
                    break
                _skip(cand, why)
                continue
            if not dry_run:
                live_now2, live_ok2 = collect_live_and_mapped_paths((data_dir + os.sep,))
                if not live_ok2:
                    _skip(cand, "live-probe-unavailable")
                    continue
                if real_cand in _ancestor_set(live_now2):
                    _skip(cand, "live-process")
                    continue
                if store is not None and store.active_owners_for_path(real_cand):
                    _skip(cand, "active-lease")
                    continue
                try:
                    safe_rmdir_beneath(data_dir, entry.name, data_st.st_dev, est.st_ino)
                except (OSError, FsOpError) as exc:
                    _skip(cand, f"rmdir-failed:{exc}")
                    continue
                root_removed.append(real_cand)
                root_bytes += sz
            reclaimed += sz
            removed.append({"path": real_cand, "plugin": entry.name, "bytes": sz})

        if not dry_run and root_removed and store is not None:
            store.record_receipt(
                tenant=_infer_tenant_label(plugins_root),
                action="PRUNE_ORPHAN_PLUGIN_DATA",
                level="L1",
                path=root_removed[0] if len(root_removed) == 1 else data_dir,
                dest_kind="dropped-orphan-plugin-data",
                dest_ref=data_dir,
                proofs=[
                    {"check": "absent-from-installed-and-enabled-plugins", "manifest": os.path.join(plugins_root, "installed_plugins.json")},
                    {"check": "age-gt-hours", "hours": min_age_hours},
                    {"check": "zero-open-fd-map-lease-service-L0-git", "count": len(root_removed),
                     "bytes": root_bytes, "sample": root_removed[:10]},
                ],
            )

    return {
        "dry_run": dry_run,
        "removed_count": len(removed),
        "reclaimed_bytes": reclaimed,
        "removed": removed[:50],
        "skipped": skipped[:50],
        "skipped_reasons": skipped_reasons,
        "truncated": truncated,
    }


def run_emergency_native_prunes(
    policy: Policy,
    dry_run: bool = True,
    timeout_s: float = 120.0,
) -> list[dict[str, Any]]:
    """Run `policy.emergency_native_prunes` with per-command timeout; never raises on a single prune failure."""
    results: list[dict[str, Any]] = []
    eng = detect_engine("/")
    for cmd in policy.emergency_native_prunes:
        entry: dict[str, Any] = {"cmd": list(cmd)}
        if dry_run:
            entry["status"] = "planned"
            results.append(entry)
            continue
        before: int | None = None
        try:
            before = eng.fs_health("/").df_free_bytes
        except OSError:
            before = None
        try:
            r = subprocess.run(list(cmd), capture_output=True, text=True, timeout=timeout_s, check=False)
            entry["rc"] = r.returncode
            entry["status"] = "ok" if r.returncode == 0 else "failed"
            tail = (r.stdout or r.stderr or "").strip().splitlines()
            entry["tail"] = tail[-1][:200] if tail else ""
        except (OSError, subprocess.SubprocessError) as exc:
            entry["status"] = "error"
            entry["error"] = str(exc)[:200]
        try:
            after = eng.fs_health("/").df_free_bytes
            entry["free_delta_bytes"] = (after - before) if before is not None else 0
        except OSError:
            entry["free_delta_bytes"] = 0
        results.append(entry)
    return results


def optimize_audit(policy: Policy, usage_folder: str | None = None, budget_s: float = 20.0) -> dict[str, Any]:
    """Inspect per-project storage kernels & system multipliers; return actionable ranked findings."""
    deadline = time.monotonic() + max(1.0, budget_s)
    findings: list[dict[str, Any]] = []
    health = detect_engine("/").fs_health("/")

    if health.engine == "btrfs":
        unalloc_gib = health.unallocated_bytes / (1024**3)
        if unalloc_gib < 8.0:
            findings.append(
                {
                    "fingerprint": "kernel:btrfs-low-unallocated",
                    "severity": "CRITICAL" if unalloc_gib < 2.0 else "WARN",
                    "category": "kernel",
                    "title": f"Btrfs unallocated space low ({unalloc_gib:.2f} GiB)",
                    "detail": f"Unallocated={unalloc_gib:.2f} GiB on {health.mount}; risks ENOSPC on chunk allocation.",
                    "recommended_fix": "Free L1/L1.5 space, then run stepped `sudo btrfs balance start -dusage=65 -dlimit=8 /`.",
                    "estimated_reclaim_bytes": 0,
                }
            )
        if health.meta_pct_of_disk >= 18.0:
            findings.append(
                {
                    "fingerprint": "kernel:btrfs-metadata-heavy",
                    "severity": "WARN",
                    "category": "kernel",
                    "title": f"Btrfs DUP metadata consumes {health.meta_pct_of_disk:.1f}% of SSD",
                    "detail": f"Metadata phys alloc {health.meta_phys_alloc_bytes / (1024**3):.1f} GiB, slack {health.meta_slack_bytes / (1024**3):.1f} GiB.",
                    "recommended_fix": "Once unallocated >= 12 GiB, run `sudo btrfs balance start -musage=65 -mlimit=4 /`.",
                    "estimated_reclaim_bytes": health.meta_slack_bytes // 2,
                }
            )
        if health.dynamic_reclaim == 0:
            findings.append(
                {
                    "fingerprint": "kernel:btrfs-dynamic-reclaim-off",
                    "severity": "WARN",
                    "category": "kernel",
                    "title": "Btrfs dynamic_reclaim is disabled (0)",
                    "detail": "Empty block groups will not automatically return to unallocated pool.",
                    "recommended_fix": "Enable dynamic_reclaim=1 and persist via /etc/tmpfiles.d/siso-btrfs-reclaim.conf.",
                    "estimated_reclaim_bytes": 0,
                }
            )
    elif health.engine == "apfs":
        free_gib = health.df_free_bytes / (1024**3)
        if free_gib < 25.0:
            findings.append(
                {
                    "fingerprint": "kernel:apfs-low-free-space",
                    "severity": "CRITICAL" if free_gib < 18.0 else "WARN",
                    "category": "kernel",
                    "title": f"macOS APFS free space low ({free_gib:.2f} GiB)",
                    "detail": f"Free space on / is {free_gib:.2f} GiB (CI floor typically >= 23 GiB).",
                    "recommended_fix": "Run `siso-disk autopilot --apply`, prune >24h caches, and check macOS VM swap pressure.",
                    "estimated_reclaim_bytes": 0,
                }
            )
        swap_bytes = _macos_vm_swap_bytes()
        if swap_bytes >= 3 * 1024**3:
            findings.append(
                {
                    "fingerprint": "kernel:macos-swap-pressure",
                    "severity": "WARN",
                    "category": "kernel",
                    "title": f"macOS VM swapfiles consuming {swap_bytes / (1024**3):.1f} GiB of APFS space",
                    "detail": "RAM overcommit spills into /System/Volumes/VM/swapfile* and drops APFS free headroom.",
                    "recommended_fix": "Stop idle local VMs / headless browser runners or cap concurrent test workers.",
                    "estimated_reclaim_bytes": swap_bytes // 2,
                }
            )
        for vol_path in _macos_external_spotlight_volumes():
            vol_name = os.path.basename(vol_path)
            findings.append(
                {
                    "fingerprint": f"kernel:external-spotlight:{vol_name}",
                    "severity": "WARN",
                    "category": "kernel",
                    "title": f"Spotlight indexing enabled on external volume {vol_name}",
                    "detail": f"Indexing {vol_path} can wake mds/mdbulkimport and hammer CPU/IO on large archive drives.",
                    "recommended_fix": f"Disable indexing with `sudo mdutil -i off {shlex.quote(vol_path)}`.",
                    "estimated_reclaim_bytes": 0,
                }
            )
        findings.extend(_macos_abandoned_backup_volumes())

    active_pnpm_stores: list[tuple[str, int]] = []
    for store_path in policy.package_stores:
        if "pnpm" in os.path.basename(store_path).lower() and os.path.isdir(store_path):
            sz, _, _ = _bounded_tree_size(store_path, time.monotonic() + 0.6)
            if sz > 512 * 1024**2:
                active_pnpm_stores.append((store_path, sz))
    if len(active_pnpm_stores) > 1:
        total_pnpm = sum(sz for _, sz in active_pnpm_stores)
        findings.append(
            {
                "fingerprint": "optimize:duplicate-pnpm-stores",
                "severity": "WARN",
                "category": "project-kernel",
                "title": f"{len(active_pnpm_stores)} separate pnpm stores detected ({total_pnpm / (1024**3):.1f} GiB combined)",
                "detail": ", ".join(f"{p} ({s / (1024**3):.1f} GiB)" for p, s in active_pnpm_stores),
                "recommended_fix": "Configure one pnpm `store-dir` per filesystem/subvolume via `.npmrc` and run `pnpm store prune` periodically.",
                "estimated_reclaim_bytes": total_pnpm // 3,
            }
        )

    for db_path in policy.sqlite_watches:
        info = inspect_sqlite_db(db_path)
        if not info:
            continue
        total_db = info["main_bytes"] + info["wal_bytes"]
        limit_bytes = policy.sqlite_limit_bytes(db_path)
        if (
            total_db >= limit_bytes
            or info["freelist_bytes"] >= 256 * 1024**2
            or info["wal_bytes"] >= 512 * 1024**2
        ):
            findings.append(
                {
                    "fingerprint": f"sqlite:oversized:{os.path.basename(db_path)}",
                    "severity": "WARN",
                    "category": "sqlite",
                    "title": f"SQLite DB {os.path.basename(db_path)} is {total_db / (1024**3):.2f} GiB",
                    "detail": (
                        f"Path={db_path}, limit={limit_bytes / (1024**3):.1f} GiB, "
                        f"WAL={info['wal_bytes'] / (1024**2):.1f} MiB, "
                        f"freelist={info['freelist_bytes'] / (1024**2):.1f} MiB."
                    ),
                    "recommended_fix": "Schedule retention pruning + safe local `VACUUM INTO` during app maintenance window (never ship mixed-tenant DBs off-machine).",
                    "estimated_reclaim_bytes": info["freelist_bytes"],
                }
            )

    archive_cutoff = time.time() - (14 * 86400)
    stale_archives: list[tuple[str, int]] = []
    for arch_root in policy.archive_roots:
        if not os.path.isdir(arch_root):
            continue
        try:
            for entry in os.scandir(arch_root):
                if not entry.is_dir(follow_symlinks=False):
                    continue
                if os.path.isfile(os.path.join(entry.path, "VAULT-RECEIPT.md")):
                    continue
                try:
                    if entry.stat(follow_symlinks=False).st_mtime > archive_cutoff:
                        continue
                except OSError:
                    continue
                sz, _, _ = _bounded_tree_size(entry.path, time.monotonic() + 0.4)
                if sz >= 500 * 1024**2:
                    stale_archives.append((entry.path, sz))
        except OSError:
            continue
    if stale_archives:
        tot_arch = sum(s for _, s in stale_archives)
        findings.append(
            {
                "fingerprint": "optimize:unoffloaded-cold-archives",
                "severity": "INFO",
                "category": "cold-storage",
                "title": f"{len(stale_archives)} cold archive dir(s) >14d old ready for Vault offload ({tot_arch / (1024**3):.1f} GiB)",
                "detail": ", ".join(f"{os.path.basename(p)} ({s / (1024**3):.1f} GiB)" for p, s in stale_archives[:6]),
                "recommended_fix": "Offload via tenant-isolated `restic` append-only Vault 2.0 with restore verification + `VAULT-RECEIPT.md`.",
                "estimated_reclaim_bytes": tot_arch,
            }
        )

    heavy_caches: list[tuple[str, int]] = []
    hc_deadline = min(deadline, time.monotonic() + 5.0)
    for wt in discover_worktrees(policy.worktree_roots)[:120]:
        if time.monotonic() > hc_deadline:
            break
        for rel_cache in (".next/cache", "target", ".turbo"):
            if time.monotonic() > hc_deadline:
                break
            cp = os.path.join(wt, rel_cache)
            if os.path.isdir(cp) and not os.path.islink(cp):
                sz, _, _ = _bounded_tree_size(cp, min(hc_deadline, time.monotonic() + 0.15))
                if sz >= 500 * 1024**2:
                    heavy_caches.append((cp, sz))
    if heavy_caches:
        tot_hc = sum(s for _, s in heavy_caches)
        findings.append(
            {
                "fingerprint": "optimize:heavy-project-build-caches",
                "severity": "INFO",
                "category": "project-kernel",
                "title": f"{len(heavy_caches)} project build cache(s) >= 500 MiB ({tot_hc / (1024**3):.1f} GiB)",
                "detail": ", ".join(f"{p} ({s / (1024**2):.0f} MiB)" for p, s in sorted(heavy_caches, key=lambda x: -x[1])[:5]),
                "recommended_fix": "Enable shared CARGO_TARGET_DIR/sccache for Rust, cap Next.js cache size, and let `siso-disk autopilot` hibernate >48h idle lanes.",
                "estimated_reclaim_bytes": tot_hc,
            }
        )

    looked: dict[str, bool] = {}
    if time.monotonic() < deadline:
        findings.extend(git_pack_churn_findings(policy, looked=looked))
    else:
        looked["all"] = False
    # Issues of these kinds close once their finding is gone; the duplicate check always looks everywhere.
    closes = ["git:duplicate-clone:", "git:stale-or-rogue-worktrees"] + (["git:pack-churn-unprotected:"] if looked.get("all") else [])

    dup_report = audit_duplicate_repos(policy) if time.monotonic() < deadline else {"duplicate_clones": [], "rogue_primary_worktrees": []}
    for dup in dup_report["duplicate_clones"]:
        paths = ", ".join(c["path"] for c in dup["clones"])
        findings.append(
            {
                "fingerprint": f"git:duplicate-clone:{dup['remote']}",
                "severity": "WARN",
                "category": "duplicate-repos",
                "title": f"Duplicate Git clone ({dup['count']}x): {dup['remote']}",
                "detail": f"Separate primary clones share the same origin remote: {paths}",
                "recommended_fix": dup["recommended_fix"],
                "estimated_reclaim_bytes": 0,
            }
        )
    if dup_report["rogue_primary_worktrees"]:
        findings.append(
            {
                "fingerprint": "git:stale-or-rogue-worktrees",
                "severity": "WARN",
                "category": "duplicate-repos",
                "title": f"{len(dup_report['rogue_primary_worktrees'])} linked copies in a folder for whole clones",
                "detail": ", ".join(dup_report["rogue_primary_worktrees"]),
                "recommended_fix": "`siso-disk finished` says why each one stays. The guard removes the finished ones.",
                "estimated_reclaim_bytes": 0,
            }
        )
    if usage_folder:
        try:
            findings.extend(usage.idle_ram_hogs(usage_folder))
            closes = (*closes, "ram:")
        except (OSError, ValueError, KeyError, TypeError):
            pass

    # Detect large local-SSD VM disk images on tight volumes (<100 GiB free) that are not offloaded via symlink.
    if health.df_free_bytes < 100 * 1024**3:
        home_dir = os.path.expanduser("~")
        lima_root = os.path.join(home_dir, ".lima")
        if os.path.isdir(lima_root) and not os.path.islink(lima_root):
            try:
                home_dev = os.stat(home_dir).st_dev
                local_vm_disks: list[tuple[str, int]] = []
                with os.scandir(lima_root) as it:
                    for vm_entry in it:
                        if not vm_entry.is_dir(follow_symlinks=False) or vm_entry.name.startswith("_"):
                            continue
                        for dname in ("disk", "diffdisk"):
                            dp = os.path.join(vm_entry.path, dname)
                            if not os.path.exists(dp):
                                continue
                            try:
                                dst = os.stat(dp)
                            except OSError:
                                continue
                            if dst.st_dev != home_dev:
                                continue
                            alloc_b = int(getattr(dst, "st_blocks", 0)) * 512
                            if alloc_b >= 2 * 1024**3:
                                local_vm_disks.append((f"{vm_entry.name}/{dname}", alloc_b))
                if local_vm_disks:
                    tot_vm = sum(b for _, b in local_vm_disks)
                    findings.append(
                        {
                            "fingerprint": "vm:local-ssd-vm-disks",
                            "severity": "WARN" if health.df_free_bytes < 50 * 1024**3 else "INFO",
                            "category": "vm-storage",
                            "title": f"{len(local_vm_disks)} local-SSD VM disk(s) hold {tot_vm / (1024**3):.1f} GiB on a tight volume",
                            "detail": ", ".join(f"{n} ({b / (1024**3):.1f} GiB)" for n, b in sorted(local_vm_disks, key=lambda x: -x[1])[:5]),
                            "recommended_fix": "Symlink cold or test VM disk images onto an external volume and set SISO_VM_DISK_FLOOR_GIB in siso-vm-admit.",
                            "estimated_reclaim_bytes": tot_vm,
                        }
                    )
            except OSError:
                pass

    findings.sort(key=lambda f: ({"CRITICAL": 0, "WARN": 1, "INFO": 2}.get(f["severity"], 3), -f["estimated_reclaim_bytes"]))
    return {
        "engine": health.engine,
        "df_free_bytes": health.df_free_bytes,
        "finding_count": len(findings),
        "estimated_reclaim_bytes": sum(f["estimated_reclaim_bytes"] for f in findings),
        "findings": findings,
        "closes": closes,
    }


def lane_dirty_save_files(
    wt_real: str,
    policy: Policy,
    dir_cache: dict[str, list[str]] | None = None,
) -> list[str]:
    """Files `lane-dirty-save` wrote for this lane in `<house>/_data/dirty-save/` (`<slug>__<sha8>.*`).

    The key is the lane path relative to its worktree root with every run of other characters squeezed to `_`.
    Any file carrying one of this lane's slugs counts, whatever its hash suffix: a saved copy means unsaved work.
    """
    house = house_for_path(wt_real)
    if not house:
        return []
    ds = os.path.join(house, "_data", "dirty-save")
    if dir_cache is not None and ds in dir_cache:
        names = dir_cache[ds]
    else:
        try:
            names = os.listdir(ds)
        except OSError:
            names = []
        if dir_cache is not None:
            dir_cache[ds] = names
    if not names:
        return []
    rels: set[str] = set()
    for root in policy.worktree_roots:
        if wt_real.startswith(root + os.sep):
            rels.add(os.path.relpath(wt_real, root))
    parts = wt_real.split(os.sep)
    rels.update({os.sep.join(parts[-2:]), parts[-1]})
    slugs = tuple(re.sub(r"[^A-Za-z0-9._-]+", "_", rel) + "__" for rel in rels if rel)
    return sorted(n for n in names if n.startswith(slugs))


def head_on_live_remote(wt: str, cache: dict[str, set[str] | None]) -> tuple[bool, str]:
    """HEAD must be an ancestor of (or equal to) an OID a remote reports right now via `git ls-remote`."""
    live, errors, n_remotes = live_remote_oids(wt, cache)
    if n_remotes == 0:
        return (False, "no-remote")
    if errors:
        return (False, errors[0])
    local = _present_locally(wt, live)
    rc, out, _ = git_run(wt, ["rev-list", "--count", "HEAD", "--not", *local, "--"])
    if rc != 0:
        return (False, "rev-list-failed")
    return (out.strip() == b"0", "head-not-on-live-remote")


def _l2_quarantine_stage(
    policy: Policy,
    store: LeaseStore,
    wts: list[str],
    apply: bool,
    max_per_run: int,
) -> dict[str, Any]:
    """Quarantine clean lanes idle for `l2_quarantine_idle_days` (INV-26 activity) whose HEAD a live remote has."""
    out: dict[str, Any] = {"enabled": policy.l2_quarantine_idle_days > 0, "quarantined": [], "skipped": [], "reasons": {}}
    if not out["enabled"]:
        return out
    cutoff_ns = int((time.time() - policy.l2_quarantine_idle_days * 86400.0) * 1e9)
    app_root = os.path.realpath(os.path.expanduser(os.path.join("~", ".siso", "worktrees")))
    live = discover_live_proc_paths()
    service_refs = discover_service_referenced_paths()
    leased: set[str] | None = store.active_paths() if store is not None and hasattr(store, "active_paths") else None
    ls_cache: dict[str, set[str] | None] = {}

    def _skip(path: str, reason: str) -> None:
        key = reason.split(":", 1)[0]
        out["reasons"][key] = out["reasons"].get(key, 0) + 1
        if len(out["skipped"]) < 40:
            out["skipped"].append({"path": path, "reason": reason})

    for wt in wts:
        if len(out["quarantined"]) >= max_per_run:
            break
        real = os.path.realpath(wt)
        if real == app_root or real.startswith(app_root + os.sep):
            _skip(real, "app-worktree")
            continue
        if policy.classify(real)[0] != "L2":
            _skip(real, f"not-L2:{policy.classify(real)[0]}")
            continue
        saved = lane_dirty_save_files(real, policy)
        if saved:
            _skip(real, f"lane-dirty-save:{saved[0]}")
            continue
        newest, source = _worktree_newest_activity(real, policy, cutoff_ns)
        if newest is None or newest > cutoff_ns:
            _skip(real, f"active:{source}")
            continue
        if (leased is None or any(real == lp or real.startswith(lp + os.sep) or lp.startswith(real + os.sep) for lp in leased)) and store.active_owners_for_path(real):
            _skip(real, "active-lease")
            continue
        rep = inspect_worktree(real, policy, live, estimate_hib=False, service_refs=service_refs)
        if rep is None or rep.level != "L2":
            _skip(real, f"scanner:{rep.blocker if rep else 'unreadable'}")
            continue
        try:
            _mutation_preflight(real, policy)
        except SafetyRefusal as exc:
            _skip(real, f"preflight:{exc}")
            continue
        ok, why = head_on_live_remote(real, ls_cache)
        if not ok:
            _skip(real, why)
            continue
        if not apply:
            out["quarantined"].append({"path": real, "dry_run": True})
            continue
        lock = lock_linked_worktree(real) or {}
        try:
            q = quarantine_worktree(real, policy, store, tenant=_infer_tenant_label(real),
                                    extra_payload={"l2_quarantine": True, **lock})
        except (SafetyRefusal, LeaseError, FsOpError, OSError) as exc:
            release_worktree_lock(lock)
            _skip(real, f"quarantine-refused:{exc}")
            continue
        out["quarantined"].append({"path": real, "op_id": q["op_id"], "purge_after": q["purge_after"]})
    return out


def _phase_free() -> int | None:
    fs = os.statvfs("/")
    return fs.f_bavail * fs.f_frsize if fs.f_frsize > 0 and fs.f_bavail >= 0 else None


COMPRESS_BUDGET_S = 120.0
FIRST_AID_BUDGET_S = 300.0
GUARD_DEDUPE_BUDGET_S = 180.0


def run_autopilot(
    policy: Policy,
    store: LeaseStore,
    apply: bool = False,
    min_idle_hours: float = 48.0,
    min_hib_bytes: int = 100 * 1024 * 1024,
    cache_age_hours: float = 24.0,
    max_lanes_per_run: int = 25,
    machine: str | None = None,
    file_issues: bool = True,
    issues_path: str | None = None,
    runs_path: str | None = None,
    git_garbage_age_hours: float = 24.0,
    dedupe_budget_s: float = 300.0,
    escalated: bool = False,
    trigger: str = "schedule",
    max_l2_quarantine_per_run: int = 15,
    max_scratch_entries: int = 50,
    floor_bytes: int | None = None,
    free_bytes: int | None = None,
    compress_budget_s: float = COMPRESS_BUDGET_S,
    budget_s: float | None = None,
    skip_audit: bool = False,
) -> dict[str, Any]:
    """Fail-closed autonomous cleanup cycle with per-phase locking.

    Fast mutating phases acquire `run.lock` per phase so waiting `tmp`/`git-garbage` sweeps are never starved;
    heavy storage passes (`compress`, `dedupe`) run under a separate `heavy.lock`.
    `escalated=True` (set by `guard` below the floor) also runs the policy's tool-native prunes.
    """
    # P1-4: Never apply unattended mutations without an explicit machine policy file!
    if apply and policy.policy_source == "builtin-default":
        raise SafetyRefusal(
            "refused autopilot --apply without an explicit policy.json (run `siso-disk install-agent` first)", 2
        )

    state_dir = os.path.dirname(store.db_path)
    lock_file = os.path.join(state_dir, "run.lock")
    heavy_lock_file = os.path.join(state_dir, "heavy.lock")
    t0 = time.monotonic()
    overall_deadline = (t0 + max(0.0, budget_s)) if budget_s is not None else None

    def _rem(cap: float) -> float:
        if overall_deadline is None:
            return cap
        return max(0.0, min(cap, overall_deadline - time.monotonic()))

    def _budget_left() -> bool:
        return overall_deadline is None or time.monotonic() < overall_deadline

    dry_run = not apply
    host = machine or socket.gethostname()
    health_before = detect_engine("/").fs_health("/")

    # Only signed movement on the root filesystem is observable. Other writers share these windows.
    phases: dict[str, dict[str, int | None]] = {}
    last_ms = 0
    last_free = health_before.df_free_bytes if apply else None

    def finish(phase: str, end_free: int | None = None) -> None:
        nonlocal last_ms, last_free
        if apply and end_free is None:
            try:
                end_free = _phase_free()
            except OSError:
                pass  # A missing sample invalidates both adjacent deltas, never the maintenance run.
        elapsed = int((time.monotonic() - t0) * 1000)
        change = end_free - last_free if last_free is not None and end_free is not None else None
        phases[phase] = {"elapsed_ms": elapsed - last_ms, "net_free_bytes": change}
        last_ms, last_free = elapsed, end_free

    # P1-5: Reconcile only truly abandoned intents (>=15m old) under exclusive run_lock.
    with _phase_lock(lock_file, apply):
        reconciled = store.reconcile_crashed_intents(min_age_s=900) if apply else []
        # Reap verified orphaned 0-CDP-client headless test browsers before L1 cache/clone & tmp sweeps.
        browser_reap = reap_orphaned_headless_browsers(store=store, min_age_s=600, dry_run=dry_run)

    finish("setup")
    step_errors: list[str] = []
    vc_res: dict[str, Any] = {
        "dry_run": dry_run,
        "removed_count": 0,
        "kept_count": 0,
        "reclaimed_bytes": 0,
        "removed": [],
        "kept": [],
        "skipped": [],
        "skipped_reasons": {},
        "truncated": False,
    }
    plugin_res: dict[str, Any] = {
        "dry_run": dry_run,
        "removed_count": 0,
        "reclaimed_bytes": 0,
        "removed": [],
        "skipped": [],
        "skipped_reasons": {},
        "truncated": False,
    }
    with _phase_lock(lock_file, apply):
        l1_res = prune_l1_caches(policy, store, min_age_hours=cache_age_hours, dry_run=dry_run, budget_s=_rem(45.0))
        if policy.cache_keep_latest and _budget_left():
            try:
                vc_res = prune_versioned_caches(policy, store, dry_run=dry_run, budget_s=_rem(60.0))
            except (OSError, FsOpError) as exc:
                step_errors.append(f"versioned-cache:{exc}")
        if policy.plugin_roots and _budget_left():
            try:
                plugin_res = prune_orphan_plugin_data(
                    policy,
                    store,
                    min_age_hours=min(48.0, min_idle_hours) if escalated else 48.0,
                    dry_run=dry_run,
                    budget_s=_rem(30.0),
                )
            except (OSError, FsOpError) as exc:
                step_errors.append(f"orphan-plugins:{exc}")
    finish("cache")
    eph_res: dict[str, Any] = {"pruned_count": 0, "reclaimed_bytes": 0, "held_count": 0, "pruned": [], "held": []}
    if _budget_left():
        with _phase_lock(lock_file, apply):
            eph_cap = _rem(10.0 if dry_run else 25.0) if overall_deadline is not None else None
            eph_res = prune_ephemeral_sessions(
                policy, store, min_idle_hours=min_idle_hours, dry_run=dry_run,
                budget_s=eph_cap,
            )
            if policy.bulk_hibernation_roots and _budget_left():
                bulk_cap = _rem(10.0 if dry_run else 30.0) if overall_deadline is not None else None
                bulk_res = hibernate_bulk_roots(
                    policy, store, min_idle_hours=min_idle_hours, dry_run=dry_run,
                    budget_s=bulk_cap,
                )
                eph_res["reclaimed_bytes"] = int(eph_res.get("reclaimed_bytes", 0)) + int(bulk_res["hibernated_bulk_bytes"])
                eph_res["hibernated_bulk_count"] = int(eph_res.get("hibernated_bulk_count", 0)) + int(bulk_res["hibernated_bulk_count"])
                eph_res["hibernated_bulk_bytes"] = int(eph_res.get("hibernated_bulk_bytes", 0)) + int(bulk_res["hibernated_bulk_bytes"])
                merged_bulk = list(eph_res.get("hibernated_bulk", [])) + list(bulk_res["hibernated_bulk"])
                eph_res["hibernated_bulk"] = merged_bulk[:50]
                eph_res["bulk_roots_hibernated_count"] = bulk_res["hibernated_bulk_count"]
                eph_res["bulk_roots_hibernated_bytes"] = bulk_res["hibernated_bulk_bytes"]
    finish("sessions")
    # v2.9 stages record a phase only when the policy enables them, so older policies keep identical windows.
    scr_res: dict[str, Any] = {"reaped_count": 0, "rescued_count": 0, "held_count": 0, "reclaimed_bytes": 0}
    if policy.scratch_roots and _budget_left():
        with _phase_lock(lock_file, apply):
            try:
                scr_res = sweep_scratch(policy, store, apply=apply, max_entries=max_scratch_entries,
                                        file_issues=file_issues, issues_path=issues_path, machine=host,
                                        budget_s=_rem(60.0) if overall_deadline is not None else None)
            except (OSError, FsOpError, SafetyRefusal, LeaseError) as exc:
                step_errors.append(f"scratch:{exc}")
        finish("scratch")
    tmp_before = max_used_pct(tmpfs_roots_health(policy)) if policy.tmp_roots else None
    tmp_res: dict[str, Any] = {"reaped_count": 0, "reaped_bytes": 0, "rescued_count": 0, "rescued_bytes": 0,
                               "held_count": 0, "held_bytes": 0}
    if policy.tmp_roots and _budget_left():
        with _phase_lock(lock_file, apply):
            try:
                tmp_res = sweep_tmp(policy, store, apply=apply, short=escalated,
                                    budget_s=_rem(45.0) if overall_deadline is not None else None)
            except (OSError, FsOpError) as exc:
                step_errors.append(f"tmp:{exc}")
        finish("tmp")
    tmp_after = max_used_pct(tmpfs_roots_health(policy)) if policy.tmp_roots else None
    git_res: dict[str, Any] = {"removed_count": 0, "reclaimed_bytes": 0, "removed": [], "held": []}
    merged: dict[str, Any] = {"repos": [], "freed_bytes": 0}
    thinned: dict[str, Any] = {"repos": [], "freed_bytes": 0}
    if _budget_left():
        with _phase_lock(lock_file, apply):
            try:
                git_res = prune_git_garbage(policy, store, min_age_hours=git_garbage_age_hours, dry_run=dry_run)
            except (OSError, FsOpError) as exc:
                step_errors.append(f"git-garbage:{exc}")
            try:
                merged = merge_small_packs(policy, store, dry_run=dry_run)
            except OSError as exc:
                step_errors.append(f"git-packs:{exc}")
            step_errors += [f"git-packs:{r['path']}:{r['error']}" for r in merged["repos"] if "error" in r]
            if apply and policy.thin_clones and _due(store, THIN_STAMP, 7 * 86400.0):
                thinned = thin_clones(policy, store, dry_run=False)
                step_errors += [f"thin:{r['path']}:{r['error']}" for r in thinned["repos"] if "error" in r]
    finish("git")
    squeezed: dict[str, Any] = {"folders": [], "freed_bytes": 0}
    if apply and policy.compress_folders and compress_budget_s > 0 and _budget_left():
        with _phase_lock(heavy_lock_file, apply):
            try:
                with _skip_already_compressed_files():
                    squeezed = compress_folders(
                        policy, store, dry_run=False, budget_s=_rem(compress_budget_s), low=escalated
                    )
            except (OSError, subprocess.SubprocessError) as exc:
                step_errors.append(f"compress:{exc}")
        finish("compress")
    dd_res: dict[str, Any] = {"groups": [], "deduped_bytes": 0, "candidate_bytes": 0}
    # A full comparison is optional and bounded. Keep the cheaper tiers available
    # when pressure is high. Defer only this pass, without treating skipped bytes as savings.
    deferred: list[str] = []
    if apply and policy.dedupe_groups and dedupe_budget_s > 0:
        mem = collect_memory()
        deferred = memory_pressure_reasons(mem)
        if mem.get("mem_avail_bytes") is None:
            deferred.append("ram-unknown")
    if policy.dedupe_groups and dedupe_budget_s > 0 and not deferred and _budget_left():
        with _phase_lock(heavy_lock_file, apply):
            try:
                dd_res = dedupe_policy_groups(policy, apply=apply, budget_s=_rem(dedupe_budget_s))
            except OSError as exc:
                step_errors.append(f"dedupe:{exc}")
    finish("dedupe")
    native_res: list[dict[str, Any]] = []
    emergency_native_res: list[dict[str, Any]] = []
    if _budget_left():
        with _phase_lock(lock_file, apply):
            run_native_now = escalated or (
                apply and bool(policy.native_prunes) and _due(store, NATIVE_PRUNE_STAMP, 86400.0)
            )
            native_res = run_native_prunes(policy, dry_run=dry_run) if run_native_now else []
            eff_free = free_bytes if free_bytes is not None else health_before.df_free_bytes
            if apply and free_bytes is None and policy.emergency_native_prunes and floor_bytes is not None:
                try:
                    live_free = _phase_free()
                    if live_free is not None:
                        eff_free = live_free
                except OSError:
                    pass
            if (
                policy.emergency_native_prunes
                and floor_bytes is not None
                and eff_free < floor_bytes
                and is_urgent(policy, eff_free, floor_bytes)
            ):
                try:
                    emergency_native_res = run_emergency_native_prunes(policy, dry_run=dry_run, timeout_s=_rem(120.0))
                    step_errors += [
                        f"emergency-native:{' '.join(n['cmd'])[:60]}:{n.get('error') or n.get('rc')}"
                        for n in emergency_native_res
                        if n.get("status") in ("error", "failed")
                    ]
                except Exception as exc:
                    step_errors.append(f"emergency-native:{exc}")

    finish("native")
    cutoff_ns = int((time.time() - min_idle_hours * 3600.0) * 1e9)
    hibernated: list[dict[str, Any]] = []
    hib_skipped: list[dict[str, str]] = []
    hib_skip_reasons: dict[str, int] = {}
    hib_bytes_total = 0

    def _hib_skip(key: str, entry: dict[str, str] | None = None) -> None:
        hib_skip_reasons[key] = hib_skip_reasons.get(key, 0) + 1
        if entry is not None:
            hib_skipped.append(entry)

    wts: list[str] = []
    if _budget_left():
        with _phase_lock(lock_file, apply):
            wts = discover_worktrees(policy.worktree_roots)
            hib_live: set[str] | None = None
            hib_live_ts = 0.0
            hib_services: set[str] | None = None
            for wt in wts:
                if not _budget_left():
                    _hib_skip("budget-exceeded")
                    break
                if len(hibernated) >= max_lanes_per_run:
                    _hib_skip("lane-cap")
                    break
                if policy.classify(wt)[0] == "L0":
                    _hib_skip("L0")
                    continue
                if not _has_allowlisted_build_dir(wt, policy.hibernation_dirs, max_depth=4):
                    _hib_skip("no-build-dir")
                    continue
                newest_ns, source = _worktree_newest_activity(wt, policy, cutoff_ns)
                if newest_ns is None:
                    _hib_skip("not-git")
                    continue
                if newest_ns > cutoff_ns:
                    _hib_skip(f"active:{source}", {"path": wt, "reason": "recent-activity", "activity_source": source})
                    continue
                if hib_live is None or (apply and (time.monotonic() - hib_live_ts) >= 5.0):
                    hib_live, _, _ = _fetch_live_proc_paths(include_browsers=False)
                    hib_live_ts = time.monotonic()
                if hib_services is None:
                    hib_services = discover_service_referenced_paths()
                # The mutator already inventories candidates before fencing and checks them again under the fence.
                # Apply the minimum inside those two passes instead of adding a third full preview.
                try:
                    res = hibernate_worktree(wt, policy, store, tenant=_infer_tenant_label(wt),
                                             dry_run=dry_run, min_bytes=min_hib_bytes,
                                             live_paths=hib_live, service_refs=hib_services)
                except (SafetyRefusal, LeaseError, OSError) as exc:
                    _hib_skip("refused", {"path": wt, "reason": str(exc), "activity_source": source})
                    continue
                if not res["shed_dirs"]:
                    _hib_skip("below-minimum" if res.get("below_minimum") else "nothing-to-shed")
                    continue
                lane = {"path": wt, "reclaimed_bytes": res["reclaimed_bytes"], "dir_count": len(res["shed_dirs"]),
                        "activity_source": source}
                if apply:
                    lane["receipt_id"] = res["receipt_id"]
                hibernated.append(lane)
                hib_bytes_total += res["reclaimed_bytes"]

    finish("worktrees")
    l2q_res: dict[str, Any] = {"enabled": False, "quarantined": [], "skipped": [], "reasons": {}}
    if policy.l2_quarantine_idle_days > 0 and _budget_left():
        with _phase_lock(lock_file, apply):
            try:
                l2q_res = _l2_quarantine_stage(policy, store, wts, apply, max_l2_quarantine_per_run)
            except (OSError, FsOpError) as exc:
                step_errors.append(f"l2-quarantine:{exc}")
        finish("l2_quarantine")
    now = int(time.time())
    from disk_os.tiering import automatic
    purged_ops: list[dict[str, Any]] = []
    prune_common: set[str] = set()
    pruned_common: list[dict[str, Any]] = []
    with _phase_lock(lock_file, apply):
        offloads = automatic(policy, store, apply)
        for intent in store.list_intents(state="QUARANTINED"):
            purge_after = int(intent.get("payload", {}).get("purge_after", 0))
            if purge_after <= 0 or now < purge_after:
                continue
            if dry_run:
                purged_ops.append({"op_id": intent["op_id"], "path": intent["src_path"], "dry_run": True})
            else:
                try:
                    pres = purge_quarantine(intent["op_id"], store, policy=policy, in_window=True)
                    purged_ops.append(pres)
                except (ArchiveError, SafetyRefusal, LeaseError, FsOpError, OSError, ValueError) as exc:
                    hib_skipped.append({"path": intent["src_path"], "reason": f"purge-refused:{exc}"})
                    continue
                payload = intent.get("payload", {})
                if payload.get("worktree_common_dir"):
                    release_worktree_lock(payload)
                    prune_common.add(str(payload["worktree_common_dir"]))
        # Drop the purged lanes' admin dirs. Scoped to each common dir; lanes still in quarantine stay locked.
        for common in sorted(prune_common):
            rc, _out, err = git_run(None, ["--git-dir", common, "worktree", "prune", "--expire=now"], timeout=60.0)
            pruned_common.append({"common_dir": common, "rc": rc})
            if rc != 0:
                step_errors.append(f"worktree-prune:{err.strip()[:120]}")

    finish("purge")
    # P2-7: Wrap audit & issue filing so telemetry is ALWAYS recorded even if audit hits an error.
    audit: dict[str, Any] = {"findings": [], "finding_count": 0, "estimated_reclaim_bytes": 0}
    opened_issues: list[str] = []
    resolved_issues: list[str] = []
    audit_error: str | None = None
    try:
        # The audit frees nothing and has taken ten minutes: the daily cycle does it, an emergency one does not.
        if not escalated and not skip_audit and _budget_left():
            audit = optimize_audit(policy, budget_s=_rem(20.0))
        if file_issues and not escalated and not skip_audit:
            active_fps: set[str] = set()
            for f in audit["findings"]:
                if f["severity"] in ("CRITICAL", "WARN"):
                    active_fps.add(f["fingerprint"])
                    iss = open_or_bump_issue(
                        title=f["title"],
                        severity=f["severity"],
                        category=f["category"],
                        detail=f["detail"],
                        fingerprint=f["fingerprint"],
                        recommended_fix=f["recommended_fix"],
                        machine=host,
                        opened_by="autopilot",
                        local_path=issues_path,
                    )
                    opened_issues.append(iss["id"])
            resolved_issues = auto_resolve_cleared_fingerprints(
                active_fps, ("kernel:", "optimize:", "sqlite:", *audit.get("closes", ())), local_path=issues_path)
    except Exception as exc:
        audit_error = str(exc)

    health_after = detect_engine("/").fs_health("/")
    finish("audit", health_after.df_free_bytes if apply else None)
    # Dedupe is reported as logical bytes (an upper bound: a target may already share blocks elsewhere);
    # the df delta below is the only measure of what came back.
    dd_bytes = dd_res["deduped_bytes"] if apply else dd_res["candidate_bytes"]
    total_reclaimed = (
        sum(p.get("logical_bytes", 0) for p in purged_ops)
        + l1_res["reclaimed_bytes"] + vc_res["reclaimed_bytes"] + plugin_res["reclaimed_bytes"]
        + eph_res["reclaimed_bytes"] + hib_bytes_total + git_res["reclaimed_bytes"]
        + merged["freed_bytes"] + thinned["freed_bytes"] + squeezed["freed_bytes"]
        + int(scr_res.get("reclaimed_bytes", 0)) + int(tmp_res.get("reaped_bytes", 0))
    )
    summary = {
        "ts": int(time.time()),
        "machine": host,
        "mode": "apply" if apply else "dry-run",
        "trigger": trigger,
        "escalated": escalated,
        "git_garbage_count": git_res["removed_count"],
        "git_garbage_reclaimed_bytes": git_res["reclaimed_bytes"],
        "git_packs_merged": sum(r["packs"] - r.get("packs_after", 1) for r in merged["repos"]),
        "git_packs_freed_bytes": merged["freed_bytes"],
        "thinned_bytes": thinned["freed_bytes"],
        "compressed_bytes": squeezed["freed_bytes"],
        "dedupe_bytes": dd_bytes,
        "dedupe_deferred_for": deferred,
        "dedupe_bytes_note": "logical upper bound; see df_free_after_bytes",
        "step_errors": step_errors,
        "native_prunes": [
            {"cmd": " ".join(n["cmd"])[:80], "rc": n.get("rc"), "free_delta_bytes": n.get("free_delta_bytes", 0)}
            for n in native_res
        ],
        "emergency_native_prunes": [
            {
                "cmd": " ".join(n["cmd"])[:80],
                "status": n.get("status"),
                "rc": n.get("rc"),
                "error": n.get("error"),
                "free_delta_bytes": n.get("free_delta_bytes", 0),
            }
            for n in emergency_native_res
        ],
        "elapsed_ms": last_ms,
        "phases": phases,
        "df_free_before_bytes": health_before.df_free_bytes,
        "df_free_after_bytes": health_after.df_free_bytes,
        "net_free_bytes": health_after.df_free_bytes - health_before.df_free_bytes if apply else None,
        "reconciled_count": len(reconciled),
        "l1_pruned_count": l1_res["pruned_count"],
        "l1_reclaimed_bytes": l1_res["reclaimed_bytes"],
        "versioned_cache_removed_count": vc_res["removed_count"],
        "versioned_cache_kept_count": vc_res["kept_count"],
        "versioned_cache_reclaimed_bytes": vc_res["reclaimed_bytes"],
        "versioned_cache_skipped_reasons": vc_res["skipped_reasons"],
        "orphan_plugin_removed_count": plugin_res["removed_count"],
        "orphan_plugin_reclaimed_bytes": plugin_res["reclaimed_bytes"],
        "l1_sessions_reaped_count": eph_res["pruned_count"],
        "l1_sessions_reclaimed_bytes": eph_res["reclaimed_bytes"],
        "l1_sessions_held_count": eph_res["held_count"],
        "l1_5_hibernated_count": len(hibernated),
        "l1_5_reclaimed_bytes": hib_bytes_total,
        "l2_purged_count": len(purged_ops),
        "l2_quarantined_count": len(l2q_res["quarantined"]),
        "l2_quarantine_skip_reasons": l2q_res["reasons"],
        "worktree_prunes": len(pruned_common),
        "hib_skip_reasons": hib_skip_reasons,
        "scratch_reaped_count": scr_res["reaped_count"],
        "scratch_rescued_count": scr_res["rescued_count"],
        "scratch_held_count": scr_res["held_count"],
        "scratch_reclaimed_bytes": scr_res["reclaimed_bytes"],
        "tmp_reaped_count": tmp_res["reaped_count"],
        "tmp_reaped_bytes": tmp_res["reaped_bytes"],
        "tmp_rescued_count": tmp_res["rescued_count"],
        "tmp_rescued_bytes": tmp_res["rescued_bytes"],
        "tmp_held_count": tmp_res["held_count"],
        "tmp_held_bytes": tmp_res["held_bytes"],
        "tmpfs_used_pct_before": tmp_before,
        "tmpfs_used_pct_after": tmp_after,
        "total_reclaimed_bytes": total_reclaimed,  # legacy field for file-size accounting only
        "logical_bytes": total_reclaimed,
        "issues_active": opened_issues,
        "issues_auto_resolved": resolved_issues,
        "audit_error": audit_error,
    }
    if apply:
        from disk_os.telemetry import disposition
        # No per-extent exclusivity proof for these mixed cleanup stages. Credit zero
        # exclusive bytes conservatively and keep the independently measured df window.
        exclusive = sum(p.get("estimated_exclusive_bytes", 0) for p in purged_ops)
        summary.update(disposition(policy.tenant, "autopilot", "/", total_reclaimed, exclusive,
                                   summary["net_free_bytes"], store.db_path))
        record_autopilot_run(summary, runs_path=runs_path)

    return {
        "summary": summary,
        "l1": l1_res,
        "versioned_caches": vc_res,
        "orphan_plugins": plugin_res,
        "l1_sessions": eph_res,
        "git_garbage": git_res,
        "git_packs": merged,
        "dedupe": dd_res,
        "native_prunes": native_res,
        "emergency_native_prunes": emergency_native_res,
        "l1_5_hibernated": hibernated,
        "l1_5_skipped": hib_skipped[:40],
        "l2_purged": purged_ops,
        "offloads": offloads,
        "l2_quarantine": l2q_res,
        "worktree_prunes": pruned_common,
        "scratch": scr_res,
        "tmp": tmp_res,
        "optimize_audit": audit,
    }


FIRST_AID_STAMP = "guard-last-first-aid"
GUARD_STAMP = "guard-last-escalation"
GUARD_RUNNING = "guard-running"  # there while a guard is at work, with how many before it were ended
NO_PROGRESS_STAMP = "guard-no-progress.json"
NO_PROGRESS_COOLDOWN_S = 3 * 3600.0  # only cheap runs for so long after a full one that freed less than the next line says
NO_PROGRESS_RECLAIMED_BYTES = 1024**3
NEVER_REST_BYTES = 10 * 1024**3  # under this, or under half of a small machine's floor, every run is a full one
TMP_GUARD_STAMP = "guard-last-tmp-sweep"
TMP_SHORT_STAMP = "guard-last-tmp-clearing"
FINISHED_STAMP = "guard-last-finished-copies"
SAVES_STAMP = "guard-saves.stamp"
SHARE_STAMP = "guard-last-share"
SHARE_TURN_S, SHARE_LONG_TURN_S = 120.0, 600.0  # measured on 30 Dec 2026: 0.6 to 0.9 GiB in the first, 3 to 4 in the second
ANYWHERE_STAMP = "guard-last-share-anywhere"
SAVE_ROOM = 2 * 1024**3  # a save writes a little before it goes up
ALARM_STAMP = "guard-alarm-told"
WATCHER_STAMP = "guard-last-file-watcher-restart"
THIN_STAMP = "last-thin-clones"
NATIVE_PRUNE_STAMP = "last-native-prunes"
ALARM_STEP = 5 * 1024**3  # between the alarm's lines, and how far space must come back before a line rings again
ALARM_LAST = (2 * 1024**3, 1024**3)  # two more lines under the lowest step, where programs start to fail
ALARM_AGAIN_S = 6 * 3600.0  # a disk that stays under the last step rings again after so long
URGENT_COOLDOWN_S = 3600.0  # between big clean-ups below the alarm's line, instead of three hours
ROOMY_S = 6 * 3600.0  # between searches of the whole disk while there is room: hourly they cost a laptop two processor hours a day
URGENT_SURVEY_S = 6 * 3600.0  # between surveys there: they took up to half an hour, and no clean-up starts meanwhile
FIRST_AID_S = 900.0  # between rounds of storing the largest files compressed, there
URGENT_TMP_S = 1800.0  # between sweeps of temporary folders there, instead of an hour
DIGEST_STAMP = "guard-last-digest"
BTRFS_BALANCE_STAMP = "guard-last-btrfs-balance"
BTRFS_UNALLOC_LOW_BYTES = 5 * 1024**3  # below 5 GiB unallocated, Btrfs risks ENOSPC even with tens of GiB df free
BTRFS_BALANCE_MIN_FREE_BYTES = 10 * 1024**3  # never start a balance without workspace headroom
BTRFS_BALANCE_COOLDOWN_S = 3 * 3600.0
BTRFS_BALANCE_DUSAGE = 10
BTRFS_BALANCE_LIMIT = 4
BTRFS_BALANCE_TIMEOUT_S = 120.0


TMPFS_MEM_TRIGGER_PCT = 50.0
MEM_AVAILABLE_PRESSURE_BYTES = 8 * 1024**3


def _guard_tmpfs(
    policy: Policy,
    store: LeaseStore,
    apply: bool,
    cooldown_min: float,
    healths: list[dict[str, Any]] | None = None,
    mem_available_bytes: int | None = None,
) -> dict[str, Any] | None:
    """INV-25: a tmpfs root at or above `tmp_pressure_pct` (or >=50% when host MemAvailable < 8 GiB) gets a
    tmp-only sweep with lowered gates under its own cooldown (independent of the disk-floor cooldown). Persistent
    roots are never pressure-swept."""
    if not policy.tmp_roots:
        return None
    healths = tmpfs_roots_health(policy) if healths is None else healths
    hot = [h for h in healths if h.get("used_pct") is not None and h["used_pct"] >= policy.tmp_pressure_pct]
    trigger = "tmpfs-over-threshold" if hot else None
    avail_mem: int | None = mem_available_bytes
    if not hot:
        warm = [h for h in healths if h.get("used_pct") is not None and h["used_pct"] >= TMPFS_MEM_TRIGGER_PCT]
        if warm:
            if avail_mem is None:
                mem = collect_memory()
                if mem.get("status") != "unavailable" and isinstance(mem.get("available_bytes"), (int, float)):
                    avail_mem = int(mem["available_bytes"])
            if avail_mem is not None and avail_mem < MEM_AVAILABLE_PRESSURE_BYTES:
                hot = warm
                trigger = "mem-available-low"
    out: dict[str, Any] = {"threshold_pct": policy.tmp_pressure_pct, "used_pct": max_used_pct(healths),
                           "hot": [h["path"] for h in hot]}
    if trigger:
        out["trigger"] = trigger
    if avail_mem is not None:
        out["mem_available_bytes"] = avail_mem
    if not hot:
        out["action"] = "none"
        return out
    stamp = os.path.join(os.path.dirname(store.db_path), TMP_GUARD_STAMP)
    try:
        last = os.lstat(stamp).st_mtime
    except OSError:
        last = 0.0
    if apply and time.time() - last < cooldown_min * 60.0:
        out["action"] = "tmp-cooldown"
        out["cooldown_left_s"] = int(cooldown_min * 60.0 - (time.time() - last))
        return out
    with (run_lock(os.path.join(os.path.dirname(store.db_path), "run.lock")) if apply else contextlib.nullcontext()):
        res = sweep_tmp(policy, store, apply=apply, pressure=True)
    if apply:
        with open(stamp, "w", encoding="utf-8") as fh:
            fh.write(str(int(time.time())))
    out["action"] = "tmp-pressure-sweep"
    out["sweep"] = {k: res[k] for k in ("reaped_count", "reaped_bytes", "rescued_count", "rescued_bytes", "held_count",
                                        "held_bytes", "tmpfs_used_pct_before", "tmpfs_used_pct_after")}
    return out




def _clear_tmp(policy: Policy, store: LeaseStore, every_s: float = 3600.0) -> dict[str, Any]:
    """The cycle's own sweep of temporary folders, once an hour while no cycle runs. A test run that is killed leaves its
    folder behind, and on a short disk that was 3.7 GiB within one hour, while the next cycle was two hours away."""
    if not policy.tmp_roots or not _due(store, TMP_SHORT_STAMP, every_s):
        return {}
    try:
        with run_lock(os.path.join(os.path.dirname(store.db_path), "run.lock")):
            res = sweep_tmp(policy, store, apply=True, short=True)
    except (OSError, FsOpError) as exc:
        return {"error": str(exc)}
    return {k: res[k] for k in ("reaped_count", "reaped_bytes", "rescued_count", "held_count")}


ESCALATED_CACHE_H, ESCALATED_IDLE_H = 4.0, 12.0
LOW_SPACE = {"apfs": "kernel:apfs-low-free-space", "btrfs": "kernel:btrfs-low-unallocated"}


def holders_in_words(index_db_path: str, policy: Policy, store: LeaseStore) -> str:
    try:
        with contextlib.closing(sqlite3.connect(f"file:{index_db_path}?mode=ro", uri=True, timeout=2.0)) as conn:
            return in_words(holders(conn, policy, store))
    except sqlite3.Error as exc:
        return f"Who holds the disk is unknown: {exc}."


def _due(store: LeaseStore, name: str, every_s: float) -> bool:
    """True once in `every_s`, and the time starts again at each True."""
    stamp = os.path.join(os.path.dirname(store.db_path), name)
    with contextlib.suppress(OSError):
        if time.time() - os.lstat(stamp).st_mtime < every_s:
            return False
    with open(stamp, "w", encoding="utf-8") as fh:
        fh.write(str(int(time.time())))
    return True


def guard_btrfs_unallocated(
    health: Any,
    store: LeaseStore,
    apply: bool,
    mount: str = "/",
    issues_path: str | None = None,
    runner: Callable[..., Any] | None = None,
) -> dict[str, Any] | None:
    """Reclaim nearly-empty Btrfs data chunks when unallocated space drops below 5 GiB.

    Btrfs can hit ENOSPC with 25+ GiB reported free by `df` when `unallocated_bytes` runs dry and
    `dynamic_reclaim=0`. Keeps the work bounded (`-dusage=10,limit=4`, 120s timeout, 3h cooldown)
    and refuses when `df_free_bytes < 10 GiB`.
    """
    if getattr(health, "engine", None) != "btrfs":
        return None
    unalloc = int(getattr(health, "unallocated_bytes", 0))
    df_free = int(getattr(health, "df_free_bytes", 0))
    out: dict[str, Any] = {
        "mount": mount,
        "unallocated_bytes": unalloc,
        "threshold_bytes": BTRFS_UNALLOC_LOW_BYTES,
    }
    if unalloc >= BTRFS_UNALLOC_LOW_BYTES:
        out["action"] = "none"
        if apply:
            auto_resolve_cleared_fingerprints(set(), ("guard:btrfs-balance-failed",), issues_path)
        return out
    if df_free < BTRFS_BALANCE_MIN_FREE_BYTES:
        out["action"] = "skipped-low-free"
        out["df_free_bytes"] = df_free
        return out
    if not apply:
        out["action"] = "would-balance"
        return out
    state_dir = os.path.dirname(store.db_path)
    stamp = os.path.join(state_dir, BTRFS_BALANCE_STAMP)
    now = time.time()
    try:
        last = os.lstat(stamp).st_mtime
    except OSError:
        last = 0.0
    if now - last < BTRFS_BALANCE_COOLDOWN_S:
        out["action"] = "cooldown"
        out["cooldown_left_s"] = int(BTRFS_BALANCE_COOLDOWN_S - (now - last))
        return out
    prefix = [] if getattr(os, "geteuid", lambda: 1)() == 0 else ["sudo", "-n"]
    cmd = [*prefix, "btrfs", "balance", "start", f"-dusage={BTRFS_BALANCE_DUSAGE},limit={BTRFS_BALANCE_LIMIT}", mount]
    exec_fn = runner or subprocess.run
    err = ""
    try:
        with run_lock(os.path.join(state_dir, "heavy.lock")):
            done = exec_fn(cmd, capture_output=True, text=True, timeout=BTRFS_BALANCE_TIMEOUT_S, check=False)
            if done.returncode != 0:
                detail = (done.stderr or done.stdout or "").strip()[:200]
                err = f"exit {done.returncode}: {detail}" if detail else f"exit {done.returncode}"
    except subprocess.TimeoutExpired:
        err = f"timed out after {int(BTRFS_BALANCE_TIMEOUT_S)}s"
        with contextlib.suppress(OSError, subprocess.SubprocessError):
            exec_fn([*prefix, "btrfs", "balance", "cancel", mount], capture_output=True, text=True, timeout=10, check=False)
    except (OSError, subprocess.SubprocessError, FsOpError) as exc:
        err = str(exc)[:200]
    with contextlib.suppress(OSError), open(stamp, "w", encoding="utf-8") as fh:
        fh.write(str(int(time.time())))
    if err:
        out["action"] = "failed"
        out["error"] = err
        out["issue"] = open_or_bump_issue(
            title=f"Btrfs unallocated space is low ({unalloc / 1024**3:.2f} GiB) and auto-balance failed",
            severity="HIGH",
            category="kernel",
            detail=err,
            fingerprint="guard:btrfs-balance-failed",
            recommended_fix=f"Run `sudo btrfs balance start -dusage={BTRFS_BALANCE_DUSAGE},limit={BTRFS_BALANCE_LIMIT} {mount}` and check sudoers.",
            opened_by="guard",
            local_path=issues_path,
        ).get("id")
        return out
    auto_resolve_cleared_fingerprints(set(), ("guard:btrfs-balance-failed",), issues_path)
    out["action"] = "balanced"
    out["unallocated_before_bytes"] = unalloc
    if runner is None:
        with contextlib.suppress(OSError):
            out["unallocated_after_bytes"] = detect_engine(mount).fs_health(mount).unallocated_bytes
    return out


def guard_file_watcher(policy: Policy, store: LeaseStore, apply: bool, issues_path: str | None = None) -> dict[str, Any]:
    """Restart a bloated file watcher (INV-35), at most every three hours, and an issue when that fails."""
    found = file_watcher()
    if not found:
        return {"action": "not-measured"}
    out: dict[str, Any] = {"bytes": found[1], "action": "none"}
    if found[1] < policy.file_watcher_limit_gib * 1024**3:
        return out
    if not apply:
        return {**out, "action": "would-restart"}
    if not _due(store, WATCHER_STAMP, 3 * 3600.0):
        return {**out, "action": "restarted-lately"}
    failed = restart_file_watcher(found[0])
    if failed:
        out["issue"] = open_or_bump_issue(
            title=f"macOS's file watcher holds {found[1] / 1024**3:.1f} GiB of memory and could not be restarted",
            severity="HIGH", category="capacity", detail=failed, fingerprint="file-watcher:bloated", opened_by="autopilot",
            local_path=issues_path, recommended_fix="Allow the command in `disk_os/reapers.py`, RESTART_FILE_WATCHER, in sudoers.",
        ).get("id")
        return {**out, "action": f"failed: {failed}"}
    auto_resolve_cleared_fingerprints(set(), ("file-watcher:",), issues_path)
    return {**out, "action": "restarted"}


def sweep_finished(policy: Policy, store: LeaseStore, apply: bool, issues_path: str | None = None,
                   budget_s: float = 300.0) -> dict[str, Any]:
    """`finished.sweep`, and an issue when it could not even look: a clean-up that stopped working must not be silent."""
    out = finished.sweep(policy, store, apply, budget_s=budget_s)
    if out.get("error"):
        out["issue"] = open_or_bump_issue(
            title="Finished working copies are not being removed", severity="HIGH", category="capacity",
            detail=out["error"], fingerprint="finished:blind", opened_by="autopilot", local_path=issues_path,
            recommended_fix="Run `siso-disk finished` and read its error.",
        ).get("id")
    elif apply:
        auto_resolve_cleared_fingerprints(set(), ("finished:",), issues_path)
    return out


def save_unsaved(policy: Policy, store: LeaseStore, apply: bool, issues_path: str | None = None) -> dict[str, Any]:
    """`finished.save_all`, and one issue that names the work which is still only on this machine."""
    with run_lock(os.path.join(os.path.dirname(store.db_path), "saves.lock")):
        out = finished.save_all(policy, store, apply)
    left = out["not_saved"]
    if apply and left:
        reasons: dict[str, int] = {}
        for row in left:
            key = row["reason"].split(":", 1)[0]
            reasons[key] = reasons.get(key, 0) + 1
        out["issue"] = open_or_bump_issue(
            title=f"{len(left)} working copies hold work that GitHub does not have", severity="WARN", category="safety",
            detail=", ".join(f"{n} {why}" for why, n in sorted(reasons.items(), key=lambda row: -row[1])) + ". "
                   + "; ".join(f"{row['path']}: {row['reason']}" for row in sorted(left, key=lambda row: row["path"])[:20]),
            fingerprint="saves:not-saved", opened_by="autopilot", local_path=issues_path,
            recommended_fix="Run `siso-disk save` and put right the reason it names, or push the work to its branch.",
        ).get("id")
    elif apply and out["enabled"] and not out.get("stopped"):
        auto_resolve_cleared_fingerprints(set(), ("saves:",), issues_path)
    return out


def share_files(run: Callable[[], dict[str, Any]], apply: bool, fingerprint: str, title: str, issues_path: str | None = None) -> dict[str, Any]:
    """`share.sweep` or `share.anywhere`, and an issue when it could not run, or when a swap left two files behind (INV-41)."""
    try:
        out = run()
        wrong = "; ".join(why for why in out["skipped"] if why.startswith("RACE"))
    except (OSError, sqlite3.Error, subprocess.SubprocessError) as exc:
        out = {"mode": "apply" if apply else "dry-run", "error": str(exc)[:300]}
        wrong = out["error"]
    if wrong and apply:
        out["issue"] = open_or_bump_issue(
            title=title, severity="HIGH", category="capacity", detail=wrong,
            fingerprint=fingerprint, opened_by="autopilot", local_path=issues_path,
        ).get("id")
    elif apply:
        auto_resolve_cleared_fingerprints(set(), (fingerprint,), issues_path)
    return out


def _share_copies(policy: Policy, store: LeaseStore, apply: bool, state_dir: str, issues_path: str | None, long: bool = False) -> dict[str, Any]:
    """One turn of `share.sweep`. When its time ran out first, the next guard goes on instead of waiting an hour."""
    turn = SHARE_LONG_TURN_S if long else SHARE_TURN_S
    with _phase_lock(os.path.join(state_dir, "heavy.lock"), apply):
        out = share_files(lambda: share.sweep(policy, store, apply, budget_s=turn), apply, "share:failed", "Working copies cannot share their files", issues_path)
    if apply and out.get("stopped"):
        with contextlib.suppress(FileNotFoundError):
            os.unlink(os.path.join(state_dir, SHARE_STAMP))
    return out


def report_big_folders(index_db_path: str, policy: Policy, store: LeaseStore, issues_path: str | None = None) -> list[dict[str, Any]]:
    """One issue for each folder over its limit and each big one without an owner or a limit. It closes when put right."""
    with contextlib.closing(sqlite3.connect(f"file:{index_db_path}?mode=ro", uri=True, timeout=2.0)) as conn:
        found = too_big(conn, policy, store)
    open_now = set()
    for row in found:
        size, limit = row["bytes"] / 1024**3, row["limit_gib"]
        open_now.add(f"folder:{row['path']}")
        open_or_bump_issue(
            title=(f"{row['path']} is over its limit of {limit:g} GiB" if limit is not None
                   else f"{row['path']} is big and has no {'limit' if row['owner'] else 'owner'}"),
            severity="WARN", category="capacity", fingerprint=f"folder:{row['path']}", opened_by="autopilot",
            detail=f"It holds {size:.1f} GiB. Owner: {row['owner'] or 'nobody on record'}.", local_path=issues_path,
            recommended_fix=("The owner makes it smaller or agrees a new limit." if limit is not None
                             else "Name one in the policy's `owners`, with a `limit_gib`."),
        )
    auto_resolve_cleared_fingerprints(open_now, ("folder:",), issues_path)
    return found


def alarm_lines(policy: Policy) -> tuple[int, ...]:
    """The policy's line and every step below it, highest first."""
    top = int(float(policy.alarm.get("below_gib", 0)) * 1024**3)
    steps = range(top, 0, -ALARM_STEP)
    return (*steps, *(rung for rung in ALARM_LAST if steps and rung < steps[-1]))


def is_urgent(policy: Policy, free: int, floor: int) -> bool:
    """Below the first line of the alarm, or below half the floor on a machine without one."""
    return free < ((alarm_lines(policy) or (floor // 2,))[0])


def is_roomy(policy: Policy, free: int, floor: int) -> bool:
    """A quarter above the floor, and above what the policy aims for: looking for space can wait."""
    return free >= max(floor * 5 // 4, int(policy.aim_gib * 1024**3))


def full_speed() -> bool:
    """macOS: end the throttle on disk access that the guard was started with. True when it ended.

    The guard keeps out of everybody's way, but on a full, busy disk the throttle made one run last 55 minutes."""
    if sys.platform != "darwin":
        return False
    disk, process, utility = 0, 0, 4  # IOPOL_TYPE_DISK, IOPOL_SCOPE_PROCESS, IOPOL_UTILITY
    return ctypes.CDLL(None).setiopolicy_np(disk, process, utility) == 0


def tell_owner(policy: Policy, text: str) -> str:
    """Hand the text to the policy's `alarm` command. Returns what went wrong, or nothing."""
    command = [os.path.expanduser(part) for part in policy.alarm["command"]]
    try:
        done = subprocess.run(command, input=text, text=True, capture_output=True, timeout=120, check=False)
    except (OSError, subprocess.SubprocessError) as exc:
        return str(exc)[:200]
    return f"exit {done.returncode}: {done.stderr.strip()[:200]}" if done.returncode else ""


def sound_alarm(policy: Policy, store: LeaseStore, free: int, words: str) -> str | None:
    """Tell the policy's `alarm` command when free space falls under one of `alarm_lines`, once for each line.

    Once was not enough: a disk that rang at 22.5 GiB lost 7 more within 16 minutes, and nobody was told.
    Space that comes back makes the lines under it ready again. A disk that rang at 3.9 GiB, was cleared to 8.5 and then
    fell to 0.2 stayed silent, because the alarm waited for 30 GiB first (INV-38).
    """
    lines = alarm_lines(policy)
    if not lines:
        return None
    told = os.path.join(os.path.dirname(store.db_path), ALARM_STAMP)
    if free >= lines[0]:
        if free >= lines[0] + ALARM_STEP:
            with contextlib.suppress(FileNotFoundError):
                os.unlink(told)
        return None
    if os.path.lexists(told):
        try:
            with open(told, encoding="utf-8") as fh:
                last = int(fh.readline())
        except (OSError, ValueError):  # written before the number was kept
            last = lines[0] - 1
        if free >= last + (ALARM_STEP if last >= ALARM_STEP else ALARM_LAST[0]):
            with open(told, "w", encoding="utf-8") as fh:
                fh.write(f"{free}\n")
            return "ready-again"
        still = free < min(ALARM_STEP, lines[0]) and time.time() - os.lstat(told).st_mtime > ALARM_AGAIN_S
        if not still and not any(free < rung <= last for rung in lines):
            return "told-already"
    text = (f"Low disk on {socket.gethostname()}: {free / 1024**3:.1f} GiB free, below the alarm at "
            f"{policy.alarm['below_gib']:g} GiB, after everything Disk OS may clean by itself. {words}")
    failed = tell_owner(policy, text)
    if failed:  # no stamp, so the next run tries again
        return f"not-sent: {failed}"
    with open(told, "w", encoding="utf-8") as fh:
        fh.write(f"{free}\n{text}")
    return "sent"


def send_digest(policy: Policy, store: LeaseStore, issues_path: str | None = None, runs_path: str | None = None) -> str | None:
    """Once a day, tell the owner what Disk OS keeps meeting and cannot solve (INV-38).

    Issues were written down here and read by nobody: one was seen 144 times, and the one that named the largest leak
    lay open for five days."""
    if not policy.alarm or not _due(store, DIGEST_STAMP, 86400.0):
        return None
    issues = unreported_issues(issues_path)
    if not issues:
        return "nothing-new"
    since = time.time() - 7 * 86400
    runs = [r for r in _read_jsonl(runs_path or default_runs_log_path())
            if r.get("trigger") == "guard-below-floor" and r.get("mode") == "apply" and r.get("ts", 0) > since]
    empty = sum(1 for r in runs if (r.get("total_reclaimed_bytes") or 0) < 100 * 1024**2)
    text = "\n".join([
        f"Disk OS on {socket.gethostname()}: {len(issues)} problems it keeps meeting and cannot solve by itself.",
        f"In 7 days it ran {len(runs)} big clean-ups below its floor, and {empty} of them freed less than 0.1 GiB.",
        *(f"- {i['id']} {i['severity']}, seen {i.get('seen_count', 1)}x: {i['title']}. {i.get('recommended_fix', '')}".rstrip() for i in issues),
        "This is work, not a notice. For each one, change Disk OS or this machine's policy so that it handles the case from now on, "
        "with a regression test for a change in code, and land it. Join those with one cause. Then close it here: "
        "`siso-disk issue solve <id> --resolution <what changed> --test <test>`. What stays open comes again in a week.",
    ])
    failed = tell_owner(policy, text)
    if failed:
        with contextlib.suppress(FileNotFoundError):  # the next run tries again
            os.unlink(os.path.join(os.path.dirname(store.db_path), DIGEST_STAMP))
        return f"not-sent: {failed}"
    mark_reported([i["id"] for i in issues], issues_path)
    return "sent"


def _read_no_progress(state_dir: str) -> dict[str, Any] | None:
    path = os.path.join(state_dir, NO_PROGRESS_STAMP)
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
        if not isinstance(data, dict):
            return None
        ts = data.get("ts")
        free_b = data.get("free_bytes")
        reclaimed_b = data.get("reclaimed_bytes")
        if (
            isinstance(ts, bool) or not isinstance(ts, (int, float))
            or isinstance(free_b, bool) or not isinstance(free_b, int)
            or isinstance(reclaimed_b, bool) or not isinstance(reclaimed_b, int)
        ):
            return None
        return {"ts": float(ts), "free_bytes": free_b, "reclaimed_bytes": reclaimed_b}
    except (OSError, ValueError):
        return None


def _write_no_progress(state_dir: str, ts: float, free_bytes: int, reclaimed_bytes: int) -> None:
    path = os.path.join(state_dir, NO_PROGRESS_STAMP)
    tmp = f"{path}.tmp.{os.getpid()}"
    try:
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump({"ts": float(ts), "free_bytes": int(free_bytes), "reclaimed_bytes": int(reclaimed_bytes)}, fh)
        os.replace(tmp, path)
    except OSError:
        with contextlib.suppress(OSError):
            os.unlink(tmp)


def _clear_no_progress(state_dir: str) -> None:
    with contextlib.suppress(OSError):
        os.unlink(os.path.join(state_dir, NO_PROGRESS_STAMP))


@contextlib.contextmanager
def told_when_ended(store: LeaseStore, issues_path: str | None = None) -> Iterator[None]:
    """An issue when two guards in a row were ended before they had finished: from 00:30 to 06:00 on 30 Dec 2026 twelve were, each looked like a run,
    and the disk filled up. Use it under guard.lock, where a mark left behind has no live owner. A guard that raises leaves its mark too."""
    mark = os.path.join(os.path.dirname(store.db_path), GUARD_RUNNING)
    ended = 0
    with contextlib.suppress(OSError, ValueError), open(mark, encoding="utf-8") as fh:
        ended = int(fh.read()) + 1
    if ended >= 2:
        open_or_bump_issue(
            title="The disk guard is ended before it finishes", severity="HIGH", category="capacity",
            detail=f"{ended} runs in a row were ended by a limit or an error, so little or nothing is being cleaned.",
            fingerprint="guard:ended", opened_by="autopilot", local_path=issues_path,
            recommended_fix="Read `journalctl --user -u siso-disk-guard` and compare its limits with GUARD_LIMIT_S.",
        )
    with contextlib.suppress(OSError), open(mark, "w", encoding="utf-8") as fh:  # a full disk is no reason not to clean it
        fh.write(str(ended))
    yield
    with contextlib.suppress(OSError):
        os.unlink(mark)
    auto_resolve_cleared_fingerprints(set(), ("guard:ended",), issues_path)


def _rest_unless_it_helped(state_dir: str, freed: int, free: int, out: dict[str, Any]) -> None:
    """After a full run that freed next to nothing, the next ones are cheap for a while. On 30 Dec 2026 a machine under its
    floor ran one after the other: 33 minutes each on a busy disk, for less free space than before.

    `freed` is measured free space. What a clean-up adds up itself also counts bytes that another copy still holds."""
    found = out.get("finished") or {}
    if freed < NO_PROGRESS_RECLAIMED_BYTES and not (found.get("stopped") and found.get("removed")):  # else there is more to remove
        _write_no_progress(state_dir, time.time(), free, freed)
    else:
        _clear_no_progress(state_dir)


def run_guard(
    policy: Policy,
    store: LeaseStore,
    floor_gib: float = 30.0,
    apply: bool = False,
    cooldown_hours: float = 3.0,
    issues_path: str | None = None,
    runs_path: str | None = None,
    free_bytes: int | None = None,
    tmp_cooldown_min: float = 15.0,
    index_db_path: str | None = None,
    include_share_anywhere: bool | None = None,
) -> dict[str, Any]:
    """Cheap 15-minute floor check (iss_4d67cdf96f). Below the floor it runs an escalated autopilot cycle:
    6h-old caches, 24h-idle lanes and session scratch, 6h-old git garbage, a longer dedupe budget and the
    policy's native prunes. A cooldown stops a machine that stays below the floor from churning every hour;
    if a cycle leaves it below the floor, one deduped issue names the gap. When the last cycle freed next to
    nothing and nothing new has become old enough to touch, the cycle is skipped, and the low-space issue says who
    holds the disk instead. While no cycle runs, the temporary folders are still swept, once an hour.

    It starts with a reading of who used the processors since the last run (INV-42). Below the alarm's line, the largest
    files are stored compressed next (INV-36), before anything slower.

    Then, whatever the floor says, finished working copies go (INV-33), once an hour, or every six while there is room; below the floor, or below
    the policy's `aim_gib`, after a third of their quiet hours. Then unsaved work goes to GitHub (INV-40), once an hour.

    Below the floor, a full run that freed less than a GiB is followed by three hours of cheap ones: free space, the alarm,
    the temporary folders and ten minutes of sharing (INV-41). Under 10 GiB there is no such rest.

    Independently, a tmpfs `tmp_roots` entry at or above `tmp_pressure_pct` triggers a tmp-only sweep with
    lowered age gates under its own 15-minute cooldown (INV-25).
    """
    health = detect_engine("/").fs_health("/")
    free = health.df_free_bytes if free_bytes is None else free_bytes
    floor_b = int(floor_gib * 1024**3)
    state_dir = os.path.dirname(store.db_path)
    run_lock_path = os.path.join(state_dir, "run.lock")
    heavy_lock_path = os.path.join(state_dir, "heavy.lock")
    out: dict[str, Any] = {"free_bytes": free, "floor_bytes": floor_b, "below_floor": free < floor_b}
    now, start_free = time.time(), free

    def now_free() -> int:
        return detect_engine("/").fs_health("/").df_free_bytes if free_bytes is None else free_bytes

    never_rest = free < min(NEVER_REST_BYTES, floor_b // 2)
    if apply and free < floor_b and not never_rest:
        prev_np = _read_no_progress(state_dir)
        if prev_np is not None and prev_np["reclaimed_bytes"] < NO_PROGRESS_RECLAIMED_BYTES:
            age_s = now - prev_np["ts"]
            if 0 <= age_s < NO_PROGRESS_COOLDOWN_S:
                tmp_out = _guard_tmpfs(policy, store, apply, tmp_cooldown_min)
                if tmp_out is not None:
                    out["tmp"] = tmp_out
                if "sweep" not in (tmp_out or {}):
                    out["cleared_tmp"] = _clear_tmp(policy, store, URGENT_TMP_S if is_urgent(policy, free, floor_b) else 3600.0)
                if policy.share and _due(store, SHARE_STAMP, 3600.0):  # packages keep coming in meanwhile
                    out["share"] = _share_copies(policy, store, apply, state_dir, issues_path, long=True)
                btrfs_out = guard_btrfs_unallocated(health, store, apply, mount=health.mount or "/", issues_path=issues_path)
                if btrfs_out is not None:
                    out["btrfs_balance"] = btrfs_out
                out.update(
                    action="cooldown",
                    cooldown_skipped=True,
                    cooldown_reason="no-progress",
                    cooldown_left_s=int(NO_PROGRESS_COOLDOWN_S - age_s),
                    last_reclaimed_bytes=prev_np["reclaimed_bytes"],
                    last_free_bytes=prev_np["free_bytes"],
                )
                return out
    try:
        out["usage"] = usage.watch(policy, state_dir, apply, issues_path)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:  # a reading is no reason to leave a disk full
        out["usage"] = {"error": f"{type(exc).__name__}: {exc}"[:300]}
    # On a near-full disk, store the largest quiet files compressed first (under heavy.lock so fast tmp/git-garbage
    # sweeps on run.lock are never blocked during compression).
    compression_complete = False
    if apply and policy.compress_folders and is_urgent(policy, free, floor_b) and _due(store, FIRST_AID_STAMP, FIRST_AID_S):
        try:
            with run_lock(heavy_lock_path), _skip_already_compressed_files():
                packed = compress_folders(policy, store, dry_run=False, budget_s=FIRST_AID_BUDGET_S, low=True)
                out["first_aid"] = {"freed_bytes": packed["freed_bytes"]}
                compression_complete = packed.get("complete") is True
        except (OSError, subprocess.SubprocessError) as exc:
            out["first_aid"] = {"error": f"{type(exc).__name__}: {exc}"[:300]}
        if free_bytes is None:
            free = detect_engine("/").fs_health("/").df_free_bytes
            out.update(free_bytes=free, below_floor=free < floor_b)
    if policy.file_watcher_limit_gib:
        out["file_watcher"] = guard_file_watcher(policy, store, apply, issues_path)
    look_every = ROOMY_S if is_roomy(policy, free, floor_b) else 3600.0
    if policy.finished_copies and (not apply or _due(store, FINISHED_STAMP, look_every)):
        with _phase_lock(run_lock_path, apply):
            short = free < max(floor_b, int(policy.aim_gib * 1024**3))
            out["finished"] = sweep_finished(finished.sooner(policy) if short else policy, store, apply, issues_path)
        if apply and out["finished"].get("stopped"):  # there is more to do: the next guard goes on instead of waiting
            with contextlib.suppress(FileNotFoundError):
                os.unlink(os.path.join(state_dir, FINISHED_STAMP))
        if free_bytes is None:
            free = detect_engine("/").fs_health("/").df_free_bytes
            out.update(free_bytes=free, below_floor=free < floor_b)
    if "saved_hours" in policy.finished_copies and free >= SAVE_ROOM and (not apply or _due(store, SAVES_STAMP, 3600.0)):
        out["saves"] = save_unsaved(policy, store, apply, issues_path)
        if apply and out["saves"].get("stopped"):
            with contextlib.suppress(FileNotFoundError):
                os.unlink(os.path.join(state_dir, SAVES_STAMP))
    if policy.share and (not apply or _due(store, SHARE_STAMP, look_every)):
        # Longer while space is short, but only when nothing slow came before it: the whole run has a time limit.
        long = apply and free < floor_b and time.time() - now < SHARE_TURN_S
        out["share"] = _share_copies(policy, store, apply, state_dir, issues_path, long=long)
    if policy.share.get("folders"):
        role = _store_profile_role(policy, store)
        is_mac_client = role in ("mac-client", "mac-client-local-only")
        explicit_anywhere = include_share_anywhere is True or bool(policy.share.get("force_anywhere"))
        skip_anywhere = (include_share_anywhere is False) or (
            not explicit_anywhere
            and (is_mac_client or (free > SHARE_ANYWHERE_SKIP_FREE_BYTES and floor_gib > 0))
        )
        if skip_anywhere:
            out["share_anywhere"] = {
                "skipped": "mac-client" if is_mac_client else "free-gt-100gib",
                "free_bytes": free,
            }
        elif not apply or _due(store, ANYWHERE_STAMP, 3 * look_every):
            with _phase_lock(heavy_lock_path, apply):
                out["share_anywhere"] = share_files(lambda: share.anywhere(policy, apply), apply, "share-anywhere:failed",
                                                    "Large files that are here twice cannot be stored once", issues_path)
    browser_out = reap_orphaned_headless_browsers(store=store, min_age_s=600, dry_run=not apply)
    if browser_out["detected_count"] > 0:
        out["orphaned_browsers"] = browser_out
    tmp_out = _guard_tmpfs(policy, store, apply, tmp_cooldown_min)
    if tmp_out is not None:
        out["tmp"] = tmp_out
    btrfs_out = guard_btrfs_unallocated(health, store, apply, mount=health.mount or "/", issues_path=issues_path)
    if btrfs_out is not None:
        out["btrfs_balance"] = btrfs_out
    if free >= floor_b:
        out["action"] = "none"
        if apply:
            _clear_no_progress(state_dir)
            out["resolved"] = auto_resolve_cleared_fingerprints(set(), ("guard:below-floor",), issues_path)
        return out
    stamp = os.path.join(state_dir, GUARD_STAMP)
    try:
        last = os.lstat(stamp).st_mtime
    except OSError:
        last = 0.0
    pause = cooldown_hours * 3600.0
    urgent = is_urgent(policy, free, floor_b)
    tmp_every = URGENT_TMP_S if urgent else 3600.0
    if urgent:
        pause = min(pause, URGENT_COOLDOWN_S)
    if apply and not never_rest and time.time() - last < pause:
        out["action"] = "cooldown"
        out["cooldown_left_s"] = int(pause - (time.time() - last))
        if "sweep" not in (tmp_out or {}):
            out["cleared_tmp"] = _clear_tmp(policy, store, tmp_every)
        if any(part in out for part in ("first_aid", "finished", "saves", "share", "share_anywhere")):  # slow too: once 27 minutes for nothing
            _rest_unless_it_helped(state_dir, now_free() - start_free, now_free(), out)
        return out
    held = holders_in_words(index_db_path, policy, store) if index_db_path else ""
    why = index_db_path and nothing_to_free(
        index_db_path, policy, _read_jsonl(runs_path or default_runs_log_path()), ESCALATED_CACHE_H, ESCALATED_IDLE_H,
        bool(memory_pressure_reasons(collect_memory())))
    if why:
        out.update(action="nothing-to-free", why=why, holders=held)
        if apply:
            out["cleared_tmp"] = _clear_tmp(policy, store, tmp_every)
            _rest_unless_it_helped(state_dir, now_free() - start_free, now_free(), out)
            out["issue"] = open_or_bump_issue(
                title=f"Free space low ({free / 1024**3:.1f} GiB), and a clean-up would free nothing",
                severity="HIGH", category="kernel", fingerprint=LOW_SPACE.get(health.engine, "kernel:low-free-space"),
                detail=f"{free / 1024**3:.1f} GiB free, floor {floor_gib:.0f}. {why} {held}",
                recommended_fix="Ask the owners above what can go. Disk OS may not touch the rest.",
                opened_by="autopilot", local_path=issues_path,
            ).get("id")
        return out
    res = run_autopilot(
        policy,
        store,
        apply=apply,
        min_idle_hours=ESCALATED_IDLE_H,
        min_hib_bytes=25 * 1024 * 1024,
        cache_age_hours=ESCALATED_CACHE_H,
        max_lanes_per_run=50,
        git_garbage_age_hours=6.0,
        dedupe_budget_s=GUARD_DEDUPE_BUDGET_S,
        escalated=True,
        trigger="guard-below-floor",
        # Only skip a complete first pass. A timed-out scan still needs the remaining budget.
        # Its savings precede the autopilot baseline and belong only in first_aid.
        compress_budget_s=0.0 if compression_complete else COMPRESS_BUDGET_S,
        max_l2_quarantine_per_run=25,
        issues_path=issues_path,
        runs_path=runs_path,
        floor_bytes=floor_b,
        free_bytes=free_bytes,
    )
    if apply:  # cooldown starts only once a cycle has really run
        with open(stamp, "w", encoding="utf-8") as fh:
            fh.write(str(int(time.time())))
        summary = res.get("summary") or {}
        after_b = summary.get("df_free_after_bytes")
        ended_free = int(after_b) if not isinstance(after_b, bool) and isinstance(after_b, (int, float)) else now_free()
        net = summary.get("net_free_bytes")
        cycle = int(net) if not isinstance(net, bool) and isinstance(net, (int, float)) else 0
        _rest_unless_it_helped(state_dir, max(ended_free - start_free, cycle), ended_free, out)
    out["action"] = "escalated-autopilot"
    out["autopilot"] = res["summary"]
    after = res["summary"]["df_free_after_bytes"]
    if apply and after < floor_b:
        deferred = res["summary"].get("dedupe_deferred_for")
        iss = open_or_bump_issue(
            title=f"Still below the {floor_gib:.0f} GiB floor after an escalated cycle ({after / 1024**3:.1f} GiB free)",
            severity="HIGH",
            category="capacity",
            detail=f"Free space is {(floor_b - after) / 1024**3:.2f} GiB below the floor. " +
            ("Dedupe deferred for RAM pressure or incomplete readings. " if deferred else "Review the applied run and growth. ")
            + held,
            fingerprint="guard:below-floor-after-escalation",
            recommended_fix=("Check `siso-disk pressure` and retry on the next cycle." if deferred
                             else "Check `siso-disk blame` and measure shared regions with `siso-disk unique`."),
            opened_by="guard",
            local_path=issues_path,
        )
        out["issue"] = iss.get("id")
    return out
