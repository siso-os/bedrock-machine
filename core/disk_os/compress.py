"""Store installed programs and finished transcripts compressed (INV-36).

`ditto --hfsCompression` writes a file the way macOS stores its own programs: same path, bytes, mode and times, on
about a third of the disk. 23 Dec: 40,000 files of installed programs gave 7 GiB back and ran as before. An update
writes a program in full again, so each clean-up looks at the files that are new since the last one.

Nothing is deleted. Each copy is compared with the file byte for byte, then takes its place in one rename.

Btrfs compresses as it writes, but not the small pieces a transcript grows by: 23 Dec, half of the old ones lay in full.
There the kernel rewrites the file where it is. Path, inode, bytes and times stay, so a protected folder may be named too.
"""
from __future__ import annotations

import contextlib
import ctypes
import filecmp
import json
import os
import re
import stat
import struct
import subprocess
import sys
import tempfile
import time
from typing import Any, Callable

from disk_os.finished import in_use
from disk_os.leases import LeaseStore
from disk_os.policy import DEFAULT_SACRED_BASENAMES, Policy
from disk_os.tmpwatch import _fs_type

SMALLEST = 16 * 1024
SMALLEST_BTRFS = 128 * 1024  # the most Btrfs compresses in one piece
WAIT = 24 * 3600.0  # a file changed within a day may still be in the making
LOG_WAIT = 3 * 3600.0  # a transcript quiet for so long is a finished chat. Agents wrote 7.7 GiB of them in one day.
LOW_WAIT = 15 * 60.0  # when the disk is nearly full. A file that changes while it is copied, or is open, still stays.
LARGEST = 4 * 1024**3 - 1  # macOS compresses no larger file, and finding that out took minutes and gigabytes of memory
TEMPORARY = "/private/tmp"  # looked at only when the disk is nearly full
COMPRESSED = 0x20  # UF_COMPRESSED
_UF_IMMUTABLE = 0x2
_UF_APPEND = 0x4
_UF_DATAVAULT = 0x80
_SF_IMMUTABLE = 0x20000
_SF_APPEND = 0x40000
_SF_RESTRICTED = 0x80000
# Skip already-compressed, immutable, append-only, datavault, or SIP-restricted files;
# benign metadata bits like UF_TRACKED (0x40), UF_NODUMP (0x01), or UF_HIDDEN (0x8000) must not block compression.
_SKIP_FLAGS = COMPRESSED | _UF_IMMUTABLE | _UF_APPEND | _UF_DATAVAULT | _SF_IMMUTABLE | _SF_APPEND | _SF_RESTRICTED
BOOK = "compressed-folders.json"  # folder -> when its last complete look began
ORDER_BOOK = "compressed-folders-order.json"  # folder -> when a stopped look was last attempted (keeps BOOK honest)
BUSY_BOOK = "compressed-busy-retry.json"  # folder -> paths skipped only because open; retried once closed
BUSY_CAP_PER_FOLDER = 4096
FILEFRAG_BATCH = 64
_DOT_SACRED = frozenset(name for name in DEFAULT_SACRED_BASENAMES if name.startswith("."))
_FILEFRAG_HEADER_RE = re.compile(r"^File size of (.+) is \d+ \(\d+ blocks? of \d+ bytes\)$")


class _Ask(ctypes.Structure):  # struct attrlist
    _fields_ = [("count", ctypes.c_ushort), ("reserved", ctypes.c_ushort)] + [
        (kind, ctypes.c_uint) for kind in ("common", "volume", "folder", "file", "extended")]


_GETATTRLIST: Any = False  # False = unresolved, None = unavailable, else bound ctypes function
_ASK_PRIVATESIZE = _Ask(5, 0, 0, 0, 0, 0, 0x8)  # ATTR_CMNEXT_PRIVATESIZE
_PRIVATESIZE_OPTIONS = 0x20 | 0x1  # FSOPT_ATTR_CMN_EXTENDED, FSOPT_NOFOLLOW


def _getattrlist() -> Any:
    global _GETATTRLIST
    if _GETATTRLIST is False:
        try:
            fn = ctypes.CDLL(None).getattrlist
            fn.argtypes = [ctypes.c_char_p, ctypes.POINTER(_Ask), ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint]
            fn.restype = ctypes.c_int
            _GETATTRLIST = fn
        except (OSError, AttributeError):
            _GETATTRLIST = None
    return _GETATTRLIST


def quiet(path: str, low: bool = False) -> float:
    """How long a file must have been left alone."""
    if low:
        return min(WAIT, LOW_WAIT)
    return min(WAIT, LOG_WAIT) if path.endswith(".jsonl") else WAIT


def own_bytes(path: str) -> int:
    """What deleting the file would give back. Bytes it shares with a clone do not count. 0 when macOS cannot say."""
    fn = _getattrlist()
    if fn is None:
        return 0
    answer = ctypes.create_string_buffer(64)
    failed = fn(os.fsencode(path), ctypes.byref(_ASK_PRIVATESIZE), answer, 64, _PRIVATESIZE_OPTIONS)
    return 0 if failed else struct.unpack_from("<q", answer.raw, 4)[0]


def _in_full(path: str, s: os.stat_result, since: float, until: float, uid: int | None = None) -> bool:
    """One of our own plain files, changed in that time. Compressing a clone would cost space instead of saving it."""
    if uid is None:
        uid = os.getuid()
    return (stat.S_ISREG(s.st_mode) and SMALLEST <= s.st_size <= LARGEST and s.st_nlink == 1
            and not (getattr(s, "st_flags", 0) & _SKIP_FLAGS) and s.st_uid == uid
            and not s.st_mode & (stat.S_ISUID | stat.S_ISGID)
            and since <= s.st_ctime < until and s.st_blocks * 512 >= SMALLEST
            and own_bytes(path) >= max(SMALLEST, 0.9 * s.st_blocks * 512))


def _load_busy_retry(path: str) -> dict[str, list[str]]:
    with contextlib.suppress(OSError, ValueError), open(path, encoding="utf-8") as fh:
        raw = json.load(fh)
        if isinstance(raw, dict):
            out: dict[str, list[str]] = {}
            for folder, items in raw.items():
                if isinstance(folder, str) and isinstance(items, list):
                    clean = [p for p in items if isinstance(p, str) and p][:BUSY_CAP_PER_FOLDER]
                    if clean:
                        out[folder] = clean
            return out
    return {}


def _save_busy_retry(state: str, data: dict[str, list[str]], keep: tuple[str, ...], stage: str | None = None) -> None:
    filtered = {k: list(dict.fromkeys(v))[:BUSY_CAP_PER_FOLDER] for k, v in data.items() if k in keep and v}
    target = os.path.join(state, BUSY_BOOK)
    if not filtered:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(target)
        return
    new = os.path.join(stage or state, BUSY_BOOK if stage else BUSY_BOOK + ".new")
    with open(new, "w", encoding="utf-8") as fh:
        json.dump(filtered, fh)
    os.replace(new, target)


def _load_json_times(path: str) -> dict[str, float]:
    with contextlib.suppress(OSError, ValueError), open(path, encoding="utf-8") as fh:
        raw = json.load(fh)
        if isinstance(raw, dict):
            return {k: float(v) for k, v in raw.items()
                    if isinstance(k, str) and isinstance(v, (int, float)) and not isinstance(v, bool)}
    return {}


def _save_json_times(state: str, name: str, data: dict[str, float], keep: tuple[str, ...],
                     stage: str | None = None) -> None:
    filtered = {k: v for k, v in data.items() if k in keep}
    target = os.path.join(state, name)
    if name == ORDER_BOOK and not filtered:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(target)
        return
    new = os.path.join(stage or state, name if stage else name + ".new")
    with open(new, "w", encoding="utf-8") as fh:
        json.dump(filtered, fh)
    os.replace(new, target)


def _ordered_folders(folders: tuple[str, ...], book: dict[str, float], order: dict[str, float]) -> list[str]:
    """Oldest last-completed/attempted folder first, preserving original policy order on ties."""
    seen = list(dict.fromkeys(folders))
    idx = {folder: i for i, folder in enumerate(seen)}
    return sorted(seen, key=lambda f: (max(book.get(f, 0.0), order.get(f, 0.0)), idx[f]))


def _folder_deadline(end: float, idx: int, total: int) -> float | None:
    """Fair slice of the remaining budget so one huge folder cannot starve the rest."""
    remaining = end - time.monotonic()
    if idx > 0 and remaining <= 0:
        return None
    rem_folders = total - idx
    if rem_folders <= 1 or remaining <= 0:
        return end
    return min(end, time.monotonic() + remaining / rem_folders)


def _record_stopped_order(order: dict[str, float], stopped: list[str], book: dict[str, float]) -> None:
    """Move timed-out folders behind folders completed this round without advancing `book` (INV-36 honesty)."""
    if not stopped:
        return
    mark = max(time.time(), max(book.values(), default=0.0) + 1e-3)
    for i, folder in enumerate(stopped):
        order[folder] = mark + i * 1e-6


def _make_l0_dir_check(policy: Policy, folder: str) -> Callable[[str, str], bool]:
    """Fail-closed L0 check for non-symlink subdirs under a verified realpath non-L0 `folder`."""
    if type(policy) is not Policy:
        return lambda top, name: policy.classify(os.path.join(top, name))[0] == "L0"
    prefix = folder.rstrip(os.sep) + os.sep

    def _variants(path: str) -> tuple[str, ...]:
        if os.path.exists(path):
            with contextlib.suppress(OSError):
                real = os.path.realpath(path)
                if real != path:
                    return (path, real)
        return (path,)

    has_nested_sacred = policy.has_sacred_under(folder) or any(
        v.startswith(prefix) for p in policy.sacred_paths for v in _variants(p)
    )
    has_primary_overlap = any(
        folder == v or folder.startswith(v.rstrip(os.sep) + os.sep) or v.startswith(prefix)
        for p in policy.primary_repo_roots for v in _variants(p)
    )
    if has_nested_sacred or has_primary_overlap:
        return lambda top, name: policy.classify(os.path.join(top, name))[0] == "L0"
    return lambda _top, name: name in _DOT_SACRED


def _store(path: str, s: os.stat_result, copy: str) -> int:
    """Bytes saved, or 0 where the file stays as it was: no smaller, changed meanwhile, or macOS refuses."""
    try:
        if os.lstat(os.path.dirname(copy)).st_dev != s.st_dev:
            return 0
        subprocess.run(["/usr/bin/ditto", "--hfsCompression", path, copy], capture_output=True, timeout=600, check=True)
        new = os.lstat(copy)
        if not new.st_flags & COMPRESSED or new.st_blocks > 0.9 * s.st_blocks:
            return 0
        if any(getattr(new, k) != getattr(s, k) for k in ("st_size", "st_mode", "st_uid", "st_gid", "st_dev")):
            return 0
        if new.st_mtime_ns // 1000 != s.st_mtime_ns // 1000 or not filecmp.cmp(path, copy, shallow=False):
            return 0
        folder = os.path.dirname(path)
        before, now = os.lstat(folder), os.lstat(path)
        if (now.st_ino, now.st_ctime_ns) != (s.st_ino, s.st_ctime_ns) or os.path.realpath(folder) != folder:
            return 0
        os.rename(copy, path)
        os.utime(folder, ns=(before.st_atime_ns, before.st_mtime_ns))
        return (s.st_blocks - new.st_blocks) * 512
    except (OSError, subprocess.SubprocessError):
        return 0
    finally:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(copy)


def _lies_in_full(path: str) -> bool:
    """Whether a Btrfs file has an uncompressed part. False where it shares one: rewriting that would cost space."""
    said = subprocess.run(["filefrag", "-v", path], capture_output=True, text=True, timeout=120, check=False)
    parts = [row for row in said.stdout.splitlines() if row.strip()[:1].isdigit()]
    return any("encoded" not in row for row in parts) and not any("shared" in row or "inline" in row for row in parts)


def _lies_in_full_batch(paths: list[str]) -> dict[str, bool]:
    """Batch `filefrag -v` across multiple paths, falling back per file on any parse ambiguity."""
    if not paths:
        return {}
    if len(paths) == 1:
        return {paths[0]: _lies_in_full(paths[0])}
    simple = [p for p in paths if "\n" not in p]
    results: dict[str, bool] = {}
    if simple:
        expected = set(simple)
        try:
            said = subprocess.run(["filefrag", "-v", *simple], capture_output=True, text=True, timeout=120, check=False)
        except OSError:
            return {p: False for p in paths}
        except subprocess.SubprocessError:
            said = None
        if said is not None:
            cur: str | None = None
            has_unencoded = False
            has_shared_or_inline = False
            ambiguous: set[str] = set()
            for row in said.stdout.splitlines():
                hdr = _FILEFRAG_HEADER_RE.match(row)
                if hdr:
                    cand = hdr.group(1)
                    if cur is not None:
                        ambiguous.add(cur)
                    if cand not in expected or cand in results or cand in ambiguous:
                        ambiguous.add(cand)
                        cur = None
                    else:
                        cur = cand
                        has_unencoded = False
                        has_shared_or_inline = False
                    continue
                if cur is None:
                    continue
                if row.strip()[:1].isdigit():
                    if "encoded" not in row:
                        has_unencoded = True
                    if "shared" in row or "inline" in row:
                        has_shared_or_inline = True
                elif row.startswith(cur + ": ") and "extent" in row:
                    results[cur] = has_unencoded and not has_shared_or_inline
                    cur = None
            if cur is not None:
                ambiguous.add(cur)
            for bad in ambiguous:
                results.pop(bad, None)
    for path in paths:
        if path not in results:
            results[path] = _lies_in_full(path)
    return results


def _rewrite_in_place(policy: Policy, store: LeaseStore, dry_run: bool, budget_s: float, out: dict[str, Any]) -> dict[str, Any]:
    end, state, uid = time.monotonic() + budget_s, os.path.dirname(store.db_path), os.getuid()
    book = _load_json_times(os.path.join(state, BOOK))
    order = _load_json_times(os.path.join(state, ORDER_BOOK))
    ordered = _ordered_folders(policy.compress_folders, book, order)
    stopped_folders: list[str] = []

    def _flush(batch: list[tuple[str, os.stat_result]], row: dict[str, Any], folder_end: float) -> bool:
        if not batch:
            return False
        try:
            in_full = _lies_in_full_batch([p for p, _ in batch])
        except (OSError, subprocess.SubprocessError):
            return False
        for path, s in batch:
            if time.monotonic() > folder_end:
                return True
            if not in_full.get(path):
                continue
            try:
                if not dry_run:
                    subprocess.run(["btrfs", "filesystem", "defragment", "-czstd", path], capture_output=True, timeout=600,
                                   check=True)
            except (OSError, subprocess.SubprocessError):
                continue
            row["files"] += 1
            row["bytes"] += s.st_size
            if time.monotonic() > folder_end:
                return True
        return False

    for idx, folder in enumerate(ordered):
        folder_end = _folder_deadline(end, idx, len(ordered))
        if folder_end is None:
            break
        row: dict[str, Any] = {"path": folder, "files": 0, "bytes": 0, "freed_bytes": 0}
        out["folders"].append(row)
        if not os.path.isdir(folder) or os.path.realpath(folder) != folder or _fs_type(folder) != "btrfs":
            row["skipped"] = "missing, a link, or not on Btrfs"
            continue
        began, before, last = time.time(), os.statvfs(folder), book.get(folder, 0.0)
        batch: list[tuple[str, os.stat_result]] = []
        stopped = False
        checked = 0
        for top, folders, files in os.walk(folder):
            folders[:] = [d for d in folders if d != ".git"]
            for path in (os.path.join(top, name) for name in files):
                if checked and (checked & 255) == 0 and time.monotonic() > folder_end:
                    stopped = True
                    break
                checked += 1
                try:
                    s = os.lstat(path)
                except OSError:
                    continue
                q = quiet(path)
                if not (stat.S_ISREG(s.st_mode) and s.st_size >= SMALLEST_BTRFS and s.st_uid == uid
                        and last - q <= s.st_ctime < began - q):
                    continue
                batch.append((path, s))
                if len(batch) >= FILEFRAG_BATCH:
                    stopped = _flush(batch, row, folder_end)
                    batch.clear()
                    if stopped:
                        break
            if stopped or time.monotonic() > folder_end:
                stopped = True
                break
        if not stopped and batch:
            stopped = _flush(batch, row, folder_end)
            batch.clear()
        if stopped:
            row["stopped"] = "out of time"
            stopped_folders.append(folder)
        if not dry_run and row["files"]:
            subprocess.run(["sync", "-f", folder], check=False, timeout=300)
            after = os.statvfs(folder)  # of the whole disk, so other writers count too
            row["freed_bytes"] = max(0, min(row["bytes"], (after.f_bavail - before.f_bavail) * after.f_frsize))
            store.record_receipt(tenant="default", action="COMPRESS_IN_PLACE", level="L1", path=folder, dest_kind="same-files",
                                 dest_ref=folder, proofs=[{"check": "rewritten-by-the-kernel", **row}])
        if not stopped:
            book[folder] = began
            order.pop(folder, None)
    if not dry_run:
        _record_stopped_order(order, stopped_folders, book)
        _save_json_times(state, BOOK, book, policy.compress_folders)
        _save_json_times(state, ORDER_BOOK, order, policy.compress_folders)
    out["freed_bytes"] = sum(r["freed_bytes"] for r in out["folders"])
    return out


def _largest_first(policy: Policy, store: LeaseStore, dry_run: bool, end: float, out: dict[str, Any],
                   book: dict[str, float] | None = None, order: dict[str, float] | None = None,
                   busy_retry: dict[str, list[str]] | None = None) -> dict[str, Any]:
    """Every folder's quiet files, largest first. Half the time goes to looking at most. The book of complete looks stays."""
    began, now, uid = time.monotonic(), time.time(), os.getuid()
    scan_end = began + (end - began) / 2
    book = book or {}
    order = order or {}
    busy_retry = {k: list(v) for k, v in (busy_retry or {}).items()}
    state = os.path.dirname(store.db_path)
    ordered = list(dict.fromkeys((TEMPORARY, *_ordered_folders(policy.compress_folders, book, order))))
    rows: dict[str, dict[str, Any]] = {}
    found: list[tuple[int, str, str]] = []
    seen_paths: set[str] = set()
    walk_failed = False

    def on_error(_error: OSError) -> None:
        nonlocal walk_failed
        walk_failed = True

    for idx, folder in enumerate(ordered):
        folder_scan_end = _folder_deadline(scan_end, idx, len(ordered))
        if folder_scan_end is None:
            break
        row = rows[folder] = {"path": folder, "files": 0, "bytes": 0, "freed_bytes": 0}
        if not os.path.isdir(folder) or os.path.realpath(folder) != folder or policy.classify(folder)[0] == "L0":
            row["skipped"] = "missing, a link, or protected"
            continue
        is_l0_dir = _make_l0_dir_check(policy, folder)
        # Re-queue any files skipped solely because they were open on a previous pass (even if older than book[folder]).
        prefix = folder.rstrip(os.sep) + os.sep
        for prev_path in busy_retry.get(folder, ()):
            if not prev_path.startswith(prefix) or prev_path in seen_paths:
                continue
            with contextlib.suppress(OSError):
                if policy.classify(prev_path)[0] == "L0":
                    continue
                s = os.lstat(prev_path)
                if _in_full(prev_path, s, 0.0, now - quiet(prev_path, low=True), uid=uid):
                    found.append((s.st_blocks * 512, prev_path, folder))
                    seen_paths.add(prev_path)
        last = book.get(folder, 0.0)
        checked = 0
        stopped = False
        for top, folders, files in os.walk(folder, onerror=on_error):
            folders[:] = [d for d in folders if d != ".git" and not d.endswith(".app") and not is_l0_dir(top, d)]
            for path in (os.path.join(top, name) for name in files):
                if checked and (checked & 255) == 0 and time.monotonic() > folder_scan_end:
                    stopped = True
                    break
                checked += 1
                if path in seen_paths:
                    continue
                with contextlib.suppress(OSError):
                    s = os.lstat(path)
                    since = max(0.0, last - max(0.0, quiet(path, low=False))) if last else 0.0
                    if _in_full(path, s, since, now - quiet(path, low=True), uid=uid):
                        found.append((s.st_blocks * 512, path, folder))
                        seen_paths.add(path)
            if stopped or time.monotonic() > folder_scan_end:
                stopped = True
                break
        if stopped:
            row["stopped"] = "out of time; larger files that were found go first"
    found.sort(reverse=True)
    out["folders"] = list(rows.values())
    busy = in_use()
    still_busy: dict[str, list[str]] = {}
    # A file takes the group of the folder it is made in, and the temporary folder has another one than ours.
    with tempfile.TemporaryDirectory(prefix="compress-", dir=state) as ours, \
            tempfile.TemporaryDirectory(prefix="siso-disk-compress-", dir=TEMPORARY) as theirs:
        for size, path, folder in found:
            if time.monotonic() > end:
                rows[folder].setdefault("stopped", "out of time; the next round goes on")
                break
            if path in busy:
                if folder in policy.compress_folders:
                    still_busy.setdefault(folder, []).append(path)
                continue
            try:
                s = os.lstat(path)
            except OSError:
                continue
            if s.st_ctime >= time.time() - quiet(path, low=True):
                continue  # changed since we looked
            saved = 0 if dry_run else _store(path, s, os.path.join(theirs if folder == TEMPORARY else ours, "copy"))
            if dry_run or saved:
                rows[folder]["files"] += 1
                rows[folder]["bytes"] += size
                rows[folder]["freed_bytes"] += saved
        if not dry_run:
            for folder in policy.compress_folders:
                if folder in rows and "skipped" not in rows[folder] and "stopped" not in rows[folder]:
                    if still_busy.get(folder):
                        busy_retry[folder] = still_busy[folder][:BUSY_CAP_PER_FOLDER]
                    else:
                        busy_retry.pop(folder, None)
                elif still_busy.get(folder):
                    merged = list(dict.fromkeys(still_busy[folder] + busy_retry.get(folder, [])))
                    busy_retry[folder] = merged[:BUSY_CAP_PER_FOLDER]
            _save_busy_retry(state, busy_retry, policy.compress_folders, stage=ours)
    for folder, row in rows.items():
        if row["files"] and not dry_run:
            store.record_receipt(tenant="local", action="COMPRESS_FOLDER", level="L1", path=folder, dest_kind="same-place",
                                 dest_ref=folder, proofs=[{"check": "same-bytes-mode-times", **row}])
    out["freed_bytes"] = sum(r["freed_bytes"] for r in out["folders"])
    # The scan may run out of time before even starting the next folder.
    out["complete"] = (not walk_failed and len(rows) == len(ordered)
                       and not any("stopped" in row for row in rows.values()))
    return out


def compress_folders(policy: Policy, store: LeaseStore, dry_run: bool = True, budget_s: float = 600.0,
                     low: bool = False) -> dict[str, Any]:
    """The policy's `compress_folders`. A preview counts the files that lie in full. A round that runs out of time
    starts that folder again next time, where the files already done cost nothing.

    `low`: the disk is nearly full. Then files count after 15 quiet minutes, the temporary folder is looked at too, and
    the largest files of all folders go first: on 24 Dec the first 500 of 34,000 held two thirds of the gain."""
    out: dict[str, Any] = {"dry_run": dry_run, "folders": [], "freed_bytes": 0}
    if policy.compress_folders and sys.platform == "linux":
        return _rewrite_in_place(policy, store, dry_run, budget_s, out)
    if sys.platform != "darwin" or not policy.compress_folders:
        return out
    end, state, uid = time.monotonic() + budget_s, os.path.dirname(store.db_path), os.getuid()
    book = _load_json_times(os.path.join(state, BOOK))
    order = _load_json_times(os.path.join(state, ORDER_BOOK))
    busy_retry = _load_busy_retry(os.path.join(state, BUSY_BOOK))
    if low:
        return _largest_first(policy, store, dry_run, end, out, book=book, order=order, busy_retry=busy_retry)
    ordered = _ordered_folders(policy.compress_folders, book, order)
    stopped_folders: list[str] = []
    busy = in_use()  # a program may write to a file it has open, and would then write to the old one
    with tempfile.TemporaryDirectory(prefix="compress-", dir=state) as stage:
        for idx, folder in enumerate(ordered):
            folder_end = _folder_deadline(end, idx, len(ordered))
            if folder_end is None:
                break
            row: dict[str, Any] = {"path": folder, "files": 0, "bytes": 0, "freed_bytes": 0}
            out["folders"].append(row)
            if not os.path.isdir(folder) or os.path.realpath(folder) != folder or policy.classify(folder)[0] == "L0":
                row["skipped"] = "missing, a link, or protected"
                continue
            is_l0_dir = _make_l0_dir_check(policy, folder)
            began, last = time.time(), book.get(folder, 0.0)
            stopped = False
            checked = 0
            candidates: list[tuple[int, str, os.stat_result]] = []
            seen_here: set[str] = set()
            still_busy_here: list[str] = []
            prefix = folder.rstrip(os.sep) + os.sep
            # Always retry files that were open on an earlier pass (so closed transcripts never fall behind BOOK).
            for prev_path in busy_retry.get(folder, ()):
                if not prev_path.startswith(prefix) or prev_path in seen_here:
                    continue
                try:
                    if policy.classify(prev_path)[0] == "L0":
                        continue
                    s = os.lstat(prev_path)
                except OSError:
                    continue
                q = quiet(prev_path)
                if not _in_full(prev_path, s, 0.0, began - q, uid=uid):
                    continue
                seen_here.add(prev_path)
                if prev_path in busy:
                    still_busy_here.append(prev_path)
                else:
                    candidates.append((s.st_blocks * 512, prev_path, s))

            rem_scan = max(0.0, folder_end - time.monotonic())
            scan_end = time.monotonic() + min(rem_scan * 0.5, 10.0) if rem_scan > 0 else folder_end
            for top, folders, files in os.walk(folder):
                folders[:] = [d for d in folders if d != ".git" and not d.endswith(".app")  # macOS guards its apps
                              and not is_l0_dir(top, d)]
                for path in (os.path.join(top, name) for name in files):
                    if checked and (checked & 255) == 0 and time.monotonic() > scan_end:
                        stopped = True
                        break
                    checked += 1
                    if path in seen_here:
                        continue
                    try:
                        s = os.lstat(path)
                    except OSError:
                        continue
                    q = quiet(path)
                    if not _in_full(path, s, last - q, began - q, uid=uid):
                        continue
                    seen_here.add(path)
                    if path in busy:
                        still_busy_here.append(path)
                        continue
                    candidates.append((s.st_blocks * 512, path, s))
                if stopped or (checked >= 256 and time.monotonic() > scan_end):
                    stopped = True
                    break

            # Compress largest eligible files first so huge closed transcripts never wait behind tiny files.
            candidates.sort(key=lambda item: item[0], reverse=True)
            for size, path, s in candidates:
                saved = 0 if dry_run else _store(path, s, os.path.join(stage, "copy"))
                if dry_run or saved:
                    row["files"] += 1
                    row["bytes"] += size
                    row["freed_bytes"] += saved
                if time.monotonic() > folder_end:
                    stopped = True
                    break
            if stopped:
                row["stopped"] = "out of time; the next round goes on"
                stopped_folders.append(folder)
            if dry_run:
                continue
            if not stopped:
                book[folder] = began
                order.pop(folder, None)
                if still_busy_here:
                    busy_retry[folder] = still_busy_here[:BUSY_CAP_PER_FOLDER]
                else:
                    busy_retry.pop(folder, None)
            elif still_busy_here:
                merged = list(dict.fromkeys(still_busy_here + busy_retry.get(folder, [])))
                busy_retry[folder] = merged[:BUSY_CAP_PER_FOLDER]
            if row["files"]:
                store.record_receipt(tenant="local", action="COMPRESS_FOLDER", level="L1", path=folder, dest_kind="same-place",
                                     dest_ref=folder, proofs=[{"check": "same-bytes-mode-times", **row}])
        if not dry_run:
            _record_stopped_order(order, stopped_folders, book)
            _save_json_times(state, BOOK, book, policy.compress_folders, stage=stage)
            _save_json_times(state, ORDER_BOOK, order, policy.compress_folders, stage=stage)
            _save_busy_retry(state, busy_retry, policy.compress_folders, stage=stage)
    out["freed_bytes"] = sum(r["freed_bytes"] for r in out["folders"])
    return out
