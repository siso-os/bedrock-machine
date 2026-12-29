"""Zero-dependency CoW-safe disk & ignored-secret invariant verifier (`siso.cow-invariants/1`).

Verifies four deterministic Copy-on-Write (APFS/Btrfs/XFS reflink) and worktree
isolation invariants using Python 3.11+ standard library only:

1. ``ignored_secret_leakage`` — fails closed if any ``.gitignore``-ignored or
   untracked secret file (``.env*``, ``*.pem``, ``*.key``, ``id_rsa*``,
   ``credentials.json``, ``.siso-secrets*``, etc.) would be copied in a clone
   plan or is exposed inside a cloned workspace/worktree.
2. ``hardlink_cross_mutation`` — fails closed if any mutable DB, WAL, lock, or
   state file (``*.db``, ``*.sqlite*``, ``*.wal``, ``*.lock``, ``*.json`` state
   files) has ``nlink > 1`` or shares an inode across sibling worktrees.
3. ``symlink_escape`` — fails closed if any symlink inside a workspace or
   worktree points outside its allowed root or across into a sibling worktree
   or another tenant/house tree (including dangling symlinks).
4. ``reflink_bloat`` — fails closed if duplicated heavy artifact directories
   (``node_modules``, ``.venv``, ``target``, etc.) exceed the disk headroom
   budget as non-reflinked full copies.
"""
from __future__ import annotations

import fnmatch
import os
from pathlib import Path
import stat as stat_mod
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple, Union

SCHEMA = "siso.cow-invariants/1"

MIB = 1024 ** 2
GIB = 1024 ** 3
DEFAULT_MAX_DUPLICATED_ARTIFACT_BYTES = 512 * MIB

DEFAULT_SECRET_PATTERNS: Tuple[str, ...] = (
    ".env",
    ".env.*",
    "*.pem",
    "*.key",
    "*.p12",
    "*.pfx",
    "*.jks",
    "*.keystore",
    "id_rsa",
    "id_rsa.*",
    "id_ed25519",
    "id_ed25519.*",
    "id_ecdsa",
    "id_ecdsa.*",
    "id_dsa",
    "id_dsa.*",
    "credentials.json",
    "service-account*.json",
    ".siso-secrets*",
    ".netrc",
    ".pypirc",
    ".npmrc",
    "*.kdbx",
    "secrets.yaml",
    "secrets.yml",
)

SAFE_SECRET_TEMPLATE_PATTERNS: Tuple[str, ...] = (
    ".env.example",
    ".env.sample",
    ".env.template",
    ".env.dist",
    "*.pub",
)

DEFAULT_MUTABLE_STATE_PATTERNS: Tuple[str, ...] = (
    "*.db",
    "*.db-wal",
    "*.db-shm",
    "*.sqlite",
    "*.sqlite3",
    "*.sqlite-wal",
    "*.sqlite-shm",
    "*.sqlite3-wal",
    "*.sqlite3-shm",
    "*.wal",
    "*.shm",
    "*.lock",
    "*.lck",
    "*.pid",
    "*.journal",
    "*.jsonl",
    "*.json",
)

DEFAULT_HEAVY_ARTIFACT_DIRS = frozenset({
    "node_modules",
    ".venv",
    "venv",
    "target",
    ".next",
    ".cargo",
    "vendor",
})

_SKIP_SCAN_DIRS = frozenset({".git"})


def _finding(
    code: str,
    subject: str,
    message: str,
    *,
    severity: str = "fail",
    detail: Optional[Dict[str, Any]] = None,
    fix: Optional[str] = None,
) -> Dict[str, Any]:
    return {
        "code": code,
        "severity": severity,
        "subject": subject,
        "message": message,
        "detail": detail or {},
        "fix": fix,
    }


def _check_result(
    name: str,
    findings: List[Dict[str, Any]],
    metrics: Dict[str, Any],
    ok_summary: str,
) -> Dict[str, Any]:
    fail_count = sum(1 for f in findings if f["severity"] == "fail")
    warn_count = sum(1 for f in findings if f["severity"] == "warn")
    ok = fail_count == 0
    if ok:
        summary = ok_summary if warn_count == 0 else f"{ok_summary} ({warn_count} warning(s))"
    else:
        codes = ", ".join(sorted({f["code"] for f in findings if f["severity"] == "fail"}))
        summary = f"FAIL ({fail_count} issue(s): {codes})"
    return {
        "check": name,
        "ok": ok,
        "status": "ok" if ok else "fail",
        "findings": findings,
        "metrics": metrics,
        "summary": summary,
    }


def _norm_rel(path: str) -> str:
    cleaned = path.replace("\\", "/").strip()
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    return cleaned.lstrip("/")


def is_secret_path(
    rel_path: str,
    *,
    secret_patterns: Sequence[str] = DEFAULT_SECRET_PATTERNS,
    safe_templates: Sequence[str] = SAFE_SECRET_TEMPLATE_PATTERNS,
) -> bool:
    """Return True if ``rel_path`` matches a sensitive secret/key/env filename pattern."""
    norm = _norm_rel(rel_path)
    if not norm:
        return False
    base = norm.rsplit("/", 1)[-1]
    base_lower = base.lower()
    norm_lower = norm.lower()
    for safe in safe_templates:
        safe_l = safe.lower()
        if fnmatch.fnmatch(base_lower, safe_l) or fnmatch.fnmatch(norm_lower, safe_l):
            return False
    for pat in secret_patterns:
        pat_l = pat.lower()
        if "/" in pat_l:
            if fnmatch.fnmatch(norm_lower, pat_l) or fnmatch.fnmatch(norm_lower, f"*/{pat_l}"):
                return True
        else:
            if fnmatch.fnmatch(base_lower, pat_l):
                return True
    return False


def is_mutable_state_path(
    rel_path: str,
    *,
    mutable_patterns: Sequence[str] = DEFAULT_MUTABLE_STATE_PATTERNS,
) -> bool:
    """Return True if ``rel_path`` matches a mutable DB, WAL, lock, or JSON state file."""
    norm = _norm_rel(rel_path)
    if not norm:
        return False
    base = norm.rsplit("/", 1)[-1].lower()
    norm_lower = norm.lower()
    for pat in mutable_patterns:
        pat_l = pat.lower()
        if "/" in pat_l:
            if fnmatch.fnmatch(norm_lower, pat_l):
                return True
        elif fnmatch.fnmatch(base, pat_l):
            return True
    return False


def parse_gitignore_lines(lines: Iterable[str]) -> List[Tuple[bool, bool, bool, str]]:
    """Parse ``.gitignore`` lines into ``(negated, dir_only, anchored, pattern)`` tuples."""
    rules: List[Tuple[bool, bool, bool, str]] = []
    for raw in lines:
        line = raw.rstrip("\r\n").strip()
        if not line or line.startswith("#"):
            continue
        negated = False
        if line.startswith("!"):
            negated = True
            line = line[1:]
        if not line:
            continue
        dir_only = line.endswith("/")
        if dir_only:
            line = line.rstrip("/")
        anchored = line.startswith("/")
        if anchored:
            line = line.lstrip("/")
        if not line:
            continue
        rules.append((negated, dir_only, anchored, line))
    return rules


def is_gitignored(rel_path: str, rules: Sequence[Tuple[bool, bool, bool, str]], *, is_dir: bool = False) -> bool:
    """Evaluate ``.gitignore``-style rules against a relative POSIX path."""
    norm = _norm_rel(rel_path)
    if not norm:
        return False
    parts = norm.split("/")
    base = parts[-1]
    ignored = False
    for negated, dir_only, anchored, pat in rules:
        matched = False
        if dir_only:
            # Matches directory itself or any file underneath that directory.
            candidates = parts if is_dir else parts[:-1]
            if anchored or "/" in pat:
                prefix = ""
                for seg in candidates:
                    prefix = f"{prefix}/{seg}" if prefix else seg
                    if fnmatch.fnmatch(prefix, pat):
                        matched = True
                        break
            else:
                if any(fnmatch.fnmatch(seg, pat) for seg in candidates):
                    matched = True
        else:
            if anchored:
                matched = fnmatch.fnmatch(norm, pat)
            elif "/" in pat:
                matched = fnmatch.fnmatch(norm, pat) or fnmatch.fnmatch(norm, f"*/{pat}")
                if not matched and pat.startswith("**/"):
                    matched = fnmatch.fnmatch(norm, pat[3:])
            else:
                matched = fnmatch.fnmatch(base, pat) or any(fnmatch.fnmatch(seg, pat) for seg in parts[:-1])
        if matched:
            ignored = not negated
    return ignored


def discover_worktrees(root_dir: Path) -> List[Tuple[str, Path]]:
    """Return ``[(label, path)]`` for sibling worktrees under ``root_dir``, or ``[(root.name, root)]``."""
    resolved = root_dir.resolve()
    # If root_dir itself looks like a single repository/worktree, inspect it directly unless
    # its immediate subdirectories are clearly sibling worktrees.
    if (resolved / ".git").exists() or (resolved / ".gitignore").is_file():
        return [(resolved.name or "workspace", resolved)]

    worktrees: List[Tuple[str, Path]] = []
    try:
        children = sorted(resolved.iterdir(), key=lambda p: p.name)
    except OSError:
        return [(resolved.name or "workspace", resolved)]

    for child in children:
        if child.is_symlink() or not child.is_dir() or child.name.startswith("."):
            continue
        if (child / ".git").exists() or (child / ".gitignore").is_file():
            worktrees.append((child.name, child.resolve()))

    if worktrees:
        return worktrees

    # If there are multiple non-hidden subdirectories and no root files, treat subdirectories as sibling worktrees.
    non_hidden_dirs = [c for c in children if not c.is_symlink() and c.is_dir() and not c.name.startswith(".")]
    root_files = [c for c in children if not c.is_symlink() and c.is_file()]
    if len(non_hidden_dirs) >= 2 and not root_files:
        return [(d.name, d.resolve()) for d in non_hidden_dirs]

    return [(resolved.name or "workspace", resolved)]


# ---------------------------------------------------------------------------
# Invariant 1: No Ignored-Secret Leakage
# ---------------------------------------------------------------------------


def check_ignored_secret_leakage(
    *,
    root_dir: Optional[Path] = None,
    worktrees: Optional[Sequence[Tuple[str, Path]]] = None,
    clone_plan: Optional[Sequence[str]] = None,
    files: Optional[Sequence[Mapping[str, Any]]] = None,
    gitignore_patterns: Sequence[str] = (),
    secret_patterns: Sequence[str] = DEFAULT_SECRET_PATTERNS,
) -> Dict[str, Any]:
    """Fail closed if any ignored/untracked secret file would be copied or is leaked in a workspace."""
    findings: List[Dict[str, Any]] = []
    extra_rules = parse_gitignore_lines(gitignore_patterns)
    scanned_files = 0
    leaked_paths: List[str] = []

    if clone_plan is not None:
        # Collect .gitignore rules from root_dir if provided, plus extra gitignore_patterns.
        rules = list(extra_rules)
        if root_dir is not None and (root_dir / ".gitignore").is_file():
            try:
                rules = parse_gitignore_lines(
                    (root_dir / ".gitignore").read_text(encoding="utf-8", errors="replace").splitlines()
                ) + rules
            except OSError:
                pass
        for raw_entry in clone_plan:
            rel = _norm_rel(str(raw_entry))
            if not rel:
                continue
            scanned_files += 1
            if is_secret_path(rel, secret_patterns=secret_patterns):
                ignored = is_gitignored(rel, rules)
                leaked_paths.append(rel)
                findings.append(_finding(
                    "ignored_secret_in_clone_plan",
                    rel,
                    (
                        f"Clone/copy plan includes {'gitignored ' if ignored else 'untracked '}secret path {rel!r}; "
                        "refusing to copy secrets across workspaces."
                    ),
                    detail={"path": rel, "gitignored": ignored},
                    fix="Exclude secret and .gitignore-matched files from workspace clone/snapshot plans.",
                ))

    if files is not None:
        rules = list(extra_rules)
        for entry in files:
            if not isinstance(entry, Mapping):
                continue
            rel = _norm_rel(str(entry.get("path", "")))
            if not rel:
                continue
            scanned_files += 1
            is_ignored_flag = bool(entry.get("ignored", False))
            is_untracked_flag = bool(entry.get("untracked", False))
            is_tracked_flag = bool(entry.get("tracked", False))
            in_clone = bool(entry.get("in_clone", True))
            ignored_by_rule = is_gitignored(rel, rules)
            is_secret = bool(entry.get("secret", False)) or is_secret_path(rel, secret_patterns=secret_patterns)
            if in_clone and is_secret and (is_ignored_flag or is_untracked_flag or ignored_by_rule or not is_tracked_flag):
                leaked_paths.append(rel)
                code = "ignored_secret_in_clone_plan" if entry.get("from_clone_plan") else "ignored_secret_leak"
                findings.append(_finding(
                    code,
                    rel,
                    f"Ignored or untracked secret file {rel!r} is exposed in workspace/clone.",
                    detail={
                        "path": rel,
                        "ignored": is_ignored_flag or ignored_by_rule,
                        "untracked": is_untracked_flag or not is_tracked_flag,
                    },
                    fix="Remove ignored/untracked secrets from cloned workspaces and filter them before CoW cloning.",
                ))

    if root_dir is not None and clone_plan is None and files is None:
        wt_list = list(worktrees) if worktrees is not None else discover_worktrees(root_dir)
        for wt_name, wt_path in wt_list:
            wt_rules = list(extra_rules)
            gi = wt_path / ".gitignore"
            if gi.is_file() and not gi.is_symlink():
                try:
                    wt_rules = parse_gitignore_lines(gi.read_text(encoding="utf-8", errors="replace").splitlines()) + wt_rules
                except OSError:
                    pass
            for dirpath, dirnames, filenames in os.walk(wt_path, followlinks=False):
                dirnames[:] = sorted(d for d in dirnames if d not in _SKIP_SCAN_DIRS)
                rel_dir = Path(dirpath).relative_to(wt_path).as_posix()
                for fname in sorted(filenames):
                    rel = fname if rel_dir == "." else f"{rel_dir}/{fname}"
                    full = Path(dirpath) / fname
                    if full.is_symlink():
                        continue
                    scanned_files += 1
                    if not is_secret_path(rel, secret_patterns=secret_patterns):
                        continue
                    ignored = is_gitignored(rel, wt_rules)
                    subject = f"{wt_name}/{rel}" if len(wt_list) > 1 else rel
                    leaked_paths.append(subject)
                    findings.append(_finding(
                        "ignored_secret_leak",
                        subject,
                        (
                            f"Secret file {subject!r} ({'matched by .gitignore' if ignored else 'secret pattern'}) "
                            "present in CoW/worktree directory."
                        ),
                        detail={"worktree": wt_name, "path": rel, "gitignored": ignored},
                        fix="Remove secret files from cloned worktrees and keep secrets outside CoW-cloned trees.",
                    ))

    return _check_result(
        "ignored_secret_leakage",
        findings,
        {"scanned_files": scanned_files, "leaked_secret_count": len(leaked_paths)},
        f"Scanned {scanned_files} path(s): zero ignored-secret leaks.",
    )


# ---------------------------------------------------------------------------
# Invariant 2: No Hardlink Cross-Mutation Hazard
# ---------------------------------------------------------------------------


def check_hardlink_cross_mutation(
    *,
    root_dir: Optional[Path] = None,
    worktrees: Optional[Sequence[Tuple[str, Path]]] = None,
    entries: Optional[Sequence[Mapping[str, Any]]] = None,
    mutable_patterns: Sequence[str] = DEFAULT_MUTABLE_STATE_PATTERNS,
) -> Dict[str, Any]:
    """Fail closed if any mutable DB, WAL, lock, or state file has ``nlink > 1`` or shared inodes."""
    findings: List[Dict[str, Any]] = []
    inode_map: Dict[Tuple[int, int], List[Tuple[str, str]]] = {}
    scanned_mutable = 0
    hazard_count = 0

    if entries is not None:
        for item in entries:
            if not isinstance(item, Mapping):
                continue
            rel = _norm_rel(str(item.get("path", "")))
            if not rel or not is_mutable_state_path(rel, mutable_patterns=mutable_patterns):
                continue
            scanned_mutable += 1
            wt_name = str(item.get("worktree", "workspace"))
            nlink_raw = item.get("nlink", 1)
            nlink = int(nlink_raw) if isinstance(nlink_raw, int) and not isinstance(nlink_raw, bool) else 1
            dev = item.get("dev")
            ino = item.get("ino")
            if isinstance(dev, int) and isinstance(ino, int) and not isinstance(dev, bool) and not isinstance(ino, bool):
                inode_map.setdefault((dev, ino), []).append((wt_name, rel))
            if nlink > 1:
                hazard_count += 1
                findings.append(_finding(
                    "hardlink_cross_mutation_hazard",
                    rel,
                    f"Mutable state/DB/lock file {rel!r} has nlink={nlink} (> 1), risking silent cross-worktree mutation.",
                    detail={"worktree": wt_name, "path": rel, "nlink": nlink, "dev": dev, "ino": ino},
                    fix="Break hardlinks on mutable state/DB/lock files using an isolated copy or CoW reflink.",
                ))

        for (dev, ino), peers in sorted(inode_map.items()):
            distinct_wts = sorted({wt for wt, _ in peers})
            if len(distinct_wts) > 1:
                hazard_count += 1
                peer_paths = [f"{wt}:{p}" for wt, p in peers]
                findings.append(_finding(
                    "shared_inode_across_worktrees",
                    peer_paths[0],
                    f"Mutable state/DB/lock inode ({dev}, {ino}) is shared across sibling worktrees: {', '.join(peer_paths)}.",
                    detail={"dev": dev, "ino": ino, "worktrees": distinct_wts, "paths": peer_paths},
                    fix="Give each worktree its own independent inode for mutable DB, lock, and state files.",
                ))
    elif root_dir is not None:
        wt_list = list(worktrees) if worktrees is not None else discover_worktrees(root_dir)
        for wt_name, wt_path in wt_list:
            for dirpath, dirnames, filenames in os.walk(wt_path, followlinks=False):
                dirnames[:] = sorted(d for d in dirnames if d not in _SKIP_SCAN_DIRS)
                rel_dir = Path(dirpath).relative_to(wt_path).as_posix()
                for fname in sorted(filenames):
                    rel = fname if rel_dir == "." else f"{rel_dir}/{fname}"
                    full = Path(dirpath) / fname
                    try:
                        st = os.lstat(full)
                    except OSError:
                        continue
                    if not stat_mod.S_ISREG(st.st_mode):
                        continue
                    if not is_mutable_state_path(rel, mutable_patterns=mutable_patterns):
                        continue
                    scanned_mutable += 1
                    subject = f"{wt_name}/{rel}" if len(wt_list) > 1 else rel
                    inode_map.setdefault((st.st_dev, st.st_ino), []).append((wt_name, subject))
                    if st.st_nlink > 1:
                        hazard_count += 1
                        findings.append(_finding(
                            "hardlink_cross_mutation_hazard",
                            subject,
                            f"Mutable state/DB/lock file {subject!r} has st_nlink={st.st_nlink} (> 1), risking cross-worktree mutation.",
                            detail={
                                "worktree": wt_name,
                                "path": rel,
                                "nlink": st.st_nlink,
                                "dev": st.st_dev,
                                "ino": st.st_ino,
                            },
                            fix="Replace hardlinked mutable state/DB/lock files with independent files or CoW clones.",
                        ))

        for (dev, ino), peers in sorted(inode_map.items()):
            distinct_wts = sorted({wt for wt, _ in peers})
            if len(distinct_wts) > 1:
                peer_paths = [p for _, p in peers]
                findings.append(_finding(
                    "shared_inode_across_worktrees",
                    peer_paths[0],
                    f"Mutable inode ({dev}, {ino}) is hardlinked across worktrees: {', '.join(peer_paths)}.",
                    detail={"dev": dev, "ino": ino, "worktrees": distinct_wts, "paths": peer_paths},
                    fix="Isolate mutable DB, WAL, lock, and JSON state files per worktree.",
                ))

    return _check_result(
        "hardlink_cross_mutation",
        findings,
        {"scanned_mutable_files": scanned_mutable, "hardlink_hazards": hazard_count},
        f"Checked {scanned_mutable} mutable file(s): zero hardlink cross-mutation hazards.",
    )


# ---------------------------------------------------------------------------
# Invariant 3: No Cross-Worktree / Out-of-Root Symlink Escape
# ---------------------------------------------------------------------------


def _is_within(child: Path, parent: Path) -> bool:
    try:
        child.relative_to(parent)
        return True
    except ValueError:
        return False


def _lexical_target(link_path: Path, raw_target: str) -> Path:
    if os.path.isabs(raw_target):
        return Path(os.path.normpath(raw_target))
    return Path(os.path.normpath(str(link_path.parent / raw_target)))


def check_symlink_escapes(
    *,
    root_dir: Optional[Path] = None,
    worktrees: Optional[Sequence[Tuple[str, Path]]] = None,
    symlinks: Optional[Sequence[Mapping[str, Any]]] = None,
    allowed_root: Optional[Path] = None,
) -> Dict[str, Any]:
    """Fail closed if any symlink escapes its worktree/workspace root or points into a sibling worktree."""
    findings: List[Dict[str, Any]] = []
    scanned_symlinks = 0
    escapes = 0

    if symlinks is not None:
        base_root = Path(os.path.normpath(str(allowed_root or "/workspace")))
        for item in symlinks:
            if not isinstance(item, Mapping):
                continue
            rel = _norm_rel(str(item.get("path", "")))
            raw_target = str(item.get("target", ""))
            wt_name = str(item.get("worktree", "")).strip()
            if not rel:
                continue
            scanned_symlinks += 1
            wt_root = (base_root / wt_name) if wt_name else base_root
            link_abs = Path(os.path.normpath(str(wt_root / rel)))
            resolved_target = _lexical_target(link_abs, raw_target)
            if not _is_within(resolved_target, wt_root):
                escapes += 1
                in_parent = bool(wt_name) and _is_within(resolved_target, base_root)
                code = "cross_worktree_symlink_escape" if in_parent else "symlink_escape_outside_root"
                subject = f"{wt_name}/{rel}" if wt_name else rel
                findings.append(_finding(
                    code,
                    subject,
                    f"Symlink {subject!r} -> {raw_target!r} escapes allowed root {wt_root}.",
                    detail={"path": subject, "target": raw_target, "resolved": str(resolved_target), "root": str(wt_root)},
                    fix="Replace escaping symlinks with workspace-internal relative paths or remove them.",
                ))
    elif root_dir is not None:
        parent_resolved = root_dir.resolve()
        wt_list = list(worktrees) if worktrees is not None else discover_worktrees(root_dir)
        wt_roots = {name: p.resolve() for name, p in wt_list}

        for wt_name, _wt_path in wt_list:
            wt_resolved = wt_roots[wt_name]
            for dirpath, dirnames, filenames in os.walk(wt_resolved, followlinks=False):
                # Inspect symlinked directories as well as symlinked files without recursing into them.
                next_dirs: List[str] = []
                for dname in sorted(dirnames):
                    if dname in _SKIP_SCAN_DIRS:
                        continue
                    dpath = Path(dirpath) / dname
                    if dpath.is_symlink():
                        scanned_symlinks += 1
                        escapes += _check_real_symlink(
                            dpath, wt_name, wt_resolved, wt_roots, parent_resolved, len(wt_list) > 1, findings
                        )
                    else:
                        next_dirs.append(dname)
                dirnames[:] = next_dirs

                for fname in sorted(filenames):
                    fpath = Path(dirpath) / fname
                    if not fpath.is_symlink():
                        continue
                    scanned_symlinks += 1
                    escapes += _check_real_symlink(
                        fpath, wt_name, wt_resolved, wt_roots, parent_resolved, len(wt_list) > 1, findings
                    )

    return _check_result(
        "symlink_escape",
        findings,
        {"scanned_symlinks": scanned_symlinks, "escape_count": escapes},
        f"Checked {scanned_symlinks} symlink(s): zero root or cross-worktree escapes.",
    )


def _check_real_symlink(
    link_path: Path,
    wt_name: str,
    wt_resolved: Path,
    all_wt_roots: Mapping[str, Path],
    parent_resolved: Path,
    multi_wt: bool,
    findings: List[Dict[str, Any]],
) -> int:
    rel = link_path.relative_to(wt_resolved).as_posix()
    subject = f"{wt_name}/{rel}" if multi_wt else rel
    try:
        raw_target = os.readlink(link_path)
    except OSError as exc:
        findings.append(_finding(
            "symlink_unreadable",
            subject,
            f"Cannot read symlink target for {subject!r}: {exc}.",
            fix="Inspect or remove unreadable symlink.",
        ))
        return 1

    lexical = _lexical_target(link_path, raw_target)
    exists = link_path.exists()
    resolved = link_path.resolve() if exists else lexical

    # Check if resolved or lexical target leaves this worktree root.
    if _is_within(resolved, wt_resolved) and _is_within(lexical, wt_resolved):
        return 0

    # Distinguish cross-worktree sibling escape vs outside-root escape vs dangling escape.
    target_wt: Optional[str] = None
    for other_name, other_root in all_wt_roots.items():
        if other_name != wt_name and (_is_within(resolved, other_root) or _is_within(lexical, other_root)):
            target_wt = other_name
            break

    if target_wt is not None:
        code = "cross_worktree_symlink_escape"
        msg = f"Symlink {subject!r} -> {raw_target!r} points into sibling worktree {target_wt!r}."
    elif not exists:
        code = "dangling_symlink_escape"
        msg = f"Dangling symlink {subject!r} -> {raw_target!r} points outside allowed root {wt_resolved}."
    elif multi_wt and _is_within(resolved, parent_resolved):
        code = "cross_worktree_symlink_escape"
        msg = f"Symlink {subject!r} -> {raw_target!r} escapes worktree {wt_name!r} into shared parent {parent_resolved}."
    else:
        code = "symlink_escape_outside_root"
        msg = f"Symlink {subject!r} -> {raw_target!r} resolves outside allowed root {wt_resolved}."

    findings.append(_finding(
        code,
        subject,
        msg,
        detail={
            "worktree": wt_name,
            "path": rel,
            "target": raw_target,
            "target_exists": exists,
            "target_worktree": target_wt,
        },
        fix="Keep symlinks confined within their own worktree root or remove escaping links.",
    ))
    return 1


# ---------------------------------------------------------------------------
# Invariant 4: Reflink vs Full-Copy Artifact Bloat Check
# ---------------------------------------------------------------------------


def _dir_logical_and_unique_bytes(
    dir_path: Path,
    seen_physical: set[Any],
) -> Tuple[int, int]:
    """Compute (logical_bytes, unique_bytes) for an artifact directory using CoW physical keys when available."""
    try:
        from .clones import physical_key_fd
    except Exception:
        physical_key_fd = None

    logical_total = 0
    unique_total = 0
    for dirpath, dirnames, filenames in os.walk(dir_path, followlinks=False):
        dirnames.sort()
        for fname in sorted(filenames):
            fpath = Path(dirpath) / fname
            try:
                st = os.lstat(fpath)
            except OSError:
                continue
            if not stat_mod.S_ISREG(st.st_mode):
                continue
            size = st.st_size
            logical_total += size
            if size == 0:
                continue

            inode_key = ("ino", st.st_dev, st.st_ino)
            if inode_key in seen_physical:
                continue

            phys_key: Any = None
            if physical_key_fd is not None:
                try:
                    fd = os.open(fpath, os.O_RDONLY)
                    try:
                        raw_key = physical_key_fd(fd)
                    finally:
                        os.close(fd)
                    if raw_key is not None:
                        phys_key = ("phys", st.st_dev, size, raw_key)
                except OSError:
                    phys_key = None

            if phys_key is not None and phys_key in seen_physical:
                continue

            seen_physical.add(inode_key)
            if phys_key is not None:
                seen_physical.add(phys_key)
            unique_total += size
    return logical_total, unique_total


def check_reflink_bloat(
    *,
    root_dir: Optional[Path] = None,
    worktrees: Optional[Sequence[Tuple[str, Path]]] = None,
    artifact_copies: Optional[Sequence[Mapping[str, Any]]] = None,
    max_duplicated_artifact_bytes: Optional[int] = None,
    heavy_artifact_dirs: Iterable[str] = DEFAULT_HEAVY_ARTIFACT_DIRS,
) -> Dict[str, Any]:
    """Fail closed if duplicated heavy artifact dirs exceed the non-reflinked disk headroom budget."""
    budget = (
        DEFAULT_MAX_DUPLICATED_ARTIFACT_BYTES
        if max_duplicated_artifact_bytes is None
        else max_duplicated_artifact_bytes
    )
    findings: List[Dict[str, Any]] = []
    if not isinstance(budget, int) or isinstance(budget, bool) or budget < 0:
        findings.append(_finding(
            "invalid_bloat_budget",
            "reflink_bloat",
            f"max_duplicated_artifact_bytes must be a non-negative integer, got {budget!r}.",
            fix="Provide a non-negative integer byte budget.",
        ))
        return _check_result("reflink_bloat", findings, {"budget_bytes": budget}, "reflink bloat OK")

    heavy_names = frozenset(heavy_artifact_dirs)
    records: List[Dict[str, Any]] = []
    total_logical = 0
    total_duplicated_unique = 0

    if artifact_copies is not None:
        # Group by artifact_dir name so the first copy is baseline and subsequent non-reflinked copies are bloat,
        # OR if an entry explicitly specifies `duplicated_bytes` / `is_clone=True`, account for its unique copy bloat.
        seen_artifact_kinds: set[str] = set()
        for idx, item in enumerate(artifact_copies):
            if not isinstance(item, Mapping):
                continue
            wt = str(item.get("worktree", f"wt-{idx}"))
            path = str(item.get("path", f"{wt}/artifact"))
            art_name = str(item.get("artifact_dir") or Path(path).name)
            logical = int(item.get("logical_bytes", 0))
            if logical < 0:
                findings.append(_finding(
                    "invalid_artifact_bytes",
                    path,
                    f"Artifact entry {path!r} has negative logical_bytes={logical}.",
                    fix="Provide non-negative byte counts.",
                ))
                continue

            if "unique_bytes" in item and item["unique_bytes"] is not None:
                unique = max(0, int(item["unique_bytes"]))
            elif "shared_bytes" in item and item["shared_bytes"] is not None:
                unique = max(0, logical - int(item["shared_bytes"]))
            elif item.get("reflinked") is True:
                unique = 0
            else:
                unique = logical

            is_duplicate_copy = bool(item.get("is_clone", False)) or (art_name in seen_artifact_kinds)
            seen_artifact_kinds.add(art_name)
            dup_unique = unique if is_duplicate_copy else 0
            total_logical += logical
            total_duplicated_unique += dup_unique
            records.append({
                "worktree": wt,
                "path": path,
                "artifact_dir": art_name,
                "logical_bytes": logical,
                "unique_bytes": unique,
                "duplicated_unique_bytes": dup_unique,
                "reflinked": dup_unique == 0 if is_duplicate_copy else bool(item.get("reflinked", False)),
            })
    elif root_dir is not None:
        wt_list = list(worktrees) if worktrees is not None else discover_worktrees(root_dir)
        seen_physical_by_kind: Dict[str, set[Any]] = {}
        seen_kind_count: Dict[str, int] = {}

        for wt_name, wt_path in wt_list:
            for dirpath, dirnames, _filenames in os.walk(wt_path, followlinks=False):
                next_dirs: List[str] = []
                for dname in sorted(dirnames):
                    if dname in _SKIP_SCAN_DIRS:
                        continue
                    full = Path(dirpath) / dname
                    if full.is_symlink():
                        continue
                    if dname in heavy_names:
                        rel = full.relative_to(wt_path).as_posix()
                        seen_phys = seen_physical_by_kind.setdefault(dname, set())
                        prior_count = seen_kind_count.get(dname, 0)
                        logical, unique = _dir_logical_and_unique_bytes(full, seen_phys)
                        seen_kind_count[dname] = prior_count + 1
                        dup_unique = unique if prior_count > 0 else 0
                        total_logical += logical
                        total_duplicated_unique += dup_unique
                        records.append({
                            "worktree": wt_name,
                            "path": f"{wt_name}/{rel}" if len(wt_list) > 1 else rel,
                            "artifact_dir": dname,
                            "logical_bytes": logical,
                            "unique_bytes": unique,
                            "duplicated_unique_bytes": dup_unique,
                            "reflinked": prior_count > 0 and dup_unique == 0 and logical > 0,
                        })
                    else:
                        next_dirs.append(dname)
                dirnames[:] = next_dirs

    if total_duplicated_unique > budget:
        offenders = [r for r in records if r["duplicated_unique_bytes"] > 0]
        findings.append(_finding(
            "reflink_bloat_exceeds_budget",
            offenders[0]["path"] if offenders else "reflink_bloat",
            (
                f"Non-reflinked duplicated artifact bytes ({total_duplicated_unique} B) exceed "
                f"disk headroom budget ({budget} B) across {len(offenders)} duplicated artifact dir(s)."
            ),
            detail={
                "duplicated_unique_bytes": total_duplicated_unique,
                "budget_bytes": budget,
                "total_logical_bytes": total_logical,
                "offenders": offenders,
            },
            fix="Use CoW reflink clones (cp --reflink=auto / cp -c) or a shared content-addressed store for heavy artifact dirs.",
        ))

    return _check_result(
        "reflink_bloat",
        findings,
        {
            "artifact_dirs_checked": len(records),
            "total_logical_bytes": total_logical,
            "duplicated_unique_bytes": total_duplicated_unique,
            "budget_bytes": budget,
            "records": records,
        },
        (
            f"Checked {len(records)} artifact dir(s): duplicated unique bytes "
            f"({total_duplicated_unique} B) within budget ({budget} B)."
        ),
    )


# ---------------------------------------------------------------------------
# Unified CoW-Safe Invariant Audit
# ---------------------------------------------------------------------------


def audit_cow_invariants(
    *,
    root_dir: Optional[Union[str, Path]] = None,
    spec: Optional[Mapping[str, Any]] = None,
    max_duplicated_artifact_bytes: Optional[int] = None,
) -> Dict[str, Any]:
    """Run all four CoW-safe disk & ignored-secret invariants and fail closed on any violation."""
    spec_map = dict(spec) if isinstance(spec, Mapping) else {}
    resolved_root: Optional[Path] = None
    if root_dir is not None:
        resolved_root = Path(os.path.expanduser(str(root_dir))).resolve()
    elif isinstance(spec_map.get("root_dir"), str) and spec_map["root_dir"].strip():
        resolved_root = Path(os.path.expanduser(spec_map["root_dir"])).resolve()

    if resolved_root is None and not spec_map:
        finding = _finding(
            "no_cow_input",
            "cow_invariants",
            "Neither root_dir nor declarative spec provided; refusing to pass without evidence.",
            fix="Supply --cow-root <dir> or --cow-spec <json>.",
        )
        return {
            "schema": SCHEMA,
            "guard": "cow_invariants",
            "ok": False,
            "status": "fail",
            "summary": "FAIL (1 issue(s): no_cow_input)",
            "checks": {},
            "metrics": {"fail_findings": 1, "warn_findings": 0},
            "findings": [finding],
        }

    wt_list: Optional[List[Tuple[str, Path]]] = None
    if resolved_root is not None:
        if not resolved_root.is_dir():
            finding = _finding(
                "cow_root_missing",
                str(resolved_root),
                f"CoW root directory does not exist: {resolved_root}",
                fix="Pass an existing workspace or worktree parent directory.",
            )
            return {
                "schema": SCHEMA,
                "guard": "cow_invariants",
                "ok": False,
                "status": "fail",
                "summary": "FAIL (1 issue(s): cow_root_missing)",
                "checks": {},
                "metrics": {"fail_findings": 1, "warn_findings": 0},
                "findings": [finding],
            }
        wt_list = discover_worktrees(resolved_root)

    budget = max_duplicated_artifact_bytes
    if budget is None and spec_map.get("max_duplicated_artifact_bytes") is not None:
        budget = spec_map["max_duplicated_artifact_bytes"]
    elif budget is None and spec_map.get("budget_bytes") is not None:
        budget = spec_map["budget_bytes"]

    c_secrets = check_ignored_secret_leakage(
        root_dir=resolved_root,
        worktrees=wt_list,
        clone_plan=spec_map.get("clone_plan"),
        files=spec_map.get("files"),
        gitignore_patterns=spec_map.get("gitignore_patterns", ()),
        secret_patterns=spec_map.get("secret_patterns", DEFAULT_SECRET_PATTERNS),
    )
    c_hardlinks = check_hardlink_cross_mutation(
        root_dir=resolved_root,
        worktrees=wt_list,
        entries=spec_map.get("hardlink_entries", spec_map.get("mutable_files")),
        mutable_patterns=spec_map.get("mutable_patterns", DEFAULT_MUTABLE_STATE_PATTERNS),
    )
    allowed_root = Path(spec_map["allowed_root"]) if isinstance(spec_map.get("allowed_root"), str) else resolved_root
    c_symlinks = check_symlink_escapes(
        root_dir=resolved_root,
        worktrees=wt_list,
        symlinks=spec_map.get("symlinks"),
        allowed_root=allowed_root,
    )
    c_bloat = check_reflink_bloat(
        root_dir=resolved_root,
        worktrees=wt_list,
        artifact_copies=spec_map.get("artifact_copies"),
        max_duplicated_artifact_bytes=budget,
        heavy_artifact_dirs=spec_map.get("heavy_artifact_dirs", DEFAULT_HEAVY_ARTIFACT_DIRS),
    )

    checks = {
        "ignored_secret_leakage": c_secrets,
        "hardlink_cross_mutation": c_hardlinks,
        "symlink_escape": c_symlinks,
        "reflink_bloat": c_bloat,
    }
    all_findings = [
        f
        for chk in checks.values()
        for f in chk["findings"]
    ]
    fail_count = sum(1 for f in all_findings if f["severity"] == "fail")
    warn_count = sum(1 for f in all_findings if f["severity"] == "warn")
    ok = fail_count == 0
    if ok:
        summary = f"All 4 CoW invariants passed (worktrees={len(wt_list) if wt_list is not None else 0})."
    else:
        codes = ", ".join(sorted({f["code"] for f in all_findings if f["severity"] == "fail"}))
        summary = f"FAIL ({fail_count} issue(s): {codes})"

    return {
        "schema": SCHEMA,
        "guard": "cow_invariants",
        "ok": ok,
        "status": "ok" if ok else "fail",
        "summary": summary,
        "checks": checks,
        "metrics": {
            "worktree_count": len(wt_list) if wt_list is not None else 0,
            "checks_passed": sum(1 for c in checks.values() if c["ok"]),
            "checks_total": len(checks),
            "fail_findings": fail_count,
            "warn_findings": warn_count,
        },
        "findings": all_findings,
    }
