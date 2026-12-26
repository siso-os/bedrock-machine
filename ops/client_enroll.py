#!/usr/bin/env python3
"""Client machine enrollment and atomic A/B release supervisor with signed rollback.

Portable macOS + Linux, Python stdlib-only, no inbound shell. It does not know about databases: an app that keeps
live data in one is released with `siso-release-receive` (core/disk_os/release_receiver).

Security & reliability guarantees:
  - Inspect-first host probe (OS, arch, free disk MiB, existing release state)
  - Fail-closed Ed25519 signature verification over canonical manifest JSON BEFORE
    staging any files (RFC 8032 pure-Python verifier + OpenSSL pkeyutl cross-check
    whenever OpenSSL Ed25519 is available on the host)
  - Strict schema, expiry timestamp, monotonic sequence (no unauthorized downgrade),
    platform/arch/profile matching, disk-floor enforcement, and SHA-256 verification
    of every artifact before and after staging
  - Atomic A/B symlink activation (`current -> releases/<version>`, `previous`,
    append-only `journal.jsonl`)
  - Automatic rollback supervisor: runs an allowlisted local health command after
    activation; on health failure OR detection of an interrupted-activation `PENDING`
    sentinel on the next run, automatically restores `previous`, quarantines the
    failed version, and exits non-zero with a structured JSON receipt.
"""
from __future__ import annotations

import argparse
import base64
import datetime as dt
import functools
import hashlib
import json
import os
import pathlib
import platform
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from typing import Any

MANIFEST_SCHEMA = "siso.client-release/1"
PROFILES: dict[str, str] = {
    "client-mac-local": "darwin",
    "client-linux-local": "linux",
}
DEFAULT_MIN_FREE_MIB = 64
DEFAULT_HEALTH_TIMEOUT_S = 30
MAX_HEALTH_TIMEOUT_S = 120
VERSION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
HEALTH_BIN_RE = re.compile(r"^bin/[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
ALLOWED_MODES = {"0644": 0o644, "0755": 0o755, "644": 0o644, "755": 0o755}

# Standard RFC 8410 DER SubjectPublicKeyInfo prefix for Ed25519 (id-Ed25519).
_ED25519_SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")

# --- RFC 8032 Ed25519 pure-Python verification (stdlib-only) ---
_P = (1 << 255) - 19
_L = (1 << 252) + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, -1, _P)) % _P
_I = pow(2, (_P - 1) // 4, _P)
_NEUTRAL = (0, 1, 1, 0)


def _recover_x(y: int, sign: int) -> int:
    if y >= _P:
        raise ValueError("non-canonical curve coordinate")
    u = (y * y - 1) % _P
    v = (_D * y * y + 1) % _P
    x2 = (u * pow(v, -1, _P)) % _P
    if x2 == 0:
        if sign == 1:
            raise ValueError("non-canonical zero coordinate")
        return 0
    x = pow(x2, (_P + 3) // 8, _P)
    if (x * x - x2) % _P != 0:
        x = (x * _I) % _P
    if (x * x - x2) % _P != 0:
        raise ValueError("point is not on edwards25519 curve")
    if (x & 1) != sign:
        x = _P - x
    return x


def _make_base_point() -> tuple[int, int, int, int]:
    by = (4 * pow(5, -1, _P)) % _P
    bx = _recover_x(by, 0)
    return (bx, by, 1, (bx * by) % _P)


_BASE_POINT = _make_base_point()


def _point_add(
    p1: tuple[int, int, int, int], p2: tuple[int, int, int, int]
) -> tuple[int, int, int, int]:
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = ((y1 - x1) * (y2 - x2)) % _P
    b = ((y1 + x1) * (y2 + x2)) % _P
    c = (t1 * 2 * _D * t2) % _P
    d = (z1 * 2 * z2) % _P
    e = (b - a) % _P
    f = (d - c) % _P
    g = (d + c) % _P
    h = (b + a) % _P
    return ((e * f) % _P, (g * h) % _P, (f * g) % _P, (e * h) % _P)


def _point_mul(scalar: int, pt: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    acc = _NEUTRAL
    cur = pt
    s = scalar
    while s > 0:
        if s & 1:
            acc = _point_add(acc, cur)
        cur = _point_add(cur, cur)
        s >>= 1
    return acc


def _point_equal(p1: tuple[int, int, int, int], p2: tuple[int, int, int, int]) -> bool:
    x1, y1, z1, _ = p1
    x2, y2, z2, _ = p2
    return ((x1 * z2 - x2 * z1) % _P == 0) and ((y1 * z2 - y2 * z1) % _P == 0)


def _point_decompress(encoded: bytes) -> tuple[int, int, int, int]:
    if len(encoded) != 32:
        raise ValueError("encoded point must be 32 bytes")
    raw_int = int.from_bytes(encoded, "little")
    sign = (raw_int >> 255) & 1
    y = raw_int & ((1 << 255) - 1)
    x = _recover_x(y, sign)
    return (x, y, 1, (x * y) % _P)


def ed25519_verify_pure(pubkey: bytes, message: bytes, signature: bytes) -> bool:
    """Strict RFC 8032 Ed25519 signature verification (rejects non-canonical S and small-order keys)."""
    if len(pubkey) != 32 or len(signature) != 64:
        return False
    try:
        pub_pt = _point_decompress(pubkey)
        if _point_equal(_point_mul(8, pub_pt), _NEUTRAL):
            return False
        r_bytes = signature[:32]
        s_int = int.from_bytes(signature[32:], "little")
        if s_int >= _L:
            return False
        r_pt = _point_decompress(r_bytes)
    except ValueError:
        return False

    h = int.from_bytes(hashlib.sha512(r_bytes + pubkey + message).digest(), "little") % _L
    lhs = _point_mul(s_int, _BASE_POINT)
    rhs = _point_add(r_pt, _point_mul(h, pub_pt))
    return _point_equal(lhs, rhs)


def ed25519_pubkey_to_pem(pubkey: bytes) -> str:
    if len(pubkey) != 32:
        raise ValueError("Ed25519 public key must be exactly 32 bytes")
    b64 = base64.b64encode(_ED25519_SPKI_PREFIX + pubkey).decode("ascii")
    lines = [b64[i : i + 64] for i in range(0, len(b64), 64)]
    return "-----BEGIN PUBLIC KEY-----\n" + "\n".join(lines) + "\n-----END PUBLIC KEY-----\n"


def load_ed25519_pubkey(path: pathlib.Path) -> bytes:
    """Load a 32-byte Ed25519 public key from PEM (SPKI), raw 32 bytes, hex, or base64."""
    raw = path.read_bytes()
    if len(raw) == 32:
        return raw

    text = raw.decode("utf-8", errors="strict").strip()
    if "-----BEGIN PUBLIC KEY-----" in text:
        body = "".join(
            line.strip()
            for line in text.splitlines()
            if line.strip() and not line.strip().startswith("-----")
        )
        der = base64.b64decode(body, validate=True)
        if len(der) == len(_ED25519_SPKI_PREFIX) + 32 and der.startswith(_ED25519_SPKI_PREFIX):
            return der[len(_ED25519_SPKI_PREFIX) :]
        raise ValueError("PEM public key is not a valid Ed25519 SubjectPublicKeyInfo")

    if text.startswith("ed25519:"):
        text = text.split(":", 1)[1].strip()

    if re.fullmatch(r"[0-9a-fA-F]{64}", text):
        return bytes.fromhex(text)

    decoded = base64.b64decode(text, validate=True)
    if len(decoded) == 32:
        return decoded
    if len(decoded) == len(_ED25519_SPKI_PREFIX) + 32 and decoded.startswith(_ED25519_SPKI_PREFIX):
        return decoded[len(_ED25519_SPKI_PREFIX) :]
    raise ValueError("unsupported or invalid Ed25519 public key format")


@functools.lru_cache(maxsize=1)
def _openssl_supports_ed25519() -> str | None:
    """Return path to openssl executable if it supports Ed25519 pkeyutl -rawin, else None."""
    exe = shutil.which("openssl")
    if not exe:
        return None
    try:
        proc = subprocess.run([exe, "pkeyutl", "-help"], capture_output=True, text=True, timeout=5)
        help_text = proc.stdout + "\n" + proc.stderr
        if "-rawin" not in help_text:
            return None
        ver = subprocess.run([exe, "version"], capture_output=True, text=True, timeout=5)
        if "LibreSSL" in (ver.stdout + ver.stderr):
            return None
        return exe
    except (OSError, subprocess.SubprocessError):
        return None


def _ed25519_verify_openssl(pubkey: bytes, message: bytes, signature: bytes) -> bool | None:
    """Cross-check Ed25519 signature via OpenSSL pkeyutl when supported on this host."""
    if not message:
        # OpenSSL 3 pkeyutl -rawin rejects 0-byte -in files; pure RFC 8032 covers empty inputs.
        return None
    exe = _openssl_supports_ed25519()
    if exe is None:
        return None
    with tempfile.TemporaryDirectory(prefix="siso-verify-") as td:
        tmp = pathlib.Path(td)
        pub_p = tmp / "pub.pem"
        msg_p = tmp / "msg.bin"
        sig_p = tmp / "sig.bin"
        pub_p.write_text(ed25519_pubkey_to_pem(pubkey), encoding="utf-8")
        msg_p.write_bytes(message)
        sig_p.write_bytes(signature)
        try:
            proc = subprocess.run(
                [
                    exe,
                    "pkeyutl",
                    "-verify",
                    "-pubin",
                    "-inkey",
                    str(pub_p),
                    "-rawin",
                    "-in",
                    str(msg_p),
                    "-sigfile",
                    str(sig_p),
                ],
                capture_output=True,
                timeout=10,
                shell=False,
            )
        except (OSError, subprocess.SubprocessError):
            return False
        return proc.returncode == 0


def verify_ed25519_signature(pubkey: bytes, message: bytes, signature: bytes) -> tuple[bool, str]:
    """Fail-closed Ed25519 verification using pure RFC 8032 + optional OpenSSL pkeyutl cross-check."""
    pure_ok = ed25519_verify_pure(pubkey, message, signature)
    if not pure_ok:
        return False, "pure-ed25519"
    ossl_ok = _ed25519_verify_openssl(pubkey, message, signature)
    if ossl_ok is None:
        return True, "pure-ed25519"
    if not ossl_ok:
        return False, "openssl-pkeyutl-disagreed"
    return True, "pure-ed25519+openssl-pkeyutl"


def canonical_manifest_bytes(manifest: dict[str, Any]) -> bytes:
    """Canonical JSON bytes signed by the release key (manifest without the 'signature' field)."""
    unsigned = {k: v for k, v in manifest.items() if k != "signature"}
    return json.dumps(unsigned, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


# --- Host probing & filesystem helpers ---
def normalize_os(name: str) -> str:
    low = name.strip().lower()
    if low in ("darwin", "macos"):
        return "darwin"
    if low == "linux":
        return "linux"
    return low


def normalize_arch(name: str) -> str:
    low = name.strip().lower()
    if low in ("arm64", "aarch64"):
        return "arm64"
    if low in ("x86_64", "amd64"):
        return "x86_64"
    return low


def utc_now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def iso_utc(ts: dt.datetime | None = None) -> str:
    val = ts or utc_now()
    return val.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_iso_utc(raw: str) -> dt.datetime:
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError("timestamp must be a non-empty ISO-8601 string")
    text = raw.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    parsed = dt.datetime.fromisoformat(text)
    if parsed.tzinfo is None:
        raise ValueError("timestamp must include UTC timezone offset or 'Z'")
    return parsed.astimezone(dt.timezone.utc)


def sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _is_safe_rel_path(rel: str) -> bool:
    if not isinstance(rel, str) or not rel or rel != rel.strip():
        return False
    if any(ch in rel for ch in ("\\", "\x00", "\n", "\r")):
        return False
    parts = rel.split("/")
    return not any(p in ("", ".", "..") for p in parts)


def _atomic_write_json(path: pathlib.Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.tmp.{os.getpid()}")
    encoded = json.dumps(data, indent=2, sort_keys=True) + "\n"
    with tmp.open("w", encoding="utf-8") as fh:
        fh.write(encoded)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, path)


def _atomic_symlink_swap(link_path: pathlib.Path, target_rel: str) -> None:
    link_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_link = link_path.with_name(f".{link_path.name}.tmp.{os.getpid()}")
    if tmp_link.exists() or tmp_link.is_symlink():
        tmp_link.unlink()
    os.symlink(target_rel, tmp_link)
    os.replace(tmp_link, link_path)


def _append_journal(install_root: pathlib.Path, event: str, details: dict[str, Any]) -> None:
    install_root.mkdir(parents=True, exist_ok=True)
    entry = {"ts": iso_utc(), "event": event, **details}
    journal = install_root / "journal.jsonl"
    with journal.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(entry, sort_keys=True, separators=(",", ":")) + "\n")
        fh.flush()
        os.fsync(fh.fileno())


def _read_symlink_version(install_root: pathlib.Path, name: str) -> str | None:
    link = install_root / name
    if not link.is_symlink():
        return None
    try:
        target = pathlib.Path(os.readlink(link))
    except OSError:
        return None
    if len(target.parts) == 2 and target.parts[0] == "releases" and VERSION_RE.fullmatch(target.parts[1]):
        return target.parts[1]
    resolved = link.resolve()
    releases_dir = (install_root / "releases").resolve()
    if resolved.parent == releases_dir and VERSION_RE.fullmatch(resolved.name):
        return resolved.name
    return None


def _read_state(install_root: pathlib.Path) -> dict[str, Any]:
    state_path = install_root / "state.json"
    if not state_path.is_file():
        return {}
    try:
        data = json.loads(state_path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def _journal_highest_sequence(install_root: pathlib.Path) -> int:
    """Return the highest sequence ever recorded in journal.jsonl (tolerates torn lines)."""
    journal_path = install_root / "journal.jsonl"
    if not journal_path.is_file():
        return 0
    highest = 0
    try:
        raw_lines = journal_path.read_bytes().splitlines()
    except OSError:
        return 0
    for line in raw_lines:
        try:
            entry = json.loads(line)
        except ValueError:
            continue
        if not isinstance(entry, dict):
            continue
        for key in ("sequence", "failed_sequence", "highest_sequence"):
            val = entry.get(key)
            if type(val) is int and val >= 0:
                highest = max(highest, val)
    return highest


def _quarantine_highest_sequence(install_root: pathlib.Path) -> int:
    """Return the highest sequence recorded across quarantined release receipts."""
    q_root = install_root / "quarantine"
    if not q_root.is_dir():
        return 0
    highest = 0
    for entry in q_root.iterdir():
        meta_path = entry / ".quarantine.json"
        if not meta_path.is_file():
            continue
        try:
            data = json.loads(meta_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if isinstance(data, dict):
            seq = data.get("sequence")
            if type(seq) is int and seq >= 0:
                highest = max(highest, seq)
    return highest


def _read_release_meta(install_root: pathlib.Path, version: str | None) -> dict[str, Any]:
    if not version:
        return {}
    meta_path = install_root / "releases" / version / ".release-meta.json"
    if not meta_path.is_file():
        return {}
    try:
        data = json.loads(meta_path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def probe_host(install_root: pathlib.Path) -> dict[str, Any]:
    """Inspect host OS, architecture, free disk MiB, and existing release state."""
    root = install_root.resolve()
    disk_probe = root
    while not disk_probe.exists() and disk_probe != disk_probe.parent:
        disk_probe = disk_probe.parent
    usage = shutil.disk_usage(disk_probe)
    total_mib = max(0, int(usage.total // (1024 * 1024)))
    free_mib = max(0, min(total_mib, int(usage.free // (1024 * 1024))))

    existing_version = _read_symlink_version(root, "current")
    previous_version = _read_symlink_version(root, "previous")
    state = _read_state(root)
    active_meta = _read_release_meta(root, existing_version)

    existing_sequence = 0
    for candidate in (active_meta.get("sequence"), state.get("active_sequence")):
        if type(candidate) is int and candidate >= 0:
            existing_sequence = max(existing_sequence, candidate)
    state_highest = state.get("highest_sequence")
    highest_sequence = max(
        existing_sequence,
        state_highest if type(state_highest) is int and state_highest >= 0 else 0,
        _journal_highest_sequence(root),
        _quarantine_highest_sequence(root),
    )

    pending_path = root / "PENDING"
    pending_data: dict[str, Any] | None = None
    if pending_path.exists():
        try:
            loaded = json.loads(pending_path.read_text(encoding="utf-8"))
            pending_data = loaded if isinstance(loaded, dict) else {"raw": True}
        except (OSError, json.JSONDecodeError):
            pending_data = {"corrupt": True}

    return {
        "os": normalize_os(platform.system()),
        "arch": normalize_arch(platform.machine()),
        "disk_free_mib": free_mib,
        "disk_total_mib": total_mib,
        "existing_version": existing_version,
        "existing_sequence": existing_sequence,
        "highest_sequence": highest_sequence,
        "previous_version": previous_version,
        "pending_sentinel": pending_path.exists(),
        "pending_data": pending_data,
    }


def _quarantine_release(
    install_root: pathlib.Path, version: str, reason: str, sequence: int | None = None
) -> str | None:
    rel_dir = install_root / "releases" / version
    if not rel_dir.exists():
        return None
    q_root = install_root / "quarantine"
    q_root.mkdir(parents=True, exist_ok=True)
    stamp = utc_now().strftime("%Y%m%dT%H%M%SZ")
    dest = q_root / f"{version}-{stamp}"
    suffix = 1
    while dest.exists():
        dest = q_root / f"{version}-{stamp}-{suffix}"
        suffix += 1
    os.replace(rel_dir, dest)
    payload: dict[str, Any] = {"version": version, "reason": reason, "quarantined_at": iso_utc()}
    if type(sequence) is int and sequence >= 0:
        payload["sequence"] = sequence
    _atomic_write_json(dest / ".quarantine.json", payload)
    return f"quarantine/{dest.name}"


def recover_pending_sentinel(install_root: pathlib.Path, host: dict[str, Any]) -> dict[str, Any]:
    """Automatically recover from an interrupted activation (`PENDING` sentinel)."""
    root = install_root.resolve()
    pending_path = root / "PENDING"
    pending_info = host.get("pending_data") or {}

    failed_version = pending_info.get("target_version")
    if not isinstance(failed_version, str) or not VERSION_RE.fullmatch(failed_version):
        failed_version = host.get("existing_version")

    prev_version = pending_info.get("previous_version")
    if not isinstance(prev_version, str) or not VERSION_RE.fullmatch(prev_version):
        prev_version = host.get("previous_version")

    prior_prev_version = pending_info.get("prior_previous_version")
    if not isinstance(prior_prev_version, str) or not VERSION_RE.fullmatch(prior_prev_version):
        prior_prev_version = None

    restored_version: str | None = None
    restored_sequence = 0
    if prev_version and (root / "releases" / prev_version).is_dir():
        _atomic_symlink_swap(root / "current", f"releases/{prev_version}")
        restored_version = prev_version
        meta = _read_release_meta(root, prev_version)
        if type(meta.get("sequence")) is int:
            restored_sequence = meta["sequence"]
    else:
        cur_link = root / "current"
        if cur_link.is_symlink():
            cur_link.unlink()

    if prior_prev_version and prior_prev_version != restored_version and (root / "releases" / prior_prev_version).is_dir():
        _atomic_symlink_swap(root / "previous", f"releases/{prior_prev_version}")
    else:
        prev_link = root / "previous"
        if prev_link.is_symlink():
            prev_link.unlink()
        prior_prev_version = None

    pending_seq = pending_info.get("target_sequence")
    failed_sequence = pending_seq if type(pending_seq) is int and pending_seq >= 0 else 0
    failed_meta = _read_release_meta(root, failed_version) if failed_version else {}
    if type(failed_meta.get("sequence")) is int and failed_meta["sequence"] >= 0:
        failed_sequence = max(failed_sequence, failed_meta["sequence"])

    quarantined_rel: str | None = None
    if failed_version and failed_version != restored_version:
        quarantined_rel = _quarantine_release(
            root,
            failed_version,
            "interrupted_activation_pending_sentinel",
            sequence=failed_sequence if failed_sequence > 0 else None,
        )

    prev_state = _read_state(root)
    prev_state_highest = prev_state.get("highest_sequence")
    burned_highest = max(
        host.get("highest_sequence", 0),
        restored_sequence,
        failed_sequence,
        prev_state_highest if type(prev_state_highest) is int and prev_state_highest >= 0 else 0,
    )
    _atomic_write_json(
        root / "state.json",
        {
            "active_version": restored_version,
            "active_sequence": restored_sequence,
            "highest_sequence": burned_highest,  # monotonic: interrupted activation burns its sequence
            "previous_version": prior_prev_version,
            "profile": prev_state.get("profile"),
            "updated_at": iso_utc(),
        },
    )
    if pending_path.exists():
        pending_path.unlink()

    _append_journal(
        root,
        "pending_recovery",
        {
            "failed_version": failed_version,
            "failed_sequence": failed_sequence,
            "highest_sequence": burned_highest,
            "restored_version": restored_version,
            "quarantined_path": quarantined_rel,
            "reason": "interrupted_activation_pending_sentinel",
        },
    )
    return {
        "ok": False,
        "action": "pending_recovered",
        "reason": "interrupted_activation_pending_sentinel",
        "failed_version": failed_version,
        "restored_version": restored_version,
        "quarantined_path": quarantined_rel,
        "host": {k: v for k, v in host.items() if k != "pending_data"},
    }


def perform_manual_rollback(install_root: pathlib.Path, host: dict[str, Any], dry_run: bool) -> tuple[int, dict[str, Any]]:
    """Roll back `current` to `previous` cleanly."""
    root = install_root.resolve()
    if host["pending_sentinel"]:
        if dry_run:
            return 3, {
                "ok": False,
                "dry_run": True,
                "action": "pending_recovery_needed",
                "reason": "interrupted_activation_pending_sentinel",
                "host": {k: v for k, v in host.items() if k != "pending_data"},
            }
        return 4, recover_pending_sentinel(root, host)

    prev_version = host.get("previous_version")
    cur_version = host.get("existing_version")
    if not prev_version or not (root / "releases" / prev_version).is_dir():
        return 1, {
            "ok": False,
            "action": "rollback_refused",
            "error": "no_previous_release",
            "current_version": cur_version,
            "host": {k: v for k, v in host.items() if k != "pending_data"},
        }

    if dry_run:
        return 0, {
            "ok": True,
            "dry_run": True,
            "action": "would_rollback",
            "from_version": cur_version,
            "to_version": prev_version,
            "host": {k: v for k, v in host.items() if k != "pending_data"},
        }

    _atomic_symlink_swap(root / "current", f"releases/{prev_version}")
    prev_link = root / "previous"
    if prev_link.is_symlink():
        prev_link.unlink()

    restored_meta = _read_release_meta(root, prev_version)
    restored_seq = restored_meta.get("sequence") if type(restored_meta.get("sequence")) is int else 0
    cur_meta = _read_release_meta(root, cur_version)
    cur_seq = cur_meta.get("sequence") if type(cur_meta.get("sequence")) is int and cur_meta["sequence"] >= 0 else 0
    prev_state = _read_state(root)
    prev_state_highest = prev_state.get("highest_sequence")
    burned_highest = max(
        host.get("highest_sequence", 0),
        restored_seq,
        cur_seq,
        prev_state_highest if type(prev_state_highest) is int and prev_state_highest >= 0 else 0,
    )
    _atomic_write_json(
        root / "state.json",
        {
            "active_version": prev_version,
            "active_sequence": restored_seq,
            "highest_sequence": burned_highest,  # monotonic: manual rollback never frees a sequence
            "previous_version": None,
            "profile": prev_state.get("profile"),
            "updated_at": iso_utc(),
        },
    )
    _append_journal(
        root,
        "rollback_manual",
        {
            "from_version": cur_version,
            "restored_version": prev_version,
            "restored_sequence": restored_seq,
            "highest_sequence": burned_highest,
        },
    )
    return 0, {
        "ok": True,
        "action": "rolled_back",
        "from_version": cur_version,
        "restored_version": prev_version,
        "restored_sequence": restored_seq,
        "host": {k: v for k, v in host.items() if k != "pending_data"},
    }


# --- Manifest validation, staging & health supervisor ---
def _validate_health_check_spec(
    spec: Any, artifact_names: set[str]
) -> tuple[str, list[str], int]:
    """Validate and resolve the allowlisted local health check specification."""
    if spec is None:
        return "siso-client-health", ["--collect"], DEFAULT_HEALTH_TIMEOUT_S

    if not isinstance(spec, dict):
        raise ValueError("health_check must be a JSON object")

    cmd = spec.get("command")
    if not isinstance(cmd, str) or not cmd:
        raise ValueError("health_check.command must be a non-empty string")

    if cmd != "siso-client-health":
        if not HEALTH_BIN_RE.fullmatch(cmd):
            raise ValueError(f"health_command_not_allowlisted: {cmd!r}")
        if cmd not in artifact_names:
            raise ValueError(f"health_command_not_in_signed_artifacts: {cmd!r}")

    raw_args = spec.get("args", [])
    if not isinstance(raw_args, list) or len(raw_args) > 16 or not all(
        isinstance(a, str) and len(a) <= 256 and "\x00" not in a for a in raw_args
    ):
        raise ValueError("health_check.args must be a bounded list of plain strings")

    timeout_s = spec.get("timeout_s", DEFAULT_HEALTH_TIMEOUT_S)
    if type(timeout_s) is not int or timeout_s < 1 or timeout_s > MAX_HEALTH_TIMEOUT_S:
        raise ValueError(f"health_check.timeout_s must be an integer in 1..{MAX_HEALTH_TIMEOUT_S}")

    return cmd, list(raw_args), timeout_s


def _run_allowlisted_health_check(
    install_root: pathlib.Path,
    version: str,
    health_cmd: str,
    health_args: list[str],
    timeout_s: int,
) -> dict[str, Any]:
    """Execute the allowlisted local health command with a minimal clean environment."""
    current_dir = (install_root / "current").resolve()
    sibling_health = pathlib.Path(__file__).resolve().with_name("client_health.py")

    if health_cmd == "siso-client-health":
        if not sibling_health.is_file():
            return {"ok": False, "error": "siso-client-health_missing", "returncode": -1}
        argv = [sys.executable, str(sibling_health), *health_args]
        if "--collect" in health_args:
            if "--install-root" not in health_args:
                argv.extend(["--install-root", str(install_root)])
            if "--allow-pending" not in health_args:
                argv.append("--allow-pending")
    else:
        target = (current_dir / health_cmd).resolve()
        if current_dir not in target.parents or not target.is_file():
            return {"ok": False, "error": "health_binary_missing", "returncode": -1}
        argv = [str(target), *health_args]

    clean_env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "SISO_CLIENT_ROOT": str(install_root),
        "SISO_RELEASE_VERSION": version,
        "SISO_OVERLAY": "0",
    }
    try:
        proc = subprocess.run(
            argv,
            cwd=str(current_dir),
            env=clean_env,
            capture_output=True,
            text=True,
            timeout=timeout_s,
            shell=False,
        )
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": "health_check_timeout", "returncode": -1}
    except OSError as exc:
        return {"ok": False, "error": f"health_check_exec_failed: {exc}", "returncode": -1}

    if proc.returncode != 0:
        return {"ok": False, "error": "health_check_nonzero", "returncode": proc.returncode}

    if health_cmd == "siso-client-health" and "--collect" in health_args:
        # Validate 5-integer telemetry output and fail if services_failed > 0.
        try:
            telemetry = json.loads(proc.stdout.strip())
        except json.JSONDecodeError:
            return {"ok": False, "error": "health_telemetry_invalid_json", "returncode": proc.returncode}
        if not isinstance(telemetry, dict) or telemetry.get("services_failed", 1) != 0:
            return {"ok": False, "error": "health_telemetry_failed_services", "returncode": proc.returncode}

    return {"ok": True, "returncode": 0, "command": health_cmd}


def enroll_release(
    manifest_path: pathlib.Path,
    pubkey_path: pathlib.Path,
    install_root: pathlib.Path,
    requested_profile: str | None,
    dry_run: bool,
    min_free_mib_override: int | None,
) -> tuple[int, dict[str, Any]]:
    root = install_root.resolve()
    host = probe_host(root)

    # 1. Detect interrupted activation BEFORE doing anything else.
    if host["pending_sentinel"]:
        if dry_run:
            return 3, {
                "ok": False,
                "dry_run": True,
                "action": "pending_recovery_needed",
                "reason": "interrupted_activation_pending_sentinel",
                "host": {k: v for k, v in host.items() if k != "pending_data"},
            }
        return 4, recover_pending_sentinel(root, host)

    # 2. Load manifest & public key (fail closed).
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return 2, {"ok": False, "error": "manifest_unreadable", "detail": str(exc)}
    if not isinstance(manifest, dict):
        return 2, {"ok": False, "error": "manifest_not_object"}
    if manifest.get("schema") != MANIFEST_SCHEMA:
        return 2, {
            "ok": False,
            "error": "invalid_schema",
            "expected": MANIFEST_SCHEMA,
            "got": manifest.get("schema"),
        }

    try:
        pubkey = load_ed25519_pubkey(pubkey_path)
    except Exception as exc:
        return 2, {"ok": False, "error": "invalid_pubkey", "detail": str(exc)}

    # 3. Verify Ed25519 signature BEFORE any staging or filesystem mutation!
    sig_obj = manifest.get("signature")
    if not isinstance(sig_obj, dict) or sig_obj.get("algorithm") != "ed25519":
        return 1, {"ok": False, "error": "missing_or_unsupported_signature"}
    sig_b64 = sig_obj.get("value")
    if not isinstance(sig_b64, str) or not sig_b64.strip():
        return 1, {"ok": False, "error": "missing_signature_value"}
    try:
        sig_bytes = base64.b64decode(sig_b64.strip(), validate=True)
    except Exception:
        return 1, {"ok": False, "error": "malformed_signature_base64"}

    canonical = canonical_manifest_bytes(manifest)
    sig_ok, verifier_used = verify_ed25519_signature(pubkey, canonical, sig_bytes)
    if not sig_ok:
        return 1, {"ok": False, "error": "signature_verification_failed", "verifier": verifier_used}

    # 4. Validate expiry timestamp.
    try:
        expires_at = parse_iso_utc(manifest.get("expires_at", ""))
    except ValueError as exc:
        return 1, {"ok": False, "error": "invalid_expires_at", "detail": str(exc)}
    now = utc_now()
    if expires_at <= now:
        return 1, {
            "ok": False,
            "error": "manifest_expired",
            "expires_at": iso_utc(expires_at),
            "now": iso_utc(now),
        }
    if "issued_at" in manifest:
        try:
            issued_at = parse_iso_utc(manifest["issued_at"])
        except ValueError as exc:
            return 1, {"ok": False, "error": "invalid_issued_at", "detail": str(exc)}
        if issued_at > expires_at:
            return 1, {"ok": False, "error": "issued_after_expiry"}

    # 5. Validate version & monotonic sequence (reject unauthorized downgrade or replay).
    version = manifest.get("version")
    if not isinstance(version, str) or not VERSION_RE.fullmatch(version):
        return 1, {"ok": False, "error": "invalid_version"}

    sequence = manifest.get("sequence")
    if type(sequence) is not int or sequence < 1:
        return 1, {"ok": False, "error": "invalid_sequence"}

    floor_sequence = max(host["existing_sequence"], host["highest_sequence"])
    if sequence <= floor_sequence:
        return 1, {
            "ok": False,
            "error": "unauthorized_downgrade",
            "manifest_sequence": sequence,
            "current_sequence": floor_sequence,
        }

    # 6. Validate profile & platform/arch match.
    manifest_profile = manifest.get("profile")
    if manifest_profile not in PROFILES:
        return 1, {"ok": False, "error": "invalid_manifest_profile", "profile": manifest_profile}
    if requested_profile is not None and requested_profile != manifest_profile:
        return 1, {
            "ok": False,
            "error": "profile_mismatch",
            "requested_profile": requested_profile,
            "manifest_profile": manifest_profile,
        }

    plat = manifest.get("platform")
    if not isinstance(plat, dict):
        return 1, {"ok": False, "error": "missing_platform"}
    target_os = normalize_os(str(plat.get("os", "")))
    target_arch = normalize_arch(str(plat.get("arch", "")))
    if target_os != PROFILES[manifest_profile]:
        return 1, {"ok": False, "error": "profile_os_mismatch", "profile": manifest_profile, "os": target_os}
    if target_os != host["os"] or target_arch != host["arch"]:
        return 1, {
            "ok": False,
            "error": "platform_mismatch",
            "host_os": host["os"],
            "host_arch": host["arch"],
            "manifest_os": target_os,
            "manifest_arch": target_arch,
        }

    # 7. Validate artifacts list, allowlisted health check, and disk floor BEFORE staging.
    artifacts = manifest.get("artifacts")
    if not isinstance(artifacts, list) or not artifacts:
        return 1, {"ok": False, "error": "empty_or_invalid_artifacts"}

    manifest_dir = manifest_path.resolve().parent
    resolved_artifacts: list[dict[str, Any]] = []
    seen_names: set[str] = set()
    total_artifact_bytes = 0

    for item in artifacts:
        if not isinstance(item, dict):
            return 1, {"ok": False, "error": "artifact_entry_not_object"}
        name = item.get("name")
        src_rel = item.get("source")
        expected_hash = item.get("sha256")
        mode_raw = str(item.get("mode", "0644"))
        if not _is_safe_rel_path(name) or not _is_safe_rel_path(src_rel):
            return 1, {"ok": False, "error": "unsafe_artifact_path"}
        if name in seen_names:
            return 1, {"ok": False, "error": "duplicate_artifact_name", "name": name}
        if not isinstance(expected_hash, str) or not SHA256_RE.fullmatch(expected_hash):
            return 1, {"ok": False, "error": "invalid_artifact_sha256", "name": name}
        if mode_raw not in ALLOWED_MODES:
            return 1, {"ok": False, "error": "disallowed_artifact_mode", "name": name}
        raw_src_path = manifest_dir / src_rel
        if raw_src_path.is_symlink():
            return 1, {"ok": False, "error": "artifact_source_missing_or_unsafe", "name": name}
        src_path = raw_src_path.resolve()
        if manifest_dir not in src_path.parents or not src_path.is_file():
            return 1, {"ok": False, "error": "artifact_source_missing_or_unsafe", "name": name}
        seen_names.add(name)
        total_artifact_bytes += src_path.stat().st_size
        resolved_artifacts.append(
            {
                "name": name,
                "src_path": src_path,
                "sha256": expected_hash,
                "mode": ALLOWED_MODES[mode_raw],
            }
        )

    try:
        health_cmd, health_args, health_timeout = _validate_health_check_spec(
            manifest.get("health_check"), seen_names
        )
    except ValueError as exc:
        return 1, {"ok": False, "error": "invalid_health_check", "detail": str(exc)}

    manifest_min_free = manifest.get("min_free_mib", DEFAULT_MIN_FREE_MIB)
    if type(manifest_min_free) is not int or manifest_min_free < 0:
        return 1, {"ok": False, "error": "invalid_min_free_mib"}
    required_mib = max(
        DEFAULT_MIN_FREE_MIB,
        manifest_min_free,
        min_free_mib_override or 0,
    ) + ((total_artifact_bytes + (1024 * 1024 - 1)) // (1024 * 1024))

    if host["disk_free_mib"] < required_mib:
        return 1, {
            "ok": False,
            "error": "disk_floor_exhausted",
            "disk_free_mib": host["disk_free_mib"],
            "required_free_mib": required_mib,
        }

    # 8. Verify SHA-256 of every source artifact BEFORE staging!
    for art in resolved_artifacts:
        actual_hash = sha256_file(art["src_path"])
        if actual_hash != art["sha256"]:
            return 1, {
                "ok": False,
                "error": "artifact_sha256_mismatch",
                "name": art["name"],
                "expected": art["sha256"],
                "actual": actual_hash,
            }

    if (root / "releases" / version).exists():
        return 1, {"ok": False, "error": "release_already_exists", "version": version}

    q_dir = root / "quarantine"
    if q_dir.is_dir():
        for entry in q_dir.iterdir():
            q_meta = entry / ".quarantine.json"
            if q_meta.is_file():
                try:
                    if json.loads(q_meta.read_text(encoding="utf-8")).get("version") == version:
                        return 1, {"ok": False, "error": "version_quarantined", "version": version}
                except (OSError, json.JSONDecodeError):
                    continue

    # Dry-run exits cleanly BEFORE any write or directory creation.
    if dry_run:
        return 0, {
            "ok": True,
            "dry_run": True,
            "action": "would_enroll",
            "version": version,
            "sequence": sequence,
            "profile": manifest_profile,
            "verifier": verifier_used,
            "artifact_count": len(resolved_artifacts),
            "health_command": health_cmd,
            "host": {k: v for k, v in host.items() if k != "pending_data"},
        }

    # 9. Burn the sequence number monotonically before staging, then stage immutably and re-verify hashes.
    burned_highest = max(floor_sequence, sequence)
    pre_state = _read_state(root)
    _atomic_write_json(
        root / "state.json",
        {
            "active_version": host["existing_version"],
            "active_sequence": host["existing_sequence"],
            "highest_sequence": burned_highest,
            "previous_version": host["previous_version"],
            "profile": pre_state.get("profile") or manifest_profile,
            "updated_at": iso_utc(),
        },
    )

    releases_dir = root / "releases"
    releases_dir.mkdir(parents=True, exist_ok=True)
    staging_dir = releases_dir / f".staging-{version}-{os.getpid()}"
    if staging_dir.exists():
        shutil.rmtree(staging_dir)
    staging_dir.mkdir(parents=True, exist_ok=False)

    manifest_sha256 = hashlib.sha256(canonical).hexdigest()
    try:
        for art in resolved_artifacts:
            dest = (staging_dir / art["name"]).resolve()
            if staging_dir.resolve() not in dest.parents:
                raise RuntimeError("staging path escape refused")
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(art["src_path"], dest)
            os.chmod(dest, art["mode"] & 0o777)
            staged_hash = sha256_file(dest)
            if staged_hash != art["sha256"]:
                raise RuntimeError(f"staged sha256 mismatch for {art['name']}")

        _atomic_write_json(
            staging_dir / ".release-meta.json",
            {
                "version": version,
                "sequence": sequence,
                "profile": manifest_profile,
                "manifest_sha256": manifest_sha256,
                "staged_at": iso_utc(),
            },
        )
        final_release_dir = releases_dir / version
        os.replace(staging_dir, final_release_dir)
    except Exception as exc:
        shutil.rmtree(staging_dir, ignore_errors=True)
        _append_journal(
            root,
            "staging_failed",
            {
                "failed_version": version,
                "failed_sequence": sequence,
                "highest_sequence": burned_highest,
                "detail": str(exc),
            },
        )
        return 1, {"ok": False, "error": "staging_failed", "detail": str(exc)}

    # 10. Write PENDING sentinel and atomically swap A/B symlinks.
    previous_version = host["existing_version"]
    previous_sequence = host["existing_sequence"]
    prior_previous_version = host["previous_version"]
    pending_path = root / "PENDING"
    _atomic_write_json(
        pending_path,
        {
            "target_version": version,
            "target_sequence": sequence,
            "previous_version": previous_version,
            "previous_sequence": previous_sequence,
            "prior_previous_version": prior_previous_version,
            "started_at": iso_utc(),
        },
    )

    if previous_version is not None:
        _atomic_symlink_swap(root / "previous", f"releases/{previous_version}")
    _atomic_symlink_swap(root / "current", f"releases/{version}")
    _append_journal(
        root,
        "activate_started",
        {
            "version": version,
            "sequence": sequence,
            "previous_version": previous_version,
            "profile": manifest_profile,
        },
    )

    # 11. Run allowlisted local health supervisor.
    health_result = _run_allowlisted_health_check(
        install_root=root,
        version=version,
        health_cmd=health_cmd,
        health_args=health_args,
        timeout_s=health_timeout,
    )

    if health_result.get("ok"):
        _atomic_write_json(
            root / "state.json",
            {
                "active_version": version,
                "active_sequence": sequence,
                "highest_sequence": sequence,
                "previous_version": previous_version,
                "profile": manifest_profile,
                "updated_at": iso_utc(),
            },
        )
        if pending_path.exists():
            pending_path.unlink()
        _append_journal(
            root,
            "activate_succeeded",
            {
                "version": version,
                "sequence": sequence,
                "previous_version": previous_version,
                "verifier": verifier_used,
            },
        )
        return 0, {
            "ok": True,
            "action": "enrolled",
            "version": version,
            "sequence": sequence,
            "previous_version": previous_version,
            "profile": manifest_profile,
            "verifier": verifier_used,
            "health_check": health_result,
            "host": {k: v for k, v in host.items() if k != "pending_data"},
        }

    # 12. Health check failed -> automatic rollback to previous & quarantine failed release!
    restored_version: str | None = None
    if previous_version and (root / "releases" / previous_version).is_dir():
        _atomic_symlink_swap(root / "current", f"releases/{previous_version}")
        restored_version = previous_version
    else:
        cur_link = root / "current"
        if cur_link.is_symlink():
            cur_link.unlink()

    if prior_previous_version and prior_previous_version != restored_version and (root / "releases" / prior_previous_version).is_dir():
        _atomic_symlink_swap(root / "previous", f"releases/{prior_previous_version}")
        restored_previous = prior_previous_version
    else:
        prev_link = root / "previous"
        if prev_link.is_symlink():
            prev_link.unlink()
        restored_previous = None

    quarantined_rel = _quarantine_release(root, version, "health_check_failed", sequence=sequence)
    _atomic_write_json(
        root / "state.json",
        {
            "active_version": restored_version,
            "active_sequence": previous_sequence if restored_version else 0,
            "highest_sequence": burned_highest,  # monotonic: failed release burns its sequence
            "previous_version": restored_previous,
            "profile": _read_state(root).get("profile") or manifest_profile,
            "updated_at": iso_utc(),
        },
    )
    if pending_path.exists():
        pending_path.unlink()

    _append_journal(
        root,
        "rollback_auto",
        {
            "failed_version": version,
            "failed_sequence": sequence,
            "highest_sequence": burned_highest,
            "restored_version": restored_version,
            "quarantined_path": quarantined_rel,
            "health_error": health_result.get("error"),
            "health_returncode": health_result.get("returncode"),
        },
    )
    return 1, {
        "ok": False,
        "action": "rolled_back",
        "reason": "health_check_failed",
        "failed_version": version,
        "restored_version": restored_version,
        "quarantined_path": quarantined_rel,
        "health_check": health_result,
        "host": {k: v for k, v in host.items() if k != "pending_data"},
    }


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="siso-client-enroll",
        description="Signed atomic A/B client fleet enrollment and rollback supervisor.",
    )
    ap.add_argument(
        "--profile",
        choices=tuple(PROFILES.keys()),
        default=None,
        help="Target client profile (client-mac-local | client-linux-local).",
    )
    ap.add_argument(
        "--manifest",
        default=None,
        help="Path to signed release manifest JSON.",
    )
    ap.add_argument(
        "--pubkey",
        default=None,
        help="Path to trusted Ed25519 public key (PEM SPKI, raw 32-byte, hex, or base64).",
    )
    ap.add_argument(
        "--install-root",
        required=True,
        help="Target A/B release root directory.",
    )
    ap.add_argument(
        "--dry-run",
        action="store_true",
        help="Inspect host and verify signature, expiry, sequence, and hashes without mutating disk.",
    )
    ap.add_argument(
        "--rollback",
        action="store_true",
        help="Roll back current release symlink to previous (or recover a PENDING sentinel).",
    )
    ap.add_argument(
        "--min-free-mib",
        type=int,
        default=None,
        help="Optional minimum free disk floor in MiB (combined with manifest min_free_mib).",
    )
    ap.add_argument(
        "--json",
        action="store_true",
        help="Emit structured JSON receipt to stdout.",
    )
    return ap


def _emit_receipt(receipt: dict[str, Any], as_json: bool) -> None:
    if as_json:
        print(json.dumps(receipt, indent=2, sort_keys=True))
        return
    status = "OK" if receipt.get("ok") else "FAILED"
    action = receipt.get("action") or receipt.get("error") or "unknown"
    summary = f"siso-client-enroll: {status} ({action})"
    if receipt.get("version"):
        summary += f" version={receipt['version']}"
    if receipt.get("restored_version"):
        summary += f" restored={receipt['restored_version']}"
    if receipt.get("quarantined_path"):
        summary += f" quarantined={receipt['quarantined_path']}"
    print(summary)


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    install_root = pathlib.Path(args.install_root)

    if args.rollback:
        host = probe_host(install_root)
        code, receipt = perform_manual_rollback(install_root, host, dry_run=args.dry_run)
        _emit_receipt(receipt, args.json)
        return code

    if not args.manifest or not args.pubkey:
        receipt = {
            "ok": False,
            "error": "missing_required_args",
            "detail": "--manifest and --pubkey are required unless --rollback is set",
        }
        _emit_receipt(receipt, args.json)
        return 2

    code, receipt = enroll_release(
        manifest_path=pathlib.Path(args.manifest),
        pubkey_path=pathlib.Path(args.pubkey),
        install_root=install_root,
        requested_profile=args.profile,
        dry_run=args.dry_run,
        min_free_mib_override=args.min_free_mib,
    )
    _emit_receipt(receipt, args.json)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
