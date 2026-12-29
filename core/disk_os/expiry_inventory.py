"""Zero-dependency deterministic expiry inventory guard (`siso.expiry-inventory/1`).

Single-inventory fail-closed alarm for TLS certificates, domain registrations,
OAuth/API tokens, SSH host/user certificates, and service credentials.

Design invariants:
- Python 3.11+ standard library only (zero external runtime dependencies).
- Deterministic UTC clock via explicit ``now_iso``.
- Fails closed (``ok=False``, ``status="fail"``) on any expired asset, any asset
  inside ``critical_days``, any missing/unparseable ``expires_at``, any missing
  ``owner`` or ``rotation_runbook``, duplicate asset IDs, or any raw secret/key
  material accidentally placed in the inventory.
- Never prints or echoes raw secret values or private key contents.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import math
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple, Union

SCHEMA = "siso.expiry-inventory/1"
COMBINED_SCHEMA = "siso.expiry-and-cow-check/1"

DEFAULT_WARN_DAYS = 30.0
DEFAULT_CRITICAL_DAYS = 7.0
SECONDS_PER_DAY = 86400.0
OPENSSL_TIMEOUT_SECONDS = 30

VALID_ASSET_KINDS = frozenset({
    "tls_cert",
    "domain",
    "oauth_token",
    "api_token",
    "ssh_cert",
    "ssh_host_cert",
    "ssh_user_cert",
    "service_credential",
    "client_cert",
    "signing_key",
})

FORBIDDEN_SECRET_FIELDS = frozenset({
    "secret",
    "secret_value",
    "token",
    "token_value",
    "raw_token",
    "access_token",
    "refresh_token",
    "client_secret",
    "api_key",
    "api_secret",
    "private_key",
    "private_key_pem",
    "password",
    "passphrase",
    "authorization",
    "bearer_token",
    "credential_value",
})

# Patterns are assembled from segments so source scans never mistake regexes for live keys.
_PEM_PRIVATE_RE = re.compile(
    "-----BEGIN " + r"[A-Z0-9 ]*PRIVATE" + " KEY-----",
    re.IGNORECASE,
)
_PEM_CERT_RE = re.compile(r"-----BEGIN CERTIFICATE-----")
_SECRET_VALUE_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("private_key_pem", _PEM_PRIVATE_RE),
    ("prefixed_secret_key", re.compile(r"(?<![A-Za-z0-9_])" + "sk" + r"-[A-Za-z0-9_-]{12,}")),
    ("github_token", re.compile(r"(?<![A-Za-z0-9_])(?:" + "gh" + r"[pousr]_|" + "github_" + r"pat_)[A-Za-z0-9_]{12,}")),
    ("aws_access_key", re.compile(r"(?<![A-Za-z0-9_])" + "AK" + r"IA[0-9A-Z]{16}\b")),
    ("google_api_key", re.compile(r"(?<![A-Za-z0-9_])" + "AI" + r"za[A-Za-z0-9_-]{20,}")),
    ("slack_token", re.compile(r"(?<![A-Za-z0-9_])" + "xox" + r"[baprs]-[A-Za-z0-9-]{10,}")),
    ("bearer_token", re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{12,}")),
)

_OPENSSL_ENDDATE_RE = re.compile(r"^\s*notAfter\s*=\s*(.+?)\s*$", re.MULTILINE)
_DATE_ONLY_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")

REDACT_TOKEN = "<redacted>"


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
        "subject": redact_secret_text(subject),
        "message": redact_secret_text(message),
        "detail": _redact_structure(detail or {}),
        "fix": redact_secret_text(fix) if fix is not None else None,
    }


def redact_secret_text(text: str) -> str:
    """Replace any embedded raw secret or private-key marker with ``<redacted>``."""
    out = str(text)
    for _label, pattern in _SECRET_VALUE_PATTERNS:
        out = pattern.sub(REDACT_TOKEN, out)
    return out


def _redact_structure(value: Any) -> Any:
    if isinstance(value, str):
        return redact_secret_text(value)
    if isinstance(value, list):
        return [_redact_structure(item) for item in value]
    if isinstance(value, tuple):
        return [_redact_structure(item) for item in value]
    if isinstance(value, Mapping):
        out: Dict[str, Any] = {}
        for k, v in value.items():
            key_str = str(k)
            if key_str.strip().lower() in FORBIDDEN_SECRET_FIELDS:
                out[key_str] = REDACT_TOKEN
            else:
                out[redact_secret_text(key_str)] = _redact_structure(v)
        return out
    return value


def _is_finite_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(float(value))


def parse_utc_datetime(value: Any) -> Optional[datetime]:
    """Parse an ISO-8601 date or timestamp into a timezone-aware UTC datetime."""
    if not isinstance(value, str):
        return None
    raw = value.strip()
    if not raw:
        return None
    if _DATE_ONLY_RE.fullmatch(raw):
        try:
            dt = datetime.strptime(raw, "%Y-%m-%d")
        except ValueError:
            return None
        return dt.replace(tzinfo=timezone.utc)
    normalized = raw[:-1] + "+00:00" if raw.endswith(("Z", "z")) else raw
    try:
        dt = datetime.fromisoformat(normalized)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def format_utc_iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_openssl_enddate(output: str) -> Optional[datetime]:
    """Parse ``openssl x509 -noout -enddate`` output into a UTC datetime."""
    match = _OPENSSL_ENDDATE_RE.search(output)
    if not match:
        return None
    raw_date = " ".join(match.group(1).strip().split())
    for fmt in ("%b %d %H:%M:%S %Y GMT", "%b %d %H:%M:%S %Y UTC"):
        try:
            return datetime.strptime(raw_date, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def read_pem_cert_expiry(
    cert_path: Union[str, Path],
    *,
    base_dir: Optional[Path] = None,
    openssl_bin: Optional[str] = None,
) -> Tuple[Optional[datetime], Optional[str]]:
    """Read X.509 ``notAfter`` timestamp from a local PEM certificate file without leaking keys.

    Returns ``(expiry_utc_or_none, error_code_or_none)``.
    """
    raw_path = Path(os.path.expanduser(str(cert_path)))
    if not raw_path.is_absolute() and base_dir is not None:
        raw_path = base_dir / raw_path
    if not raw_path.is_file():
        return None, "cert_file_missing"
    try:
        content = raw_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None, "cert_file_unreadable"

    has_private = bool(_PEM_PRIVATE_RE.search(content))
    has_cert = bool(_PEM_CERT_RE.search(content))
    if has_private and not has_cert:
        return None, "private_key_not_certificate"
    if has_private:
        return None, "cert_file_contains_private_key"
    if not has_cert:
        return None, "cert_file_missing_pem_certificate"

    binary = openssl_bin or shutil.which("openssl")
    if not binary:
        return None, "openssl_unavailable"

    try:
        proc = subprocess.run(
            [binary, "x509", "-noout", "-enddate", "-in", str(raw_path)],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=OPENSSL_TIMEOUT_SECONDS,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return None, "openssl_timeout"
    except OSError:
        return None, "openssl_exec_failed"

    if proc.returncode != 0:
        return None, "openssl_parse_failed"

    parsed = parse_openssl_enddate(proc.stdout or "")
    if parsed is None:
        return None, "openssl_enddate_unparseable"
    return parsed, None


def _detect_secrets_in_object(obj: Any, path: str = "") -> List[Dict[str, str]]:
    """Recursively scan an inventory mapping/list for forbidden secret fields or raw secret tokens."""
    hits: List[Dict[str, str]] = []
    if isinstance(obj, Mapping):
        for raw_key, val in obj.items():
            key = str(raw_key)
            child_path = f"{path}.{key}" if path else key
            if key.strip().lower() in FORBIDDEN_SECRET_FIELDS:
                if val is not None and (not isinstance(val, str) or val.strip() != ""):
                    hits.append({"field": child_path, "reason": "forbidden_secret_field"})
                    continue
            hits.extend(_detect_secrets_in_object(val, child_path))
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            hits.extend(_detect_secrets_in_object(item, f"{path}[{idx}]"))
    elif isinstance(obj, str):
        for label, pattern in _SECRET_VALUE_PATTERNS:
            if pattern.search(obj):
                hits.append({"field": path or "<value>", "reason": label})
                break
    return hits


def _validate_thresholds(
    warn_days: Any,
    critical_days: Any,
    subject: str,
) -> Tuple[Optional[float], Optional[float], List[Dict[str, Any]]]:
    findings: List[Dict[str, Any]] = []
    if not _is_finite_number(warn_days) or float(warn_days) < 0:
        findings.append(_finding(
            "invalid_warn_days",
            subject,
            f"warn_days must be a non-negative finite number for {subject}.",
            fix="Provide a non-negative warn_days value (default 30).",
        ))
        return None, None, findings
    if not _is_finite_number(critical_days) or float(critical_days) < 0:
        findings.append(_finding(
            "invalid_critical_days",
            subject,
            f"critical_days must be a non-negative finite number for {subject}.",
            fix="Provide a non-negative critical_days value (default 7).",
        ))
        return None, None, findings
    warn_f = float(warn_days)
    crit_f = float(critical_days)
    if warn_f < crit_f:
        findings.append(_finding(
            "invalid_threshold_order",
            subject,
            f"warn_days ({warn_f}) must be >= critical_days ({crit_f}) for {subject}.",
            detail={"warn_days": warn_f, "critical_days": crit_f},
            fix="Ensure warn_days >= critical_days.",
        ))
        return None, None, findings
    return warn_f, crit_f, findings


def audit_expiry_inventory(
    inventory: Any,
    *,
    now_iso: Optional[Union[str, datetime]] = None,
    warn_days: float = DEFAULT_WARN_DAYS,
    critical_days: float = DEFAULT_CRITICAL_DAYS,
    base_dir: Optional[Path] = None,
    cert_reader: Optional[Callable[[Union[str, Path]], Tuple[Optional[datetime], Optional[str]]]] = None,
) -> Dict[str, Any]:
    """Deterministically evaluate a declarative expiry inventory fail-closed."""
    findings: List[Dict[str, Any]] = []
    evaluated_assets: List[Dict[str, Any]] = []

    if now_iso is None:
        now_dt = datetime.now(timezone.utc)
    elif isinstance(now_iso, datetime):
        now_dt = now_iso.astimezone(timezone.utc) if now_iso.tzinfo else now_iso.replace(tzinfo=timezone.utc)
    else:
        parsed_now = parse_utc_datetime(now_iso)
        if parsed_now is None:
            findings.append(_finding(
                "invalid_now_timestamp",
                "clock",
                f"Unparseable now_iso timestamp: {now_iso!r}.",
                fix="Supply an ISO-8601 UTC timestamp such as 2026-06-01T00:00:00Z.",
            ))
            return _build_result(
                now_iso=redact_secret_text(str(now_iso)),
                warn_days=warn_days,
                critical_days=critical_days,
                assets=[],
                findings=findings,
            )
        now_dt = parsed_now

    now_str = format_utc_iso(now_dt)

    eff_warn = warn_days
    eff_crit = critical_days
    if isinstance(inventory, Mapping):
        if "warn_days" in inventory and warn_days == DEFAULT_WARN_DAYS:
            eff_warn = inventory["warn_days"]
        if "critical_days" in inventory and critical_days == DEFAULT_CRITICAL_DAYS:
            eff_crit = inventory["critical_days"]

    global_warn, global_crit, thresh_findings = _validate_thresholds(eff_warn, eff_crit, "inventory")
    findings.extend(thresh_findings)
    if global_warn is None or global_crit is None:
        return _build_result(
            now_iso=now_str,
            warn_days=eff_warn,
            critical_days=eff_crit,
            assets=[],
            findings=findings,
        )

    if isinstance(inventory, list):
        raw_assets = inventory
        top_level_secrets: List[Dict[str, str]] = []
    elif isinstance(inventory, Mapping):
        schema_val = inventory.get("schema")
        if schema_val is not None and schema_val != SCHEMA:
            findings.append(_finding(
                "unsupported_schema",
                "inventory",
                f"Unsupported expiry inventory schema {schema_val!r}; expected {SCHEMA!r}.",
                fix=f"Set schema to {SCHEMA!r}.",
            ))
        raw_assets = inventory.get("assets", inventory.get("items"))
        top_meta = {k: v for k, v in inventory.items() if k not in ("assets", "items")}
        top_level_secrets = _detect_secrets_in_object(top_meta, "inventory")
        for hit in top_level_secrets:
            findings.append(_finding(
                "secret_value_in_inventory",
                "inventory",
                f"Raw secret or credential material found at {hit['field']} ({hit['reason']}); refused and redacted.",
                detail={"field": hit["field"], "reason": hit["reason"]},
                fix="Remove all raw secret/token/private-key values from the expiry inventory; store only metadata and expiry timestamps.",
            ))
    else:
        findings.append(_finding(
            "invalid_inventory_format",
            "inventory",
            "Inventory must be a JSON object containing an 'assets' list (or a list of assets).",
            fix="Provide a JSON object with an 'assets' array.",
        ))
        return _build_result(
            now_iso=now_str,
            warn_days=global_warn,
            critical_days=global_crit,
            assets=[],
            findings=findings,
        )

    if not isinstance(raw_assets, list) or len(raw_assets) == 0:
        findings.append(_finding(
            "empty_inventory",
            "inventory",
            "Expiry inventory has no assets; refusing to pass without tracked assets.",
            fix="Add at least one asset entry with id, kind, expires_at (or cert_path), owner, and rotation_runbook.",
        ))
        return _build_result(
            now_iso=now_str,
            warn_days=global_warn,
            critical_days=global_crit,
            assets=[],
            findings=findings,
        )

    reader = cert_reader or (lambda p: read_pem_cert_expiry(p, base_dir=base_dir))
    seen_ids: set[str] = set()

    for idx, item in enumerate(raw_assets):
        if not isinstance(item, Mapping):
            findings.append(_finding(
                "invalid_asset_entry",
                f"asset[{idx}]",
                f"Asset at index {idx} must be a JSON object.",
                fix="Represent each inventory entry as a JSON object.",
            ))
            evaluated_assets.append({
                "id": f"asset[{idx}]",
                "kind": None,
                "status": "invalid",
                "expires_at": None,
                "days_remaining": None,
            })
            continue

        raw_id = item.get("id")
        asset_id = raw_id.strip() if isinstance(raw_id, str) else ""
        subject = asset_id or f"asset[{idx}]"
        item_failed = False
        item_warned = False

        # 1. Secret leakage scan BEFORE any logging or field inspection.
        secret_hits = _detect_secrets_in_object(item, subject)
        if secret_hits:
            item_failed = True
            for hit in secret_hits:
                findings.append(_finding(
                    "secret_value_in_inventory",
                    subject,
                    f"Raw secret or private-key value detected in asset {subject} at {hit['field']} ({hit['reason']}); refused and redacted.",
                    detail={"field": hit["field"], "reason": hit["reason"]},
                    fix="Strip raw credentials/keys from inventory files; keep only asset identifiers, owners, runbooks, and expiry dates.",
                ))

        # 2. Asset ID & duplicate detection.
        if not asset_id:
            item_failed = True
            findings.append(_finding(
                "missing_asset_id",
                subject,
                f"Asset at index {idx} is missing a non-empty 'id'.",
                fix="Assign a unique stable 'id' to every tracked asset.",
            ))
        elif asset_id in seen_ids:
            item_failed = True
            findings.append(_finding(
                "duplicate_asset_id",
                subject,
                f"Duplicate asset id {asset_id!r} detected in expiry inventory.",
                detail={"id": asset_id},
                fix="Deduplicate asset IDs so every certificate, domain, or token has a unique ID.",
            ))
        else:
            seen_ids.add(asset_id)

        # 3. Kind validation.
        raw_kind = item.get("kind")
        kind = raw_kind.strip().lower() if isinstance(raw_kind, str) else ""
        if not kind or kind not in VALID_ASSET_KINDS:
            item_failed = True
            findings.append(_finding(
                "invalid_asset_kind",
                subject,
                f"Asset {subject} has missing or unsupported kind {raw_kind!r}.",
                detail={"allowed_kinds": sorted(VALID_ASSET_KINDS)},
                fix=f"Set kind to one of: {', '.join(sorted(VALID_ASSET_KINDS))}.",
            ))

        # 4. Owner and rotation runbook validation.
        raw_owner = item.get("owner")
        owner = raw_owner.strip() if isinstance(raw_owner, str) else ""
        if not owner:
            item_failed = True
            findings.append(_finding(
                "missing_owner",
                subject,
                f"Asset {subject} is missing an accountable 'owner'.",
                fix="Set a non-empty 'owner' responsible for rotating this asset.",
            ))

        raw_runbook = item.get("rotation_runbook", item.get("runbook"))
        runbook = raw_runbook.strip() if isinstance(raw_runbook, str) else ""
        if not runbook:
            item_failed = True
            findings.append(_finding(
                "missing_rotation_runbook",
                subject,
                f"Asset {subject} is missing a 'rotation_runbook' reference.",
                fix="Add 'rotation_runbook' pointing to the rotation procedure or doc.",
            ))

        # 5. Per-item thresholds.
        item_warn_raw = item.get("warn_days", global_warn)
        item_crit_raw = item.get("critical_days", global_crit)
        item_warn, item_crit, item_thresh_findings = _validate_thresholds(
            item_warn_raw, item_crit_raw, subject
        )
        if item_thresh_findings:
            item_failed = True
            findings.extend(item_thresh_findings)

        # 6. Resolve expiry timestamp from expires_at and/or local PEM cert_path.
        declared_dt: Optional[datetime] = None
        cert_dt: Optional[datetime] = None
        has_expires_at = "expires_at" in item and item.get("expires_at") is not None
        has_cert_path = isinstance(item.get("cert_path"), str) and bool(item["cert_path"].strip())

        if has_expires_at:
            declared_dt = parse_utc_datetime(item.get("expires_at"))
            if declared_dt is None:
                item_failed = True
                findings.append(_finding(
                    "unparseable_expires_at",
                    subject,
                    f"Asset {subject} has unparseable expires_at timestamp.",
                    fix="Use an ISO-8601 UTC timestamp such as 2027-01-15T00:00:00Z.",
                ))

        if has_cert_path:
            cert_dt, cert_err = reader(str(item["cert_path"]).strip())
            if cert_err is not None or cert_dt is None:
                item_failed = True
                findings.append(_finding(
                    "cert_read_failed",
                    subject,
                    f"Failed to read certificate expiry for {subject} ({cert_err or 'unknown_error'}).",
                    detail={"error": cert_err or "unknown_error"},
                    fix="Verify cert_path points to a readable PEM X.509 certificate without private key material.",
                ))

        if not has_expires_at and not has_cert_path:
            item_failed = True
            findings.append(_finding(
                "missing_expires_at",
                subject,
                f"Asset {subject} has neither 'expires_at' nor 'cert_path'.",
                fix="Provide an ISO-8601 'expires_at' timestamp or a readable local 'cert_path'.",
            ))

        effective_dt: Optional[datetime] = None
        if declared_dt is not None and cert_dt is not None:
            effective_dt = min(declared_dt, cert_dt)
        elif declared_dt is not None:
            effective_dt = declared_dt
        elif cert_dt is not None:
            effective_dt = cert_dt

        days_remaining: Optional[float] = None
        asset_status = "ok"
        if effective_dt is not None and item_warn is not None and item_crit is not None:
            delta_s = (effective_dt - now_dt).total_seconds()
            days_remaining = round(delta_s / SECONDS_PER_DAY, 4)
            if delta_s <= 0:
                item_failed = True
                asset_status = "expired"
                findings.append(_finding(
                    "asset_expired",
                    subject,
                    f"Asset {subject} ({kind or 'unknown'}) expired at {format_utc_iso(effective_dt)} ({days_remaining:.2f} days remaining).",
                    detail={
                        "kind": kind or None,
                        "expires_at": format_utc_iso(effective_dt),
                        "days_remaining": days_remaining,
                        "owner": owner or None,
                        "rotation_runbook": runbook or None,
                    },
                    fix=f"Rotate {subject} immediately via {runbook or 'its rotation runbook'}.",
                ))
            elif days_remaining <= item_crit:
                item_failed = True
                asset_status = "critical"
                findings.append(_finding(
                    "asset_critical_expiry",
                    subject,
                    f"Asset {subject} ({kind or 'unknown'}) expires in {days_remaining:.2f} days (<= critical {item_crit}d) at {format_utc_iso(effective_dt)}.",
                    detail={
                        "kind": kind or None,
                        "expires_at": format_utc_iso(effective_dt),
                        "days_remaining": days_remaining,
                        "critical_days": item_crit,
                        "owner": owner or None,
                        "rotation_runbook": runbook or None,
                    },
                    fix=f"Rotate {subject} before {format_utc_iso(effective_dt)} using {runbook or 'its rotation runbook'}.",
                ))
            elif days_remaining <= item_warn:
                item_warned = True
                asset_status = "warn"
                findings.append(_finding(
                    "asset_expiring_soon",
                    subject,
                    f"Asset {subject} ({kind or 'unknown'}) expires in {days_remaining:.2f} days (<= warn {item_warn}d) at {format_utc_iso(effective_dt)}.",
                    severity="warn",
                    detail={
                        "kind": kind or None,
                        "expires_at": format_utc_iso(effective_dt),
                        "days_remaining": days_remaining,
                        "warn_days": item_warn,
                        "owner": owner or None,
                        "rotation_runbook": runbook or None,
                    },
                    fix=f"Schedule rotation for {subject} via {runbook or 'its rotation runbook'}.",
                ))

        if item_failed and asset_status in ("ok", "warn"):
            asset_status = "invalid"
        elif item_warned and not item_failed:
            asset_status = "warn"

        evaluated_assets.append({
            "id": redact_secret_text(subject),
            "kind": kind or None,
            "owner": redact_secret_text(owner) if owner else None,
            "rotation_runbook": redact_secret_text(runbook) if runbook else None,
            "expires_at": format_utc_iso(effective_dt) if effective_dt is not None else None,
            "days_remaining": days_remaining,
            "status": asset_status,
        })

    return _build_result(
        now_iso=now_str,
        warn_days=global_warn,
        critical_days=global_crit,
        assets=evaluated_assets,
        findings=findings,
    )


def _build_result(
    *,
    now_iso: str,
    warn_days: Any,
    critical_days: Any,
    assets: List[Dict[str, Any]],
    findings: List[Dict[str, Any]],
) -> Dict[str, Any]:
    fail_findings = [f for f in findings if f["severity"] == "fail"]
    warn_findings = [f for f in findings if f["severity"] == "warn"]
    ok = len(fail_findings) == 0
    metrics = {
        "total_assets": len(assets),
        "ok_count": sum(1 for a in assets if a["status"] == "ok"),
        "warn_count": sum(1 for a in assets if a["status"] == "warn"),
        "critical_count": sum(1 for a in assets if a["status"] == "critical"),
        "expired_count": sum(1 for a in assets if a["status"] == "expired"),
        "invalid_count": sum(1 for a in assets if a["status"] == "invalid"),
        "fail_findings": len(fail_findings),
        "warn_findings": len(warn_findings),
    }
    if ok:
        summary = (
            f"Checked {len(assets)} asset(s): all outside critical window"
            + (f" ({len(warn_findings)} warning(s))" if warn_findings else ".")
        )
    else:
        codes = ", ".join(sorted({f["code"] for f in fail_findings}))
        summary = f"FAIL ({len(fail_findings)} issue(s): {codes})"
    return {
        "schema": SCHEMA,
        "guard": "expiry_inventory",
        "ok": ok,
        "status": "ok" if ok else "fail",
        "now_iso": now_iso,
        "thresholds": {
            "warn_days": warn_days,
            "critical_days": critical_days,
        },
        "summary": summary,
        "metrics": metrics,
        "assets": assets,
        "findings": findings,
    }


def _load_json_source(source: str) -> Tuple[Any, Optional[Path]]:
    if source == "-":
        raw = sys.stdin.read()
        return json.loads(raw), None
    path = Path(os.path.expanduser(source))
    if not path.is_file():
        raise FileNotFoundError(f"input file not found: {source}")
    raw = path.read_text(encoding="utf-8")
    return json.loads(raw), path.resolve().parent


def _format_human_report(report: Mapping[str, Any]) -> str:
    lines = [f"siso-expiry-check ({report['schema']}): {str(report['status']).upper()} — {report['summary']}"]
    for finding in report.get("findings", ()):
        lines.append(
            f"  [{str(finding['severity']).upper()}] {finding['code']} ({finding['subject']}): {finding['message']}"
        )
    for section_key in ("expiry_inventory", "cow_invariants"):
        sub = report.get(section_key)
        if isinstance(sub, Mapping):
            lines.append(f"  - {section_key}: {str(sub['status']).upper()} — {sub['summary']}")
            for finding in sub.get("findings", ()):
                lines.append(
                    f"      [{str(finding['severity']).upper()}] {finding['code']} ({finding['subject']}): {finding['message']}"
                )
    return "\n".join(lines)


def main(argv: Optional[Sequence[str]] = None) -> int:
    """CLI entrypoint for ``bin/siso-expiry-check`` (exit 0 pass, 1 fail closed, 2 input error)."""
    parser = argparse.ArgumentParser(
        prog="siso-expiry-check",
        description="Deterministic expiry inventory and CoW-safe disk/secret invariant verifier.",
        allow_abbrev=False,
    )
    parser.add_argument(
        "--inventory",
        metavar="JSON|-",
        help="Path to expiry inventory JSON file, or '-' to read JSON from stdin.",
    )
    parser.add_argument(
        "--now",
        metavar="ISO",
        help="Deterministic UTC reference clock (ISO-8601, e.g. 2026-06-01T00:00:00Z).",
    )
    parser.add_argument(
        "--warn-days",
        type=float,
        default=DEFAULT_WARN_DAYS,
        help=f"Warning threshold in days (default: {DEFAULT_WARN_DAYS}).",
    )
    parser.add_argument(
        "--critical-days",
        type=float,
        default=DEFAULT_CRITICAL_DAYS,
        help=f"Fail-closed critical threshold in days (default: {DEFAULT_CRITICAL_DAYS}).",
    )
    parser.add_argument(
        "--cow-root",
        metavar="DIR",
        help="Directory (workspace or parent of sibling worktrees) to verify CoW-safe invariants.",
    )
    parser.add_argument(
        "--cow-spec",
        metavar="JSON|-",
        help="Optional declarative JSON fixture for CoW-safe invariants (path or '-').",
    )
    parser.add_argument(
        "--max-bloat-bytes",
        type=int,
        default=None,
        help="Maximum allowed non-reflinked duplicated artifact bytes before failing closed.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON report to stdout.",
    )

    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else 2
        return 0 if code == 0 else 2

    if not args.inventory and not args.cow_root and not args.cow_spec:
        print(
            "siso-expiry-check: provide at least one of --inventory, --cow-root, or --cow-spec",
            file=sys.stderr,
        )
        return 2

    if args.inventory == "-" and args.cow_spec == "-":
        print("siso-expiry-check: cannot read both --inventory and --cow-spec from stdin '-'", file=sys.stderr)
        return 2

    now_dt: Optional[datetime] = None
    if args.now is not None:
        now_dt = parse_utc_datetime(args.now)
        if now_dt is None:
            print(f"siso-expiry-check: invalid --now ISO-8601 timestamp: {args.now!r}", file=sys.stderr)
            return 2

    if args.cow_root is not None:
        cow_root_path = Path(os.path.expanduser(args.cow_root))
        if not cow_root_path.is_dir():
            print(f"siso-expiry-check: --cow-root is not an existing directory: {args.cow_root}", file=sys.stderr)
            return 2
    else:
        cow_root_path = None

    if args.max_bloat_bytes is not None and args.max_bloat_bytes < 0:
        print("siso-expiry-check: --max-bloat-bytes must be >= 0", file=sys.stderr)
        return 2

    inv_report: Optional[Dict[str, Any]] = None
    cow_report: Optional[Dict[str, Any]] = None

    if args.inventory is not None:
        try:
            inv_data, inv_base = _load_json_source(args.inventory)
        except (OSError, json.JSONDecodeError) as exc:
            print(f"siso-expiry-check: error reading --inventory: {exc}", file=sys.stderr)
            return 2
        inv_report = audit_expiry_inventory(
            inv_data,
            now_iso=now_dt,
            warn_days=args.warn_days,
            critical_days=args.critical_days,
            base_dir=inv_base,
        )

    if cow_root_path is not None or args.cow_spec is not None:
        from .cow_invariants import audit_cow_invariants

        cow_spec_data: Optional[Dict[str, Any]] = None
        if args.cow_spec is not None:
            try:
                loaded, _ = _load_json_source(args.cow_spec)
            except (OSError, json.JSONDecodeError) as exc:
                print(f"siso-expiry-check: error reading --cow-spec: {exc}", file=sys.stderr)
                return 2
            if not isinstance(loaded, Mapping):
                print("siso-expiry-check: --cow-spec must contain a JSON object", file=sys.stderr)
                return 2
            cow_spec_data = dict(loaded)

        cow_report = audit_cow_invariants(
            root_dir=cow_root_path,
            spec=cow_spec_data,
            max_duplicated_artifact_bytes=args.max_bloat_bytes,
        )

    if inv_report is not None and cow_report is not None:
        overall_ok = bool(inv_report["ok"] and cow_report["ok"])
        report: Dict[str, Any] = {
            "schema": COMBINED_SCHEMA,
            "ok": overall_ok,
            "status": "ok" if overall_ok else "fail",
            "summary": (
                "All expiry inventory and CoW invariant checks passed."
                if overall_ok
                else f"FAIL (expiry={inv_report['status']}, cow={cow_report['status']})"
            ),
            "expiry_inventory": inv_report,
            "cow_invariants": cow_report,
        }
    elif inv_report is not None:
        report = inv_report
    else:
        assert cow_report is not None
        report = cow_report

    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print(_format_human_report(report))

    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
