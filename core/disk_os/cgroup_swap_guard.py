"""Read-only preflight for a disposable systemd service and its manager's cgroup v2."""
from __future__ import annotations

from pathlib import Path
import re

from .cgroup_walls import parse_systemd_bytes, parse_unit


def verify_service(unit: str, controllers: str) -> dict:
    """Check the merged service text and the manager's cgroup.controllers contents."""
    service = parse_unit(unit).get("Service", {})
    findings = []

    def check(key: str, ok: bool, fix: str) -> None:
        findings.append({"key": key, "ok": ok, "fix": "" if ok else fix})

    # A continuation can swallow what looks like a new directive in a line-based parser.
    check("syntax", not any(line.rstrip().endswith("\\") for line in unit.splitlines()),
          "Expand continued lines before checking the unit.")
    swap = service.get("MemorySwapMax", [None])[-1]
    check("MemorySwapMax", swap == "0", "Set MemorySwapMax=0 in [Service].")
    score = service.get("OOMScoreAdjust", [""])[-1]
    check("OOMScoreAdjust", bool(re.fullmatch(r"[+]?[0-9]{3,4}", score)) and 500 <= int(score) <= 1000,
          "Set OOMScoreAdjust=900 in [Service] (allowed range 500..1000).")
    limit = service.get("MemoryMax", [""])[-1]
    size = parse_systemd_bytes(limit) if len(limit) <= 32 and limit.isascii() else None
    check("MemoryMax", size is not None and size < 2**63,
          "Set a finite positive MemoryMax in [Service], for example MemoryMax=1G.")
    available = set(controllers.split())
    for name in ("memory", "pids"):
        check(f"cgroup.controllers:{name}", name in available,
              f"Set Delegate=memory pids on the manager service and verify {name} in its cgroup.controllers.")
    return {"ok": all(f["ok"] for f in findings), "findings": findings}


def verify_cgroup(unit: str, manager: Path) -> dict:
    """Missing or unreadable delegation evidence fails both controller checks."""
    try:
        controllers = (Path(manager) / "cgroup.controllers").read_text(encoding="ascii")
    except (OSError, UnicodeError):
        controllers = ""
    return verify_service(unit, controllers)
