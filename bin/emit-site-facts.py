#!/usr/bin/env python3
"""Write site-facts.json, the numbers the website shows. Counted from the files, with no network and no model.

  bin/emit-site-facts.py            write the file
  bin/emit-site-facts.py --check    fail when the file no longer matches the code
"""
from __future__ import annotations

import ast
import datetime
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FILE = ROOT / "site-facts.json"
VOLATILE = ("commit", "generatedAt")  # a file cannot name the commit it is part of


def lines(paths) -> int:
    return sum(len(p.read_text(errors="replace").splitlines()) for p in paths)


def tests() -> int:
    return sum(isinstance(node, ast.FunctionDef) and node.name.startswith("test_")
               for p in (ROOT / "tests").glob("test_*.py") for node in ast.walk(ast.parse(p.read_text())))


def planted() -> int:
    for node in ast.parse((ROOT / "tests/test_planted_bugs.py").read_text()).body:
        if isinstance(node, ast.Assign) and node.targets[0].id == "BUGS":
            return len(node.value.elts)
    raise SystemExit("no BUGS in tests/test_planted_bugs.py")


def facts() -> dict:
    engine, receiver = ROOT / "core/disk_os", ROOT / "core/disk_os/release_receiver"
    commands = sorted(p.name for p in (ROOT / "bin").iterdir() if p.is_file() and p.suffix != ".py")
    host = sorted(p for p in (ROOT / "ops").iterdir() if p.is_file())
    git = subprocess.run(["git", "-C", str(ROOT), "rev-parse", "HEAD"], capture_output=True, text=True)
    return {
        "schema": "site-facts.v1",
        "repo": "siso-os/bedrock-machine",
        "domain": "bedrock-machine",
        "siteUrl": "https://bedrock-machine.sisolabs.space/",
        "version": (ROOT / "VERSION").read_text().strip(),
        "commit": git.stdout.strip() or None,
        "generatedAt": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "license": "MIT",
        "counts": {"tests": tests(), "plantedBugs": planted(), "commands": len(commands), "runtimeDependencies": 0},
        "packages": [
            {"name": "disk-os", "path": "core/disk_os", "files": len(list(engine.glob("*.py"))), "lines": lines(engine.glob("*.py"))},
            {"name": "release-receiver", "path": "core/disk_os/release_receiver", "files": len(list(receiver.glob("*.py"))),
             "lines": lines(receiver.glob("*.py"))},
            {"name": "native", "path": "core/native", "files": len(list((ROOT / "core/native").glob("*.c"))),
             "lines": lines((ROOT / "core/native").glob("*.c"))},
            {"name": "host-ops", "path": "ops", "files": len(host), "lines": lines(host)},
        ],
    }


def main() -> int:
    new = facts()
    if "--check" not in sys.argv[1:]:
        FILE.write_text(json.dumps(new, indent=2) + "\n")
        return 0
    old = json.loads(FILE.read_text())
    stale = [k for k in sorted(set(new) | set(old)) if k not in VOLATILE and old.get(k) != new.get(k)]
    if stale:
        print(f"site-facts.json is out of date: {', '.join(stale)}. Run bin/emit-site-facts.py", file=sys.stderr)
    return bool(stale)


if __name__ == "__main__":
    sys.exit(main())
