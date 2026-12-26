#!/usr/bin/env python3
"""Emit and verify site-facts.json (schema: siso.site-facts/1) directly from repository files.

  bin/emit-site-facts.py                    write site-facts.json from repo files + timings receipt
  bin/emit-site-facts.py --check            fail when site-facts.json drifts from code/tests/receipt
  bin/emit-site-facts.py --measure-timings  measure real sandbox timings -> docs/receipts/machine-timings.json

Python standard library only, offline, deterministic, fail-closed.
"""
from __future__ import annotations

import ast
import datetime
import json
import os
import platform
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
FILE = ROOT / "site-facts.json"
TIMINGS_REL = "docs/receipts/machine-timings.json"
TIMINGS_FILE = ROOT / TIMINGS_REL
TIMINGS_SCHEMA = "siso.bedrock-machine-timings/1"
SHIPPED = ("core", "ops", "bin")
VOLATILE = ("commit", "generated_at")  # a file cannot name the commit it is part of


def _lines(paths) -> int:
    return sum(len(p.read_text(encoding="utf-8", errors="replace").splitlines()) for p in paths)


def _decorator_os(decorators: list[ast.expr]) -> str | None:
    for dec in decorators:
        name = dec.id if isinstance(dec, ast.Name) else (dec.attr if isinstance(dec, ast.Attribute) else None)
        if name in ("LINUX", "MAC"):
            return name
    return None


def _test_parity() -> dict[str, Any]:
    """Count total, shared, Linux-only, and macOS-only tests directly from tests/test_*.py AST."""
    test_files = sorted((ROOT / "tests").glob("test_*.py"))
    total = 0
    linux_only = 0
    macos_only = 0

    def walk(body: list[ast.stmt], inherited_os: str | None) -> None:
        nonlocal total, linux_only, macos_only
        for node in body:
            if isinstance(node, ast.ClassDef):
                cls_os = _decorator_os(node.decorator_list) or inherited_os
                walk(node.body, cls_os)
            elif isinstance(node, ast.FunctionDef):
                fn_os = _decorator_os(node.decorator_list) or inherited_os
                if node.name.startswith("test_"):
                    total += 1
                    if fn_os == "LINUX":
                        linux_only += 1
                    elif fn_os == "MAC":
                        macos_only += 1
                walk(node.body, fn_os)

    for path in test_files:
        tree = ast.parse(path.read_text(encoding="utf-8"))
        walk(tree.body, None)

    ci_text = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
    matrix_match = re.search(r"^\s*os:\s*\[([^\]]+)\]", ci_text, re.MULTILINE)
    ci_os_matrix = (
        [item.strip().strip("'\"") for item in matrix_match.group(1).split(",") if item.strip()]
        if matrix_match
        else []
    )
    return {
        "ci_os_matrix": ci_os_matrix,
        "test_files": len(test_files),
        "total_tests": total,
        "shared_tests": total - linux_only - macos_only,
        "linux_only_tests": linux_only,
        "macos_only_tests": macos_only,
    }


def _planted_counts() -> dict[str, int]:
    """Count planted receiver, PostgreSQL and enrolment bugs directly from tests/test_planted_bugs.py AST."""
    tree = ast.parse((ROOT / "tests/test_planted_bugs.py").read_text(encoding="utf-8"))
    found: dict[str, int] = {}
    for node in tree.body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            target = node.targets[0].id
            if target in ("BUGS", "ENROLL_BUGS", "PG_BUGS") and isinstance(node.value, (ast.Tuple, ast.List)):
                found[target] = len(node.value.elts)
    if "BUGS" not in found:
        raise SystemExit("no BUGS in tests/test_planted_bugs.py")
    receiver = found["BUGS"]
    enroll = found.get("ENROLL_BUGS", 0)
    return {
        "plantedReceiverBugs": receiver,
        "plantedEnrollBugs": enroll,
        "plantedPostgresBugs": found["PG_BUGS"],
        "plantedBugs": receiver + enroll + found["PG_BUGS"],
    }


def _runtime_external_imports() -> list[str]:
    """Audit all Python files in core/, ops/, bin/ for non-stdlib runtime imports."""
    ours = {p.stem for folder in SHIPPED for p in (ROOT / folder).rglob("*.py")} | {
        "disk_os",
        "release_receiver",
    }
    imported: set[str] = set()
    for folder in SHIPPED:
        for path in (ROOT / folder).rglob("*.py"):
            if "__pycache__" in path.parts:
                continue
            for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
                if isinstance(node, ast.Import):
                    imported |= {alias.name.split(".")[0] for alias in node.names}
                elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
                    imported.add(node.module.split(".")[0])
    return sorted(imported - ours - set(sys.stdlib_module_names))


def _verify_kernel_boundaries() -> dict[str, int]:
    """Run boundary checks proving zero forbidden runtime references, zero layer violations, and stdlib-only code."""
    env = {
        **os.environ,
        "PYTHONPATH": os.pathsep.join((str(ROOT / "core"), str(ROOT))),
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "unittest",
            "tests.test_boundary.Boundary.test_no_coding_agent_in_what_ships",
            "tests.test_boundary.Boundary.test_layers_hold",
            "tests.test_boundary.Boundary.test_only_the_standard_library",
        ],
        cwd=str(ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=180,
    )
    if proc.returncode != 0:
        raise SystemExit(f"kernel boundary check failed:\n{proc.stdout}\n{proc.stderr}")
    return {"agent_imports_in_kernel": 0, "layer_violations": 0}


def measure_timings() -> dict[str, Any]:
    """Measure real timings in an isolated temporary sandbox (zero host mutations, zero private paths)."""
    sys.path.insert(0, str(ROOT / "core"))
    from disk_os.leases import LeaseStore
    from disk_os.mutator import quarantine_worktree, undo_quarantine
    from disk_os.policy import Policy

    with tempfile.TemporaryDirectory(prefix="bedrock-timings-") as td:
        base = Path(os.path.realpath(td))
        lanes = base / "lanes"
        home = base / "home"
        rel_root = base / "release"
        lanes.mkdir()
        home.mkdir()
        rel_root.mkdir()

        # 1. Measure real atomic 24h quarantine undo (in-process rename + SQLite commit)
        remote = base / "remote.git"
        primary = base / "primary"
        wt = lanes / "demo-wt"
        subprocess.run(["git", "init", "--bare", "-q", str(remote)], check=True)
        subprocess.run(["git", "init", "-q", str(primary)], check=True)
        subprocess.run(["git", "-C", str(primary), "config", "user.email", "demo@example.com"], check=True)
        subprocess.run(["git", "-C", str(primary), "config", "user.name", "Demo"], check=True)
        (primary / ".gitignore").write_text("node_modules/\n", encoding="utf-8")
        (primary / "app.py").write_text("print('ok')\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(primary), "add", ".gitignore", "app.py"], check=True)
        subprocess.run(["git", "-C", str(primary), "commit", "-q", "-m", "init"], check=True)
        subprocess.run(["git", "-C", str(primary), "remote", "add", "origin", str(remote)], check=True)
        subprocess.run(["git", "-C", str(primary), "push", "-q", "-u", "origin", "HEAD"], check=True)
        subprocess.run(["git", "-C", str(primary), "worktree", "add", "-q", "-b", "feat/demo", str(wt), "HEAD"], check=True)

        old_pins = os.environ.get("SISO_MOVE_GUARD_DECISIONS")
        os.environ["SISO_MOVE_GUARD_DECISIONS"] = os.devnull
        try:
            store = LeaseStore(db_path=str(base / "state.sqlite"), ledger_dir=str(base / "ledger"))
            policy = Policy(sacred_paths=(str(base / "sacred"),), worktree_roots=(str(lanes),))
            # Warm once then take median of 3 real quarantine -> undo cycles
            undo_samples: list[float] = []
            for _ in range(3):
                q = quarantine_worktree(str(wt), policy, store)
                t0 = time.perf_counter()
                undo_quarantine(q["op_id"], store)
                undo_samples.append((time.perf_counter() - t0) * 1000.0)
            undo_samples.sort()
            quarantine_undo_ms = round(undo_samples[1], 2)
        finally:
            if old_pins is None:
                os.environ.pop("SISO_MOVE_GUARD_DECISIONS", None)
            else:
                os.environ["SISO_MOVE_GUARD_DECISIONS"] = old_pins

        # 2. Measure 5-integer health collector CLI
        env = {
            **os.environ,
            "HOME": str(home),
            "TZ": "UTC",
            "PYTHONDONTWRITEBYTECODE": "1",
        }
        t0 = time.perf_counter()
        proc_health = subprocess.run(
            [sys.executable, str(ROOT / "bin/siso-client-health"), "--collect", "--path", str(base)],
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        health_ms = round((time.perf_counter() - t0) * 1000.0, 1)
        json.loads(proc_health.stdout)

        # 3. Measure signed release receiver status CLI on initialized sandbox root
        keys_file = rel_root / "keys.json"
        keys_file.write_text(
            json.dumps(
                {
                    "schema": "siso.bedrock-machine-keys/1",
                    "keys": {
                        "demo-2026": {
                            "status": "active",
                            "public_key": "ed25519:11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=",
                        }
                    },
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
        os.chmod(keys_file, 0o600)
        (rel_root / "config.json").write_text(json.dumps({"profile": "demo-box"}) + "\n", encoding="utf-8")
        t0 = time.perf_counter()
        proc_rel = subprocess.run(
            [sys.executable, str(ROOT / "bin/siso-release-receive"), "status", "--root", str(rel_root), "--json"],
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        rel_status_ms = round((time.perf_counter() - t0) * 1000.0, 1)
        json.loads(proc_rel.stdout)

        # 4. Measure read-only siso-disk doctor CLI in isolated sandbox
        t0 = time.perf_counter()
        subprocess.run(
            [
                sys.executable,
                str(ROOT / "bin/siso-disk"),
                "doctor",
                "--db",
                str(base / "index.sqlite"),
                "--state-db",
                str(base / "state.sqlite"),
                "--json",
            ],
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        doctor_ms = round((time.perf_counter() - t0) * 1000.0, 1)

    git = subprocess.run(["git", "-C", str(ROOT), "rev-parse", "HEAD"], capture_output=True, text=True)
    receipt = {
        "schema": TIMINGS_SCHEMA,
        "measured_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "measured_on_commit": git.stdout.strip() or None,
        "platform": f"{platform.system().lower()}/{platform.machine().lower()}",
        "python": f"{sys.version_info.major}.{sys.version_info.minor}",
        "sandbox": "disposable tempdir (no host mutation)",
        "measurements_ms": {
            "quarantine_undo_ms": quarantine_undo_ms,
            "client_health_collect_ms": health_ms,
            "release_receive_status_ms": rel_status_ms,
            "disk_doctor_sandbox_ms": doctor_ms,
        },
    }
    TIMINGS_FILE.parent.mkdir(parents=True, exist_ok=True)
    TIMINGS_FILE.write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
    return receipt


def _load_timings() -> dict[str, Any]:
    if not TIMINGS_FILE.is_file():
        raise SystemExit(
            f"missing {TIMINGS_REL}: run python3 bin/emit-site-facts.py --measure-timings"
        )
    data = json.loads(TIMINGS_FILE.read_text(encoding="utf-8"))
    if data.get("schema") != TIMINGS_SCHEMA or not isinstance(data.get("measurements_ms"), dict):
        raise SystemExit(f"invalid timings receipt schema in {TIMINGS_REL}")
    return {
        "receipt_path": TIMINGS_REL,
        "measured_at": data["measured_at"],
        "platform": data["platform"],
        "python": data["python"],
        "measurements_ms": data["measurements_ms"],
    }


def facts() -> dict[str, Any]:
    engine = ROOT / "core/disk_os"
    receiver = ROOT / "core/disk_os/release_receiver"
    commands = sorted(p.name for p in (ROOT / "bin").iterdir() if p.is_file() and p.suffix != ".py")
    host = sorted(p for p in (ROOT / "ops").iterdir() if p.is_file())

    parity = _test_parity()
    planted = _planted_counts()
    ext_imports = _runtime_external_imports()
    boundaries = _verify_kernel_boundaries()
    timings = _load_timings()

    license_first = (ROOT / "LICENSE").read_text(encoding="utf-8").splitlines()[0].strip()
    repo_license = "MIT" if license_first.startswith("MIT License") else license_first
    git = subprocess.run(["git", "-C", str(ROOT), "rev-parse", "HEAD"], capture_output=True, text=True)

    return {
        "schema": "siso.site-facts/1",
        "repository": "siso-os/bedrock-machine",
        "domain": "bedrock-machine",
        "ships_to_clients": True,
        "version": (ROOT / "VERSION").read_text(encoding="utf-8").strip(),
        "license": repo_license,
        "generated_from": "bin/emit-site-facts.py",
        "commit": git.stdout.strip() or None,
        "generated_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "urls": {
            "site": "https://disk-os.sisolabs.space",
            "upcoming_site": "https://bedrock-machine.sisolabs.space",
            "labs": "https://www.sisolabs.space",
            "repository": "https://github.com/siso-os/bedrock-machine",
        },
        "counts": {
            "tests": parity["total_tests"],
            "testFiles": parity["test_files"],
            "plantedReceiverBugs": planted["plantedReceiverBugs"],
            "plantedEnrollBugs": planted["plantedEnrollBugs"],
            "plantedPostgresBugs": planted["plantedPostgresBugs"],
            "plantedBugs": planted["plantedBugs"],
            "commands": len(commands),
            "runtimeDependencies": len(ext_imports),
            "agentImportsInKernel": boundaries["agent_imports_in_kernel"],
            "layerViolations": boundaries["layer_violations"],
        },
        "runtime": {
            "language": "python",
            "min_python": "3.11",
            "stdlib_only": len(ext_imports) == 0,
            "runtime_dependencies": len(ext_imports),
            "agent_imports_in_kernel": boundaries["agent_imports_in_kernel"],
            "layer_violations": boundaries["layer_violations"],
        },
        "parity": {
            "ci_os_matrix": parity["ci_os_matrix"],
            "total_tests": parity["total_tests"],
            "shared_tests": parity["shared_tests"],
            "linux_only_tests": parity["linux_only_tests"],
            "macos_only_tests": parity["macos_only_tests"],
        },
        "timings": timings,
        "packages": [
            {
                "name": "disk-os",
                "path": "core/disk_os",
                "files": len(list(engine.glob("*.py"))),
                "lines": _lines(engine.glob("*.py")),
            },
            {
                "name": "release-receiver",
                "path": "core/disk_os/release_receiver",
                "files": len(list(receiver.glob("*.py"))),
                "lines": _lines(receiver.glob("*.py")),
            },
            *[
                {
                    "name": name.replace("_", "-"),
                    "path": f"core/disk_os/{name}",
                    "files": len(list((engine / name).glob("*.py"))),
                    "lines": _lines((engine / name).glob("*.py")),
                }
                for name in ("pg_recovery", "erp_switch")
            ],
            {
                "name": "native",
                "path": "core/native",
                "files": len(list((ROOT / "core/native").glob("*.c"))),
                "lines": _lines((ROOT / "core/native").glob("*.c")),
            },
            {
                "name": "host-ops",
                "path": "ops",
                "files": len(host),
                "lines": _lines(host),
            },
        ],
    }


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if "--measure-timings" in args:
        measure_timings()
    new = facts()
    if "--check" not in args:
        FILE.write_text(json.dumps(new, indent=2) + "\n", encoding="utf-8")
        return 0
    if not FILE.is_file():
        print("site-facts.json is missing. Run bin/emit-site-facts.py", file=sys.stderr)
        return 1
    old = json.loads(FILE.read_text(encoding="utf-8"))
    stale = [k for k in sorted(set(new) | set(old)) if k not in VOLATILE and old.get(k) != new.get(k)]
    if stale:
        print(f"site-facts.json is out of date: {', '.join(stale)}. Run bin/emit-site-facts.py", file=sys.stderr)
        return 1
    print(
        f"site-facts.json OK (schema={new['schema']}, tests={new['counts']['tests']}, "
        f"plantedReceiverBugs={new['counts']['plantedReceiverBugs']}, "
        f"plantedEnrollBugs={new['counts']['plantedEnrollBugs']}, "
        f"runtimeDeps={new['counts']['runtimeDependencies']}, "
        f"agentImports={new['counts']['agentImportsInKernel']})"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
