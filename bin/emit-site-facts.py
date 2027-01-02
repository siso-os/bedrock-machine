#!/usr/bin/env python3
"""Render the tracked inspection, native site facts and boot page offline."""
from __future__ import annotations

import argparse
import ast
import datetime
from hashlib import sha256
import json
import os
import platform
import re
import subprocess
import sys
import tempfile
import time
import tomllib
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
PROJECT = "bedrock-machine"
REPOSITORY = f"siso-os/{PROJECT}"
DOMAIN = "bedrock"
OUTPUTS = ("AGENTS.md", "ECOSYSTEM.json", "site-facts.json")
TIMINGS_REL = "docs/receipts/machine-timings.json"
TIMINGS_SCHEMA = "siso.bedrock-machine-timings/1"
SHIPPED = ("core", "ops", "bin")
EMITTER = "bin/emit-site-facts.py"
CI = ".github/workflows/ci.yml"


def _snapshot(root: Path) -> dict[str, str]:
    """Give the scanners and boundary tests only tracked files, including local edits."""
    entries = subprocess.check_output(["git", "ls-files", "--stage", "-z"], cwd=ROOT)
    modes = {}
    for entry in entries.rstrip(b"\0").split(b"\0"):
        meta, name = entry.decode().split("\t", 1)
        mode, _, stage = meta.split()
        source = ROOT / name
        if stage != "0" or mode not in ("100644", "100755") or source.resolve() != source:
            raise ValueError(f"expected a regular tracked file: {name}")
        if name not in OUTPUTS:
            target = root / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(source.read_bytes())
            target.chmod(int(mode, 8) & 0o777)
            modes[name] = mode
    return modes


def _digest(root: Path, modes: dict[str, str]) -> str:
    """Inspection v1 framing, sorted by UTF-8 path. Never include generated outputs."""
    digest = sha256()
    for name, mode in sorted(modes.items()):
        content = sha256((root / name).read_bytes()).hexdigest()
        digest.update(f"{name}\0{mode}\0{content}\n".encode())
    return digest.hexdigest()


def _timing_digest(root: Path, modes: dict[str, str]) -> str:
    # The harness also defines the sample repository, keys, database and CLI workloads.
    names = {EMITTER, "bin/siso-client-health", "ops/client_health.py",
             "bin/siso-disk", "bin/siso-release-receive"}
    for pattern in ("core/disk_os/*.py", "core/disk_os/release_receiver/*.py", "core/native/*.c"):
        names.update(p.relative_to(root).as_posix() for p in root.glob(pattern))
    return _digest(root, {name: modes[name] for name in names})


def _pretty(data: dict) -> bytes:
    return (json.dumps(data, indent=2, allow_nan=False) + "\n").encode()


def _canonical(data: dict) -> bytes:
    return (json.dumps(data, ensure_ascii=False, sort_keys=True, allow_nan=False,
                       separators=(",", ":")) + "\n").encode()


def _lines(paths) -> int:
    return sum(len(p.read_text(encoding="utf-8", errors="replace").splitlines()) for p in paths)


def _decorator_os(decorators: list[ast.expr]) -> str | None:
    for dec in decorators:
        name = dec.id if isinstance(dec, ast.Name) else (dec.attr if isinstance(dec, ast.Attribute) else None)
        if name in ("LINUX", "MAC"):
            return name
    return None


def _test_parity(root: Path) -> dict[str, Any]:
    """Count total, shared, Linux-only, and macOS-only tests directly from tests/test_*.py AST."""
    test_files = sorted((root / "tests").glob("test_*.py"))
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

    ci_text = (root / CI).read_text(encoding="utf-8")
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


def _planted_counts(root: Path) -> dict[str, int]:
    """Count planted receiver, PostgreSQL, enrolment and agency bugs directly from tests/test_planted_bugs.py AST."""
    tree = ast.parse((root / "tests/test_planted_bugs.py").read_text(encoding="utf-8"))
    found: dict[str, int] = {}
    for node in tree.body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            target = node.targets[0].id
            if target in ("BUGS", "ENROLL_BUGS", "PG_BUGS", "AGENCY_BUGS") and isinstance(node.value, (ast.Tuple, ast.List)):
                found[target] = len(node.value.elts)
    if "BUGS" not in found:
        raise SystemExit("no BUGS in tests/test_planted_bugs.py")
    receiver = found["BUGS"]
    enroll = found.get("ENROLL_BUGS", 0)
    agency = found.get("AGENCY_BUGS", 0)
    return {
        "plantedReceiverBugs": receiver,
        "plantedEnrollBugs": enroll,
        "plantedPostgresBugs": found["PG_BUGS"],
        "plantedAgencyBugs": agency,
        "plantedBugs": receiver + enroll + found["PG_BUGS"] + agency,
    }


def _runtime_external_imports(root: Path) -> list[str]:
    """Include extensionless Python entry points in the native dependency count."""
    modules = [p for layer in SHIPPED for p in (root / layer).rglob("*.py")]
    local = {p.stem for p in modules} | {"disk_os", "release_receiver"}
    imported = set()
    for path in modules + _commands(root):
        source = path.read_bytes()
        if path.suffix != ".py" and not source.startswith(b"#!/usr/bin/env python3"):
            continue
        for node in ast.walk(ast.parse(source)):
            if isinstance(node, ast.Import):
                imported.update(alias.name.split(".")[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
                imported.add(node.module.split(".")[0])
    return sorted(imported - local - sys.stdlib_module_names)


def _verify_kernel_boundaries(root: Path) -> dict[str, int]:
    """Use the same layer, runtime import and standard library gates as CI."""
    checks = ("test_no_coding_agent_in_what_ships", "test_layers_hold", "test_only_the_standard_library")
    result = subprocess.run(
        [sys.executable, "-B", "-S", "-m", "unittest", "-q",
         *(f"test_boundary.Boundary.{name}" for name in checks)],
        cwd=root / "tests", env={**os.environ, "PYTHONPATH": str(root / "core")},
        stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=180, text=True,
    )
    if result.returncode:
        raise ValueError(f"kernel boundary check failed:\n{result.stderr}")
    return {"agent_imports_in_kernel": 0, "layer_violations": 0}


def measure_timings(root: Path, inputs_digest: str) -> dict[str, Any]:
    """Measure real timings in an isolated temporary sandbox (zero host mutations, zero private paths)."""
    sys.path.insert(0, str(root / "core"))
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
            # Take median of 3 real quarantine -> undo cycles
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
            [sys.executable, str(root / "bin/siso-client-health"), "--collect", "--path", str(base)],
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
            [sys.executable, str(root / "bin/siso-release-receive"), "status", "--root", str(rel_root), "--json"],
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
                str(root / "bin/siso-disk"),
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

    commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    receipt = {
        "schema": TIMINGS_SCHEMA,
        "inputsDigest": inputs_digest,
        "measured_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "measured_on_commit": commit,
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
    # The first receipt predates input pinning. Keep its complete provenance,
    # including the original readings, without growing a chain of old receipts.
    old = json.loads((root / TIMINGS_REL).read_bytes())
    receipt["original"] = old.get("original", old)
    return receipt


def _load_timings(root: Path, inputs_digest: str | None) -> dict:
    """Validate the receipt. Without a digest it may describe older timed code, but must still be well formed."""
    raw = (root / TIMINGS_REL).read_bytes()
    data = json.loads(raw)
    values = data.get("measurements_ms")
    expected = {"quarantine_undo_ms", "client_health_collect_ms", "release_receive_status_ms", "disk_doctor_sandbox_ms"}
    if (data.get("schema") != TIMINGS_SCHEMA or not isinstance(values, dict) or values.keys() != expected
            or any(type(v) not in (float, int) or v < 0 for v in values.values())):
        raise ValueError(f"invalid timings receipt in {TIMINGS_REL}")
    if not re.fullmatch("[0-9a-f]{64}", str(data.get("inputsDigest"))):
        raise ValueError(f"{TIMINGS_REL}: inputsDigest is not a digest")
    if inputs_digest is not None and data["inputsDigest"] != inputs_digest:
        raise ValueError(f"{TIMINGS_REL}: inputsDigest mismatch, remeasure with --measure-timings")
    if raw != _pretty(data):
        raise ValueError(f"{TIMINGS_REL}: non-canonical receipt bytes")
    return data


def _commands(root: Path) -> list[Path]:
    return sorted(p for p in (root / "bin").iterdir() if p.is_file() and p.suffix != ".py")


def _rust_crates(root: Path) -> list[dict[str, Any]]:
    crates: list[dict[str, Any]] = []
    native_dir = root / "core/native"
    if not native_dir.is_dir():
        return crates
    for manifest in sorted(native_dir.glob("*/Cargo.toml")):
        data = tomllib.loads(manifest.read_text(encoding="utf-8"))
        pkg = data.get("package") or {}
        lints = (data.get("lints") or {}).get("rust") or {}
        rs_files = sorted(manifest.parent.rglob("*.rs"))
        test_count = sum(len(re.findall(r"#\[test\]", p.read_text(encoding="utf-8"))) for p in rs_files)
        crates.append(
            {
                "name": str(pkg.get("name", manifest.parent.name)),
                "version": str(pkg.get("version", "0.0.0")),
                "manifest": manifest.relative_to(root).as_posix(),
                "tests": test_count,
                "deny_unsafe": lints.get("unsafe_code") in ("deny", "forbid"),
            }
        )
    return crates


def _systemd_units(root: Path) -> list[str]:
    unit_dir = root / "ops/systemd"
    if not unit_dir.is_dir():
        return []
    return sorted(
        p.relative_to(root).as_posix()
        for p in unit_dir.iterdir()
        if p.is_file() and p.suffix in (".service", ".timer")
    )


def _packaging(root: Path) -> dict[str, Any]:
    pyproject = root / "pyproject.toml"
    if not pyproject.is_file():
        return {"pep621": False, "scripts": []}
    data = tomllib.loads(pyproject.read_text(encoding="utf-8"))
    project = data.get("project") or {}
    scripts = project.get("scripts") or {}
    return {
        "pep621": True,
        "name": str(project.get("name", PROJECT)),
        "requires_python": str(project.get("requires-python", ">=3.11")),
        "scripts": sorted(scripts.keys()),
    }


def facts(root: Path, receipt: dict) -> dict[str, Any]:
    boundaries = _verify_kernel_boundaries(root)
    dependencies = _runtime_external_imports(root)
    if dependencies:
        raise ValueError(f"non-standard runtime imports: {dependencies}")
    parity = _test_parity(root)
    planted = _planted_counts(root)
    commands = _commands(root)
    rust_crates = _rust_crates(root)
    systemd_units = _systemd_units(root)
    packaging = _packaging(root)
    packages = []
    for name, folder, pattern in (
        ("disk-os", "core/disk_os", "*.py"),
        ("release-receiver", "core/disk_os/release_receiver", "*.py"),
        ("pg-recovery", "core/disk_os/pg_recovery", "*.py"),
        ("erp-switch", "core/disk_os/erp_switch", "*.py"),
        ("native", "core/native", "*.c"),
        ("host-ops", "ops", "*"),
    ):
        paths = [p for p in (root / folder).glob(pattern) if p.is_file()]
        packages.append(dict(name=name, path=folder, files=len(paths), lines=_lines(paths)))

    license_first = (root / "LICENSE").read_text(encoding="utf-8").splitlines()[0].strip()
    repo_license = "MIT" if license_first.startswith("MIT License") else license_first
    c_helpers = sorted(p.relative_to(root).as_posix() for p in (root / "core/native").glob("*.c") if p.is_file())
    return {
        "schema": "siso.site-facts/2",
        "id": PROJECT,
        "repository": REPOSITORY,
        "domain": DOMAIN,
        "ships_to_clients": True,
        "version": (root / "VERSION").read_text(encoding="utf-8").strip(),
        "license": repo_license,
        "generated_from": EMITTER,
        "urls": {
            "site": "https://disk-os.sisolabs.space",
            "upcoming_site": "https://bedrock-machine.sisolabs.space",
            "labs": "https://www.sisolabs.space",
            "repository": "https://github.com/siso-os/bedrock-machine",
        },
        "counts": {
            "tests": parity["total_tests"],
            "testFiles": parity["test_files"],
            **planted,
            "commands": len(commands),
            "mcpServers": sum(1 for p in commands if p.name.endswith("-mcp")),
            "systemdUnits": len(systemd_units),
            "rustCrates": len(rust_crates),
            "rustTests": sum(int(c["tests"]) for c in rust_crates),
            "runtimeDependencies": len(dependencies),
            "agentImportsInKernel": boundaries["agent_imports_in_kernel"],
            "layerViolations": boundaries["layer_violations"],
        },
        "runtime": {
            "language": "python",
            "min_python": "3.11",
            "stdlib_only": not dependencies,
            "runtime_dependencies": len(dependencies),
            **boundaries,
        },
        "parity": {key: value for key, value in parity.items() if key != "test_files"},
        "native": {
            "c_helpers": c_helpers,
            "rust_crates": rust_crates,
        },
        "packaging": packaging,
        "schemas": {
            "site_facts": "siso.site-facts/2",
            "client_health": ["siso.client-health/1", "siso.client-health/2"],
            "ecosystem": "siso.ecosystem/1",
            "inspection": "siso.inspection/1",
            "timings": TIMINGS_SCHEMA,
        },
        "timings": {
            "receipt_path": TIMINGS_REL,
            "platform": receipt["platform"],
            "python": receipt["python"],
            "measurements_ms": receipt["measurements_ms"],
        },
        "packages": packages,
    }


def _ref(path: str, pointer: str | None = None, line: int = 1) -> dict:
    return {"path": path, "line": line, "pointer": pointer}


def _layers(root: Path) -> tuple[list, list]:
    layers = json.loads((root / "layers.json").read_bytes())["layers"]
    # The archive path starts with an underscore. Inspection IDs start with a letter.
    ids = {name: name.removeprefix("_") for name in layers}
    components, edges = [], []
    for folder, key in sorted(ids.items()):
        if not (root / folder).is_dir():
            raise ValueError(f"missing tracked layer: {folder}")
        pointer = f"/layers/{folder}"
        components.append(dict(id=key, path=folder, layer=key, bucket=None, ships=folder in SHIPPED,
                               evidence=_ref("layers.json", pointer)))
        for index, target in enumerate(layers[folder]["mayUse"]):
            edges.append({"from": f"{PROJECT}/{key}", "to": f"{PROJECT}/{ids[target]}", "kind": "allows",
                          "evidence": _ref("layers.json", f"{pointer}/mayUse/{index}")})
    return components, sorted(edges, key=lambda row: (row["from"], row["to"]))


def _sources(root: Path) -> list[dict]:
    sources = []
    for index, source in enumerate(json.loads((root / "SOURCES.json").read_bytes())["sources"]):
        into = sorted({item["to"] for item in source["files"] if item.get("to")})
        if not re.fullmatch("[0-9a-f]{40}", source["commit"]) or any(not (root / p).is_file() for p in into):
            raise ValueError(f"missing source pin or tracked destination: {source['name']}")
        sources.append(dict(id=source["name"], kind="held" if source["mode"] == "pointer" else source["mode"],
                            repo=source["repo"].removeprefix("https://github.com/"),
                            pin="git:" + source["commit"], license=source["license"], into=into,
                            evidence=_ref("SOURCES.json", f"/sources/{index}")))
    return sorted(sources, key=lambda row: row["id"])


def _capabilities(root: Path) -> list[dict]:
    commands = {path.name: path for path in _commands(root)}
    # Two more commands ship as Python modules, without bin wrappers.
    for module in (root / "core/disk_os").glob("*/cli.py"):
        if module.parent.name not in ("agency", "release_receiver"):  # counted as bin/agency and bin/siso-release-receive
            commands[module.parent.name] = module

    def _kind(name: str) -> str:
        if name == "born":
            return "hook"
        if name.endswith("-mcp"):
            return "mcp"
        return "cli"

    return [dict(kind=_kind(name), id=name, owner=path.relative_to(root).parts[0],
                 mode="unknown", evidence=_ref(path.relative_to(root).as_posix()))
            for name, path in sorted(commands.items())]


def _checks(root: Path) -> list[dict]:
    lines = (root / CI).read_text(encoding="utf-8").splitlines()
    checks = []
    for key, command in (("boundary", "python3 tests/run.py boundary"),
                         ("inspection", f"python3 -B {EMITTER} --check-tree"),
                         ("log-scrub", "cargo test --manifest-path core/native/log-scrub/Cargo.toml --offline --locked"),
                         ("uptime-agent", "cargo test --manifest-path core/native/uptime-agent/Cargo.toml --offline --locked"),
                         ("tests", "python3 tests/run.py")):
        line = next((n for n, text in enumerate(lines, 1) if text.strip() == "run: " + command), None)
        if line is None:
            raise ValueError(f"missing CI check: {command}")
        checks.append(dict(id=key, argv=command.split(), evidence=_ref(CI, line=line)))
    return checks


def _inventory_line(counts: dict) -> str:
    return (f"Tracked inventory · {counts['commands']} bin commands · "
            f"{counts['tests']} tests · {counts['plantedBugs']} planted faults")


def _boot(root: Path, counts: dict) -> bytes:
    template = (root / "docs/agents.in.md").read_bytes().decode("utf-8")
    page = template.replace("{{inventory}}", _inventory_line(counts)).encode("utf-8")
    if not 0 < len(page) <= 4096:
        raise ValueError(f"AGENTS.md must be 1..4096 UTF-8 bytes, got {len(page)}")
    return page


def _inspection(root: Path, modes: dict[str, str], boot: bytes, native: dict) -> dict:
    components, edges = _layers(root)
    capabilities = _capabilities(root)
    # Link the offline measurements. Their timestamps and revision belong only in the receipt.
    benchmarks = [
        dict(id=key, argv=["python3", "-B", EMITTER, "--measure-timings"], direction="lower",
             unit="ms", receipt=TIMINGS_REL, maxAgeDays=30, evidence=_ref(TIMINGS_REL, f"/measurements_ms/{key}"))
        for key in sorted(native["timings"]["measurements_ms"])
    ]
    groups = dict(components=components, edges=edges, sources=_sources(root),
                  capabilities=capabilities, checks=_checks(root), benchmarks=benchmarks)
    counts = {key: len(rows) for key, rows in groups.items()}
    for kind in ("cli", "hook", "mcp", "part", "shelf", "skill", "unit"):
        counts[f"capabilities.{kind}"] = sum(row["kind"] == kind for row in capabilities)
    counts["tests.discovered"] = native["counts"]["tests"]
    return {
        "schema": "siso.inspection/1", "id": PROJECT, "domain": DOMAIN,
        "repository": REPOSITORY, "source": REPOSITORY, "root": None, "visibility": "public",
        "inputsSha256": _digest(root, modes), "status": "verified", "boot_bytes": len(boot),
        **groups, "outputs": list(OUTPUTS), "counts": counts, "receipts": {},
    }


def _render(*, measure: bool = False, fresh: bool = True) -> tuple[dict, dict, dict[str, bytes]]:
    """Native facts, the timings receipt and every output, from tracked files only."""
    with tempfile.TemporaryDirectory(prefix="machine-inspection-") as directory:
        root = Path(directory)
        modes = _snapshot(root)
        inputs_digest = _timing_digest(root, modes)
        if measure:
            (root / TIMINGS_REL).write_bytes(_pretty(measure_timings(root, inputs_digest)))
        receipt = _load_timings(root, inputs_digest if fresh else None)
        native = facts(root, receipt)
        page = _boot(root, native["counts"])
        record = _inspection(root, modes, page, native)
        outputs = {
            "AGENTS.md": page,
            "ECOSYSTEM.json": _canonical({"schema": "siso.ecosystem/1", "inspection": record}),
            "site-facts.json": _pretty(native),
        }
        if measure:
            outputs[TIMINGS_REL] = _pretty(receipt)
        return native, receipt, outputs


def _committed_problems() -> list[str]:
    """Do the committed outputs agree with each other? They may be older than the tree."""
    problems = []

    def expect(ok, detail: str) -> None:
        if not ok:
            problems.append(detail)

    for name in (*OUTPUTS, TIMINGS_REL):
        path = ROOT / name
        if path.is_symlink() or not path.is_file():
            return [f"missing or unsafe output: {name}"]
        staged = subprocess.check_output(["git", "show", ":" + name], cwd=ROOT)
        expect(staged == path.read_bytes(), f"{name}: the index differs from the worktree")
    boot = (ROOT / "AGENTS.md").read_bytes()
    document, public = (json.loads((ROOT / name).read_bytes()) for name in ("ECOSYSTEM.json", "site-facts.json"))
    receipt = _load_timings(ROOT, None)
    expect((ROOT / "ECOSYSTEM.json").read_bytes() == _canonical(document), "ECOSYSTEM.json: not canonical JSON")
    expect((ROOT / "site-facts.json").read_bytes() == _pretty(public), "site-facts.json: not canonical JSON")
    expect(document.keys() == {"schema", "inspection"} and document["schema"] == "siso.ecosystem/1",
           "ECOSYSTEM.json: invalid schema")
    record = document["inspection"]
    expect((record["schema"], record["id"], record["domain"], record["repository"], record["status"], record["outputs"])
           == ("siso.inspection/1", PROJECT, DOMAIN, REPOSITORY, "verified", list(OUTPUTS)),
           "ECOSYSTEM.json: invalid inspection schema, identity, status or outputs")
    expect(re.fullmatch("[0-9a-f]{64}", record["inputsSha256"]), "ECOSYSTEM.json: inputsSha256 is not a digest")
    expect(record["boot_bytes"] == len(boot) and 0 < len(boot) <= 4096,
           f"ECOSYSTEM.json: boot_bytes {record['boot_bytes']}, AGENTS.md has {len(boot)}")
    counts = record["counts"]
    for group in ("components", "edges", "sources", "capabilities", "checks", "benchmarks"):
        rows = record[group]
        expect(counts[group] == len(rows), f"ECOSYSTEM.json: count of {group}")
        keys = [(row["from"], row["to"]) if group == "edges" else row["id"] for row in rows]
        expect(len(set(keys)) == len(keys), f"ECOSYSTEM.json: duplicate {group}")
    for kind in ("cli", "hook", "mcp", "part", "shelf", "skill", "unit"):
        expect(counts["capabilities." + kind] == sum(row["kind"] == kind for row in record["capabilities"]),
               f"ECOSYSTEM.json: count of capabilities.{kind}")
    owners = {row["id"] for row in record["components"]}
    ends = {f"{PROJECT}/{owner}" for owner in owners}
    expect(all({row["from"], row["to"]} <= ends for row in record["edges"]), "ECOSYSTEM.json: edge endpoint")
    expect(all(row["owner"] in owners for row in record["capabilities"]), "ECOSYSTEM.json: capability owner")
    expect((public["schema"], public["id"], public["domain"], public["repository"])
           == ("siso.site-facts/2", PROJECT, DOMAIN, REPOSITORY), "site-facts.json: invalid schema or identity")
    expect(public["counts"]["tests"] == public["parity"]["total_tests"] == counts["tests.discovered"],
           "site-facts.json: test count differs from ECOSYSTEM.json")
    expect(all(public["timings"][key] == receipt[key] for key in ("platform", "python", "measurements_ms")),
           f"site-facts.json: timings differ from {TIMINGS_REL}")
    # Counts may lag, but policy prose may not: an edit to the boot template must ship its page.
    template = (ROOT / "docs/agents.in.md").read_bytes()
    expect(boot == template.replace(b"{{inventory}}", _inventory_line(public["counts"]).encode()),
           "AGENTS.md: differs from docs/agents.in.md and the counts in site-facts.json")
    return problems


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="compare bytes without writing or measuring")
    mode.add_argument("--check-tree", action="store_true",
                      help="render the tree and check the committed outputs agree; counts and digests may be old")
    mode.add_argument("--measure-timings", action="store_true", help="refresh isolated timings and regenerate")
    mode.add_argument("--stdout", action="store_true", help="print site-facts.json without writing")
    parser.add_argument("--native", action="store_true", help="print native facts with measurement provenance")
    args = parser.parse_args(argv)
    if args.native and (args.check or args.check_tree or args.measure_timings):
        parser.error("--native is a read-only output mode")

    try:
        if args.check_tree:
            native, _, outputs = _render(fresh=False)
            again = _render(fresh=False)[2]
            unstable = [f"{name}: two renders differ" for name in outputs if outputs[name] != again[name]]
            problems = unstable + _committed_problems()
            if problems:
                raise ValueError("\n".join(problems))
            outputs = {}
        else:
            native, receipt, outputs = _render(measure=args.measure_timings)
            if args.native or args.stdout:
                if args.native:
                    native["timings"]["measured_at"] = receipt["measured_at"]
                sys.stdout.buffer.write(_pretty(native))
                return 0

        for name, expected in outputs.items():
            path = ROOT / name
            if path.is_symlink():
                raise ValueError(f"refusing symlink: {name}")
            if not path.is_file() or path.read_bytes() != expected:
                if args.check:
                    raise ValueError(f"{name} differs. Run python3 -B {EMITTER}")
                path.write_bytes(expected)
    except (OSError, ValueError, KeyError, TypeError, AttributeError, subprocess.SubprocessError) as exc:
        print(f"inspection: {exc}", file=sys.stderr)
        return 1

    counts = native["counts"]
    print(f"site-facts.json, ECOSYSTEM.json, AGENTS.md and {TIMINGS_REL} OK "
          f"(tests={counts['tests']}, runtimeDeps={counts['runtimeDependencies']}, "
          f"agentImports={counts['agentImportsInKernel']}, boot={(ROOT / 'AGENTS.md').stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
