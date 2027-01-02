"""Reproducible digest of the executable payload, independent of pycache and build location."""
from __future__ import annotations

import hashlib
import io
import json
from pathlib import Path
import re
import subprocess
import sys
import tarfile

# The standalone probe and minimal packs can run without the top-level VERSION file.
VERSION = "5.1.0"
ROOT = Path(__file__).resolve().parents[2]


# Installed releases need the same allowlist even without a Git checkout.
_MODULES = """
__init__ apfs archive atlas autonomic autopilot btrfs capacity catalog cgroup_swap_guard cgroup_walls claims cli clones compress core_reset cow_invariants
dedupe disk_mcp doctor_fix dup_repos ephemeral expiry_inventory fingerprint finished fleet fleet_plane fs_ops gate holders
house hud kernels leases move_guard mutator native_fast optimize_audit packs patch_and_edge policy production_box
pressure probe propose reapers redact release restore_drill router rust_tools saves scanner scratch seeds share sight spaces sre_guards sre_live_collect telemetry
thin tiering timebase tmpwatch topology tracker traits tune update usage
""".split()
_RECEIVER = "__init__ archive cli database disk ed25519 engine errors fetch library state trust".split()
_AGENCY = "__init__ cli client contract faults rings".split()
_PG_PLAN = "__init__ cli out_of_band_alert planner".split()
_PG_RECOVERY = "__init__ cli logical pg physical proof wal_copy".split()
_ERP_SWITCH = "__init__ cli contract control supervisor".split()
_LOCAL_ADMISSION = "__init__ __main__ adapters cli contracts interlock observer profile verifier".split()
_CRATES = {
    "log-scrub": ("src/lib.rs", "src/main.rs", "src/scrub.rs", "src/supervise.rs"),
    "uptime-agent": tuple(f"src/{name}.rs" for name in "cgroup config daemon json lib main packet probe state".split()),
}
PUBLIC_FILES = (
    "bin/agency", "bin/born", "bin/siso-alert-doctor", "bin/siso-autonomic", "bin/siso-disk", "bin/siso-disk-mcp", "bin/siso-expiry-check", "bin/siso-log-scrub",
    "bin/siso-machine-doctor",
    "bin/siso-patch-edge", "bin/siso-release-receive", "bin/siso-uptime-agent", "bin/siso-vault-serve",
    "ops/machine_doctor.py",
    *(f"core/disk_os/{name}.py" for name in _MODULES),
    *(f"core/disk_os/release_receiver/{name}.py" for name in _RECEIVER),
    *(f"core/disk_os/agency/{name}.py" for name in _AGENCY),
    *(f"core/disk_os/pg_plan/{name}.py" for name in _PG_PLAN),
    *(f"core/disk_os/pg_recovery/{name}.py" for name in _PG_RECOVERY),
    *(f"core/disk_os/erp_switch/{name}.py" for name in _ERP_SWITCH),
    *(f"core/disk_os/local_admission/{name}.py" for name in _LOCAL_ADMISSION),
    "core/native/siso_disk_native.c", "core/native/siso_fs_helper.c",
    *(f"core/native/{crate}/{name}" for crate, names in _CRATES.items() for name in ("Cargo.lock", "Cargo.toml", *names)),
)


def _payload(root: Path) -> dict[str, bytes]:
    root = root.resolve()
    files = {}
    for name in PUBLIC_FILES:
        path = root / name
        if path.resolve() != path:
            raise ValueError("linked release path")
        if path.is_file():
            files[name] = path.read_bytes()
    return files


def _digest(files: dict[str, bytes]) -> str:
    digest = hashlib.sha256()
    for name, content in files.items():
        digest.update(name.encode() + b"\0")
        digest.update(hashlib.sha256(content).digest())
    return digest.hexdigest()


def manifest(root: Path = ROOT) -> dict:
    return _manifest(root, _digest(_payload(root)))


def _manifest(root: Path, sha: str) -> dict:
    receipt = root / "release.json"
    if receipt.is_file():
        if any(path.relative_to(root).as_posix() not in PUBLIC_FILES for path in (root / "core/disk_os").rglob("*.py")):
            raise ValueError("unexpected Python module in installed release")
        installed = json.loads(receipt.read_text())
        if installed["artifact_sha256"] != sha:
            raise ValueError("installed Disk OS payload differs from release manifest")
        commit = installed["source_commit"]
    elif (root / "DEPLOYED.json").is_file():  # a deployer's copy has no git, and says where it came from
        commit = str(json.loads((root / "DEPLOYED.json").read_text()).get("commit"))
    else:
        git = subprocess.run(["git", "-C", str(root), "rev-parse", "--verify", "HEAD"],
                             capture_output=True, text=True, timeout=5)
        commit = git.stdout.strip()
    if not re.fullmatch(r"[0-9a-f]{40,64}", commit):
        raise ValueError("release source commit unavailable")
    return {"schema": "siso.resource.release.v1", "version": VERSION, "source_commit": commit,
            "artifact_sha256": sha, "policy_abi": 3, "claim_abi": 1, "telemetry_abi": 1}


def _pack(root: Path, files: dict[str, bytes], sha: str) -> None:
    # Rebuild the receipt from validated public fields. Never forward an installer's
    # raw metadata or the local uid, user name, timestamps or extended attributes.
    if any((root / marker).exists() for marker in ("release.json", "DEPLOYED.json", ".git")):
        files["release.json"] = json.dumps(_manifest(root, sha), sort_keys=True).encode()
    with tarfile.open(fileobj=sys.stdout.buffer, mode="w|gz") as archive:
        for name, content in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(content)
            if name.startswith("bin/"):
                info.mode = 0o755
            archive.addfile(info, io.BytesIO(content))


if __name__ == "__main__":
    source = Path(sys.argv[1])
    payload = _payload(source)
    sha = _digest(payload)
    if len(sys.argv) == 2:
        print(sha[:16])
    elif sys.argv[2] == sha[:16]:
        _pack(source, payload, sha)
    else:
        raise SystemExit("release changed while preparing transfer")
