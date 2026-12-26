#!/usr/bin/env python3
"""siso-vm-admit: one host-wide RAM budget for Lima virtual machines, across every Lima home.

VMs that each fit alone can together take the memory the host itself needs. Every start goes through one lock and is
deferred (exit 4) when the running VMs plus the new one exceed the budget.

Settings: SISO_VM_BUDGET_GIB (default: half of the memory in this machine), SISO_LIMA_HOMES (a colon-separated list,
default: LIMA_HOME, else ~/.lima), SISO_VM_ADMIT_LOCK (default: siso/vm-admit.lock in the XDG state folder).

Usage:
  siso-vm-admit status [--budget-gib N] [--json]
  siso-vm-admit check <VM_NAME> [--need-gib N] [--budget-gib N] [--json]
  siso-vm-admit run <VM_NAME> [--need-gib N] [--budget-gib N] -- <START_CMD...>
"""
from __future__ import annotations

import argparse
import fcntl
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path


def lock_path() -> Path:
    state = os.environ.get("XDG_STATE_HOME") or str(Path.home() / ".local" / "state")
    return Path(os.environ.get("SISO_VM_ADMIT_LOCK") or Path(state) / "siso" / "vm-admit.lock")


def default_lima_homes() -> list[str]:
    named = [h for h in os.environ.get("SISO_LIMA_HOMES", "").split(os.pathsep) if h]
    return named or [os.environ.get("LIMA_HOME") or str(Path.home() / ".lima")]


def default_budget_gib() -> float:
    named = os.environ.get("SISO_VM_BUDGET_GIB")
    if named:
        return float(named)
    return round(os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES") / 1024 ** 3 / 2, 1)


def parse_gib(mem_str: str) -> float:
    s = (mem_str or "").strip()
    m = re.match(r"^([0-9]+(?:\.[0-9]+)?)\s*(GiB|GB|G|MiB|MB|M)?$", s, re.I)
    if not m:
        return 4.0
    val = float(m.group(1))
    unit = (m.group(2) or "GiB").lower()
    return round(val / 1024.0, 2) if unit.startswith("m") else val


def list_all_vms(lima_homes: list[str] | None = None) -> list[dict]:
    limactl = shutil.which("limactl") or "/opt/homebrew/bin/limactl"
    if not Path(limactl).is_file():
        return []
    homes = lima_homes if lima_homes is not None else default_lima_homes()
    vms: list[dict] = []
    seen: set[tuple[str, str]] = set()
    for lh in homes:
        if not Path(lh).is_dir():
            continue
        env = os.environ.copy()
        env["LIMA_HOME"] = lh
        env["GIT_PAGER"] = "cat"
        env["PAGER"] = "cat"
        env["LESS"] = "-FRX"
        r = subprocess.run([limactl, "list", "--json"], capture_output=True, text=True, env=env, timeout=10, check=False, stdin=subprocess.DEVNULL)
        if r.returncode != 0:
            continue
        for line in r.stdout.splitlines():
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                obj = json.loads(line)
            except Exception:
                continue
            name = str(obj.get("name") or "")
            key = (lh, name)
            if not name or key in seen:
                continue
            seen.add(key)
            mem_raw = obj.get("memory")
            if isinstance(mem_raw, (int, float)):
                gib = round(float(mem_raw) / (1024 ** 3), 2)
            else:
                gib = parse_gib(str(mem_raw or "4GiB"))
            vms.append({
                "name": name,
                "status": str(obj.get("status") or ""),
                "memory_gib": gib,
                "cpus": obj.get("cpus"),
                "lima_home": lh,
            })
    return vms


def evaluate_admission(vms: list[dict], target_vm: str, need_gib: float | None, budget_gib: float) -> dict:
    running_gib = 0.0
    target_known_gib = None
    already_up = False
    active_names: list[str] = []
    for vm in vms:
        st = vm["status"].lower()
        is_active = st not in ("stopped", "")
        if vm["name"] == target_vm:
            target_known_gib = vm["memory_gib"]
            if is_active:
                already_up = True
        if is_active:
            running_gib += vm["memory_gib"]
            active_names.append(f"{vm['name']}({vm['memory_gib']}G)")

    if already_up:
        return {"admit": True, "reason": "already-running", "running_gib": running_gib, "projected_gib": running_gib, "budget_gib": budget_gib, "active": active_names}

    req = need_gib if need_gib is not None else (target_known_gib if target_known_gib is not None else 4.0)
    projected = round(running_gib + req, 2)
    admit = projected <= budget_gib
    return {
        "admit": admit,
        "reason": "within-budget" if admit else f"vm-budget-exceeded:{projected}G>{budget_gib}G",
        "running_gib": running_gib,
        "need_gib": req,
        "projected_gib": projected,
        "budget_gib": budget_gib,
        "active": active_names,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Host-wide Lima VM RAM budget admission guard.")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_st = sub.add_parser("status")
    p_st.add_argument("--budget-gib", type=float, default=default_budget_gib())
    p_st.add_argument("--json", action="store_true")

    p_chk = sub.add_parser("check")
    p_chk.add_argument("vm")
    p_chk.add_argument("--need-gib", type=float, default=None)
    p_chk.add_argument("--budget-gib", type=float, default=default_budget_gib())
    p_chk.add_argument("--json", action="store_true")

    p_run = sub.add_parser("run")
    p_run.add_argument("vm")
    p_run.add_argument("--need-gib", type=float, default=None)
    p_run.add_argument("--budget-gib", type=float, default=default_budget_gib())

    # Everything after the first `--` is the command. argparse would hand it --need-gib as well.
    words = list(sys.argv[1:] if argv is None else argv)
    cut = words.index("--") if "--" in words else len(words)
    args = ap.parse_args(words[:cut])
    start_cmd = words[cut + 1:]
    lock = lock_path()
    lock.parent.mkdir(parents=True, exist_ok=True)
    with open(lock, "a+", encoding="utf-8") as lfh:
        fcntl.flock(lfh.fileno(), fcntl.LOCK_EX)
        vms = list_all_vms()
        if args.cmd == "status":
            running = sum(v["memory_gib"] for v in vms if v["status"].lower() not in ("stopped", ""))
            out = {"budget_gib": args.budget_gib, "running_gib": running, "vms": vms}
            print(json.dumps(out, indent=2) if args.json else f"Lima VMs: {running}/{args.budget_gib} GiB running ({len(vms)} defined)")
            return 0
        verdict = evaluate_admission(vms, args.vm, args.need_gib, args.budget_gib)
        if args.cmd == "check":
            if args.json:
                print(json.dumps(verdict, indent=2))
            else:
                print(f"{'ADMIT' if verdict['admit'] else 'DEFER'} {args.vm}: {verdict['reason']} (active: {', '.join(verdict['active']) or 'none'})")
            return 0 if verdict["admit"] else 4
        if args.cmd == "run":
            if not start_cmd:
                print("siso-vm-admit run requires -- <cmd...>", file=sys.stderr)
                return 2
            if not verdict["admit"]:
                print(f"siso-vm-admit: deferring {args.vm} ({verdict['reason']}; active={verdict['active']})", file=sys.stderr)
                return 4
            run_env = os.environ.copy()
            run_env["GIT_PAGER"] = "cat"
            run_env["PAGER"] = "cat"
            run_env["LESS"] = "-FRX"
            return subprocess.run(start_cmd, env=run_env, check=False).returncode
    return 2


if __name__ == "__main__":
    sys.exit(main())
