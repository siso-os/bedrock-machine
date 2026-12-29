#!/usr/bin/env python3
"""Run every test file in its own process, a few at a time. A failure, a skip or an empty file fails the run.

  python3 tests/run.py              every file
  python3 tests/run.py receiver     only files whose name contains a word
  python3 tests/run.py --shard 1/3  one balanced shard of the suite (or TEST_SHARD=1/3)
  TEST_JOBS=2 python3 tests/run.py
"""
from __future__ import annotations

import ast
import concurrent.futures
import os
import pathlib
import re
import subprocess
import sys
import tempfile
import time

TESTS = pathlib.Path(__file__).resolve().parent
ROOT = TESTS.parent
TIMEOUT_S = 600
SPLIT = (  # slow or multi-class files, run class by class
    "erp_switch", "pg_recovery", "planted_bugs", "release_receiver", "restore_drill", "site_facts",
    "v29", "v33", "v34", "v36", "v40", "v43", "v47", "v51",
)
SPLIT_METHODS = frozenset({  # heavy classes with independent methods, split per test method
    "tests.test_planted_bugs.PlantedBugs",
    "tests.test_site_facts.SiteFacts",
    "tests.test_release_receiver.PowerCuts",
    "tests.test_v47_saves.Saves",
})
DEFAULT_WEIGHT = 3.0

# Empirical CI seconds per unit (longest-processing-time-first ordering and shard balancing).
# Prefix keys ending with "." apply to every method emitted from that class.
MAC_WEIGHTS: dict[str, float] = {
    "test_planted_bugs.PlantedBugs.test_postgres_guards_catch_each_mutation": 175.0,
    "test_v27_guard": 118.0,
    "test_erp_switch.Switch": 64.0,
    "test_v40_finished_copies.Finished": 51.0,
    "test_release_receiver.PowerCuts.test_a_release_that_fails_and_goes_back": 50.0,
    "test_site_facts.SiteFacts.test_two_dates_and_untracked_files_produce_identical_bytes": 46.0,
    "test_release_receiver.Sources": 46.0,
    "test_v51_share.Share": 45.0,
    "test_site_facts.SiteFacts.test_boot_limit_counts_utf8_bytes_including_final_newline": 43.0,
    "test_restore_drill.RestoreDrillLiveTests": 43.0,
    "test_planted_bugs.PlantedBugs.test_every_bug_is_noticed": 38.0,
    "test_planted_bugs.PlantedBugs.test_the_same_tests_pass_without_a_bug": 37.0,
    "test_v36_gate.GateTests": 37.0,
    "test_v22_autopilot_fleet": 35.0,
    "test_site_facts.SiteFacts.test_byte_drift_is_rejected_without_rewriting": 33.0,
    "test_v29_lifecycle.OpsTests": 25.5,
    "test_release_receiver.PowerCuts.test_a_first_release_that_creates_the_database": 25.5,
    "test_release_receiver.PowerCuts.test_a_good_release": 25.0,
    "test_site_facts.SiteFacts.test_native_facts_retain_parity_and_kernel_evidence": 25.0,
    "test_v48_short_disk_tmp": 24.0,
    "test_pg_recovery.Recovery": 23.5,
    "test_release_receiver.People": 23.0,
    "test_v30_tiering": 23.0,
    "test_v43_keep_space.Thin": 20.0,
    "test_v25_ephemeral_sessions": 19.5,
    "test_v33_cores.LearningTests": 19.0,
    "test_v66_deep_production_gaps": 18.5,
    "test_v59_v4_native_atlas_core": 18.0,
    "test_release_receiver.CommandLine": 18.0,
    "test_v29_lifecycle.L2QuarantineTests": 17.5,
    "test_boundary": 17.0,
    "test_v61_spaces": 16.0,
    "test_release_receiver.PowerCuts.test_a_breaking_release_that_fails": 15.0,
    "test_release_receiver.Data": 15.0,
    "test_v29_lifecycle.TmpTests": 14.5,
    "test_v34_sight.Snapshots": 14.5,
    "test_v35_no_useless_work": 14.0,
    "test_v53_retention_audits": 13.0,
    "test_turn_and_pool": 13.0,
    "test_planted_bugs.PlantedBugs.test_enroll_tests_pass_without_a_bug": 12.5,
    "test_v29_lifecycle.ScratchTests": 11.5,
    "test_admission": 11.0,
    "test_v60_native_c11_v5": 10.5,
    "test_site_facts.SiteFacts.test_check_never_starts_measurements": 10.0,
    "test_site_facts.SiteFacts.test_wrong_domain_fails_even_in_canonical_json": 10.0,
    "test_v33_cores.ClaimTests": 9.5,
    "test_pg_plan": 9.0,
    "test_v42_file_watcher": 8.5,
    "test_v64_software3_upgrade": 8.0,
    "test_v34_sight.Walk": 7.5,
    "test_v33_cores.ReadingTests": 7.5,
    "test_v23_kernels_fleet": 7.5,
    "test_v28_claims": 7.5,
    "test_client_enroll": 7.0,
    "test_v27_capacity": 7.0,
    "test_v49_rescue_sessions": 7.0,
    "test_v29_lifecycle.WorktreeActivityTests": 7.0,
    "test_v29_lifecycle.EphemeralHardeningTests": 6.5,
    "test_release_receiver.PowerCuts.": 6.0,
    "test_v47_saves.Saves.": 6.0,
}

LINUX_WEIGHTS: dict[str, float] = {
    "test_planted_bugs.PlantedBugs.test_postgres_guards_catch_each_mutation": 73.0,
    "test_erp_switch.Switch": 37.5,
    "test_release_receiver.PowerCuts.test_a_release_that_fails_and_goes_back": 22.5,
    "test_site_facts.SiteFacts.test_boot_limit_counts_utf8_bytes_including_final_newline": 21.0,
    "test_v36_gate.GateTests": 20.0,
    "test_pg_recovery.Recovery": 20.0,
    "test_v23_kernels_fleet": 19.0,
    "test_release_receiver.People": 18.5,
    "test_site_facts.SiteFacts.test_two_dates_and_untracked_files_produce_identical_bytes": 16.0,
    "test_release_receiver.Data": 15.0,
    "test_v65_doctor_hud": 14.5,
    "test_restore_drill.RestoreDrillLiveTests": 14.0,
    "test_v40_finished_copies.Finished": 14.0,
    "test_release_receiver.PowerCuts.test_a_first_release_that_creates_the_database": 13.0,
    "test_site_facts.SiteFacts.test_byte_drift_is_rejected_without_rewriting": 12.5,
    "test_v33_cores.LearningTests": 12.5,
    "test_phase2_adversarial": 12.0,
    "test_release_receiver.PowerCuts.test_a_good_release": 10.0,
    "test_v61_spaces": 10.0,
    "test_v29_lifecycle.OpsTests": 9.0,
    "test_v66_deep_production_gaps": 9.0,
    "test_client_enroll": 7.0,
    "test_v60_native_c11_v5": 7.0,
    "test_site_facts.SiteFacts.test_native_facts_retain_parity_and_kernel_evidence": 6.5,
    "test_site_facts.SiteFacts.test_check_never_starts_measurements": 6.0,
    "test_v51_share.Share": 6.0,
    "test_release_receiver.Sources": 5.5,
    "test_release_receiver.PowerCuts.test_a_breaking_release_that_fails": 5.5,
    "test_pg_plan": 5.5,
    "test_boundary": 5.5,
    "test_v33_cores.ReadingTests": 5.0,
    "test_v33_cores.ClaimTests": 5.0,
    "test_planted_bugs.PlantedBugs.test_every_bug_is_noticed": 5.0,
    "test_admission": 5.0,
    "test_v28_claims": 5.0,
    "test_planted_bugs.PlantedBugs.test_the_same_tests_pass_without_a_bug": 4.5,
    "test_site_facts.SiteFacts.test_wrong_domain_fails_even_in_canonical_json": 4.0,
    "test_v62_topology_seeds": 4.0,
    "test_v30_tiering": 3.5,
    "test_release_receiver.CommandLine": 3.5,
    "test_v58_clones_dedupe_fixes": 3.5,
    "test_v29_lifecycle.L2QuarantineTests": 3.5,
    "test_v47_saves.Saves.": 2.0,
    "test_release_receiver.PowerCuts.": 2.0,
}


def _has_os_gate(decorators: list[ast.expr]) -> bool:
    for dec in decorators:
        ident = dec.id if isinstance(dec, ast.Name) else (dec.attr if isinstance(dec, ast.Attribute) else None)
        if ident in ("LINUX", "MAC"):
            return True
    return False


def units(path: pathlib.Path) -> list[str]:
    name = f"tests.{path.stem}"
    if not any(word in path.name for word in SPLIT):
        return [name]
    out: list[str] = []
    for c in ast.parse(path.read_text()).body:
        if not isinstance(c, ast.ClassDef):
            continue
        methods = [f for f in c.body if isinstance(f, ast.FunctionDef) and f.name.startswith("test")]
        if not methods:
            continue
        cls_unit = f"{name}.{c.name}"
        if (cls_unit in SPLIT_METHODS and len(methods) >= 2
                and not _has_os_gate(c.decorator_list)
                and not any(_has_os_gate(f.decorator_list) for f in methods)):
            out.extend(f"{cls_unit}.{f.name}" for f in methods)
        else:
            out.append(cls_unit)
    return out


def unit_weight(unit: str) -> float:
    key = unit.removeprefix("tests.")
    table = MAC_WEIGHTS if sys.platform == "darwin" else LINUX_WEIGHTS
    if key in table:
        return table[key]
    for prefix, weight in table.items():
        if prefix.endswith(".") and key.startswith(prefix):
            return weight
    return DEFAULT_WEIGHT


def parse_shard(spec: str) -> tuple[int, int]:
    match = re.fullmatch(r"(\d+)/(\d+)", spec.strip())
    if not match:
        raise ValueError(f"invalid shard {spec!r}: expected K/N (e.g. 1/3)")
    index, total = int(match.group(1)), int(match.group(2))
    if total < 1 or not 1 <= index <= total:
        raise ValueError(f"invalid shard {spec!r}: require 1 <= K <= N")
    return index, total


def select_shard(work: list[str], index: int, total: int) -> list[str]:
    """Deterministically partition LPT-sorted work into total balanced shards (1-indexed)."""
    buckets: list[list[str]] = [[] for _ in range(total)]
    loads = [0.0] * total
    for unit in work:
        target = min(range(total), key=lambda i: (loads[i], len(buckets[i]), i))
        buckets[target].append(unit)
        loads[target] += unit_weight(unit)
    return buckets[index - 1]


def parse_args(argv: list[str]) -> tuple[list[str], tuple[int, int] | None, bool]:
    words: list[str] = []
    shard_spec: str | None = None
    list_only = False
    i = 0
    while i < len(argv):
        arg = argv[i]
        if arg == "--list":
            list_only = True
        elif arg == "--shard":
            if i + 1 >= len(argv):
                raise ValueError("--shard requires a K/N argument")
            shard_spec = argv[i + 1]
            i += 1
        elif arg.startswith("--shard="):
            shard_spec = arg.split("=", 1)[1]
        elif arg.startswith("-"):
            raise ValueError(f"unknown option: {arg}")
        else:
            words.append(arg)
        i += 1
    if shard_spec is None:
        env_spec = os.environ.get("TEST_SHARD", "").strip()
        if env_spec:
            shard_spec = env_spec
    return words, (parse_shard(shard_spec) if shard_spec is not None else None), list_only


def run_unit(name: str) -> dict:
    """The test gets an empty home and cache, so units never leak compiled helpers or host settings."""
    started = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="home-") as home, tempfile.TemporaryFile("w+") as log:
        home = os.path.realpath(home)  # on a Mac the temporary folder can be a link
        cache = os.path.join(home, ".cache")
        os.mkdir(cache)
        env = {k: v for k, v in os.environ.items() if not k.startswith(("SISO_", "XDG_"))}
        env.update(TZ="UTC", PYTHONDONTWRITEBYTECODE="1", HOME=home, XDG_CACHE_HOME=cache,
                   PYTHONPATH=os.pathsep.join((str(ROOT / "core"), str(ROOT))))
        try:
            code = subprocess.run([sys.executable, "-m", "unittest", name], cwd=ROOT, env=env, stdout=log,
                                  stderr=subprocess.STDOUT, timeout=TIMEOUT_S).returncode
        except subprocess.TimeoutExpired:
            code = 124
        log.seek(0)
        text = log.read()
    ran = re.search(r"^Ran (\d+) tests?", text, re.M)
    skipped = re.search(r"skipped=(\d+)", text)
    away = re.findall(r"^not for this machine: (.+)$", text, re.M)
    out = {"name": name.removeprefix("tests."), "ran": int(ran.group(1)) if ran else 0, "away": away, "text": text,
           "skipped": int(skipped.group(1)) if skipped else 0, "seconds": time.monotonic() - started}
    empty = not out["ran"]
    # Python 3.12 and later exit 5 when a file has no test for this system. That is fine only when the file says so.
    out["bad"] = bool(out["skipped"] or (not away if empty else code) or code not in (0, 5))
    return out


def main(argv: list[str]) -> int:
    try:
        words, shard, list_only = parse_args(argv)
    except ValueError as exc:
        print(f"tests/run.py: {exc}", file=sys.stderr)
        return 2
    files = [p for p in sorted(TESTS.glob("test_*.py")) if not words or any(w in p.name for w in words)]
    all_work = [u for p in files for u in units(p)]
    all_work.sort(key=lambda u: (-unit_weight(u), u))
    work = select_shard(all_work, *shard) if shard else all_work
    if list_only:
        for unit in work:
            print(unit)
        return 0 if all_work else 1
    if shard and not work and all_work:
        print(f"shard {shard[0]}/{shard[1]}: 0 parts assigned ({len(all_work)} total)")
        return 0
    jobs = int(os.environ.get("TEST_JOBS") or min(6, os.cpu_count() or 1))
    started = time.monotonic()
    results = []
    with concurrent.futures.ThreadPoolExecutor(jobs) as pool:
        futures = [pool.submit(run_unit, unit) for unit in work]
        for fut in concurrent.futures.as_completed(futures):
            r = fut.result()
            results.append(r)
            print(f"{'FAIL' if r['bad'] else 'ok  '} {r['name']}: {r['ran']} run, {r['skipped']} skipped, "
                  f"{r['seconds']:.1f}s", flush=True)
            if r["bad"]:
                print(r["text"][-6000:], flush=True)
    away = sorted({name for r in results for name in r["away"]})
    for name in away:
        print(f"not for this machine: {name}")
    failed = [r["name"] for r in results if r["bad"]]
    prefix = f"shard {shard[0]}/{shard[1]}: " if shard else ""
    print(f"\n{prefix}{sum(r['ran'] for r in results)} tests run, {sum(r['skipped'] for r in results)} skipped, "
          f"{len(away)} for another operating system, {len(failed)} of {len(work)} parts failed, "
          f"{time.monotonic() - started:.0f}s")
    return 1 if failed or not all_work else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
