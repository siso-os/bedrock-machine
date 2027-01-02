#!/usr/bin/env python3
"""Run every test file in its own process, a few at a time. A failure, a skip or an empty file fails the run.

  python3 tests/run.py              every file
  python3 tests/run.py receiver     only files whose name contains a word
  python3 tests/run.py --shard 1/3  one balanced shard of the suite (or TEST_SHARD=1/3)
  python3 tests/run.py --no-zygote  a fresh interpreter for every part (or SISO_PY_ZYGOTE=0)
  TEST_JOBS=2 python3 tests/run.py

On Linux a part runs in a fork of this process, which has the standard library loaded and nothing of ours. Parts that
use PostgreSQL still get a fresh interpreter. Apple's frameworks may crash in a fork that never execs, so on a Mac the
forks are off unless SISO_PY_ZYGOTE=1.
"""
from __future__ import annotations

import ast
import atexit
import gc
import importlib
import os
import pathlib
import re
import shutil
import site
import subprocess
import sys
import tempfile
import threading
import time
import traceback
import types

TESTS = pathlib.Path(__file__).resolve().parent
ROOT = TESTS.parent
TIMEOUT_S = 600
SPLIT = (  # slow or multi-class files, run class by class
    "agency", "erp_switch", "pg_recovery", "planted_bugs", "release_receiver", "restore_drill", "site_facts",
    "v29", "v33", "v34", "v36", "v40", "v43", "v47", "v51",
)
SPLIT_METHODS = frozenset({  # heavy classes with independent methods, split per test method
    # test_erp_switch.Switch is intentionally kept unsplit: its setUpClass starts PostgreSQL + proof().
    "tests.test_agency.Cut",
    "tests.test_planted_bugs.PlantedBugs",
    "tests.test_site_facts.SiteFacts",
    "tests.test_release_receiver.PowerCuts",
    "tests.test_v40_finished_copies.Finished",
    "tests.test_v47_saves.Saves",
    "tests.test_v51_share.Share",
})
# Loaded once, before the first fork. Standard library only: a part must load our own code itself. A forked part cannot
# notice that our code forgot to import one of these; the fresh interpreters on macOS and --no-zygote do.
PRELOAD = ("argparse", "base64", "concurrent.futures.thread", "contextlib", "ctypes", "dataclasses", "datetime", "fcntl",
           "glob", "hashlib", "http.server", "importlib.util", "io", "json", "logging", "platform", "plistlib", "random",
           "secrets", "shlex", "signal", "socket", "sqlite3", "stat", "tarfile", "tomllib", "unittest.mock",
           "urllib.request", "uuid", "zipfile")
DEFAULT_WEIGHT = 2.2
LINUX_DEFAULT_WEIGHT = 1.2

# Empirical CI seconds per unit from run 52543457670 (LPT ordering and 3-shard balancing).
# Prefix keys ending with "." apply to every method emitted from that class.
MAC_WEIGHTS: dict[str, float] = {
    "test_erp_switch.Switch": 75.5,
    "test_site_facts.SiteFacts.test_byte_drift_is_rejected_without_rewriting": 55.7,
    "test_release_receiver.PowerCuts.test_a_release_that_fails_and_goes_back": 42.7,
    "test_release_receiver.Sources": 40.9,
    "test_restore_drill.RestoreDrillLiveTests": 39.9,
    "test_planted_bugs.PlantedBugs.test_every_bug_is_noticed": 39.4,
    "test_planted_bugs.PlantedBugs.test_the_same_tests_pass_without_a_bug": 39.0,
    "test_v29_lifecycle.OpsTests": 38.1,
    "test_v36_gate.GateTests": 34.4,
    "test_pg_recovery.Recovery": 34.2,
    "test_site_facts.SiteFacts.test_boot_limit_counts_utf8_bytes_including_final_newline": 32.2,
    "test_v66_deep_production_gaps": 31.4,
    "test_release_receiver.PowerCuts.test_a_breaking_release_that_fails": 29.9,
    "test_frontdoor_counts": 28.0,
    # Split PG mutations: 8 Switch-based (~28s), 3 Recovery-based (~20s), 3 pure-Python (~2.5s).
    "test_planted_bugs.PlantedBugs.test_pg_mutation_final_admission_check_skipped": 28.0,
    "test_planted_bugs.PlantedBugs.test_pg_mutation_plan_and_artifact_bindings_ignored": 28.0,
    "test_planted_bugs.PlantedBugs.test_pg_mutation_due_job_accepted_during_probe": 28.0,
    "test_planted_bugs.PlantedBugs.test_pg_mutation_opening_writers_recorded_safe_before_ack": 28.0,
    "test_planted_bugs.PlantedBugs.test_pg_mutation_reversal_reuses_writer_epoch": 28.0,
    "test_planted_bugs.PlantedBugs.test_pg_mutation_reversal_loses_acknowledged_rows": 28.0,
    "test_planted_bugs.PlantedBugs.test_pg_mutation_incompatible_reader_reopened": 28.0,
    "test_planted_bugs.PlantedBugs.test_pg_mutation_reconnect_presents_old_epoch": 28.0,
    "test_site_facts.SiteFacts.test_two_dates_and_untracked_files_produce_identical_bytes": 24.7,
    "test_release_receiver.Data": 21.9,
    "test_v61_spaces": 21.0,
    "test_v60_native_c11_v5": 20.4,
    "test_v30_tiering": 20.1,
    "test_planted_bugs.PlantedBugs.test_pg_mutation_post_base_wal_unchecked": 20.0,
    "test_planted_bugs.PlantedBugs.test_pg_mutation_different_timeline_accepted": 20.0,
    "test_planted_bugs.PlantedBugs.test_pg_mutation_replayed_payload_ignored": 20.0,
    "test_site_facts.SiteFacts.test_check_never_starts_measurements": 18.3,
    "test_v29_lifecycle.L2QuarantineTests": 18.2,
    "test_release_receiver.People": 17.4,
    "test_v22_autopilot_fleet": 17.2,
    "test_v35_no_useless_work": 16.8,
    "test_v29_lifecycle.TmpTests": 16.0,
    "test_v29_lifecycle.ScratchTests": 16.0,
    "test_site_facts.SiteFacts.test_wrong_domain_fails_even_in_canonical_json": 15.8,
    "test_admission": 14.5,
    "test_v33_cores.LearningTests": 14.2,
    "test_boundary": 13.8,
    "test_v59_v4_native_atlas_core": 13.8,
    "test_release_receiver.PowerCuts.test_a_first_release_that_creates_the_database": 12.7,
    "test_v33_cores.ClaimTests": 12.2,
    "test_v27_guard": 11.4,
    "test_release_receiver.PowerCuts.test_a_good_release": 11.4,
    "test_v43_keep_space.Thin": 11.2,
    "test_client_enroll": 11.0,
    "test_v49_rescue_sessions": 10.7,
    "test_v25_ephemeral_sessions": 10.6,
    "test_site_facts.SiteFacts.test_native_facts_retain_parity_and_kernel_evidence": 10.5,
    "test_v53_retention_audits": 10.5,
    "test_release_receiver.PowerCuts.test_a_killed_process_at_every_phase": 9.7,
    "test_release_receiver.CommandLine": 9.3,
    "test_v29_lifecycle.WorktreeActivityTests": 9.2,
    "test_v28_claims": 8.8,
    "test_production_box": 8.8,
    "test_turn_and_pool": 8.7,
    "test_v48_short_disk_tmp": 8.6,
    "test_v26_mini_storage": 8.4,
    "test_pg_plan": 8.0,
    "test_v23_kernels_fleet": 7.8,
    "test_v44_heard": 7.7,
    "test_site_facts.SiteFacts.test_implementation_commands_and_harness_are_bound_to_the_measurement": 7.7,
    "test_v34_sight.Snapshots": 7.4,
    "test_v34_sight.Guard": 7.2,
    "test_ephemeral_harness_tmpwatch": 7.0,
    "test_can_move": 6.7,
    "test_v33_cores.ReadingTests": 6.1,
    "test_v62_topology_seeds": 6.0,
    "test_v50_linux_keep_space": 5.9,
    "test_v64_software3_upgrade": 5.7,
    "test_v41_git_packs": 5.6,
    "test_v61_storage_reclaim_fixes": 5.0,
    "test_planted_bugs.PlantedBugs.test_enroll_tests_pass_without_a_bug": 5.0,
    "test_planted_bugs.PlantedBugs.test_pg_mutation_production_policy_accepts_cleanup_roots": 2.5,
    "test_planted_bugs.PlantedBugs.test_pg_mutation_missing_object_version_defaulted": 2.5,
    "test_planted_bugs.PlantedBugs.test_pg_mutation_sqlite_receiver_takes_cluster": 2.5,
    "test_v47_saves.Saves.": 8.4,
    "test_release_receiver.PowerCuts.": 6.0,
    "test_v40_finished_copies.Finished.": 2.8,
    "test_v51_share.Share.": 2.3,
}

LINUX_WEIGHTS: dict[str, float] = {
    "test_erp_switch.Switch": 26.5,
    "test_restore_drill.RestoreDrillLiveTests": 23.7,
    "test_v36_gate.GateTests": 19.3,
    "test_release_receiver.PowerCuts.test_a_good_release": 17.5,
    "test_v23_kernels_fleet": 16.8,
    "test_site_facts.SiteFacts.test_byte_drift_is_rejected_without_rewriting": 16.4,
    "test_site_facts.SiteFacts.test_two_dates_and_untracked_files_produce_identical_bytes": 15.9,
    "test_v65_doctor_hud": 15.1,
    "test_pg_recovery.Recovery": 14.6,
    "test_site_facts.SiteFacts.test_boot_limit_counts_utf8_bytes_including_final_newline": 14.6,
    "test_release_receiver.People": 14.5,
    "test_release_receiver.Data": 13.2,
    "test_release_receiver.PowerCuts.test_a_release_that_fails_and_goes_back": 13.1,
    "test_release_receiver.PowerCuts.test_a_breaking_release_that_fails": 13.0,
    # Split PG mutations: 8 Switch-based (~13s), 3 Recovery-based (~10s), 3 pure-Python (~1.5s).
    "test_planted_bugs.PlantedBugs.test_pg_mutation_final_admission_check_skipped": 13.0,
    "test_planted_bugs.PlantedBugs.test_pg_mutation_plan_and_artifact_bindings_ignored": 13.0,
    "test_planted_bugs.PlantedBugs.test_pg_mutation_due_job_accepted_during_probe": 13.0,
    "test_planted_bugs.PlantedBugs.test_pg_mutation_opening_writers_recorded_safe_before_ack": 13.0,
    "test_planted_bugs.PlantedBugs.test_pg_mutation_reversal_reuses_writer_epoch": 13.0,
    "test_planted_bugs.PlantedBugs.test_pg_mutation_reversal_loses_acknowledged_rows": 13.0,
    "test_planted_bugs.PlantedBugs.test_pg_mutation_incompatible_reader_reopened": 13.0,
    "test_planted_bugs.PlantedBugs.test_pg_mutation_reconnect_presents_old_epoch": 13.0,
    "test_v33_cores.LearningTests": 11.0,
    "test_v29_lifecycle.OpsTests": 10.0,
    "test_planted_bugs.PlantedBugs.test_pg_mutation_post_base_wal_unchecked": 10.0,
    "test_planted_bugs.PlantedBugs.test_pg_mutation_different_timeline_accepted": 10.0,
    "test_planted_bugs.PlantedBugs.test_pg_mutation_replayed_payload_ignored": 10.0,
    "test_phase2_adversarial": 9.2,
    "test_v66_deep_production_gaps": 8.7,
    "test_v61_spaces": 8.7,
    "test_frontdoor_counts": 7.0,
    "test_release_receiver.PowerCuts.test_a_first_release_that_creates_the_database": 6.9,
    "test_v60_native_c11_v5": 6.6,
    "test_v53_retention_audits": 6.3,
    "test_site_facts.SiteFacts.test_native_facts_retain_parity_and_kernel_evidence": 5.9,
    "test_release_receiver.PowerCuts.test_a_killed_process_at_every_phase": 5.9,
    "test_site_facts.SiteFacts.test_wrong_domain_fails_even_in_canonical_json": 5.6,
    "test_release_receiver.Sources": 5.5,
    "test_v35_no_useless_work": 5.4,
    "test_planted_bugs.PlantedBugs.test_every_bug_is_noticed": 5.3,
    "test_pg_plan": 5.1,
    "test_v33_cores.ClaimTests": 5.0,
    "test_release_receiver.CommandLine": 5.0,
    "test_v30_tiering": 5.0,
    "test_v28_claims": 4.9,
    "test_v33_cores.ReadingTests": 4.9,
    "test_v50_linux_keep_space": 4.8,
    "test_v29_lifecycle.ScratchTests": 4.7,
    "test_v29_lifecycle.TmpTests": 4.6,
    "test_boundary": 4.5,
    "test_planted_bugs.PlantedBugs.test_the_same_tests_pass_without_a_bug": 4.3,
    "test_admission": 4.2,
    "test_v58_clones_dedupe_fixes": 3.8,
    "test_v26_mini_storage": 3.8,
    "test_client_enroll": 3.7,
    "test_production_box": 3.7,
    "test_v59_v4_native_atlas_core": 3.7,
    "test_v22_autopilot_fleet": 3.5,
    "test_v27_guard": 3.2,
    "test_planted_bugs.PlantedBugs.test_enroll_tests_pass_without_a_bug": 3.1,
    "test_release_receiver.Sequence": 3.1,
    "test_v30_engine": 2.9,
    "test_site_facts.SiteFacts.test_check_never_starts_measurements": 2.9,
    "test_v48_short_disk_tmp": 2.9,
    "test_v27_capacity": 2.7,
    "test_v49_rescue_sessions": 2.6,
    "test_ephemeral_harness_tmpwatch": 2.5,
    "test_turn_and_pool": 2.5,
    "test_planted_bugs.PlantedBugs.test_pg_mutation_production_policy_accepts_cleanup_roots": 1.5,
    "test_planted_bugs.PlantedBugs.test_pg_mutation_missing_object_version_defaulted": 1.5,
    "test_planted_bugs.PlantedBugs.test_pg_mutation_sqlite_receiver_takes_cluster": 1.5,
    "test_v47_saves.Saves.": 2.2,
    "test_release_receiver.PowerCuts.": 2.0,
    "test_v51_share.Share.": 0.8,
    "test_v40_finished_copies.Finished.": 0.7,
}


def _os_gate(decorators: list[ast.expr]) -> str | None:
    for dec in decorators:
        ident = dec.id if isinstance(dec, ast.Name) else (dec.attr if isinstance(dec, ast.Attribute) else None)
        if ident in ("LINUX", "MAC"):
            return ident
    return None


def _matches_current_os(gate: str | None) -> bool:
    if gate is None:
        return True
    return (gate == "LINUX" and sys.platform == "linux") or (gate == "MAC" and sys.platform == "darwin")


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
        if cls_unit in SPLIT_METHODS and not _os_gate(c.decorator_list):
            eligible = [f for f in methods if _matches_current_os(_os_gate(f.decorator_list))]
            if len(eligible) >= 2:
                out.extend(f"{cls_unit}.{f.name}" for f in eligible)
                continue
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
    return DEFAULT_WEIGHT if sys.platform == "darwin" else LINUX_DEFAULT_WEIGHT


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


def parse_args(argv: list[str]) -> tuple[list[str], tuple[int, int] | None, bool, bool]:
    words: list[str] = []
    shard_spec: str | None = None
    list_only = False
    wanted = os.environ.get("SISO_PY_ZYGOTE", "").strip()
    zygote = hasattr(os, "fork") and (wanted != "0" if sys.platform == "linux" else wanted == "1")
    i = 0
    while i < len(argv):
        arg = argv[i]
        if arg == "--list":
            list_only = True
        elif arg == "--no-zygote":
            zygote = False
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
    return words, (parse_shard(shard_spec) if shard_spec is not None else None), list_only, zygote


def can_fork(unit: str) -> bool:
    """PostgreSQL parts keep a fresh interpreter: they own servers and sockets that outlive a careless exit."""
    return "pg_fixture" not in (TESTS / f"{unit.split('.')[1]}.py").read_text()


def preload() -> None:
    for name in PRELOAD:
        importlib.import_module(name)
    gc.collect()
    gc.freeze()  # a collection in a child would otherwise write to, and so copy, every shared page


def _child(name: str, env: dict[str, str], log) -> None:
    """Become what `python -m unittest name` would be in a fresh interpreter. Never returns."""
    code = 1
    try:
        os.dup2(log.fileno(), 1)
        os.dup2(log.fileno(), 2)
        sys.stdout = sys.__stdout__ = open(1, "w", closefd=False)
        sys.stderr = sys.__stderr__ = open(2, "w", buffering=1, errors="backslashreplace", closefd=False)
        ours = {str(TESTS), site.getusersitepackages(), *os.environ.get("PYTHONPATH", "").split(os.pathsep)}
        os.environ.clear()
        os.environ.update(env)
        time.tzset()
        os.chdir(ROOT)
        sys.path[:] = [str(ROOT), str(ROOT / "core"), str(ROOT), *(p for p in sys.path if p not in ours)]
        sys.dont_write_bytecode = True
        sys.modules["__main__"] = types.ModuleType("__main__")
        import unittest
        try:
            unittest.main(module=None, argv=["python -m unittest", name])
            code = 0
        except SystemExit as exc:
            code = exc.code if isinstance(exc.code, int) else int(exc.code is not None)
        # What a normal exit does: wait for threads, then run exit handlers. multiprocessing ends its forks this way.
        threading._shutdown()
        atexit._run_exitfuncs()
    except BaseException:
        traceback.print_exc()
        code = code or 1
    finally:
        try:
            sys.stdout.flush()
            sys.stderr.flush()
        finally:
            os._exit(code & 0xFF)


def _remove(folder: str) -> None:
    def again(_func, path, exc) -> None:
        if isinstance(exc, FileNotFoundError):
            return
        os.chmod(os.path.dirname(path), 0o700)
        if os.path.isdir(path) and not os.path.islink(path):
            os.chmod(path, 0o700)
            shutil.rmtree(path)
        else:
            os.unlink(path)
    shutil.rmtree(folder, onexc=again)


class Part:
    """One running unit. It gets an empty home and cache, so units never leak compiled helpers or host settings."""

    def __init__(self, name: str, fork: bool, templates: str, others: list[Part]) -> None:
        self.name, self.started, self.proc, self.pid, self.code = name, time.monotonic(), None, 0, None
        # Not TemporaryDirectory: its exit handler would run in every fork and remove the homes of the others.
        # On a Mac the temporary folder can be a link.
        self.home = os.path.realpath(tempfile.mkdtemp(prefix="home-"))
        self.log = tempfile.TemporaryFile("w+")
        cache = os.path.join(self.home, ".cache")
        os.mkdir(cache)
        env = {k: v for k, v in os.environ.items() if not k.startswith(("SISO_", "XDG_"))}
        env.update(TZ="UTC", PYTHONDONTWRITEBYTECODE="1", HOME=self.home, XDG_CACHE_HOME=cache,
                   PYTHONPATH=os.pathsep.join((str(ROOT / "core"), str(ROOT))), BEDROCK_TEST_PG_TEMPLATES=templates)
        if not fork:
            self.proc = subprocess.Popen([sys.executable, "-m", "unittest", name], cwd=ROOT, env=env, stdout=self.log,
                                         stderr=subprocess.STDOUT)
            return
        if threading.active_count() != 1:
            raise RuntimeError("tests/run.py must have one thread when it forks")
        sys.stdout.flush()
        sys.stderr.flush()
        self.pid = os.fork()
        if not self.pid:
            for other in others:
                other.log.close()
            _child(name, env, self.log)

    def poll(self) -> int | None:
        """The exit code once it ended, or 124 after the time limit."""
        if self.proc:
            self.code = self.proc.poll()
        else:
            pid, status = os.waitpid(self.pid, os.WNOHANG)
            self.code = os.waitstatus_to_exitcode(status) if pid else None
        if self.code is None and time.monotonic() - self.started > TIMEOUT_S:
            self.kill()
            self.code = 124
        return self.code

    def kill(self) -> None:
        if self.code is not None:
            return  # already reaped: the number may belong to another process by now
        if self.proc:
            self.proc.kill()
            self.proc.wait()
        else:
            os.kill(self.pid, 9)
            os.waitpid(self.pid, 0)

    def close(self) -> str:
        self.log.seek(0)
        text = self.log.read()
        self.log.close()
        _remove(self.home)
        return text


def run_parts(work: list[str], jobs: int, zygote: bool):
    """Yield each result as its part ends. One thread starts and reaps every part, so a fork never copies a held lock."""
    if zygote:
        preload()
    waiting, running = list(reversed(work)), []
    templates = tempfile.mkdtemp(prefix="pg-templates-")
    try:
        while waiting or running:
            while waiting and len(running) < jobs:
                name = waiting.pop()
                running.append(Part(name, zygote and can_fork(name), templates, running))
            ended = [(part, code) for part in running if (code := part.poll()) is not None]
            for part, code in ended:
                running.remove(part)
                yield result(part.name, code, part.close(), time.monotonic() - part.started)
            if not ended:
                time.sleep(0.01)
    finally:
        for part in running:
            part.kill()
            part.close()
        _remove(templates)


def result(name: str, code: int, text: str, seconds: float) -> dict:
    ran = re.search(r"^Ran (\d+) tests?", text, re.M)
    skipped = re.search(r"skipped=(\d+)", text)
    away = re.findall(r"^not for this machine: (.+)$", text, re.M)
    out = {"name": name.removeprefix("tests."), "ran": int(ran.group(1)) if ran else 0, "away": away, "text": text,
           "skipped": int(skipped.group(1)) if skipped else 0, "seconds": seconds}
    empty = not out["ran"]
    # Python 3.12 and later exit 5 when a file has no test for this system. That is fine only when the file says so.
    out["bad"] = bool(out["skipped"] or (not away if empty else code) or code not in (0, 5))
    return out


def main(argv: list[str]) -> int:
    try:
        words, shard, list_only, zygote = parse_args(argv)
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
    for r in run_parts(work, jobs, zygote):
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
