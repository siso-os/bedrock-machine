"""Planted-fault and unit/CLI tests for core/disk_os/autonomic.py and bin/siso-autonomic."""
from __future__ import annotations

import errno
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import tomllib
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "core"))

from disk_os import autonomic, release  # noqa: E402
from disk_os.autonomic import (  # noqa: E402
    AutonomicThresholds,
    DiskFacts,
    GIB,
    MIB,
    MemFacts,
    ProcessFacts,
    SCHEMA,
    STATUS_CRITICAL,
    STATUS_DEGRADED,
    STATUS_GREEN,
    STATUS_HEALED,
    exit_code_for_status,
    parse_oom_events,
    parse_proc_meminfo,
    pid_is_alive,
    reap_dead_ephemeral_dirs,
    run_autonomic_cycle,
)

CLI_BIN = ROOT / "bin" / "siso-autonomic"
PYPROJECT = ROOT / "pyproject.toml"
NOW_TS = 1_798_500_000.0  # Fixed deterministic UTC epoch (2026-12-29T...)


def _clean_mem() -> MemFacts:
    return MemFacts(
        mem_total_bytes=16 * GIB,
        mem_available_bytes=10 * GIB,
        swap_total_bytes=8 * GIB,
        swap_free_bytes=7 * GIB,
        shm_used_bytes=64 * MIB,
        shm_total_bytes=4 * GIB,
        tmp_used_bytes=128 * MIB,
        tmp_total_bytes=4 * GIB,
        source="injected",
    )


def _clean_disk() -> DiskFacts:
    return DiskFacts(path="/", total_bytes=200 * GIB, used_bytes=100 * GIB, free_bytes=100 * GIB)


def _make_fake_proc(base: Path) -> Path:
    proc = base / "proc"
    proc.mkdir(parents=True, exist_ok=True)
    return proc


def _make_pins(base: Path) -> Path:
    pins = base / "move-pins.md"
    pins.write_text("# move-pins\n", encoding="utf-8")
    return pins


def _make_aged_dir(parent: Path, name: str, *, age_sec: int, size_bytes: int = 4096) -> Path:
    d = parent / name
    d.mkdir(parents=True, exist_ok=True)
    f = d / "payload.bin"
    f.write_bytes(b"x" * size_bytes)
    old_mtime = NOW_TS - age_sec
    os.utime(f, (old_mtime, old_mtime))
    os.utime(d, (old_mtime, old_mtime))
    return d


class AutonomicRegistrationTests(unittest.TestCase):
    def test_executable_and_registered_in_release_and_pyproject(self) -> None:
        self.assertTrue(CLI_BIN.is_file(), "bin/siso-autonomic must exist")
        self.assertTrue(os.access(CLI_BIN, os.X_OK), "bin/siso-autonomic must be executable")
        self.assertIn("bin/siso-autonomic", release.PUBLIC_FILES)
        self.assertIn("core/disk_os/autonomic.py", release.PUBLIC_FILES)

        pyproject = tomllib.loads(PYPROJECT.read_text(encoding="utf-8"))
        self.assertEqual(
            pyproject["project"]["scripts"].get("siso-autonomic"),
            "disk_os.autonomic:main",
        )


class Sensor1RamSwapTmpfsTests(unittest.TestCase):
    def test_parse_proc_meminfo_and_clean_green(self) -> None:
        raw = (
            "MemTotal:       16777216 kB\n"
            "MemFree:         2097152 kB\n"
            "MemAvailable:    8388608 kB\n"
            "SwapTotal:       8388608 kB\n"
            "SwapFree:        7340032 kB\n"
        )
        parsed = parse_proc_meminfo(raw)
        self.assertEqual(parsed["MemTotal"], 16 * GIB)
        self.assertEqual(parsed["MemAvailable"], 8 * GIB)
        self.assertEqual(parsed["SwapTotal"], 8 * GIB)

        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            pins = _make_pins(base)
            proc = _make_fake_proc(base)
            res = run_autonomic_cycle(
                host="test-host",
                now_ts=NOW_TS,
                mem_facts=_clean_mem(),
                oom_log_lines=(),
                pin_register_paths=(pins,),
                local_pins_path=base / "no-pins.json",
                disk_facts=_clean_disk(),
                process_facts=(),
                proc_root=proc,
                reap_roots=(base / "shm",),
            )
            self.assertEqual(res["schema"], SCHEMA)
            self.assertEqual(res["status"], STATUS_GREEN)
            self.assertEqual(res["consecutive_unhealed"], 0)
            self.assertFalse(res["escalate"])
            self.assertEqual(res["findings"], [])

    def test_swap_ram_and_shm_thresholds(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            pins = _make_pins(base)
            proc = _make_fake_proc(base)

            # Constrained RAM (< 25% avail) + Swap >= 40% -> DEGRADED
            swap_warn = MemFacts(
                mem_total_bytes=16 * GIB,
                mem_available_bytes=3 * GIB,  # 18.75% avail (< 25% healthy floor, > 15% RAM warn)
                swap_total_bytes=10 * GIB,
                swap_free_bytes=5 * GIB,  # 50% used
                shm_used_bytes=64 * MIB,
            )
            r1 = run_autonomic_cycle(
                host="h1", now_ts=NOW_TS, mem_facts=swap_warn, oom_log_lines=(),
                pin_register_paths=(pins,), local_pins_path=base / "x.json",
                disk_facts=_clean_disk(), process_facts=(), proc_root=proc,
            )
            self.assertEqual(r1["status"], STATUS_DEGRADED)
            self.assertIn("swap_usage_high", {f["code"] for f in r1["findings"]})

            # Constrained RAM (< 25% avail) + Swap >= 70% -> CRITICAL (immediate escalate)
            swap_crit = MemFacts(
                mem_total_bytes=16 * GIB,
                mem_available_bytes=3 * GIB,  # 18.75% avail
                swap_total_bytes=10 * GIB,
                swap_free_bytes=2 * GIB,  # 80% used
            )
            r2 = run_autonomic_cycle(
                host="h1", now_ts=NOW_TS, mem_facts=swap_crit, oom_log_lines=(),
                pin_register_paths=(pins,), local_pins_path=base / "x.json",
                disk_facts=_clean_disk(), process_facts=(), proc_root=proc,
            )
            self.assertEqual(r2["status"], STATUS_CRITICAL)
            self.assertTrue(r2["escalate"])
            self.assertIn("swap_usage_critical", {f["code"] for f in r2["findings"]})

            # MemAvailable <= 15% -> DEGRADED; <= 8% -> CRITICAL
            mem_warn = MemFacts(mem_total_bytes=100 * MIB, mem_available_bytes=12 * MIB)
            r3 = run_autonomic_cycle(
                host="h1", now_ts=NOW_TS, mem_facts=mem_warn, oom_log_lines=(),
                pin_register_paths=(pins,), local_pins_path=base / "x.json",
                disk_facts=_clean_disk(), process_facts=(), proc_root=proc,
            )
            self.assertEqual(r3["status"], STATUS_DEGRADED)
            self.assertIn("ram_available_low", {f["code"] for f in r3["findings"]})

            mem_crit = MemFacts(mem_total_bytes=100 * MIB, mem_available_bytes=7 * MIB)
            r4 = run_autonomic_cycle(
                host="h1", now_ts=NOW_TS, mem_facts=mem_crit, oom_log_lines=(),
                pin_register_paths=(pins,), local_pins_path=base / "x.json",
                disk_facts=_clean_disk(), process_facts=(), proc_root=proc,
            )
            self.assertEqual(r4["status"], STATUS_CRITICAL)
            self.assertTrue(r4["escalate"])
            self.assertIn("ram_available_critical", {f["code"] for f in r4["findings"]})

            # /dev/shm >= 512 MiB -> DEGRADED
            shm_warn = MemFacts(
                mem_total_bytes=16 * GIB, mem_available_bytes=8 * GIB, shm_used_bytes=600 * MIB
            )
            r5 = run_autonomic_cycle(
                host="h1", now_ts=NOW_TS, mem_facts=shm_warn, oom_log_lines=(),
                pin_register_paths=(pins,), local_pins_path=base / "x.json",
                disk_facts=_clean_disk(), process_facts=(), proc_root=proc,
            )
            self.assertEqual(r5["status"], STATUS_DEGRADED)
            self.assertIn("shm_usage_high", {f["code"] for f in r5["findings"]})

    def test_ram_aware_swap_thresholds_and_overrides(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            pins = _make_pins(base)
            proc = _make_fake_proc(base)
            state_file = base / "state.json"

            # (a) 45% swap with 35% MemAvailable and 0 OOM kills -> GREEN (no escalation loop)
            healthy_ram_mod_swap = MemFacts(
                mem_total_bytes=100 * GIB,
                mem_available_bytes=35 * GIB,  # 35% avail (>= 25%)
                swap_total_bytes=100 * GIB,
                swap_free_bytes=55 * GIB,  # 45% swap used
                swap_is_zram=True,
            )
            for cycle_idx in range(3):
                r_ok = run_autonomic_cycle(
                    host="h1", now_ts=NOW_TS + cycle_idx * 120, mem_facts=healthy_ram_mod_swap,
                    oom_log_lines=(), pin_register_paths=(pins,), local_pins_path=base / "x.json",
                    disk_facts=_clean_disk(), process_facts=(), proc_root=proc, state_path=state_file,
                )
                self.assertEqual(r_ok["status"], STATUS_GREEN)
                self.assertFalse(r_ok["escalate"])
                self.assertEqual(r_ok["consecutive_unhealed"], 0)
                self.assertNotIn("swap_usage_high", {f["code"] for f in r_ok["findings"]})

            # (b) 45% swap with 15% MemAvailable -> DOES trigger swap_usage_high
            low_ram_mod_swap = MemFacts(
                mem_total_bytes=100 * GIB,
                mem_available_bytes=15 * GIB,  # 15% avail (< 25%)
                swap_total_bytes=100 * GIB,
                swap_free_bytes=55 * GIB,  # 45% swap used
            )
            r_low = run_autonomic_cycle(
                host="h1", now_ts=NOW_TS, mem_facts=low_ram_mod_swap, oom_log_lines=(),
                pin_register_paths=(pins,), local_pins_path=base / "x.json",
                disk_facts=_clean_disk(), process_facts=(), proc_root=proc,
            )
            self.assertEqual(r_low["status"], STATUS_DEGRADED)
            self.assertIn("swap_usage_high", {f["code"] for f in r_low["findings"]})

            # (c) >= 75% swap triggers swap_usage_high even with healthy RAM (35% avail),
            #     and >= 90% swap triggers swap_usage_critical even with healthy RAM.
            healthy_ram_high_swap = MemFacts(
                mem_total_bytes=100 * GIB,
                mem_available_bytes=35 * GIB,
                swap_total_bytes=100 * GIB,
                swap_free_bytes=25 * GIB,  # 75% used
            )
            r_high = run_autonomic_cycle(
                host="h1", now_ts=NOW_TS, mem_facts=healthy_ram_high_swap, oom_log_lines=(),
                pin_register_paths=(pins,), local_pins_path=base / "x.json",
                disk_facts=_clean_disk(), process_facts=(), proc_root=proc,
            )
            self.assertEqual(r_high["status"], STATUS_DEGRADED)
            self.assertIn("swap_usage_high", {f["code"] for f in r_high["findings"]})
            swap_f = [f for f in r_high["findings"] if f["code"] == "swap_usage_high"][0]
            self.assertEqual(swap_f["detail"]["effective_threshold_pct"], 75.0)
            self.assertTrue(swap_f["detail"]["healthy_ram_relaxed"])

            healthy_ram_crit_swap = MemFacts(
                mem_total_bytes=100 * GIB,
                mem_available_bytes=35 * GIB,
                swap_total_bytes=100 * GIB,
                swap_free_bytes=10 * GIB,  # 90% used
            )
            r_crit = run_autonomic_cycle(
                host="h1", now_ts=NOW_TS, mem_facts=healthy_ram_crit_swap, oom_log_lines=(),
                pin_register_paths=(pins,), local_pins_path=base / "x.json",
                disk_facts=_clean_disk(), process_facts=(), proc_root=proc,
            )
            self.assertEqual(r_crit["status"], STATUS_CRITICAL)
            self.assertTrue(r_crit["escalate"])
            self.assertIn("swap_usage_critical", {f["code"] for f in r_crit["findings"]})

            # Active OOM kill disables healthy-RAM swap relaxation at 45% swap
            r_oom = run_autonomic_cycle(
                host="h1", now_ts=NOW_TS, mem_facts=healthy_ram_mod_swap,
                oom_log_lines=[
                    "2026-12-29T21:15:00Z host kernel: Out of memory: Killed process 999 (scratch-worker) anon-rss:512000kB"
                ],
                pin_register_paths=(pins,), local_pins_path=base / "x.json",
                disk_facts=_clean_disk(), process_facts=(), proc_root=proc,
            )
            self.assertEqual(r_oom["status"], STATUS_DEGRADED)
            codes_oom = {f["code"] for f in r_oom["findings"]}
            self.assertIn("oom_kill_service", codes_oom)
            self.assertIn("swap_usage_high", codes_oom)

            # Explicit threshold overrides behave predictably
            r_override_raise = run_autonomic_cycle(
                host="h1", now_ts=NOW_TS, mem_facts=healthy_ram_high_swap, oom_log_lines=(),
                thresholds=AutonomicThresholds(swap_warn_pct=80.0, swap_crit_pct=95.0),
                pin_register_paths=(pins,), local_pins_path=base / "x.json",
                disk_facts=_clean_disk(), process_facts=(), proc_root=proc,
            )
            self.assertEqual(r_override_raise["status"], STATUS_GREEN)

            r_override_strict = run_autonomic_cycle(
                host="h1", now_ts=NOW_TS, mem_facts=healthy_ram_mod_swap, oom_log_lines=(),
                thresholds=AutonomicThresholds(swap_healthy_ram_pct=101.0),
                pin_register_paths=(pins,), local_pins_path=base / "x.json",
                disk_facts=_clean_disk(), process_facts=(), proc_root=proc,
            )
            self.assertEqual(r_override_strict["status"], STATUS_DEGRADED)
            self.assertIn("swap_usage_high", {f["code"] for f in r_override_strict["findings"]})

    def test_tmp_tmpfs_pressure_visibility_and_proc_helpers(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            pins = _make_pins(base)
            proc = _make_fake_proc(base)

            # /tmp tmpfs at 35% -> GREEN, surfaced in metrics & summary
            tmp_ok = MemFacts(
                mem_total_bytes=16 * GIB,
                mem_available_bytes=10 * GIB,
                tmp_used_bytes=35 * MIB,
                tmp_total_bytes=100 * MIB,
                tmp_is_tmpfs=True,
            )
            r_ok = run_autonomic_cycle(
                host="h1", now_ts=NOW_TS, mem_facts=tmp_ok, oom_log_lines=(),
                pin_register_paths=(pins,), local_pins_path=base / "x.json",
                disk_facts=_clean_disk(), process_facts=(), proc_root=proc,
            )
            self.assertEqual(r_ok["status"], STATUS_GREEN)
            self.assertEqual(r_ok["sensors"]["ram_swap_tmpfs"]["metrics"]["tmp_used_pct"], 35.0)
            self.assertIn("/tmp tmpfs 35.0% used", r_ok["summary"])

            # /tmp tmpfs >= 45% -> DEGRADED (tmp_tmpfs_usage_high)
            tmp_warn = MemFacts(
                mem_total_bytes=16 * GIB,
                mem_available_bytes=10 * GIB,
                tmp_used_bytes=50 * MIB,
                tmp_total_bytes=100 * MIB,
                tmp_is_tmpfs=True,
            )
            r_warn = run_autonomic_cycle(
                host="h1", now_ts=NOW_TS, mem_facts=tmp_warn, oom_log_lines=(),
                pin_register_paths=(pins,), local_pins_path=base / "x.json",
                disk_facts=_clean_disk(), process_facts=(), proc_root=proc,
            )
            self.assertEqual(r_warn["status"], STATUS_DEGRADED)
            self.assertIn("tmp_tmpfs_usage_high", {f["code"] for f in r_warn["findings"]})

            # /tmp tmpfs >= 80% -> CRITICAL (tmp_tmpfs_usage_critical)
            tmp_crit = MemFacts(
                mem_total_bytes=16 * GIB,
                mem_available_bytes=10 * GIB,
                tmp_used_bytes=85 * MIB,
                tmp_total_bytes=100 * MIB,
                tmp_is_tmpfs=True,
            )
            r_crit = run_autonomic_cycle(
                host="h1", now_ts=NOW_TS, mem_facts=tmp_crit, oom_log_lines=(),
                pin_register_paths=(pins,), local_pins_path=base / "x.json",
                disk_facts=_clean_disk(), process_facts=(), proc_root=proc,
            )
            self.assertEqual(r_crit["status"], STATUS_CRITICAL)
            self.assertTrue(r_crit["escalate"])
            self.assertIn("tmp_tmpfs_usage_critical", {f["code"] for f in r_crit["findings"]})

            # Non-tmpfs /tmp at 90% does NOT fire tmp_tmpfs_usage_*
            tmp_disk = MemFacts(
                mem_total_bytes=16 * GIB,
                mem_available_bytes=10 * GIB,
                tmp_used_bytes=90 * MIB,
                tmp_total_bytes=100 * MIB,
                tmp_is_tmpfs=False,
            )
            r_disk = run_autonomic_cycle(
                host="h1", now_ts=NOW_TS, mem_facts=tmp_disk, oom_log_lines=(),
                pin_register_paths=(pins,), local_pins_path=base / "x.json",
                disk_facts=_clean_disk(), process_facts=(), proc_root=proc,
            )
            self.assertEqual(r_disk["status"], STATUS_GREEN)

            # Synthetic /proc/swaps and /proc/mounts helpers
            swaps_zram = base / "swaps_zram"
            swaps_zram.write_text(
                "Filename\tType\tSize\tUsed\tPriority\n"
                "/dev/zram0 partition 8388604 3500000 100\n",
                encoding="utf-8",
            )
            swaps_disk = base / "swaps_disk"
            swaps_disk.write_text(
                "Filename\tType\tSize\tUsed\tPriority\n"
                "/swapfile file 8388604 100000 10\n",
                encoding="utf-8",
            )
            self.assertTrue(autonomic._detect_zram_swap(swaps_zram))
            self.assertFalse(autonomic._detect_zram_swap(swaps_disk))

            mounts_file = base / "mounts"
            mounts_file.write_text(
                "/dev/nvme0n1p2 / btrfs rw 0 0\n"
                f"tmpfs {os.path.realpath(base)} tmpfs rw,nosuid,nodev 0 0\n",
                encoding="utf-8",
            )
            self.assertTrue(autonomic._path_is_tmpfs(base, mounts_file))
            mounts_root_only = base / "mounts_root_only"
            mounts_root_only.write_text("/dev/nvme0n1p2 / btrfs rw 0 0\n", encoding="utf-8")
            self.assertFalse(autonomic._path_is_tmpfs(base, mounts_root_only))


class SafeReaperInvariantsTests(unittest.TestCase):
    def test_pid_is_alive_treats_eperm_as_alive_and_esrch_as_dead(self) -> None:
        with mock.patch("os.kill", side_effect=PermissionError(errno.EPERM, "Operation not permitted")):
            self.assertTrue(pid_is_alive(12345))
        with mock.patch("os.kill", side_effect=ProcessLookupError(errno.ESRCH, "No such process")):
            self.assertFalse(pid_is_alive(12345))
        with mock.patch("os.kill", return_value=None):
            self.assertTrue(pid_is_alive(12345))
        self.assertFalse(pid_is_alive(0))
        self.assertFalse(pid_is_alive(-5))

    def test_reaper_safety_live_postmaster_open_fd_cwd_maps_symlink_and_dead_reap(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            shm = base / "shm"
            shm.mkdir()
            proc = _make_fake_proc(base)

            # 1. Dead eligible dirs matching all 3 patterns (> 1800s old) -> MUST be reaped
            dead_ci = _make_aged_dir(shm, "os-ci-dead-1", age_sec=2400, size_bytes=2048)
            dead_pg = _make_aged_dir(shm, "agency-os-pg16-dead-2", age_sec=2400, size_bytes=2048)
            (dead_pg / "postmaster.pid").write_text("999999\n/tmp/pg\n", encoding="utf-8")
            os.utime(dead_pg / "postmaster.pid", (NOW_TS - 2400, NOW_TS - 2400))
            os.utime(dead_pg, (NOW_TS - 2400, NOW_TS - 2400))
            dead_trace = _make_aged_dir(shm, "ci-trace-dead-3", age_sec=3600, size_bytes=1024)

            # 2. Too young (< 1800s) -> MUST NOT be deleted
            young_ci = _make_aged_dir(shm, "os-ci-young", age_sec=300)

            # 3. Unrelated dir -> MUST NOT be deleted
            unrelated = _make_aged_dir(shm, "keep-me-forever", age_sec=9999)

            # 4. Live postmaster.pid -> MUST NOT be deleted
            live_pg = _make_aged_dir(shm, "agency-os-pg16-live", age_sec=3600)
            (live_pg / "postmaster.pid").write_text("424242\n", encoding="utf-8")
            os.utime(live_pg / "postmaster.pid", (NOW_TS - 3600, NOW_TS - 3600))
            os.utime(live_pg, (NOW_TS - 3600, NOW_TS - 3600))

            # 5. Corrupt/unparseable postmaster.pid -> FAIL CLOSED (MUST NOT be deleted)
            corrupt_pg = _make_aged_dir(shm, "agency-os-pg16-corrupt", age_sec=3600)
            (corrupt_pg / "postmaster.pid").write_text("not-a-pid\n", encoding="utf-8")
            os.utime(corrupt_pg / "postmaster.pid", (NOW_TS - 3600, NOW_TS - 3600))
            os.utime(corrupt_pg, (NOW_TS - 3600, NOW_TS - 3600))

            # 6. Open /proc/<pid>/fd reference -> MUST NOT be deleted
            open_fd_dir = _make_aged_dir(shm, "os-ci-open-fd", age_sec=3600)
            p_fd = proc / "20001" / "fd"
            p_fd.mkdir(parents=True)
            os.symlink(str(open_fd_dir / "payload.bin"), p_fd / "3")

            # 7. Live /proc/<pid>/cwd reference -> MUST NOT be deleted
            open_cwd_dir = _make_aged_dir(shm, "ci-trace-open-cwd", age_sec=3600)
            p_cwd = proc / "20002"
            p_cwd.mkdir(parents=True)
            os.symlink(str(open_cwd_dir), p_cwd / "cwd")

            # 8. Live /proc/<pid>/maps reference -> MUST NOT be deleted
            open_maps_dir = _make_aged_dir(shm, "os-ci-open-maps", age_sec=3600)
            p_maps = proc / "20003"
            p_maps.mkdir(parents=True)
            (p_maps / "maps").write_text(
                f"7f000000-7f001000 r--p 00000000 00:1a 123 {open_maps_dir}/payload.bin\n",
                encoding="utf-8",
            )

            # 9. Symlink escape attempt -> NEVER follow or delete symlink OR target!
            victim = _make_aged_dir(base, "sacred-victim", age_sec=9999)
            sym_escape = shm / "os-ci-symlink-escape"
            os.symlink(victim, sym_escape)

            def fake_pid_alive(pid: int) -> bool:
                return pid == 424242

            # First verify dry_run deletes NOTHING
            dry = reap_dead_ephemeral_dirs(
                roots=(shm,),
                max_age_sec=1800,
                now_ts=NOW_TS,
                dry_run=True,
                proc_root=proc,
                pid_alive_fn=fake_pid_alive,
            )
            self.assertEqual(len(dry["actions"]), 3)
            self.assertTrue(all(not a["applied"] for a in dry["actions"]))
            self.assertTrue(dead_ci.exists() and dead_pg.exists() and dead_trace.exists())

            # Now real heal
            res = reap_dead_ephemeral_dirs(
                roots=(shm,),
                max_age_sec=1800,
                now_ts=NOW_TS,
                dry_run=False,
                proc_root=proc,
                pid_alive_fn=fake_pid_alive,
            )
            self.assertTrue(res["ok"])
            reaped_paths = {a["path"] for a in res["actions"] if a["applied"]}
            self.assertEqual(reaped_paths, {str(dead_ci), str(dead_pg), str(dead_trace)})
            self.assertFalse(dead_ci.exists())
            self.assertFalse(dead_pg.exists())
            self.assertFalse(dead_trace.exists())

            # Every protected / live / symlink target MUST remain untouched!
            for preserved in (young_ci, unrelated, live_pg, corrupt_pg, open_fd_dir, open_cwd_dir, open_maps_dir, victim):
                self.assertTrue(preserved.is_dir(), f"MUST NOT delete {preserved}")
            self.assertTrue(sym_escape.is_symlink(), "Symlink candidate must not be unlinked or followed")

            skipped_reasons = {s["path"]: s["reason"] for s in res["skipped"]}
            self.assertEqual(skipped_reasons[str(young_ci)], "too_young")
            self.assertEqual(skipped_reasons[str(live_pg)], "live_postmaster_pid")
            self.assertEqual(skipped_reasons[str(corrupt_pg)], "postmaster_pid_unreadable")
            self.assertEqual(skipped_reasons[str(open_fd_dir)], "live_proc_reference")
            self.assertEqual(skipped_reasons[str(open_cwd_dir)], "live_proc_reference")
            self.assertEqual(skipped_reasons[str(open_maps_dir)], "live_proc_reference")
            self.assertEqual(skipped_reasons[str(sym_escape)], "symlink_refused")

    def test_reaper_fails_closed_when_proc_unavailable(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            shm = base / "shm"
            shm.mkdir()
            dead_ci = _make_aged_dir(shm, "os-ci-would-reap", age_sec=5000)

            res = reap_dead_ephemeral_dirs(
                roots=(shm,),
                max_age_sec=1800,
                now_ts=NOW_TS,
                dry_run=False,
                proc_root=base / "nonexistent-proc",
            )
            self.assertFalse(res["ok"])
            self.assertTrue(dead_ci.exists(), "Must fail closed and refuse deletion without /proc")

    def test_reaps_dead_ci_run_pg_shm_file_and_pnpm_store_and_enforces_safety(self) -> None:
        for pat in ("ci-run-*", "PostgreSQL.*", ".pnpm-store"):
            self.assertIn(pat, autonomic.DEFAULT_EPHEMERAL_PATTERNS)

        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            shm = base / "shm"
            tmp = base / "tmp"
            shm.mkdir()
            tmp.mkdir()
            proc = _make_fake_proc(base)

            def _make_aged_file(parent: Path, name: str, *, age_sec: int, size_bytes: int = 2048) -> Path:
                p = parent / name
                p.write_bytes(b"s" * size_bytes)
                old_m = NOW_TS - age_sec
                os.utime(p, (old_m, old_m))
                return p

            # 1. Dead eligible entries -> MUST be reaped
            dead_ci_run = _make_aged_dir(shm, "ci-run-dead12", age_sec=2400, size_bytes=2048)
            dead_pg_shm = _make_aged_file(shm, "PostgreSQL.1234567890", age_sec=2400, size_bytes=4096)
            dead_pnpm = _make_aged_dir(tmp, ".pnpm-store", age_sec=2400, size_bytes=8192)

            # 2. Fresh entries -> skipped (too_young)
            young_pg_shm = _make_aged_file(shm, "PostgreSQL.99999", age_sec=300)
            young_ci_run = _make_aged_dir(shm, "ci-run-young", age_sec=300)

            # 3. Wrong types -> refused
            pg_wrong_dir = _make_aged_dir(shm, "PostgreSQL.notfile", age_sec=3600)
            pnpm_wrong_file = _make_aged_file(shm, ".pnpm-store", age_sec=3600)

            # 4. Symlinks -> refused, target intact
            victim = _make_aged_file(base, "victim-shm", age_sec=9999)
            sym_pg = shm / "PostgreSQL.symlink1"
            os.symlink(victim, sym_pg)

            # Dry-run previews exact action types without deleting
            dry = reap_dead_ephemeral_dirs(
                roots=(shm, tmp),
                max_age_sec=1800,
                now_ts=NOW_TS,
                dry_run=True,
                proc_root=proc,
            )
            dry_actions = {a["path"]: a["action"] for a in dry["actions"]}
            self.assertEqual(dry_actions.get(str(dead_ci_run)), "reap_ephemeral_dir")
            self.assertEqual(dry_actions.get(str(dead_pg_shm)), "reap_ephemeral_file")
            self.assertEqual(dry_actions.get(str(dead_pnpm)), "reap_ephemeral_dir")
            self.assertTrue(all(not a["applied"] for a in dry["actions"]))

            # Apply reaps all 3 dead entries and holds everything else
            res = reap_dead_ephemeral_dirs(
                roots=(shm, tmp),
                max_age_sec=1800,
                now_ts=NOW_TS,
                dry_run=False,
                proc_root=proc,
            )
            self.assertTrue(res["ok"])
            reaped = {a["path"]: a["action"] for a in res["actions"] if a["applied"]}
            self.assertEqual(
                reaped,
                {
                    str(dead_ci_run): "reap_ephemeral_dir",
                    str(dead_pg_shm): "reap_ephemeral_file",
                    str(dead_pnpm): "reap_ephemeral_dir",
                },
            )
            self.assertFalse(dead_ci_run.exists())
            self.assertFalse(dead_pg_shm.exists())
            self.assertFalse(dead_pnpm.exists())
            self.assertTrue(young_pg_shm.is_file())
            self.assertTrue(young_ci_run.is_dir())
            self.assertTrue(pg_wrong_dir.is_dir())
            self.assertTrue(pnpm_wrong_file.is_file())
            self.assertTrue(sym_pg.is_symlink())
            self.assertTrue(victim.is_file())

            skipped = {s["path"]: s["reason"] for s in res["skipped"]}
            self.assertEqual(skipped[str(young_pg_shm)], "too_young")
            self.assertEqual(skipped[str(young_ci_run)], "too_young")
            self.assertEqual(skipped[str(pg_wrong_dir)], "not_regular_file")
            self.assertEqual(skipped[str(pnpm_wrong_file)], "not_a_directory")
            self.assertEqual(skipped[str(sym_pg)], "symlink_refused")

    def test_pg_shm_held_by_fd_maps_and_live_postgres_pid_and_pnpm_by_cmdline(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            shm = base / "shm"
            tmp = base / "tmp"
            shm.mkdir()
            tmp.mkdir()

            pg_shm = shm / "PostgreSQL.42424242"
            pg_shm.write_bytes(b"p" * 4096)
            os.utime(pg_shm, (NOW_TS - 3600, NOW_TS - 3600))
            pnpm = _make_aged_dir(tmp, ".pnpm-store", age_sec=1200, size_bytes=2048)  # 20m

            # A. Critical window (600s) MUST still hold .pnpm-store < 1800s!
            proc_empty = _make_fake_proc(base / "p-empty")
            r_crit = reap_dead_ephemeral_dirs(
                roots=(tmp,), max_age_sec=600, now_ts=NOW_TS, proc_root=proc_empty
            )
            self.assertTrue(pnpm.is_dir())
            self.assertEqual(r_crit["skipped"][0]["reason"], "too_young")
            self.assertEqual(r_crit["skipped"][0]["max_age_sec"], 1800)

            # B. Live /proc/<pid>/cmdline reference holds aged .pnpm-store
            os.utime(pnpm, (NOW_TS - 3600, NOW_TS - 3600))
            os.utime(pnpm / "payload.bin", (NOW_TS - 3600, NOW_TS - 3600))
            proc_cmd = _make_fake_proc(base / "p-cmd")
            (proc_cmd / "30001").mkdir()
            (proc_cmd / "30001" / "cmdline").write_bytes(
                f"node\x00pnpm\x00--store-dir={pnpm}\x00install\x00".encode("utf-8")
            )
            r_cmd = reap_dead_ephemeral_dirs(
                roots=(tmp,), max_age_sec=1800, now_ts=NOW_TS, proc_root=proc_cmd
            )
            self.assertTrue(pnpm.is_dir())
            self.assertEqual(r_cmd["skipped"][0]["reason"], "live_proc_reference")
            self.assertEqual(r_cmd["skipped"][0]["detail"]["kind"], "cmdline")

            # C. Live /proc/<pid>/fd holds PostgreSQL.* file
            proc_fd = _make_fake_proc(base / "p-fd")
            (proc_fd / "30002" / "fd").mkdir(parents=True)
            os.symlink(str(pg_shm), proc_fd / "30002" / "fd" / "7")
            r_fd = reap_dead_ephemeral_dirs(
                roots=(shm,), max_age_sec=1800, now_ts=NOW_TS, proc_root=proc_fd
            )
            self.assertTrue(pg_shm.is_file())
            self.assertEqual(r_fd["skipped"][0]["reason"], "live_proc_reference")

            # D. Live /proc/<pid>/maps (with (deleted) suffix) holds PostgreSQL.* file
            proc_maps = _make_fake_proc(base / "p-maps")
            (proc_maps / "30003").mkdir()
            (proc_maps / "30003" / "maps").write_text(
                f"7f000000-7f001000 rw-s 00000000 00:1a 99 {pg_shm} (deleted)\n",
                encoding="utf-8",
            )
            r_maps = reap_dead_ephemeral_dirs(
                roots=(shm,), max_age_sec=1800, now_ts=NOW_TS, proc_root=proc_maps
            )
            self.assertTrue(pg_shm.is_file())
            self.assertEqual(r_maps["skipped"][0]["reason"], "live_proc_reference")

            # E. Live postgres PID via comm holds PostgreSQL.* file even with 0 fd/maps refs
            proc_pg_comm = _make_fake_proc(base / "p-pg-comm")
            (proc_pg_comm / "30004").mkdir()
            (proc_pg_comm / "30004" / "comm").write_text("postgres\n", encoding="utf-8")
            r_pg_comm = reap_dead_ephemeral_dirs(
                roots=(shm,), max_age_sec=1800, now_ts=NOW_TS, proc_root=proc_pg_comm
            )
            self.assertTrue(pg_shm.is_file())
            self.assertEqual(r_pg_comm["skipped"][0]["reason"], "live_postgres_pid")

            # F. Live postgres PID via cmdline argv[0] holds PostgreSQL.* file
            proc_pg_cmd = _make_fake_proc(base / "p-pg-cmd")
            (proc_pg_cmd / "30005").mkdir()
            (proc_pg_cmd / "30005" / "comm").write_text("wrapper\n", encoding="utf-8")
            (proc_pg_cmd / "30005" / "cmdline").write_bytes(
                b"/usr/lib/postgresql/16/bin/postgres\x00-D\x00/var/lib/pg\x00"
            )
            r_pg_cmd = reap_dead_ephemeral_dirs(
                roots=(shm,), max_age_sec=1800, now_ts=NOW_TS, proc_root=proc_pg_cmd
            )
            self.assertTrue(pg_shm.is_file())
            self.assertEqual(r_pg_cmd["skipped"][0]["reason"], "live_postgres_pid")

            # G. PermissionError reading comm fails closed
            real_read_text = Path.read_text

            def _deny_comm(self_p: Path, *args: object, **kwargs: object) -> str:
                if self_p.name == "comm" and self_p.parent.name == "30006":
                    raise PermissionError(errno.EACCES, "Permission denied")
                return real_read_text(self_p, *args, **kwargs)  # type: ignore[arg-type]

            proc_perm = _make_fake_proc(base / "p-perm")
            (proc_perm / "30006").mkdir()
            (proc_perm / "30006" / "comm").write_text("other\n", encoding="utf-8")
            with mock.patch.object(Path, "read_text", _deny_comm):
                r_perm = reap_dead_ephemeral_dirs(
                    roots=(shm,), max_age_sec=1800, now_ts=NOW_TS, proc_root=proc_perm
                )
            self.assertTrue(pg_shm.is_file())
            self.assertEqual(r_perm["skipped"][0]["reason"], "comm_permission_denied")

    def test_pg_shm_per_segment_reap_with_live_postgres_and_fail_closed_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            shm = base / "shm"
            shm.mkdir()

            def _make_pg_shm(name: str, age_sec: int, size_bytes: int = 4096) -> Path:
                p = shm / name
                p.write_bytes(b"p" * size_bytes)
                os.chmod(p, 0o600)
                old_m = NOW_TS - age_sec
                os.utime(p, (old_m, old_m))
                return p

            live_mapped = _make_pg_shm("PostgreSQL.111111", age_sec=7200)
            live_fd = _make_pg_shm("PostgreSQL.222222", age_sec=7200)
            young_orphan = _make_pg_shm("PostgreSQL.333333", age_sec=300)
            dead_orphan = _make_pg_shm("PostgreSQL.999999", age_sec=7200, size_bytes=8192)

            # Standing live postgres PID with readable /proc/<pid>/maps mapping ONLY PostgreSQL.111111,
            # plus another live PID holding PostgreSQL.222222 open in /proc/<pid>/fd.
            proc = _make_fake_proc(base / "p-live-pg")
            (proc / "40001").mkdir()
            (proc / "40001" / "comm").write_text("postgres\n", encoding="utf-8")
            (proc / "40001" / "maps").write_text(
                f"fffee4e94000-fffee4ea0000 rw-s 00000000 00:1d 61971004 {live_mapped}\n",
                encoding="utf-8",
            )
            (proc / "40002" / "fd").mkdir(parents=True)
            (proc / "40002" / "comm").write_text("postgres\n", encoding="utf-8")
            (proc / "40002" / "maps").write_text("", encoding="utf-8")
            os.symlink(str(live_fd), proc / "40002" / "fd" / "5")

            res = reap_dead_ephemeral_dirs(
                roots=(shm,), max_age_sec=1800, now_ts=NOW_TS, dry_run=False, proc_root=proc
            )
            self.assertTrue(res["ok"])
            reaped_paths = {a["path"] for a in res["actions"] if a["applied"]}
            self.assertEqual(reaped_paths, {str(dead_orphan)})
            self.assertFalse(dead_orphan.exists(), "Unreferenced aged PostgreSQL.* must be reaped")
            self.assertTrue(live_mapped.is_file(), "Live mapped PostgreSQL.* must be preserved")
            self.assertTrue(live_fd.is_file(), "Live fd-open PostgreSQL.* must be preserved")
            self.assertTrue(young_orphan.is_file(), "Young PostgreSQL.* must respect age threshold")

            skipped = {s["path"]: s["reason"] for s in res["skipped"]}
            self.assertEqual(skipped[str(live_mapped)], "live_proc_reference")
            self.assertEqual(skipped[str(live_fd)], "live_proc_reference")
            self.assertEqual(skipped[str(young_orphan)], "too_young")

            # Fail-closed fallback: if live postgres PID's /proc/<pid>/maps raises PermissionError,
            # an unreferenced aged segment is conservatively preserved.
            orphan2 = _make_pg_shm("PostgreSQL.777777", age_sec=7200)
            proc_unreadable = _make_fake_proc(base / "p-unreadable-maps")
            (proc_unreadable / "40003").mkdir()
            (proc_unreadable / "40003" / "comm").write_text("postgres\n", encoding="utf-8")
            maps_p = proc_unreadable / "40003" / "maps"
            maps_p.write_text("", encoding="utf-8")
            real_open = open

            def _deny_maps(path: object, *args: object, **kwargs: object) -> object:
                if Path(str(path)) == maps_p:
                    raise PermissionError(errno.EACCES, "Permission denied")
                return real_open(path, *args, **kwargs)  # type: ignore[call-overload]

            with mock.patch("builtins.open", side_effect=_deny_maps):
                r_denied = reap_dead_ephemeral_dirs(
                    roots=(shm,), max_age_sec=1800, now_ts=NOW_TS, dry_run=False, proc_root=proc_unreadable
                )
            self.assertTrue(orphan2.is_file(), "Unreadable postgres maps must fail closed and preserve segment")
            denied_skipped = {s["path"]: s["reason"] for s in r_denied["skipped"]}
            self.assertEqual(denied_skipped[str(orphan2)], "live_postgres_maps_unreadable")

    def test_critical_pressure_uses_600s_reap_window(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            shm = base / "shm"
            shm.mkdir()
            proc = _make_fake_proc(base)
            pins = _make_pins(base)

            # 900s old: too young for normal 1800s window, eligible for critical 600s window!
            mid_aged = _make_aged_dir(shm, "os-ci-mid-age", age_sec=900, size_bytes=4096)

            # Under normal pressure -> skipped
            r_norm = run_autonomic_cycle(
                host="h1", now_ts=NOW_TS, heal=True, mem_facts=_clean_mem(),
                oom_log_lines=(), pin_register_paths=(pins,), local_pins_path=base / "x.json",
                disk_facts=_clean_disk(), process_facts=(), proc_root=proc, reap_roots=(shm,),
            )
            self.assertTrue(mid_aged.exists())
            self.assertEqual(r_norm["sensors"]["reaper"]["max_age_sec"], 1800)

            # Under critical swap pressure (>= 90% even with healthy RAM) -> 600s window reaps it!
            crit_mem = MemFacts(
                mem_total_bytes=16 * GIB, mem_available_bytes=8 * GIB,
                swap_total_bytes=10 * GIB, swap_free_bytes=1 * GIB,  # 90% swap
            )
            r_crit = run_autonomic_cycle(
                host="h1", now_ts=NOW_TS, heal=True, mem_facts=crit_mem,
                oom_log_lines=(), pin_register_paths=(pins,), local_pins_path=base / "x.json",
                disk_facts=_clean_disk(), process_facts=(), proc_root=proc, reap_roots=(shm,),
            )
            self.assertFalse(mid_aged.exists())
            self.assertEqual(r_crit["sensors"]["reaper"]["max_age_sec"], 600)
            self.assertEqual(r_crit["status"], STATUS_CRITICAL)  # Swap still critical -> never fake HEALED


class Sensor2OomKillTests(unittest.TestCase):
    def test_oomd_and_kernel_oom_kills_fail_loud_with_service_ts_and_peak(self) -> None:
        lines = [
            "2026-12-29T21:10:05Z host systemd-oomd[420]: Killed /system.slice/siso-hosts-runner.service due to memory used (3.8G) / total (4.0G)",
            "2026-12-29T21:11:12Z host kernel: Out of memory: Killed process 8812 (postgres) total-vm:4194304kB, anon-rss:3145728kB, file-rss:0kB",
            "2026-12-29T21:12:00Z host systemd[1]: caddy.service: Failed with result 'oom-kill'.",
            "2026-12-29T21:12:01Z host systemd[1]: caddy.service: Consumed 1min 2s CPU time, 2.4G memory peak.",
            "2026-12-29T21:13:00Z host systemd-oomd[420]: Killed /user.slice/app.slice/t3code.service due to memory used (5.1G) / total (6.0G)",
        ]
        events = parse_oom_events(
            lines,
            critical_services=(*autonomic.DEFAULT_CRITICAL_SERVICES, "t3code"),
        )
        self.assertEqual(len(events), 4)
        by_svc = {e["service"]: e for e in events}

        self.assertEqual(by_svc["siso-hosts-runner.service"]["timestamp"], "2026-12-29T21:10:05Z")
        self.assertEqual(by_svc["siso-hosts-runner.service"]["memory_peak"], "3.8G")
        self.assertTrue(by_svc["siso-hosts-runner.service"]["critical_match"])

        self.assertIn("3072.0 MiB", by_svc["postgres"]["memory_peak"])
        self.assertTrue(by_svc["postgres"]["critical_match"])

        self.assertEqual(by_svc["caddy.service"]["memory_peak"], "2.4G")
        self.assertTrue(by_svc["caddy.service"]["critical_match"])

        self.assertEqual(by_svc["t3code.service"]["memory_peak"], "5.1G")
        self.assertTrue(by_svc["t3code.service"]["critical_match"])

        # Non-critical service OOM kill is STILL DEGRADED (never silent)
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            pins = _make_pins(base)
            res = run_autonomic_cycle(
                host="h1", now_ts=NOW_TS, mem_facts=_clean_mem(),
                oom_log_lines=[
                    "2026-12-29T21:15:00Z host kernel: Out of memory: Killed process 999 (scratch-worker) anon-rss:512000kB"
                ],
                pin_register_paths=(pins,), local_pins_path=base / "x.json",
                disk_facts=_clean_disk(), process_facts=(), proc_root=_make_fake_proc(base),
            )
            self.assertEqual(res["status"], STATUS_DEGRADED)
            self.assertEqual(res["findings"][0]["code"], "oom_kill_service")
            self.assertEqual(res["findings"][0]["detail"]["service"], "scratch-worker")


    def test_dmesg_fallback_keeps_the_lookback_window(self) -> None:
        calls = []

        def slow_journal(cmd, **_kwargs):
            calls.append(cmd)
            if cmd[0] == "journalctl":
                raise subprocess.TimeoutExpired(cmd, 3.0)
            return subprocess.CompletedProcess(cmd, 0, "[Mon Jan  1 00:00:01 2026] oom-kill:task=node\n", "")

        with mock.patch.object(autonomic.platform, "system", return_value="Linux"), \
                mock.patch.object(autonomic.shutil, "which", side_effect=lambda name: f"/usr/bin/{name}"), \
                mock.patch.object(autonomic.subprocess, "run", side_effect=slow_journal):
            lines, source, error = autonomic.collect_oom_log_lines(lookback_seconds=900)
        self.assertEqual((len(lines), source, error), (1, "dmesg", None))
        self.assertEqual([cmd[0] for cmd in calls], ["journalctl", "dmesg"])
        self.assertEqual(calls[1][calls[1].index("--since") + 1], "-900s")


class Sensor3HostHygieneTests(unittest.TestCase):
    def test_missing_move_pins_expected_file_low_disk_and_zombie_ci(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            proc = _make_fake_proc(base)

            missing_pins = base / "missing-move-pins.md"
            missing_dispatch = base / "fast-dispatch.mjs"
            corrupt_local_pins = base / "pins.json"
            corrupt_local_pins.write_text("{broken json", encoding="utf-8")

            res = run_autonomic_cycle(
                host="h1",
                now_ts=NOW_TS,
                mem_facts=_clean_mem(),
                oom_log_lines=(),
                pin_register_paths=(missing_pins,),
                local_pins_path=corrupt_local_pins,
                expected_files=(missing_dispatch,),
                disk_facts=DiskFacts(path="/", total_bytes=50 * GIB, used_bytes=46 * GIB, free_bytes=4 * GIB),
                process_facts=(
                    ProcessFacts(pid=5555, ppid=1234, state="Z", comm="actions-runner", cmdline="actions-runner"),
                ),
                proc_root=proc,
            )
            self.assertEqual(res["status"], STATUS_DEGRADED)
            codes = {f["code"] for f in res["findings"]}
            self.assertIn("missing_move_pins", codes)
            self.assertIn("corrupt_local_pins_json", codes)
            self.assertIn("missing_expected_file", codes)
            self.assertIn("root_disk_space_low", codes)
            self.assertIn("zombie_ci_processes", codes)
            # Every single finding MUST carry a concrete actionable_fix
            for f in res["findings"]:
                self.assertTrue(f["actionable_fix"], f"missing actionable_fix for {f['code']}")

            # Critical root disk (< 2 GiB) -> CRITICAL + escalate=True
            pins = _make_pins(base)
            res_crit = run_autonomic_cycle(
                host="h1",
                now_ts=NOW_TS,
                mem_facts=_clean_mem(),
                oom_log_lines=(),
                pin_register_paths=(pins,),
                local_pins_path=base / "no-pins.json",
                disk_facts=DiskFacts(path="/", total_bytes=100 * GIB, used_bytes=99 * GIB, free_bytes=1 * GIB),
                process_facts=(),
                proc_root=proc,
            )
            self.assertEqual(res_crit["status"], STATUS_CRITICAL)
            self.assertTrue(res_crit["escalate"])
            self.assertIn("root_disk_space_critical", {f["code"] for f in res_crit["findings"]})


class Sensor4SreAndExpiryTests(unittest.TestCase):
    def test_unconfigured_optional_never_fabricates_green_and_strict_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            pins = _make_pins(base)
            proc = _make_fake_proc(base)

            r_default = run_autonomic_cycle(
                host="h1", now_ts=NOW_TS, mem_facts=_clean_mem(), oom_log_lines=(),
                pin_register_paths=(pins,), local_pins_path=base / "x.json",
                disk_facts=_clean_disk(), process_facts=(), proc_root=proc,
            )
            sre_sec = r_default["sensors"]["sre_and_expiry"]
            self.assertEqual(sre_sec["status"], "not_configured")
            self.assertEqual(sre_sec["sre_guards"]["status"], "not_configured")
            self.assertEqual(sre_sec["expiry_inventory"]["status"], "not_configured")

            r_strict = run_autonomic_cycle(
                host="h1", now_ts=NOW_TS, mem_facts=_clean_mem(), oom_log_lines=(),
                pin_register_paths=(pins,), local_pins_path=base / "x.json",
                disk_facts=_clean_disk(), process_facts=(), proc_root=proc,
                strict_optional=True,
            )
            self.assertEqual(r_strict["status"], STATUS_DEGRADED)
            codes = {f["code"] for f in r_strict["findings"]}
            self.assertIn("sre_profile_unconfigured", codes)
            self.assertIn("expiry_inventory_unconfigured", codes)

    def test_composes_expiry_inventory_and_sre_report_faults(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            pins = _make_pins(base)
            proc = _make_fake_proc(base)

            expired_inv = {
                "schema": "siso.expiry-inventory/1",
                "assets": [
                    {
                        "id": "edge-tls-cert",
                        "kind": "tls_cert",
                        "owner": "platform-ops",
                        "rotation_runbook": "docs/runbooks/tls-rotate.md",
                        "expires_at": "2026-12-01T00:00:00Z",
                    }
                ],
            }
            failing_sre = {
                "ok": False,
                "status": "fail",
                "summary": "1 guard failed",
                "guards": {
                    "alert_channels": {
                        "ok": False,
                        "status": "fail",
                        "summary": "Deadman heartbeat stale",
                        "findings": [
                            {
                                "code": "deadman_heartbeat_stale",
                                "severity": "fail",
                                "subject": "deadman",
                                "message": "Deadman heartbeat is 1800s old.",
                                "fix": "Restart deadman publisher.",
                            }
                        ],
                    }
                },
            }

            res = run_autonomic_cycle(
                host="h1", now_ts=NOW_TS, mem_facts=_clean_mem(), oom_log_lines=(),
                pin_register_paths=(pins,), local_pins_path=base / "x.json",
                disk_facts=_clean_disk(), process_facts=(), proc_root=proc,
                sre_report=failing_sre,
                expiry_inventory=expired_inv,
            )
            self.assertEqual(res["status"], STATUS_CRITICAL)
            self.assertTrue(res["escalate"])
            codes = {f["code"] for f in res["findings"]}
            self.assertIn("sre_deadman_heartbeat_stale", codes)
            self.assertTrue(any(c.startswith("expiry_") for c in codes))

    def test_clean_sre_and_expiry_marks_sensor_ok_and_missing_explicit_paths_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            pins = _make_pins(base)
            proc = _make_fake_proc(base)

            clean_inv = {
                "schema": "siso.expiry-inventory/1",
                "assets": [
                    {
                        "id": "edge-tls-cert",
                        "kind": "tls_cert",
                        "owner": "platform-ops",
                        "rotation_runbook": "docs/runbooks/tls-rotate.md",
                        "expires_at": "2027-06-01T00:00:00Z",
                    }
                ],
            }
            clean_sre = {"ok": True, "status": "ok", "summary": "all guards ok", "guards": {}}

            ok_res = run_autonomic_cycle(
                host="h1", now_ts=NOW_TS, mem_facts=_clean_mem(), oom_log_lines=(),
                pin_register_paths=(pins,), local_pins_path=base / "x.json",
                disk_facts=_clean_disk(), process_facts=(), proc_root=proc,
                sre_report=clean_sre, expiry_inventory=clean_inv,
            )
            self.assertEqual(ok_res["status"], STATUS_GREEN)
            self.assertEqual(ok_res["sensors"]["sre_and_expiry"]["status"], "ok")

            missing_res = run_autonomic_cycle(
                host="h1", now_ts=NOW_TS, mem_facts=_clean_mem(), oom_log_lines=(),
                pin_register_paths=(pins,), local_pins_path=base / "x.json",
                disk_facts=_clean_disk(), process_facts=(), proc_root=proc,
                sre_profile_path=base / "missing-sre.json",
                expiry_inventory_path=base / "missing-expiry.json",
            )
            self.assertEqual(missing_res["status"], STATUS_DEGRADED)
            codes = {f["code"] for f in missing_res["findings"]}
            self.assertIn("sre_profile_missing", codes)
            self.assertIn("expiry_inventory_missing", codes)


class Sensor5HysteresisAndCliTests(unittest.TestCase):
    def test_hysteresis_1st_degraded_2nd_degraded_healed_reset_and_critical_immediate(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            pins = _make_pins(base)
            proc = _make_fake_proc(base)
            shm = base / "shm"
            shm.mkdir()
            state_file = base / "autonomic-health.json"

            # Plant a 600 MiB shm pressure fault with a dead ephemeral dir that can heal it
            shm_high = MemFacts(
                mem_total_bytes=16 * GIB,
                mem_available_bytes=8 * GIB,
                shm_used_bytes=600 * MIB,
            )

            # Cycle 1: DEGRADED (no --heal yet) -> consecutive_unhealed=1, escalate=False
            c1 = run_autonomic_cycle(
                host="h1", now_ts=NOW_TS, heal=False, mem_facts=shm_high, oom_log_lines=(),
                pin_register_paths=(pins,), local_pins_path=base / "x.json",
                disk_facts=_clean_disk(), process_facts=(), proc_root=proc,
                reap_roots=(shm,), state_path=state_file,
            )
            self.assertEqual(c1["status"], STATUS_DEGRADED)
            self.assertEqual(c1["consecutive_unhealed"], 1)
            self.assertFalse(c1["escalate"])
            self.assertTrue(state_file.is_file())
            # No stray temp files left behind by atomic write
            self.assertEqual([p.name for p in base.glob("*.tmp")], [])

            # Cycle 2: 2nd consecutive DEGRADED -> consecutive_unhealed=2, escalate=True!
            c2 = run_autonomic_cycle(
                host="h1", now_ts=NOW_TS + 120, heal=False, mem_facts=shm_high, oom_log_lines=(),
                pin_register_paths=(pins,), local_pins_path=base / "x.json",
                disk_facts=_clean_disk(), process_facts=(), proc_root=proc,
                reap_roots=(shm,), state_path=state_file,
            )
            self.assertEqual(c2["status"], STATUS_DEGRADED)
            self.assertEqual(c2["consecutive_unhealed"], 2)
            self.assertTrue(c2["escalate"])

            # Cycle 3: Plant dead dir and run --heal with post-heal collector confirming recovery -> HEALED resets counter!
            dead_dir = _make_aged_dir(shm, "os-ci-leaked", age_sec=3600, size_bytes=8192)
            c3 = run_autonomic_cycle(
                host="h1", now_ts=NOW_TS + 240, heal=True, mem_facts=shm_high,
                post_heal_mem_collector=lambda: (_clean_mem(), None),
                oom_log_lines=(), pin_register_paths=(pins,), local_pins_path=base / "x.json",
                disk_facts=_clean_disk(), process_facts=(), proc_root=proc,
                reap_roots=(shm,), state_path=state_file,
            )
            self.assertFalse(dead_dir.exists())
            self.assertEqual(c3["status"], STATUS_HEALED)
            self.assertEqual(c3["consecutive_unhealed"], 0)
            self.assertFalse(c3["escalate"])
            self.assertEqual(len(c3["actions_taken"]), 1)
            self.assertTrue(c3["actions_taken"][0]["applied"])

            # Cycle 4: CRITICAL immediately escalates even from consecutive_unhealed=0!
            c4 = run_autonomic_cycle(
                host="h1", now_ts=NOW_TS + 360, heal=False, mem_facts=_clean_mem(),
                oom_log_lines=[
                    "2026-12-29T22:00:00Z host systemd-oomd[1]: Killed /system.slice/siso-hosts-runner.service due to memory used (3.9G) / total (4.0G)"
                ],
                pin_register_paths=(pins,), local_pins_path=base / "x.json",
                disk_facts=_clean_disk(), process_facts=(), proc_root=proc,
                reap_roots=(shm,), state_path=state_file,
            )
            self.assertEqual(c4["status"], STATUS_CRITICAL)
            self.assertEqual(c4["consecutive_unhealed"], 1)
            self.assertTrue(c4["escalate"])

    def test_dry_run_does_not_mutate_state_file_and_exit_codes(self) -> None:
        self.assertEqual(exit_code_for_status(STATUS_GREEN), 0)
        self.assertEqual(exit_code_for_status(STATUS_HEALED), 0)
        self.assertEqual(exit_code_for_status(STATUS_DEGRADED), 1)
        self.assertEqual(exit_code_for_status(STATUS_CRITICAL), 2)

        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            pins = _make_pins(base)
            proc = _make_fake_proc(base)
            state_file = base / "state.json"
            out_file = base / "out.json"

            run_autonomic_cycle(
                host="h1", now_ts=NOW_TS, dry_run=True, mem_facts=_clean_mem(),
                oom_log_lines=(), pin_register_paths=(pins,), local_pins_path=base / "x.json",
                disk_facts=_clean_disk(), process_facts=(), proc_root=proc,
                state_path=state_file, out_path=out_file,
            )
            self.assertFalse(state_file.exists(), "--dry-run must not mutate --state")
            self.assertTrue(out_file.is_file(), "--out receipt must be written atomically")

    def test_corrupt_state_file_fails_closed_and_symlink_out_refused(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            pins = _make_pins(base)
            proc = _make_fake_proc(base)
            corrupt_state = base / "corrupt-state.json"
            corrupt_state.write_text("{not valid json", encoding="utf-8")

            res = run_autonomic_cycle(
                host="h1", now_ts=NOW_TS, mem_facts=_clean_mem(), oom_log_lines=(),
                pin_register_paths=(pins,), local_pins_path=base / "x.json",
                disk_facts=_clean_disk(), process_facts=(), proc_root=proc,
                state_path=corrupt_state,
            )
            self.assertEqual(res["status"], STATUS_DEGRADED)
            self.assertTrue(res["escalate"], "Corrupt state file must fail closed toward escalation")
            self.assertIn("corrupt_state_file", {f["code"] for f in res["findings"]})

            victim = base / "victim.txt"
            victim.write_text("keep", encoding="utf-8")
            sym_out = base / "sym-out.json"
            os.symlink(victim, sym_out)
            with self.assertRaises(ValueError):
                autonomic.atomic_write_json(sym_out, {"ok": True})
            self.assertEqual(victim.read_text(encoding="utf-8"), "keep")

    def test_cli_live_dry_run_and_check_exit_codes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            out_path = Path(td) / "autonomic-health.json"
            proc = subprocess.run(
                [sys.executable, "-B", str(CLI_BIN), "--live", "--dry-run", "--json", "--out", str(out_path)],
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            payload = json.loads(proc.stdout)
            self.assertEqual(payload["schema"], SCHEMA)
            self.assertIn(payload["status"], (STATUS_GREEN, STATUS_HEALED, STATUS_DEGRADED, STATUS_CRITICAL))
            self.assertTrue(out_path.is_file())
            self.assertEqual(json.loads(out_path.read_text(encoding="utf-8"))["schema"], SCHEMA)

            # Force a guaranteed DEGRADED finding via --expect-file to verify --check exit code 1 (or 2 if host critical)
            proc_check = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(CLI_BIN),
                    "--live",
                    "--dry-run",
                    "--json",
                    "--check",
                    "--expect-file",
                    str(Path(td) / "definitely-missing-fast-dispatch.mjs"),
                ],
                capture_output=True,
                text=True,
                timeout=15,
            )
            check_payload = json.loads(proc_check.stdout)
            self.assertEqual(proc_check.returncode, exit_code_for_status(check_payload["status"]))
            self.assertIn(proc_check.returncode, (1, 2))
            self.assertIn("missing_expected_file", {f["code"] for f in check_payload["findings"]})


if __name__ == "__main__":
    unittest.main()
