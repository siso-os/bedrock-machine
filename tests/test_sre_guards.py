"""Unit and planted-fault tests for core/disk_os/sre_guards.py and bin/siso-alert-doctor."""
from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from disk_os import sre_guards
from disk_os.sre_guards import (
    GIB,
    MIB,
    SCHEMA,
    audit_alert_channels,
    audit_oomd_slice_isolation,
    audit_release_bloat_and_silent_failures,
    audit_staging_tmpfs,
    collect_staging_tmpfs_facts,
    parse_http_log_lines,
    parse_mount_facts,
    run_all_guards,
)

ROOT = Path(__file__).resolve().parents[1]
DOCTOR_BIN = ROOT / "bin" / "siso-alert-doctor"

FIXED_NOW = 1_800_000_000.0


def _codes(result: dict, *, severity: str | None = None) -> set[str]:
    return {
        f["code"]
        for f in result["findings"]
        if severity is None or f["severity"] == severity
    }


def _clean_staging_fixture() -> dict:
    return {
        "units": {
            "media-offload.service": (
                "[Unit]\n"
                "Description=Encrypted media recording offload archiver\n"
                "\n"
                "[Service]\n"
                "Type=oneshot\n"
                "PrivateTmp=no\n"
                "Environment=TMPDIR=/var/spool/media-offload\n"
                "MemoryMax=2G\n"
                "ExecStart=/usr/local/bin/offload-worker --staging-dir=/var/spool/media-offload\n"
            ),
        },
        "mounts": [
            {"mountpoint": "/", "fstype": "ext4", "size_bytes": 120 * GIB, "avail_bytes": 80 * GIB},
            {"mountpoint": "/tmp", "fstype": "tmpfs", "size_bytes": 4 * GIB, "avail_bytes": 3 * GIB},
            {"mountpoint": "/var/spool", "fstype": "ext4", "size_bytes": 200 * GIB, "avail_bytes": 140 * GIB},
        ],
        "max_artifact_bytes": 4 * GIB,
    }


def _clean_alerts_fixture() -> dict:
    return {
        "channels": [
            {"name": "ops-email", "transport": "smtp", "state": "healthy", "active_subscribers": 2},
            {"name": "ops-webhook", "transport": "webhook", "state": "healthy", "active_subscribers": 2},
        ],
        "active_subscribers": 2,
        "deadman": {
            "configured": True,
            "external": True,
            "endpoint": "https://deadman.example.com/ping/host-01",
            "last_heartbeat_at": FIXED_NOW - 120.0,
        },
        "now": FIXED_NOW,
    }


def _clean_oomd_fixture() -> dict:
    return {
        "units": {
            "protected.slice": (
                "[Unit]\n"
                "Description=Dedicated protected always-on slice\n"
                "\n"
                "[Slice]\n"
                "MemoryAccounting=yes\n"
                "MemoryLow=2G\n"
                "ManagedOOMPreference=avoid\n"
            ),
            "batch.slice": (
                "[Unit]\n"
                "Description=Bounded batch and nightly slice\n"
                "\n"
                "[Slice]\n"
                "MemoryAccounting=yes\n"
                "MemoryMax=4G\n"
                "ManagedOOMMemoryPressure=kill\n"
            ),
            "worker-runner.service": (
                "[Unit]\n"
                "Description=Critical always-on service runner\n"
                "\n"
                "[Service]\n"
                "Slice=protected.slice\n"
                "Restart=always\n"
                "ManagedOOMPreference=avoid\n"
                "OOMScoreAdjust=-500\n"
                "ExecStart=/usr/local/bin/worker-runner\n"
            ),
            "nightly-indexer.service": (
                "[Unit]\n"
                "Description=Heavy nightly archive compaction job\n"
                "\n"
                "[Service]\n"
                "Type=oneshot\n"
                "Slice=batch.slice\n"
                "ExecStart=/usr/local/bin/nightly-indexer\n"
            ),
            "nightly-indexer.timer": (
                "[Unit]\n"
                "Description=Nightly indexer schedule\n"
                "[Timer]\n"
                "OnCalendar=daily\n"
            ),
        },
        "protected_services": ["worker-runner.service"],
        "batch_services": ["nightly-indexer.service"],
    }


def _clean_releases_and_http_fixture() -> dict:
    return {
        "release_dirs": [
            {"name": "/srv/app-prod/releases", "env": "prod", "release_count": 3, "total_bytes": 1200 * MIB},
            {"name": "/srv/app-dev/releases", "env": "dev", "release_count": 2, "total_bytes": 800 * MIB},
        ],
        "http_events": [
            {"service": "billing-sync", "status": 200},
            {"service": "billing-sync", "status": 503},
            {"service": "billing-sync", "status": 200},
            {"service": "webhook-relay", "consecutive_failures": 0, "last_status": 200},
        ],
        "retry_queues": [
            {"service": "billing-sync", "depth": 2, "oldest_age_seconds": 180},
            {"service": "webhook-relay", "depth": 0, "oldest_age_seconds": 0},
        ],
        "max_releases": 5,
        "max_bytes": 3 * GIB,
        "colocated_max_total_bytes": 5 * GIB,
        "now": FIXED_NOW,
    }


class Guard1StagingTmpfsTests(unittest.TestCase):
    def test_clean_persistent_staging_passes(self) -> None:
        fix = _clean_staging_fixture()
        res = audit_staging_tmpfs(fix["units"], fix["mounts"], max_artifact_bytes=fix["max_artifact_bytes"])
        self.assertTrue(res["ok"], res)
        self.assertEqual(res["status"], "ok")
        self.assertEqual(res["findings"], [])
        self.assertEqual(res["metrics"]["checked_units"], 1)

    def test_clean_large_tmpfs_and_df_text_passes(self) -> None:
        df_text = (
            "Filesystem     Type   1B-blocks        Used   Available Use% Mounted on\n"
            "/dev/nvme0n1p2 ext4   107374182400 21474836480 85899345920 20% /\n"
            "tmpfs          tmpfs   17179869184           0 17179869184  0% /tmp\n"
        )
        units = {
            "db-backup.service": (
                "[Unit]\nDescription=Nightly encrypted backup\n"
                "[Service]\nPrivateTmp=no\nMemoryMax=12G\nExecStart=/usr/local/bin/pg_dump-upload\n"
            ),
        }
        # usable = min(16 GiB, 12 GiB) = 12 GiB >= 2.5 * 4 GiB (10 GiB)
        res = audit_staging_tmpfs(units, df_text, max_artifact_bytes=4 * GIB)
        self.assertTrue(res["ok"], res)
        self.assertEqual(len(parse_mount_facts(df_text)), 2)

    def test_planted_fault_private_tmp_yes_fails_closed(self) -> None:
        for directive in ("yes", "true", "1", "disconnected"):
            with self.subTest(PrivateTmp=directive):
                fix = _clean_staging_fixture()
                fix["units"]["media-offload.service"] = fix["units"]["media-offload.service"].replace(
                    "PrivateTmp=no", f"PrivateTmp={directive}"
                )
                res = audit_staging_tmpfs(fix["units"], fix["mounts"], max_artifact_bytes=fix["max_artifact_bytes"])
                self.assertFalse(res["ok"], res)
                self.assertIn("private_tmp_enabled", _codes(res, severity="fail"))

    def test_planted_fault_undersized_tmpfs_fails_closed(self) -> None:
        units = {
            "recording-offload.service": (
                "[Unit]\nDescription=Multi-GB recording offload service\n"
                "[Service]\nPrivateTmp=no\nExecStart=/usr/local/bin/upload-recording\n"
            ),
        }
        mounts = [
            {"mountpoint": "/", "fstype": "ext4", "size_bytes": 100 * GIB, "avail_bytes": 50 * GIB},
            {"mountpoint": "/tmp", "fstype": "tmpfs", "size_bytes": 8 * GIB, "avail_bytes": 8 * GIB},
        ]
        # 8 GiB < 2.5 * 4 GiB (10 GiB) -> must fail closed!
        res = audit_staging_tmpfs(units, mounts, max_artifact_bytes=4 * GIB)
        self.assertFalse(res["ok"], res)
        self.assertIn("tmpfs_staging_capacity_insufficient", _codes(res, severity="fail"))
        detail = res["findings"][0]["detail"]
        self.assertEqual(detail["usable_bytes"], 8 * GIB)
        self.assertEqual(detail["required_bytes"], 10 * GIB)

    def test_planted_fault_memory_max_caps_usable_tmpfs_below_2_5x(self) -> None:
        units = {
            "archive-encrypt.service": (
                "[Unit]\nDescription=Archive encryption offload\n"
                "[Service]\nPrivateTmp=no\nMemoryMax=6G\nExecStart=/usr/local/bin/encrypt-archive\n"
            ),
        }
        mounts = [
            {"mountpoint": "/tmp", "fstype": "tmpfs", "size_bytes": 32 * GIB, "avail_bytes": 32 * GIB},
        ]
        # tmpfs is 32 GiB, but MemoryMax=6G -> usable = min(32G, 6G) = 6G < 10G (2.5 * 4G)
        res = audit_staging_tmpfs(units, mounts, max_artifact_bytes=4 * GIB)
        self.assertFalse(res["ok"], res)
        self.assertIn("tmpfs_staging_capacity_insufficient", _codes(res, severity="fail"))
        self.assertEqual(res["findings"][0]["detail"]["usable_bytes"], 6 * GIB)

    def test_planted_fault_temporary_filesystem_directive_fails_closed(self) -> None:
        units = {
            "snapshot-archiver.service": (
                "[Unit]\nDescription=Snapshot archiver\n"
                "[Service]\n"
                "Environment=TMPDIR=/var/stage\n"
                "TemporaryFileSystem=/var/stage:size=2G\n"
                "ExecStart=/usr/local/bin/archive-snap\n"
            ),
        }
        mounts = [{"mountpoint": "/", "fstype": "ext4", "size_bytes": 200 * GIB, "avail_bytes": 150 * GIB}]
        res = audit_staging_tmpfs(units, mounts, max_artifact_bytes=2 * GIB)
        self.assertFalse(res["ok"], res)
        self.assertIn("tmpfs_staging_capacity_insufficient", _codes(res, severity="fail"))

    def test_planted_fault_memory_max_percentage_caps_usable_tmpfs(self) -> None:
        units = {
            "backup-upload.service": (
                "[Unit]\nDescription=Backup uploader\n"
                "[Service]\nPrivateTmp=no\nMemoryMax=25%\nExecStart=/usr/local/bin/rclone-upload\n"
            ),
        }
        mounts = [{"mountpoint": "/tmp", "fstype": "tmpfs", "size_bytes": 16 * GIB}]
        # 25% of 16 GiB RAM = 4 GiB < 2.5 * 2 GiB (5 GiB)
        res = audit_staging_tmpfs(units, mounts, max_artifact_bytes=2 * GIB, total_ram_bytes=16 * GIB)
        self.assertFalse(res["ok"], res)
        self.assertIn("tmpfs_staging_capacity_insufficient", _codes(res, severity="fail"))
        self.assertEqual(res["findings"][0]["detail"]["usable_bytes"], 4 * GIB)

    def test_planted_fault_missing_units_or_mounts_fails_closed(self) -> None:
        res_empty = audit_staging_tmpfs({}, [], max_artifact_bytes=4 * GIB)
        self.assertFalse(res_empty["ok"])
        self.assertIn("no_units_provided", _codes(res_empty))

        fix = _clean_staging_fixture()
        res_no_mounts = audit_staging_tmpfs(fix["units"], [], max_artifact_bytes=4 * GIB)
        self.assertFalse(res_no_mounts["ok"])
        self.assertIn("staging_mount_unknown", _codes(res_no_mounts))

    def test_live_collector_reads_units_and_skips_dangling_symlinks(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sre-units-") as td:
            root = Path(td)
            (root / "backup.service").write_text("[Service]\nPrivateTmp=no\n", encoding="utf-8")
            (root / "backup.service.d").mkdir()
            os.symlink(root / "missing.service", root / "broken.service")
            units, mounts = collect_staging_tmpfs_facts(unit_dirs=[root], mount_paths=["/"])
            self.assertEqual(list(units.keys()), ["backup.service"])
            self.assertTrue(len(mounts) >= 1)


class Guard2AlertChannelsTests(unittest.TestCase):
    def test_clean_two_independent_channels_and_fresh_deadman_passes(self) -> None:
        fix = _clean_alerts_fixture()
        res = audit_alert_channels(
            fix["channels"],
            active_subscribers=fix["active_subscribers"],
            deadman=fix["deadman"],
            now=FIXED_NOW,
        )
        self.assertTrue(res["ok"], res)
        self.assertEqual(res["findings"], [])
        self.assertEqual(res["metrics"]["independent_healthy_groups"], 2)

    def test_degraded_third_channel_within_grace_warns_but_passes(self) -> None:
        fix = _clean_alerts_fixture()
        fix["channels"].append({
            "name": "chat-bridge",
            "transport": "chat",
            "state": "needs_qr",
            "degraded_seconds": 300,
        })
        res = audit_alert_channels(
            fix["channels"],
            active_subscribers=fix["active_subscribers"],
            deadman=fix["deadman"],
            now=FIXED_NOW,
        )
        self.assertTrue(res["ok"], res)
        self.assertIn("channel_degraded_within_grace", _codes(res, severity="warn"))

    def test_planted_fault_single_point_of_failure_channel_fails_closed(self) -> None:
        fix = _clean_alerts_fixture()
        fix["channels"] = [fix["channels"][0]]
        res = audit_alert_channels(
            fix["channels"],
            active_subscribers=2,
            deadman=fix["deadman"],
            now=FIXED_NOW,
        )
        self.assertFalse(res["ok"], res)
        self.assertIn("insufficient_independent_healthy_channels", _codes(res, severity="fail"))

    def test_planted_fault_two_channels_same_transport_spof_fails_closed(self) -> None:
        fix = _clean_alerts_fixture()
        fix["channels"] = [
            {"name": "chat-primary", "transport": "chat-gateway", "state": "healthy"},
            {"name": "chat-secondary", "transport": "chat-gateway", "state": "healthy"},
        ]
        res = audit_alert_channels(
            fix["channels"],
            active_subscribers=2,
            deadman=fix["deadman"],
            now=FIXED_NOW,
        )
        self.assertFalse(res["ok"], res)
        self.assertIn("insufficient_independent_healthy_channels", _codes(res, severity="fail"))

    def test_planted_fault_degraded_states_over_900s_fail_closed(self) -> None:
        for state in ("needs_qr", "auth_expired", "disabled"):
            with self.subTest(state=state):
                fix = _clean_alerts_fixture()
                fix["channels"].append({
                    "name": f"bridge-{state}",
                    "transport": f"tx-{state}",
                    "state": state,
                    "degraded_seconds": 901,
                })
                res = audit_alert_channels(
                    fix["channels"],
                    active_subscribers=2,
                    deadman=fix["deadman"],
                    now=FIXED_NOW,
                )
                self.assertFalse(res["ok"], res)
                self.assertIn("channel_degraded_too_long", _codes(res, severity="fail"))

    def test_planted_fault_degraded_missing_duration_fails_closed(self) -> None:
        fix = _clean_alerts_fixture()
        fix["channels"].append({"name": "chat-bridge", "transport": "chat", "state": "needs_qr"})
        res = audit_alert_channels(
            fix["channels"],
            active_subscribers=2,
            deadman=fix["deadman"],
            now=FIXED_NOW,
        )
        self.assertFalse(res["ok"], res)
        self.assertIn("channel_degraded_duration_unknown", _codes(res, severity="fail"))

    def test_planted_fault_zero_subscribers_fails_closed(self) -> None:
        fix = _clean_alerts_fixture()
        res = audit_alert_channels(
            fix["channels"],
            active_subscribers=0,
            deadman=fix["deadman"],
            now=FIXED_NOW,
        )
        self.assertFalse(res["ok"], res)
        self.assertIn("no_active_subscribers", _codes(res, severity="fail"))

    def test_planted_fault_iso_timestamps_for_degraded_and_deadman_fail_closed(self) -> None:
        # 2026-12-29T12:00:00Z epoch = 1798545600
        now_ts = 1798545600.0
        channels = [
            {"name": "ops-email", "transport": "smtp", "state": "healthy"},
            {"name": "ops-webhook", "transport": "webhook", "state": "healthy"},
            {
                "name": "ops-chat",
                "transport": "chat",
                "state": "auth_expired",
                "degraded_since": "2026-12-29T11:30:00Z",  # 1800s > 900s
            },
        ]
        deadman = {
            "configured": True,
            "endpoint": "https://deadman.example.com/ping/host-02",
            "last_heartbeat_at": "2026-12-29T11:40:00Z",  # 1200s > 600s
        }
        res = audit_alert_channels(channels, active_subscribers=1, deadman=deadman, now=now_ts)
        self.assertFalse(res["ok"], res)
        codes = _codes(res, severity="fail")
        self.assertIn("channel_degraded_too_long", codes)
        self.assertIn("deadman_heartbeat_stale", codes)

    def test_planted_fault_deadman_unconfigured_local_or_stale_fails_closed(self) -> None:
        fix = _clean_alerts_fixture()
        res_none = audit_alert_channels(fix["channels"], active_subscribers=2, deadman=None, now=FIXED_NOW)
        self.assertFalse(res_none["ok"])
        self.assertIn("deadman_unconfigured", _codes(res_none, severity="fail"))

        res_local = audit_alert_channels(
            fix["channels"],
            active_subscribers=2,
            deadman={"configured": True, "endpoint": "http://127.0.0.1:9000/ping", "heartbeat_age_seconds": 30},
            now=FIXED_NOW,
        )
        self.assertFalse(res_local["ok"])
        self.assertIn("deadman_not_external", _codes(res_local, severity="fail"))

        res_stale = audit_alert_channels(
            fix["channels"],
            active_subscribers=2,
            deadman={
                "configured": True,
                "endpoint": "https://deadman.example.com/ping/host-01",
                "last_heartbeat_at": FIXED_NOW - 601.0,
            },
            max_heartbeat_age_seconds=600.0,
            now=FIXED_NOW,
        )
        self.assertFalse(res_stale["ok"])
        self.assertIn("deadman_heartbeat_stale", _codes(res_stale, severity="fail"))


class Guard3OomdSliceIsolationTests(unittest.TestCase):
    def test_clean_dedicated_slice_and_oomd_avoid_passes(self) -> None:
        fix = _clean_oomd_fixture()
        res = audit_oomd_slice_isolation(
            fix["units"],
            protected_services=fix["protected_services"],
            batch_services=fix["batch_services"],
        )
        self.assertTrue(res["ok"], res)
        self.assertEqual(res["findings"], [])

    def test_clean_auto_classification_without_explicit_lists_passes(self) -> None:
        fix = _clean_oomd_fixture()
        res = audit_oomd_slice_isolation(fix["units"])
        self.assertTrue(res["ok"], res)
        self.assertEqual(res["metrics"]["protected_services"], ["worker-runner.service"])
        self.assertEqual(res["metrics"]["batch_services"], ["nightly-indexer.service"])

    def test_planted_fault_shared_app_slice_with_batch_job_fails_closed(self) -> None:
        units = {
            "worker-runner.service": (
                "[Unit]\nDescription=Critical runner\n"
                "[Service]\nSlice=app.slice\nRestart=always\nExecStart=/usr/local/bin/runner\n"
            ),
            "nightly-backup.service": (
                "[Unit]\nDescription=Nightly backup job\n"
                "[Service]\nType=oneshot\nSlice=app.slice\nExecStart=/usr/local/bin/backup\n"
            ),
        }
        res = audit_oomd_slice_isolation(
            units,
            protected_services=["worker-runner.service"],
            batch_services=["nightly-backup.service"],
        )
        self.assertFalse(res["ok"], res)
        codes = _codes(res, severity="fail")
        self.assertIn("shared_slice_with_batch_job", codes)
        self.assertIn("default_oom_slice_without_isolation", codes)
        self.assertIn("missing_memory_headroom_protection", codes)

    def test_planted_fault_default_slice_omitted_fails_closed(self) -> None:
        units = {
            "api-gateway.service": (
                "[Unit]\nDescription=Core API gateway\n"
                "[Service]\nRestart=always\nExecStart=/usr/local/bin/api-gateway\n"
            ),
            "nightly-vacuum.service": (
                "[Unit]\nDescription=Nightly vacuum batch\n"
                "[Service]\nType=oneshot\nExecStart=/usr/local/bin/vacuum\n"
            ),
        }
        res = audit_oomd_slice_isolation(units)
        self.assertFalse(res["ok"], res)
        self.assertIn("shared_slice_with_batch_job", _codes(res, severity="fail"))

    def test_planted_fault_shared_oom_ancestor_without_avoid_fails_closed(self) -> None:
        units = {
            "app.slice": "[Slice]\nManagedOOMMemoryPressure=kill\n",
            "app-runner.slice": "[Slice]\nMemoryLow=2G\n",
            "app-batch.slice": "[Slice]\nMemoryMax=4G\n",
            "worker-runner.service": (
                "[Service]\nSlice=app-runner.slice\nRestart=always\nExecStart=/usr/local/bin/runner\n"
            ),
            "nightly-etl.service": (
                "[Service]\nType=oneshot\nSlice=app-batch.slice\nExecStart=/usr/local/bin/etl\n"
            ),
        }
        res = audit_oomd_slice_isolation(
            units,
            protected_services=["worker-runner.service"],
            batch_services=["nightly-etl.service"],
        )
        self.assertFalse(res["ok"], res)
        codes = _codes(res, severity="fail")
        self.assertIn("shared_oom_managed_ancestor_without_avoid", codes)
        self.assertIn("missing_oomd_avoid_preference", codes)

    def test_planted_fault_missing_memory_headroom_with_unbounded_batch_fails_closed(self) -> None:
        units = {
            "protected.slice": "[Slice]\nManagedOOMPreference=avoid\n",
            "batch.slice": "[Slice]\nMemoryMax=infinity\n",
            "worker-runner.service": (
                "[Service]\nSlice=protected.slice\nManagedOOMPreference=avoid\n"
                "Restart=always\nExecStart=/usr/local/bin/runner\n"
            ),
            "nightly-build.service": (
                "[Service]\nType=oneshot\nSlice=batch.slice\nExecStart=/usr/local/bin/build\n"
            ),
        }
        res = audit_oomd_slice_isolation(
            units,
            protected_services=["worker-runner.service"],
            batch_services=["nightly-build.service"],
        )
        self.assertFalse(res["ok"], res)
        self.assertIn("missing_memory_headroom_protection", _codes(res, severity="fail"))

    def test_planted_fault_protected_service_explicit_oomd_kill_fails_closed(self) -> None:
        fix = _clean_oomd_fixture()
        fix["units"]["worker-runner.service"] += "ManagedOOMMemoryPressure=kill\n"
        res = audit_oomd_slice_isolation(
            fix["units"],
            protected_services=fix["protected_services"],
            batch_services=fix["batch_services"],
        )
        self.assertFalse(res["ok"], res)
        self.assertIn("protected_service_oomd_kill_enabled", _codes(res, severity="fail"))


class Guard4ReleaseBloatAndSilentFailuresTests(unittest.TestCase):
    def test_clean_structured_and_real_disk_release_dirs_pass(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sre-rel-") as td:
            dev_dir = Path(td) / "app-dev" / "releases"
            for i in range(1, 4):
                rel = dev_dir / f"rel-00{i}"
                rel.mkdir(parents=True)
                (rel / "bundle.bin").write_bytes(b"x" * 1024)
            # Symlink 'current' must not inflate count or bytes
            os.symlink(dev_dir / "rel-003", dev_dir / "current")

            fix = _clean_releases_and_http_fixture()
            res = audit_release_bloat_and_silent_failures(
                release_dirs=[{"path": str(dev_dir), "env": "dev"}],
                http_events=fix["http_events"],
                retry_queues=fix["retry_queues"],
                max_releases=5,
                max_bytes=10 * MIB,
                now=FIXED_NOW,
            )
            self.assertTrue(res["ok"], res)
            self.assertEqual(res["metrics"]["releases"][0]["release_count"], 3)
            self.assertEqual(res["metrics"]["releases"][0]["total_bytes"], 3072)

    def test_planted_fault_colocated_dev_release_count_and_bytes_bloat_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sre-rel-bloat-") as td:
            dev_dir = Path(td) / "app-dev" / "releases"
            for i in range(1, 8):
                rel = dev_dir / f"rel-{i:03d}"
                rel.mkdir(parents=True)
                (rel / "payload.bin").write_bytes(b"a" * 4096)

            res = audit_release_bloat_and_silent_failures(
                release_dirs=[
                    {"path": str(dev_dir), "env": "dev"},
                    {"name": "/srv/app-staging/releases", "env": "staging", "release_count": 3, "total_bytes": 4 * GIB},
                ],
                max_releases=5,
                max_bytes=16384,
                colocated_max_total_bytes=2 * GIB,
            )
            self.assertFalse(res["ok"], res)
            codes = _codes(res, severity="fail")
            self.assertIn("colocated_nonprod_release_bloat", codes)
            self.assertIn("colocated_nonprod_release_bytes_bloat", codes)
            self.assertIn("colocated_releases_total_bytes_exceeded", codes)

    def test_planted_fault_ten_consecutive_401_403_5xx_fails_closed(self) -> None:
        log_lines = "\n".join(
            [
                "2026-12-29T10:00:00Z service=sync-api status=200",
                *[f"2026-12-29T10:01:{i:02d}Z service=sync-api status=401" for i in range(6)],
                *[f"2026-12-29T10:02:{i:02d}Z service=sync-api status=403" for i in range(2)],
                *[f"2026-12-29T10:03:{i:02d}Z service=sync-api status=503" for i in range(2)],
            ]
        )
        self.assertEqual(len(parse_http_log_lines(log_lines)), 11)
        res = audit_release_bloat_and_silent_failures(http_events=log_lines, max_consecutive_failures=10)
        self.assertFalse(res["ok"], res)
        self.assertIn("sustained_silent_http_failures", _codes(res, severity="fail"))
        self.assertEqual(res["metrics"]["trailing_failure_streaks"]["sync-api"], 10)

    def test_nine_failures_passes_and_recovered_streak_warns_only(self) -> None:
        nine_events = [{"service": "sync-api", "status": 401} for _ in range(9)]
        res_nine = audit_release_bloat_and_silent_failures(http_events=nine_events, max_consecutive_failures=10)
        self.assertTrue(res_nine["ok"], res_nine)

        recovered = [{"service": "sync-api", "status": 401} for _ in range(12)] + [
            {"service": "sync-api", "status": 200}
        ]
        res_rec = audit_release_bloat_and_silent_failures(http_events=recovered, max_consecutive_failures=10)
        self.assertTrue(res_rec["ok"], res_rec)
        self.assertIn("recovered_http_failure_streak", _codes(res_rec, severity="warn"))

    def test_planted_fault_counter_summary_and_stuck_retry_queue_fail_closed(self) -> None:
        res = audit_release_bloat_and_silent_failures(
            http_events=[
                {
                    "service": "token-sync",
                    "consecutive_failures": 24,
                    "last_status": 401,
                    "retry_queue_depth": 18,
                    "retry_queue_oldest_seconds": 7200,
                }
            ],
            retry_queues=[
                {
                    "service": "webhook-dispatch",
                    "depth": 5,
                    "oldest_enqueued_at": FIXED_NOW - 4000.0,
                }
            ],
            max_consecutive_failures=10,
            max_retry_age_seconds=3600.0,
            now=FIXED_NOW,
        )
        self.assertFalse(res["ok"], res)
        codes = _codes(res, severity="fail")
        self.assertIn("sustained_silent_http_failures", codes)
        self.assertIn("stuck_retry_queue", codes)
        self.assertEqual(res["metrics"]["stuck_retry_queues"], 2)

    def test_planted_fault_jsonl_and_http_access_log_failures_fail_closed(self) -> None:
        jsonl = "\n".join(json.dumps({"service": "auth-client", "status": 401}) for _ in range(10))
        res_jsonl = audit_release_bloat_and_silent_failures(http_events=jsonl, max_consecutive_failures=10)
        self.assertFalse(res_jsonl["ok"], res_jsonl)
        self.assertIn("sustained_silent_http_failures", _codes(res_jsonl, severity="fail"))

        access_log = "\n".join(
            f'2026-12-29T10:00:{i:02d}Z "POST /v1/events HTTP/1.1" 502 128' for i in range(10)
        )
        res_http = audit_release_bloat_and_silent_failures(http_events=access_log, max_consecutive_failures=10)
        self.assertFalse(res_http["ok"], res_http)
        self.assertIn("sustained_silent_http_failures", _codes(res_http, severity="fail"))

    def test_planted_fault_empty_inputs_and_malformed_logs_fail_closed(self) -> None:
        res_empty = audit_release_bloat_and_silent_failures()
        self.assertFalse(res_empty["ok"])
        self.assertIn("no_audit_inputs_provided", _codes(res_empty))

        res_bad_log = audit_release_bloat_and_silent_failures(http_events="not a valid http log line\n")
        self.assertFalse(res_bad_log["ok"])
        self.assertIn("unparseable_http_log_line", _codes(res_bad_log))


class AlertDoctorCliAndOrchestratorTests(unittest.TestCase):
    def _clean_bundle(self) -> dict:
        return {
            "staging_tmpfs": _clean_staging_fixture(),
            "alert_channels": _clean_alerts_fixture(),
            "oomd_slice_isolation": _clean_oomd_fixture(),
            "release_bloat_and_silent_failures": _clean_releases_and_http_fixture(),
        }

    def test_run_all_guards_clean_and_faulty(self) -> None:
        clean = self._clean_bundle()
        ok_rep = run_all_guards(clean, now=FIXED_NOW)
        self.assertEqual(ok_rep["schema"], SCHEMA)
        self.assertTrue(ok_rep["ok"], ok_rep)
        self.assertEqual(ok_rep["counts"]["passed"], 4)
        self.assertEqual(ok_rep["counts"]["failed"], 0)

        faulty = self._clean_bundle()
        faulty["staging_tmpfs"]["units"]["media-offload.service"] = faulty["staging_tmpfs"]["units"][
            "media-offload.service"
        ].replace("PrivateTmp=no", "PrivateTmp=yes")
        faulty["alert_channels"]["active_subscribers"] = 0
        faulty["oomd_slice_isolation"]["units"]["worker-runner.service"] = (
            "[Service]\nSlice=app.slice\nRestart=always\nExecStart=/usr/local/bin/worker-runner\n"
        )
        faulty["oomd_slice_isolation"]["units"]["nightly-indexer.service"] = (
            "[Service]\nType=oneshot\nSlice=app.slice\nExecStart=/usr/local/bin/nightly-indexer\n"
        )
        faulty["release_bloat_and_silent_failures"]["http_events"] = [
            {"service": "billing-sync", "status": 401} for _ in range(12)
        ]

        fail_rep = run_all_guards(faulty, now=FIXED_NOW)
        self.assertFalse(fail_rep["ok"])
        self.assertEqual(fail_rep["counts"]["passed"], 0)
        self.assertEqual(fail_rep["counts"]["failed"], 4)

    def test_bin_siso_alert_doctor_cli_exit_codes_and_json(self) -> None:
        self.assertTrue(DOCTOR_BIN.is_file(), "bin/siso-alert-doctor must exist")
        self.assertTrue(os.access(DOCTOR_BIN, os.X_OK), "bin/siso-alert-doctor must be executable")

        with tempfile.TemporaryDirectory(prefix="sre-doctor-cli-") as td:
            clean_path = Path(td) / "clean.json"
            clean_path.write_text(json.dumps(self._clean_bundle()), encoding="utf-8")

            proc_ok = subprocess.run(
                [sys.executable, str(DOCTOR_BIN), "--config", str(clean_path), "--json"],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(proc_ok.returncode, 0, proc_ok.stderr or proc_ok.stdout)
            payload = json.loads(proc_ok.stdout)
            self.assertEqual(payload["schema"], SCHEMA)
            self.assertTrue(payload["ok"])
            self.assertEqual(payload["counts"]["passed"], 4)

            proc_human = subprocess.run(
                [sys.executable, str(DOCTOR_BIN), "--config", str(clean_path)],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(proc_human.returncode, 0, proc_human.stderr or proc_human.stdout)
            self.assertIn("4/4 guards passed", proc_human.stdout)

            # Plant a fault and verify non-zero exit code 1
            faulty = self._clean_bundle()
            faulty["alert_channels"]["deadman"] = None
            faulty_path = Path(td) / "faulty.json"
            faulty_path.write_text(json.dumps(faulty), encoding="utf-8")

            proc_fail = subprocess.run(
                [sys.executable, str(DOCTOR_BIN), "--config", str(faulty_path), "--guard", "alert_channels", "--json"],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(proc_fail.returncode, 1, proc_fail.stderr or proc_fail.stdout)
            fail_payload = json.loads(proc_fail.stdout)
            self.assertFalse(fail_payload["ok"])
            self.assertIn("deadman_unconfigured", _codes(fail_payload["guards"]["alert_channels"]))

            # Missing config file fails closed with exit code 2
            proc_err = subprocess.run(
                [sys.executable, str(DOCTOR_BIN), "--config", str(Path(td) / "nonexistent.json"), "--json"],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(proc_err.returncode, 2)
            self.assertFalse(json.loads(proc_err.stdout)["ok"])

            # Live mode against temp unit/release/log/alerts files
            unit_dir = Path(td) / "units"
            unit_dir.mkdir()
            for uname, utext in _clean_oomd_fixture()["units"].items():
                (unit_dir / uname).write_text(utext, encoding="utf-8")
            rel_dir = Path(td) / "app-dev" / "releases"
            (rel_dir / "rel-001").mkdir(parents=True)
            (rel_dir / "rel-001" / "app.bin").write_bytes(b"ok")
            log_file = Path(td) / "http.log"
            log_file.write_text("2026-12-29T12:00:00Z service=sync status=200\n", encoding="utf-8")
            alerts_file = Path(td) / "alerts.json"
            alerts_file.write_text(json.dumps(_clean_alerts_fixture()), encoding="utf-8")

            proc_live = subprocess.run(
                [
                    sys.executable,
                    str(DOCTOR_BIN),
                    "--live",
                    "--unit-dir",
                    str(unit_dir),
                    "--protected-service",
                    "worker-runner.service",
                    "--batch-service",
                    "nightly-indexer.service",
                    "--alerts-json",
                    str(alerts_file),
                    "--release-dir",
                    str(rel_dir),
                    "--http-log",
                    str(log_file),
                    "--guard",
                    "alert_channels",
                    "--guard",
                    "oomd_slice_isolation",
                    "--guard",
                    "release_bloat_and_silent_failures",
                    "--json",
                ],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(proc_live.returncode, 0, proc_live.stderr or proc_live.stdout)
            live_payload = json.loads(proc_live.stdout)
            self.assertTrue(live_payload["ok"], live_payload)
            self.assertEqual(live_payload["counts"]["passed"], 3)


if __name__ == "__main__":
    unittest.main()
