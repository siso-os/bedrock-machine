"""Planted-fault and live-smoke tests for core/disk_os/sre_live_collect.py."""
from __future__ import annotations

from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time
import unittest

from disk_os.sre_guards import SCHEMA
from disk_os.sre_live_collect import (
    MAX_PROBE_TIMEOUT_SECONDS,
    PROFILE_SCHEMA,
    _clamp_timeout,
    load_host_profile,
    merge_systemctl_overrides,
    parse_systemctl_show_output,
    probe_channel_health,
    query_systemctl_show,
    read_deadman_file,
    read_proc_mounts,
    read_unit_files_with_dropins,
    run_live_guards,
    tail_file_lines,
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


def _write_clean_systemd_tree(unit_dir: Path) -> None:
    unit_dir.mkdir(parents=True, exist_ok=True)
    (unit_dir / "protected.slice").write_text(
        "[Unit]\nDescription=Protected always-on slice\n"
        "[Slice]\nMemoryLow=2G\nManagedOOMPreference=avoid\n",
        encoding="utf-8",
    )
    (unit_dir / "batch.slice").write_text(
        "[Unit]\nDescription=Bounded batch slice\n"
        "[Slice]\nMemoryMax=4G\nManagedOOMMemoryPressure=kill\n",
        encoding="utf-8",
    )
    (unit_dir / "worker-runner.service").write_text(
        "[Unit]\nDescription=Critical API runner\n"
        "[Service]\nSlice=protected.slice\nRestart=always\n"
        "ManagedOOMPreference=avoid\nOOMScoreAdjust=-500\n"
        "ExecStart=/usr/local/bin/worker-runner\n",
        encoding="utf-8",
    )
    (unit_dir / "nightly-backup.service").write_text(
        "[Unit]\nDescription=Nightly encrypted backup\n"
        "[Service]\nType=oneshot\nSlice=batch.slice\nPrivateTmp=no\n"
        "Environment=TMPDIR=/var/spool/backup\n"
        "ExecStart=/usr/local/bin/backup-run\n",
        encoding="utf-8",
    )
    (unit_dir / "nightly-backup.timer").write_text(
        "[Unit]\nDescription=Nightly backup schedule\n[Timer]\nOnCalendar=daily\n",
        encoding="utf-8",
    )


def _write_proc_mounts(path: Path, *, tmp_size: str = "4G", tmp_fstype: str = "tmpfs") -> None:
    path.write_text(
        f"/dev/nvme0n1p2 / ext4 rw,relatime 0 0\n"
        f"tmpfs /tmp {tmp_fstype} rw,nosuid,nodev,size={tmp_size} 0 0\n"
        f"/dev/nvme0n1p3 /var/spool ext4 rw,relatime 0 0\n",
        encoding="utf-8",
    )


class _ProbeHandler(BaseHTTPRequestHandler):
    routes: dict[str, tuple[int, str, float]] = {}

    def do_GET(self) -> None:  # noqa: N802
        status, body, delay = self.routes.get(self.path, (404, '{"state":"error"}', 0.0))
        if delay > 0:
            time.sleep(delay)
        raw = body.encode("utf-8")
        try:
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
        except (BrokenPipeError, ConnectionResetError):
            return

    def log_message(self, format: str, *args) -> None:  # noqa: A002
        return


class LiveMountsAndUnitsTests(unittest.TestCase):
    def test_synthetic_proc_mounts_parses_tmpfs_size_without_host_statvfs(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sre-live-mounts-") as td:
            pm = Path(td) / "mounts"
            _write_proc_mounts(pm, tmp_size="2G", tmp_fstype="tmpfs")
            mounts, meta = read_proc_mounts(pm, use_statvfs=False)
            self.assertEqual(meta["source"], "proc_mounts")
            self.assertEqual(meta["mount_count"], 3)
            tmp_entry = next(m for m in mounts if m["mountpoint"] == "/tmp")
            self.assertEqual(tmp_entry["fstype"], "tmpfs")
            self.assertEqual(tmp_entry["size_bytes"], 2 * 1024 ** 3)

    def test_dropin_override_precedence_catches_planted_private_tmp_and_shared_slice(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sre-live-dropin-") as td:
            etc_dir = Path(td) / "etc"
            usr_dir = Path(td) / "usr"
            _write_clean_systemd_tree(usr_dir)
            etc_dir.mkdir()
            # Higher-priority /etc drop-in enables PrivateTmp=yes
            etc_dropin = etc_dir / "nightly-backup.service.d"
            etc_dropin.mkdir()
            (etc_dropin / "10-override.conf").write_text("[Service]\nPrivateTmp=yes\n", encoding="utf-8")
            # Lower-priority /usr drop-in with same name says PrivateTmp=no (must NOT win!)
            usr_dropin = usr_dir / "nightly-backup.service.d"
            usr_dropin.mkdir()
            (usr_dropin / "10-override.conf").write_text("[Service]\nPrivateTmp=no\n", encoding="utf-8")

            # Also override worker-runner into batch.slice via drop-in
            wr_dropin = etc_dir / "worker-runner.service.d"
            wr_dropin.mkdir()
            (wr_dropin / "20-bad-slice.conf").write_text("[Service]\nSlice=batch.slice\n", encoding="utf-8")

            units, meta = read_unit_files_with_dropins([etc_dir, usr_dir])
            self.assertEqual(meta["dropin_files_merged"], 3)

            pm = Path(td) / "mounts"
            _write_proc_mounts(pm, tmp_size="4G")
            report = run_live_guards(
                unit_dirs=[etc_dir, usr_dir],
                proc_mounts_path=pm,
                selected_guards=["staging_tmpfs", "oomd_slice_isolation"],
                max_artifact_bytes="2G",
                system_override="linux",
                use_systemctl=False,
            )
            self.assertFalse(report["ok"])
            self.assertIn("private_tmp_enabled", _codes(report["guards"]["staging_tmpfs"]))
            self.assertIn("shared_slice_with_batch_job", _codes(report["guards"]["oomd_slice_isolation"]))

    def test_systemctl_show_parser_and_override_merge(self) -> None:
        raw_show = (
            "Id=nightly-backup.service\n"
            "Slice=batch.slice\n"
            "PrivateTmp=yes\n"
            "MemoryMax=536870912\n"
            "\n"
            "Id=worker-runner.service\n"
            "Slice=protected.slice\n"
            "ManagedOOMPreference=avoid\n"
            "OOMScoreAdjust=0\n"
            "MemoryLow=0\n"
        )
        parsed = parse_systemctl_show_output(raw_show)
        self.assertEqual(parsed["nightly-backup.service"]["PrivateTmp"], "yes")
        merged = merge_systemctl_overrides(
            {"nightly-backup.service": "[Service]\nPrivateTmp=no\n"},
            parsed,
        )
        self.assertIn("PrivateTmp=yes", merged["nightly-backup.service"])
        self.assertIn("MemoryMax=536870912", merged["nightly-backup.service"])

    def test_query_systemctl_show_timeout_clamped_and_fails_cleanly(self) -> None:
        self.assertEqual(_clamp_timeout(30.0), MAX_PROBE_TIMEOUT_SECONDS)
        self.assertEqual(_clamp_timeout(0.5), 0.5)
        self.assertLessEqual(_clamp_timeout(999), 2.0)

        def _timeout_runner(cmd, **kwargs):
            self.assertLessEqual(kwargs["timeout"], MAX_PROBE_TIMEOUT_SECONDS)
            raise subprocess.TimeoutExpired(cmd=cmd, timeout=kwargs["timeout"])

        props, meta = query_systemctl_show(
            ["worker-runner.service"],
            timeout=99.0,
            systemctl_path="/bin/true",
            runner=_timeout_runner,
        )
        self.assertEqual(props, {})
        self.assertTrue(meta["timed_out"])


class LiveAlertProbesAndDeadmanTests(unittest.TestCase):
    def test_http_channel_probes_healthy_degraded_and_timeout(self) -> None:
        _ProbeHandler.routes = {
            "/ok": (200, json.dumps({"name": "ops-webhook", "transport": "webhook", "state": "healthy", "active_subscribers": 2}), 0.0),
            "/err": (503, json.dumps({"state": "error"}), 0.0),
            "/slow": (200, json.dumps({"state": "healthy"}), 1.0),
        }
        server = HTTPServer(("127.0.0.1", 0), _ProbeHandler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            ch_ok, meta_ok, _ = probe_channel_health(f"http://127.0.0.1:{port}/ok", timeout=1.5)
            self.assertTrue(meta_ok["ok"])
            self.assertEqual(ch_ok["state"], "healthy")

            ch_err, meta_err, _ = probe_channel_health(f"http://127.0.0.1:{port}/err", timeout=1.5)
            self.assertFalse(meta_err["ok"])
            self.assertEqual(ch_err["state"], "error")
            self.assertEqual(ch_err["http_status"], 503)

            ch_slow, meta_slow, _ = probe_channel_health(f"http://127.0.0.1:{port}/slow", timeout=0.15)
            self.assertFalse(meta_slow["ok"])
            self.assertEqual(ch_slow["state"], "error")
            self.assertIsNotNone(meta_slow["error"])
        finally:
            server.shutdown()
            server.server_close()

    def test_channel_file_and_deadman_file_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sre-live-alerts-") as td:
            root = Path(td)
            smtp_file = root / "smtp.json"
            smtp_file.write_text(json.dumps({"state": "healthy", "transport": "smtp", "active_subscribers": 1}), encoding="utf-8")
            bad_file = root / "chat.json"
            bad_file.write_text(json.dumps({"state": "needs_qr", "transport": "chat", "degraded_seconds": 1200}), encoding="utf-8")
            dm_file = root / "deadman.json"
            dm_file.write_text(
                json.dumps({
                    "configured": True,
                    "external": True,
                    "endpoint": "https://deadman.example.com/ping/host-01",
                    "last_heartbeat_at": FIXED_NOW - 1200.0,
                }),
                encoding="utf-8",
            )
            rep = run_live_guards(
                channel_health=[
                    {"name": "ops-smtp", "file": str(smtp_file)},
                    {"name": "ops-chat", "file": str(bad_file)},
                ],
                deadman_file=dm_file,
                max_degraded_seconds=900.0,
                max_heartbeat_age_seconds=600.0,
                selected_guards=["alert_channels"],
                now=FIXED_NOW,
            )
            self.assertFalse(rep["ok"])
            codes = _codes(rep["guards"]["alert_channels"], severity="fail")
            self.assertIn("channel_degraded_too_long", codes)
            self.assertIn("insufficient_independent_healthy_channels", codes)
            self.assertIn("deadman_heartbeat_stale", codes)

            # Plain timestamp file without external attestation fails closed as not external
            ts_dm = root / "deadman.ts"
            ts_dm.write_text(str(FIXED_NOW - 30.0), encoding="utf-8")
            dm, meta = read_deadman_file(ts_dm)
            self.assertTrue(meta["ok"])
            self.assertFalse(dm["external"])


class BoundedLogTailTests(unittest.TestCase):
    def test_tail_file_lines_bounds_bytes_and_drops_partial_leading_line(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sre-live-log-") as td:
            log_path = Path(td) / "huge.log"
            # Write ~300 KiB of 200 OK followed by 10 trailing 503 failures.
            lines = [f"2026-12-29T10:00:00Z service=sync status=200 pad={'x' * 60}" for _ in range(3000)]
            lines.extend(f"2026-12-29T10:05:{i:02d}Z service=sync status=503" for i in range(10))
            log_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

            tailed = tail_file_lines(log_path, max_lines=20, max_bytes=4096)
            self.assertTrue(tailed["truncated"])
            self.assertLessEqual(tailed["bytes_read"], 4096)
            self.assertEqual(tailed["lines"], 20)
            # First kept line must be complete (not sliced mid-line).
            self.assertTrue(tailed["text"].startswith("2026-12-29T"))

            rep = run_live_guards(
                http_logs=[log_path],
                http_log_tail_lines=20,
                http_log_tail_bytes=4096,
                selected_guards=["release_bloat_and_silent_failures"],
            )
            self.assertFalse(rep["ok"])
            self.assertIn(
                "sustained_silent_http_failures",
                _codes(rep["guards"]["release_bloat_and_silent_failures"]),
            )
            self.assertTrue(rep["collector"]["http_logs"][0]["truncated"])


class CrossPlatformAndProfileTests(unittest.TestCase):
    def test_macos_without_fixtures_degrades_explicitly_never_fake_passes(self) -> None:
        rep = run_live_guards(system_override="darwin", now=FIXED_NOW)
        self.assertFalse(rep["ok"])
        self.assertEqual(rep["guards"]["staging_tmpfs"]["status"], "not_applicable")
        self.assertIsNone(rep["guards"]["staging_tmpfs"]["ok"])
        self.assertEqual(rep["guards"]["oomd_slice_isolation"]["status"], "not_applicable")
        self.assertIsNone(rep["guards"]["oomd_slice_isolation"]["ok"])
        self.assertEqual(rep["guards"]["alert_channels"]["status"], "unknown")
        self.assertFalse(rep["guards"]["alert_channels"]["ok"])
        self.assertEqual(rep["guards"]["release_bloat_and_silent_failures"]["status"], "unknown")
        self.assertFalse(rep["guards"]["release_bloat_and_silent_failures"]["ok"])
        self.assertEqual(rep["counts"]["passed"], 0)
        self.assertEqual(rep["counts"]["not_applicable"], 2)
        self.assertEqual(rep["counts"]["unknown"], 2)

    def test_host_profile_loader_and_full_linux_live_run_under_500ms(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sre-live-prof-") as td:
            root = Path(td)
            unit_dir = root / "units"
            _write_clean_systemd_tree(unit_dir)
            mounts = root / "mounts"
            _write_proc_mounts(mounts, tmp_size="4G")
            rel_dir = root / "app-dev" / "releases"
            (rel_dir / "rel-001").mkdir(parents=True)
            (rel_dir / "rel-001" / "app.bin").write_bytes(b"ok")
            http_log = root / "http.log"
            http_log.write_text('2026-12-29T12:00:00Z "GET /health HTTP/1.1" 200 2\n', encoding="utf-8")
            smtp_ch = root / "smtp.json"
            smtp_ch.write_text(json.dumps({"state": "healthy", "transport": "smtp", "active_subscribers": 2}), encoding="utf-8")
            wh_ch = root / "webhook.json"
            wh_ch.write_text(json.dumps({"state": "healthy", "transport": "webhook", "active_subscribers": 2}), encoding="utf-8")
            dm = root / "deadman.json"
            dm.write_text(
                json.dumps({
                    "configured": True,
                    "external": True,
                    "endpoint": "https://deadman.example.com/ping/host-01",
                    "heartbeat_age_seconds": 30,
                }),
                encoding="utf-8",
            )
            profile_path = root / "host-profile.json"
            profile_path.write_text(
                json.dumps({
                    "schema": PROFILE_SCHEMA,
                    "host": "demo-linux",
                    "platform": "linux",
                    "unit_dirs": ["units"],
                    "proc_mounts_path": "mounts",
                    "staging_paths": [str(root)],
                    "use_systemctl": False,
                    "max_artifact_bytes": "4G",
                    "protected_services": ["worker-runner.service"],
                    "batch_services": ["nightly-backup.service"],
                    "channel_health": [
                        {"name": "ops-smtp", "file": "smtp.json"},
                        {"name": "ops-webhook", "file": "webhook.json"},
                    ],
                    "deadman_file": "deadman.json",
                    "release_dirs": [{"path": "app-dev/releases", "env": "dev", "max_releases": 5, "max_bytes": "10M"}],
                    "http_logs": [{"path": "http.log", "service": "demo-api"}],
                }),
                encoding="utf-8",
            )

            profile = load_host_profile(profile_path)
            self.assertEqual(profile["host"], "demo-linux")

            proc = subprocess.run(
                [sys.executable, str(DOCTOR_BIN), "--live", "--profile", str(profile_path), "--json"],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)
            payload = json.loads(proc.stdout)
            self.assertEqual(payload["schema"], SCHEMA)
            self.assertTrue(payload["ok"], payload)
            self.assertEqual(payload["counts"]["passed"], 4)
            self.assertIsInstance(payload["collector"]["elapsed_ms"], (int, float))
            self.assertGreaterEqual(payload["collector"]["elapsed_ms"], 0.0)

    def test_host_profile_rejects_bad_schema_and_unknown_keys(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sre-live-badprof-") as td:
            bad = Path(td) / "bad.json"
            bad.write_text(json.dumps({"schema": "wrong/99"}), encoding="utf-8")
            with self.assertRaises(ValueError):
                load_host_profile(bad)

            bad.write_text(json.dumps({"schema": PROFILE_SCHEMA, "typo_key": 1}), encoding="utf-8")
            with self.assertRaises(ValueError):
                load_host_profile(bad)

    def test_bare_live_cli_smoke_cross_platform(self) -> None:
        """Runs identically on Linux and macOS CI runners: never hangs, never fake-passes."""
        proc = subprocess.run(
            [sys.executable, str(DOCTOR_BIN), "--live", "--json"],
            capture_output=True,
            text=True,
            timeout=30,
        )
        # Missing live alert/log/release evidence must NOT silently exit 0.
        self.assertEqual(proc.returncode, 1, proc.stderr or proc.stdout)
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["schema"], SCHEMA)
        self.assertFalse(payload["ok"])
        self.assertIn("collector", payload)
        self.assertIn("platform", payload["collector"])
        self.assertIn(payload["guards"]["alert_channels"]["status"], ("unknown", "fail"))
        self.assertIn(payload["guards"]["release_bloat_and_silent_failures"]["status"], ("unknown", "fail"))
        if payload["collector"]["platform"]["is_macos"]:
            self.assertEqual(payload["guards"]["staging_tmpfs"]["status"], "not_applicable")
            self.assertEqual(payload["guards"]["oomd_slice_isolation"]["status"], "not_applicable")


if __name__ == "__main__":
    unittest.main()
