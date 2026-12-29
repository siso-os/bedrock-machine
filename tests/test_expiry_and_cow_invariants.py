"""Planted-fault and clean unit/CLI tests for expiry_inventory and cow_invariants."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "core"))

from disk_os.cow_invariants import (  # noqa: E402
    SCHEMA as COW_SCHEMA,
    audit_cow_invariants,
    check_hardlink_cross_mutation,
    check_ignored_secret_leakage,
    check_reflink_bloat,
    check_symlink_escapes,
    is_gitignored,
    is_secret_path,
    parse_gitignore_lines,
)
from disk_os.expiry_inventory import (  # noqa: E402
    COMBINED_SCHEMA,
    SCHEMA as EXPIRY_SCHEMA,
    audit_expiry_inventory,
    parse_openssl_enddate,
    read_pem_cert_expiry,
)

CLI_BIN = ROOT / "bin" / "siso-expiry-check"
NOW_ISO = "2026-06-01T00:00:00Z"


def _clean_inventory() -> dict:
    return {
        "schema": EXPIRY_SCHEMA,
        "warn_days": 30,
        "critical_days": 7,
        "assets": [
            {
                "id": "tls-edge-main",
                "kind": "tls_cert",
                "expires_at": "2026-09-15T00:00:00Z",
                "owner": "platform-ops@example.com",
                "rotation_runbook": "docs/runbooks/tls-rotation.md",
            },
            {
                "id": "domain-example-org",
                "kind": "domain",
                "expires_at": "2027-03-01T00:00:00Z",
                "owner": "dns-owner@example.com",
                "rotation_runbook": "docs/runbooks/domain-renewal.md",
            },
            {
                "id": "oauth-ci-deploy",
                "kind": "oauth_token",
                "expires_at": "2026-08-10T12:00:00Z",
                "owner": "release-eng@example.com",
                "rotation_runbook": "docs/runbooks/oauth-rotation.md",
            },
            {
                "id": "api-billing-webhook",
                "kind": "api_token",
                "expires_at": "2026-07-20T00:00:00Z",
                "owner": "payments-ops@example.com",
                "rotation_runbook": "docs/runbooks/api-token-rotation.md",
            },
            {
                "id": "ssh-host-bastion",
                "kind": "ssh_cert",
                "expires_at": "2026-08-01T00:00:00Z",
                "owner": "infra-sec@example.com",
                "rotation_runbook": "docs/runbooks/ssh-ca-rotation.md",
            },
            {
                "id": "svc-backup-cred",
                "kind": "service_credential",
                "expires_at": "2026-10-01T00:00:00Z",
                "owner": "storage-ops@example.com",
                "rotation_runbook": "docs/runbooks/backup-cred-rotation.md",
            },
        ],
    }


def _codes(report: dict) -> set[str]:
    return {f["code"] for f in report.get("findings", ())}


class ExpiryInventoryTests(unittest.TestCase):
    def test_clean_inventory_passes(self) -> None:
        res = audit_expiry_inventory(_clean_inventory(), now_iso=NOW_ISO)
        self.assertTrue(res["ok"])
        self.assertEqual(res["status"], "ok")
        self.assertEqual(res["schema"], EXPIRY_SCHEMA)
        self.assertEqual(res["metrics"]["total_assets"], 6)
        self.assertEqual(res["metrics"]["ok_count"], 6)
        self.assertEqual(res["findings"], [])

    def test_warning_window_emits_warn_without_failing(self) -> None:
        inv = _clean_inventory()
        inv["assets"][0]["expires_at"] = "2026-06-20T00:00:00Z"  # 19 days left
        res = audit_expiry_inventory(inv, now_iso=NOW_ISO)
        self.assertTrue(res["ok"])
        self.assertEqual(res["status"], "ok")
        self.assertEqual(res["metrics"]["warn_count"], 1)
        self.assertIn("asset_expiring_soon", _codes(res))
        self.assertEqual(res["findings"][0]["severity"], "warn")

    def test_expired_cert_fails_closed(self) -> None:
        inv = _clean_inventory()
        inv["assets"][0]["expires_at"] = "2026-05-30T00:00:00Z"  # -2 days
        res = audit_expiry_inventory(inv, now_iso=NOW_ISO)
        self.assertFalse(res["ok"])
        self.assertEqual(res["status"], "fail")
        self.assertEqual(res["metrics"]["expired_count"], 1)
        self.assertIn("asset_expired", _codes(res))

    def test_critical_five_day_token_cliff_fails_closed(self) -> None:
        inv = _clean_inventory()
        inv["assets"][2]["expires_at"] = "2026-06-06T00:00:00Z"  # 5 days left (<= 7d critical)
        res = audit_expiry_inventory(inv, now_iso=NOW_ISO)
        self.assertFalse(res["ok"])
        self.assertEqual(res["status"], "fail")
        self.assertEqual(res["metrics"]["critical_count"], 1)
        self.assertIn("asset_critical_expiry", _codes(res))

    def test_exact_boundary_critical_and_zero_fail_closed(self) -> None:
        inv = _clean_inventory()
        inv["assets"][0]["expires_at"] = "2026-06-08T00:00:00Z"  # exactly 7.0d
        inv["assets"][1]["expires_at"] = NOW_ISO  # exactly 0.0d
        res = audit_expiry_inventory(inv, now_iso=NOW_ISO)
        self.assertFalse(res["ok"])
        self.assertIn("asset_critical_expiry", _codes(res))
        self.assertIn("asset_expired", _codes(res))

    def test_unparseable_and_missing_expires_at_fail_closed(self) -> None:
        inv = _clean_inventory()
        inv["assets"][0]["expires_at"] = "2026-02-30T00:00:00Z"
        del inv["assets"][1]["expires_at"]
        res = audit_expiry_inventory(inv, now_iso=NOW_ISO)
        self.assertFalse(res["ok"])
        self.assertIn("unparseable_expires_at", _codes(res))
        self.assertIn("missing_expires_at", _codes(res))

    def test_missing_owner_and_runbook_fail_closed(self) -> None:
        inv = _clean_inventory()
        inv["assets"][0]["owner"] = "   "
        del inv["assets"][1]["rotation_runbook"]
        res = audit_expiry_inventory(inv, now_iso=NOW_ISO)
        self.assertFalse(res["ok"])
        self.assertIn("missing_owner", _codes(res))
        self.assertIn("missing_rotation_runbook", _codes(res))

    def test_duplicate_asset_id_fails_closed(self) -> None:
        inv = _clean_inventory()
        inv["assets"][1]["id"] = inv["assets"][0]["id"]
        res = audit_expiry_inventory(inv, now_iso=NOW_ISO)
        self.assertFalse(res["ok"])
        self.assertIn("duplicate_asset_id", _codes(res))

    def test_raw_secrets_in_inventory_fail_closed_and_never_leak(self) -> None:
        # Assemble synthetic tokens dynamically so static secret scanners stay clean.
        fake_sk = "sk" + "-" + "liveTEST0123456789abcdefABCDEF"
        fake_gh = "gh" + "p_" + "9876543210abcdefABCDEF0123456789abcd"
        fake_pem = "-----BEGIN " + "PRIVATE KEY-----\nMIIEvQIBADANBg==\n-----END " + "PRIVATE KEY-----"
        fake_bearer = "Bearer " + "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.synthetic"

        inv = _clean_inventory()
        inv["assets"][0]["notes"] = f"do not store {fake_sk}"
        inv["assets"][1]["token_value"] = fake_gh
        inv["assets"][2]["notes"] = fake_pem
        inv["assets"][3]["notes"] = fake_bearer

        res = audit_expiry_inventory(inv, now_iso=NOW_ISO)
        self.assertFalse(res["ok"])
        self.assertIn("secret_value_in_inventory", _codes(res))
        serialized = json.dumps(res)
        for secret in (fake_sk, fake_gh, fake_pem, fake_bearer):
            self.assertNotIn(secret, serialized)

    def test_empty_inventory_and_invalid_thresholds_fail_closed(self) -> None:
        empty = audit_expiry_inventory({"schema": EXPIRY_SCHEMA, "assets": []}, now_iso=NOW_ISO)
        self.assertFalse(empty["ok"])
        self.assertIn("empty_inventory", _codes(empty))

        bad_thresh = audit_expiry_inventory(_clean_inventory(), now_iso=NOW_ISO, warn_days=5, critical_days=10)
        self.assertFalse(bad_thresh["ok"])
        self.assertIn("invalid_threshold_order", _codes(bad_thresh))

    def test_deterministic_clock_flips_asset_across_windows(self) -> None:
        inv = {
            "schema": EXPIRY_SCHEMA,
            "assets": [
                {
                    "id": "tls-clock-test",
                    "kind": "tls_cert",
                    "expires_at": "2026-07-01T00:00:00Z",
                    "owner": "ops@example.com",
                    "rotation_runbook": "docs/runbooks/tls.md",
                }
            ],
        }
        ok_res = audit_expiry_inventory(inv, now_iso="2026-05-01T00:00:00Z")
        warn_res = audit_expiry_inventory(inv, now_iso="2026-06-15T00:00:00Z")
        crit_res = audit_expiry_inventory(inv, now_iso="2026-06-28T00:00:00Z")
        exp_res = audit_expiry_inventory(inv, now_iso="2026-07-02T00:00:00Z")

        self.assertTrue(ok_res["ok"])
        self.assertEqual(ok_res["assets"][0]["status"], "ok")
        self.assertTrue(warn_res["ok"])
        self.assertEqual(warn_res["assets"][0]["status"], "warn")
        self.assertFalse(crit_res["ok"])
        self.assertEqual(crit_res["assets"][0]["status"], "critical")
        self.assertFalse(exp_res["ok"])
        self.assertEqual(exp_res["assets"][0]["status"], "expired")

    def test_pem_cert_parsing_and_private_key_rejection(self) -> None:
        parsed = parse_openssl_enddate("notAfter=Dec 31 23:59:59 2027 GMT\n")
        self.assertEqual(parsed, datetime(2027, 12, 31, 23, 59, 59, tzinfo=timezone.utc))

        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            # File containing a private key block must fail closed without leaking contents.
            key_file = base / "bad.pem"
            key_file.write_text(
                "-----BEGIN " + "PRIVATE KEY-----\nSYNTHETIC_KEY_BODY\n-----END " + "PRIVATE KEY-----\n",
                encoding="utf-8",
            )
            dt, err = read_pem_cert_expiry(key_file)
            self.assertIsNone(dt)
            self.assertEqual(err, "private_key_not_certificate")

            # Missing cert file fails closed.
            dt_missing, err_missing = read_pem_cert_expiry(base / "nonexistent.pem")
            self.assertIsNone(dt_missing)
            self.assertEqual(err_missing, "cert_file_missing")

            # Injected cert_reader evaluates cert_path deterministically.
            inv = {
                "schema": EXPIRY_SCHEMA,
                "assets": [
                    {
                        "id": "local-pem-cert",
                        "kind": "tls_cert",
                        "cert_path": "edge.pem",
                        "owner": "ops@example.com",
                        "rotation_runbook": "docs/runbooks/tls.md",
                    }
                ],
            }
            res_ok = audit_expiry_inventory(
                inv,
                now_iso=NOW_ISO,
                cert_reader=lambda _p: (datetime(2026, 9, 1, tzinfo=timezone.utc), None),
            )
            self.assertTrue(res_ok["ok"])
            self.assertEqual(res_ok["assets"][0]["expires_at"], "2026-09-01T00:00:00Z")

            res_crit = audit_expiry_inventory(
                inv,
                now_iso=NOW_ISO,
                cert_reader=lambda _p: (datetime(2026, 6, 3, tzinfo=timezone.utc), None),
            )
            self.assertFalse(res_crit["ok"])
            self.assertIn("asset_critical_expiry", _codes(res_crit))

            # If openssl is installed, also verify real X.509 enddate extraction.
            openssl = shutil.which("openssl")
            if openssl:
                cert_out = base / "selfsigned.crt"
                key_out = base / "selfsigned.key"
                gen = subprocess.run(
                    [
                        openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                        "-keyout", str(key_out), "-out", str(cert_out),
                        "-days", "60", "-subj", "/CN=test.example.com",
                    ],
                    capture_output=True,
                    text=True,
                    timeout=30,
                    check=False,
                )
                self.assertEqual(gen.returncode, 0, gen.stderr)
                real_dt, real_err = read_pem_cert_expiry(cert_out)
                self.assertIsNone(real_err)
                self.assertIsNotNone(real_dt)
                assert real_dt is not None
                now_real = datetime.now(timezone.utc)
                self.assertGreater(real_dt, now_real + timedelta(days=50))


class CowInvariantsTests(unittest.TestCase):
    def _make_clean_worktrees(self, root: Path) -> tuple[Path, Path]:
        wt_a = root / "lane-a"
        wt_b = root / "lane-b"
        for wt in (wt_a, wt_b):
            (wt / "src").mkdir(parents=True)
            (wt / "data").mkdir(parents=True)
            (wt / ".gitignore").write_text(".env\n.env.*\n*.key\n*.pem\ncredentials.json\n", encoding="utf-8")
            (wt / ".env.example").write_text("PORT=8080\n", encoding="utf-8")
            (wt / "src" / "app.py").write_text("print('ok')\n", encoding="utf-8")
            (wt / "data" / "state.sqlite").write_bytes(b"sqlite-isolated-" + wt.name.encode())
            os.symlink("src/app.py", wt / "entry.py")
        return wt_a, wt_b

    def test_clean_multi_worktree_workspace_passes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            self._make_clean_worktrees(root)
            res = audit_cow_invariants(root_dir=root)
            self.assertTrue(res["ok"], res)
            self.assertEqual(res["status"], "ok")
            self.assertEqual(res["schema"], COW_SCHEMA)
            self.assertEqual(res["metrics"]["worktree_count"], 2)
            self.assertEqual(res["metrics"]["checks_passed"], 4)

    def test_gitignore_and_secret_pattern_helpers(self) -> None:
        rules = parse_gitignore_lines(["# comment", ".env*", "!.env.example", "secrets/", "*.key"])
        self.assertTrue(is_gitignored(".env", rules))
        self.assertTrue(is_gitignored("sub/.env.local", rules))
        self.assertFalse(is_gitignored(".env.example", rules))
        self.assertTrue(is_gitignored("secrets/prod.txt", rules))
        self.assertTrue(is_secret_path(".env.production"))
        self.assertTrue(is_secret_path("keys/id_rsa"))
        self.assertTrue(is_secret_path(".siso-secrets.json"))
        self.assertFalse(is_secret_path(".env.example"))
        self.assertFalse(is_secret_path("keys/id_rsa.pub"))

    def test_ignored_env_secret_in_clone_plan_fails_closed(self) -> None:
        spec = {
            "gitignore_patterns": [".env", ".env.*", "*.pem", "credentials.json"],
            "clone_plan": ["src/main.py", ".env.example", ".env", "config/credentials.json"],
        }
        res = audit_cow_invariants(spec=spec)
        self.assertFalse(res["ok"])
        self.assertEqual(res["status"], "fail")
        self.assertIn("ignored_secret_in_clone_plan", _codes(res))
        self.assertEqual(res["checks"]["ignored_secret_leakage"]["metrics"]["leaked_secret_count"], 2)

    def test_real_ignored_secret_files_in_worktree_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            wt_a, _wt_b = self._make_clean_worktrees(root)
            (wt_a / ".env").write_text("DATABASE_URL=postgres://user:pass@localhost/db\n", encoding="utf-8")
            (wt_a / "tls.key").write_text("placeholder-key-data\n", encoding="utf-8")
            (wt_a / ".siso-secrets.json").write_text("{}\n", encoding="utf-8")

            res = audit_cow_invariants(root_dir=root)
            self.assertFalse(res["ok"])
            self.assertIn("ignored_secret_leak", _codes(res))
            self.assertEqual(res["checks"]["ignored_secret_leakage"]["metrics"]["leaked_secret_count"], 3)
            # Never leaks secret file contents.
            self.assertNotIn("DATABASE_URL", json.dumps(res))

    def test_hardlinked_mutable_sqlite_db_across_worktrees_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            wt_a, wt_b = self._make_clean_worktrees(root)
            db_a = wt_a / "data" / "state.sqlite"
            db_b = wt_b / "data" / "state.sqlite"
            db_b.unlink()
            os.link(db_a, db_b)

            res = audit_cow_invariants(root_dir=root)
            self.assertFalse(res["ok"])
            codes = _codes(res)
            self.assertIn("hardlink_cross_mutation_hazard", codes)
            self.assertIn("shared_inode_across_worktrees", codes)

    def test_hardlinked_wal_lock_and_json_state_fixture_fails_closed(self) -> None:
        chk = check_hardlink_cross_mutation(
            entries=[
                {"worktree": "lane-1", "path": "data/app.db-wal", "nlink": 2, "dev": 1, "ino": 100},
                {"worktree": "lane-2", "path": "data/app.db-wal", "nlink": 2, "dev": 1, "ino": 100},
                {"worktree": "lane-1", "path": "var/run.lock", "nlink": 2, "dev": 1, "ino": 101},
                {"worktree": "lane-1", "path": "state/leases.json", "nlink": 1, "dev": 1, "ino": 102},
                {"worktree": "lane-2", "path": "state/leases.json", "nlink": 1, "dev": 1, "ino": 102},
            ]
        )
        self.assertFalse(chk["ok"])
        codes = {f["code"] for f in chk["findings"]}
        self.assertIn("hardlink_cross_mutation_hazard", codes)
        self.assertIn("shared_inode_across_worktrees", codes)

    def test_symlink_escape_outside_root_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            outside = base / "outside.txt"
            outside.write_text("host-secret\n", encoding="utf-8")
            root = base / "worktrees"
            root.mkdir()
            wt_a, _wt_b = self._make_clean_worktrees(root)
            os.symlink(outside, wt_a / "escape.txt")

            res = audit_cow_invariants(root_dir=root)
            self.assertFalse(res["ok"])
            self.assertIn("symlink_escape_outside_root", _codes(res))

    def test_cross_worktree_symlink_escape_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            wt_a, wt_b = self._make_clean_worktrees(root)
            os.symlink(Path("..") / "lane-b" / "src" / "app.py", wt_a / "peer_link.py")

            res = audit_cow_invariants(root_dir=root)
            self.assertFalse(res["ok"])
            self.assertIn("cross_worktree_symlink_escape", _codes(res))

    def test_dangling_symlink_escape_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            wt_a, _wt_b = self._make_clean_worktrees(root)
            os.symlink("../../../nonexistent_outside_file", wt_a / "dangling_escape")

            res = audit_cow_invariants(root_dir=root)
            self.assertFalse(res["ok"])
            self.assertIn("dangling_symlink_escape", _codes(res))

    def test_reflink_bloat_fixture_passes_when_reflinked_and_fails_on_full_copy(self) -> None:
        budget = 100 * 1024 * 1024  # 100 MiB
        reflinked_chk = check_reflink_bloat(
            artifact_copies=[
                {"worktree": "lane-1", "path": "lane-1/node_modules", "artifact_dir": "node_modules", "logical_bytes": 400 * 1024 * 1024, "unique_bytes": 400 * 1024 * 1024},
                {"worktree": "lane-2", "path": "lane-2/node_modules", "artifact_dir": "node_modules", "logical_bytes": 400 * 1024 * 1024, "unique_bytes": 0, "reflinked": True},
                {"worktree": "lane-3", "path": "lane-3/.venv", "artifact_dir": ".venv", "logical_bytes": 300 * 1024 * 1024, "shared_bytes": 300 * 1024 * 1024},
            ],
            max_duplicated_artifact_bytes=budget,
        )
        self.assertTrue(reflinked_chk["ok"], reflinked_chk)
        self.assertEqual(reflinked_chk["metrics"]["duplicated_unique_bytes"], 0)

        full_copy_chk = check_reflink_bloat(
            artifact_copies=[
                {"worktree": "lane-1", "path": "lane-1/node_modules", "artifact_dir": "node_modules", "logical_bytes": 400 * 1024 * 1024, "unique_bytes": 400 * 1024 * 1024},
                {"worktree": "lane-2", "path": "lane-2/node_modules", "artifact_dir": "node_modules", "logical_bytes": 400 * 1024 * 1024, "unique_bytes": 400 * 1024 * 1024, "reflinked": False},
            ],
            max_duplicated_artifact_bytes=budget,
        )
        self.assertFalse(full_copy_chk["ok"])
        self.assertIn("reflink_bloat_exceeds_budget", {f["code"] for f in full_copy_chk["findings"]})

    def test_real_dir_duplicated_artifact_bloat_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            wt_a, wt_b = self._make_clean_worktrees(root)
            for wt, byte_val in ((wt_a, b"a"), (wt_b, b"b")):
                nm = wt / "node_modules" / "pkg"
                nm.mkdir(parents=True)
                (nm / "bundle.js").write_bytes(byte_val * 4096)

            res = audit_cow_invariants(root_dir=root, max_duplicated_artifact_bytes=1024)
            self.assertFalse(res["ok"])
            self.assertIn("reflink_bloat_exceeds_budget", _codes(res))


class ExpiryCheckCliTests(unittest.TestCase):
    def test_cli_binary_is_executable(self) -> None:
        self.assertTrue(CLI_BIN.is_file(), "bin/siso-expiry-check must exist")
        self.assertTrue(os.access(CLI_BIN, os.X_OK), "bin/siso-expiry-check must be executable")

    def test_cli_exit_0_on_clean_inventory_file_and_stdin(self) -> None:
        inv = _clean_inventory()
        with tempfile.TemporaryDirectory() as td:
            inv_path = Path(td) / "inventory.json"
            inv_path.write_text(json.dumps(inv), encoding="utf-8")
            proc = subprocess.run(
                [sys.executable, str(CLI_BIN), "--inventory", str(inv_path), "--now", NOW_ISO, "--json"],
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            payload = json.loads(proc.stdout)
            self.assertEqual(payload["status"], "ok")
            self.assertEqual(payload["schema"], EXPIRY_SCHEMA)

        proc_stdin = subprocess.run(
            [sys.executable, str(CLI_BIN), "--inventory", "-", "--now", NOW_ISO, "--json"],
            input=json.dumps(inv),
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        self.assertEqual(proc_stdin.returncode, 0, proc_stdin.stderr)
        self.assertEqual(json.loads(proc_stdin.stdout)["status"], "ok")

    def test_cli_exit_1_on_failing_inventory(self) -> None:
        inv = _clean_inventory()
        inv["assets"][0]["expires_at"] = "2026-06-03T00:00:00Z"  # 2 days left
        proc = subprocess.run(
            [sys.executable, str(CLI_BIN), "--inventory", "-", "--now", NOW_ISO, "--json"],
            input=json.dumps(inv),
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        self.assertEqual(proc.returncode, 1, proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["status"], "fail")
        self.assertIn("asset_critical_expiry", _codes(payload))

    def test_cli_cow_root_pass_and_fail_and_combined(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            inv_path = base / "inv.json"
            inv_path.write_text(json.dumps(_clean_inventory()), encoding="utf-8")

            cow_root = base / "lanes"
            for name in ("wt1", "wt2"):
                d = cow_root / name
                d.mkdir(parents=True)
                (d / ".gitignore").write_text(".env\n", encoding="utf-8")
                (d / "main.py").write_text("print(1)\n", encoding="utf-8")

            ok_cow = subprocess.run(
                [sys.executable, str(CLI_BIN), "--cow-root", str(cow_root), "--json"],
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            self.assertEqual(ok_cow.returncode, 0, ok_cow.stderr)
            self.assertEqual(json.loads(ok_cow.stdout)["schema"], COW_SCHEMA)

            ok_both = subprocess.run(
                [
                    sys.executable, str(CLI_BIN),
                    "--inventory", str(inv_path),
                    "--now", NOW_ISO,
                    "--cow-root", str(cow_root),
                    "--json",
                ],
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            self.assertEqual(ok_both.returncode, 0, ok_both.stderr)
            both_data = json.loads(ok_both.stdout)
            self.assertEqual(both_data["schema"], COMBINED_SCHEMA)
            self.assertTrue(both_data["ok"])

            # Plant an ignored secret file in wt1 and re-run -> exit 1.
            (cow_root / "wt1" / ".env").write_text("SECRET=1\n", encoding="utf-8")
            fail_both = subprocess.run(
                [
                    sys.executable, str(CLI_BIN),
                    "--inventory", str(inv_path),
                    "--now", NOW_ISO,
                    "--cow-root", str(cow_root),
                    "--json",
                ],
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            self.assertEqual(fail_both.returncode, 1, fail_both.stderr)
            fail_data = json.loads(fail_both.stdout)
            self.assertFalse(fail_data["ok"])
            self.assertEqual(fail_data["cow_invariants"]["status"], "fail")

    def test_cli_exit_2_on_input_errors(self) -> None:
        # 1. No input arguments.
        p_no_args = subprocess.run(
            [sys.executable, str(CLI_BIN)],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        self.assertEqual(p_no_args.returncode, 2)

        # 2. Missing inventory file.
        p_missing = subprocess.run(
            [sys.executable, str(CLI_BIN), "--inventory", "/nonexistent/path/inv.json"],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        self.assertEqual(p_missing.returncode, 2)

        # 3. Malformed JSON.
        p_bad_json = subprocess.run(
            [sys.executable, str(CLI_BIN), "--inventory", "-"],
            input="{not valid json",
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        self.assertEqual(p_bad_json.returncode, 2)

        # 4. Invalid --now timestamp.
        p_bad_now = subprocess.run(
            [sys.executable, str(CLI_BIN), "--inventory", "-", "--now", "not-a-timestamp"],
            input=json.dumps(_clean_inventory()),
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        self.assertEqual(p_bad_now.returncode, 2)

        # 5. Nonexistent --cow-root directory.
        p_bad_dir = subprocess.run(
            [sys.executable, str(CLI_BIN), "--cow-root", "/nonexistent/cow/dir"],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        self.assertEqual(p_bad_dir.returncode, 2)


if __name__ == "__main__":
    unittest.main()
