"""Tests for bin/siso-client-enroll and bin/siso-client-health.

Covers signed Ed25519 manifest verification, atomic A/B upgrades, automatic rollback
and quarantine on health failure or PENDING crash sentinel, disk-floor enforcement,
and adversarial 5-integer telemetry validation. Portable macOS + Linux, overlay-free.
"""
from __future__ import annotations

import base64
import datetime as dt
import hashlib
import importlib.machinery
import importlib.util
import json
import os
import pathlib
import platform
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
ENROLL_BIN = ROOT / "bin" / "siso-client-enroll"
HEALTH_BIN = ROOT / "bin" / "siso-client-health"


def _load_module(name: str, path: pathlib.Path):
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    assert spec is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    loader.exec_module(mod)
    return mod


# Pure-Python RFC 8032 Ed25519 test signer (uses math primitives from siso-client-enroll).
def _point_compress(mod, pt: tuple[int, int, int, int]) -> bytes:
    x, y, z, _ = pt
    z_inv = pow(z, -1, mod._P)
    ax = (x * z_inv) % mod._P
    ay = (y * z_inv) % mod._P
    return (ay | ((ax & 1) << 255)).to_bytes(32, "little")


def _derive_ed25519_keypair(mod, label: str) -> tuple[bytes, bytes]:
    material = hashlib.sha256(f"acme-box-test-ed25519-{label}".encode("utf-8")).digest()
    digest = hashlib.sha512(material).digest()
    scalar_bytes = bytearray(digest[:32])
    scalar_bytes[0] &= 248
    scalar_bytes[31] &= 63
    scalar_bytes[31] |= 64
    scalar = int.from_bytes(scalar_bytes, "little")
    pub = _point_compress(mod, mod._point_mul(scalar, mod._BASE_POINT))
    return material, pub


def _sign_ed25519(mod, material: bytes, pub: bytes, message: bytes) -> bytes:
    digest = hashlib.sha512(material).digest()
    scalar_bytes = bytearray(digest[:32])
    scalar_bytes[0] &= 248
    scalar_bytes[31] &= 63
    scalar_bytes[31] |= 64
    scalar = int.from_bytes(scalar_bytes, "little")
    nonce_prefix = digest[32:]
    r = int.from_bytes(hashlib.sha512(nonce_prefix + message).digest(), "little") % mod._L
    r_bytes = _point_compress(mod, mod._point_mul(r, mod._BASE_POINT))
    k = int.from_bytes(hashlib.sha512(r_bytes + pub + message).digest(), "little") % mod._L
    s = (r + k * scalar) % mod._L
    return r_bytes + s.to_bytes(32, "little")


def _host_profile_and_platform(mod) -> tuple[str, str, str]:
    host_os = mod.normalize_os(platform.system())
    host_arch = mod.normalize_arch(platform.machine())
    profile = "client-mac-local" if host_os == "darwin" else "client-linux-local"
    return profile, host_os, host_arch


class TestClientEnrollAndHealth(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.enroll_mod = _load_module("siso_client_enroll_testmod", ROOT / "ops/client_enroll.py")
        cls.health_mod = _load_module("siso_client_health_testmod", ROOT / "ops/client_health.py")
        cls.material_a, cls.pub_a = _derive_ed25519_keypair(cls.enroll_mod, "primary")
        cls.material_b, cls.pub_b = _derive_ed25519_keypair(cls.enroll_mod, "untrusted")
        cls.profile, cls.host_os, cls.host_arch = _host_profile_and_platform(cls.enroll_mod)

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="acme-box-enroll-")
        self.tmp = pathlib.Path(self._tmp.name)
        self.install_root = self.tmp / "client-node"
        self.pubkey_pem = self.tmp / "trusted.pub.pem"
        self.pubkey_pem.write_text(self.enroll_mod.ed25519_pubkey_to_pem(self.pub_a), encoding="utf-8")

    def tearDown(self):
        self._tmp.cleanup()

    def _build_release_bundle(
        self,
        bundle_name: str,
        version: str,
        sequence: int,
        *,
        health_exit: int = 0,
        expires_delta_hours: int = 24,
        min_free_mib: int = 1,
        target_os: str | None = None,
        target_arch: str | None = None,
        profile: str | None = None,
        health_check_override: dict | None = None,
        use_default_health: bool = False,
        signing_pair: tuple[bytes, bytes] | None = None,
    ) -> tuple[pathlib.Path, pathlib.Path]:
        bundle_dir = self.tmp / "bundles" / bundle_name
        art_dir = bundle_dir / "artifacts"
        art_dir.mkdir(parents=True, exist_ok=True)

        worker_src = art_dir / "acme-worker"
        worker_src.write_text(
            f"#!/bin/sh\necho acme-box-version={version}\n",
            encoding="utf-8",
        )
        probe_src = art_dir / "health-check"
        probe_src.write_text(
            f"#!/bin/sh\nexit {health_exit}\n",
            encoding="utf-8",
        )

        now = dt.datetime.now(dt.timezone.utc)
        issued_at = (now - dt.timedelta(minutes=5)).strftime("%Y-%m-%dT%H:%M:%SZ")
        expires_at = (now + dt.timedelta(hours=expires_delta_hours)).strftime("%Y-%m-%dT%H:%M:%SZ")

        artifacts = [
            {
                "name": "bin/acme-worker",
                "source": "artifacts/acme-worker",
                "sha256": hashlib.sha256(worker_src.read_bytes()).hexdigest(),
                "mode": "0755",
            },
            {
                "name": "bin/health-check",
                "source": "artifacts/health-check",
                "sha256": hashlib.sha256(probe_src.read_bytes()).hexdigest(),
                "mode": "0755",
            },
        ]

        manifest: dict = {
            "schema": "siso.client-release/1",
            "version": version,
            "sequence": sequence,
            "profile": profile or self.profile,
            "platform": {
                "os": target_os or self.host_os,
                "arch": target_arch or self.host_arch,
            },
            "issued_at": issued_at,
            "expires_at": expires_at,
            "min_free_mib": min_free_mib,
            "artifacts": artifacts,
            "source_origin": "https://releases.example.invalid/client-node",
        }
        if health_check_override is not None:
            manifest["health_check"] = health_check_override
        elif not use_default_health:
            manifest["health_check"] = {
                "command": "bin/health-check",
                "args": [],
                "timeout_s": 30,
            }

        mat, pub = signing_pair or (self.material_a, self.pub_a)
        canonical = self.enroll_mod.canonical_manifest_bytes(manifest)
        sig = _sign_ed25519(self.enroll_mod, mat, pub, canonical)
        manifest["signature"] = {
            "algorithm": "ed25519",
            "key_id": "acme-release-01",
            "value": base64.b64encode(sig).decode("ascii"),
        }

        manifest_path = bundle_dir / "manifest.json"
        manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True), encoding="utf-8")
        return manifest_path, worker_src

    def _run_enroll(self, *args: str, overlay: str | None = None) -> subprocess.CompletedProcess[str]:
        env = dict(os.environ)
        if overlay is not None:
            env["SISO_OVERLAY"] = overlay
        return subprocess.run(
            [sys.executable, str(ENROLL_BIN), *args],
            capture_output=True,
            text=True,
            env=env,
        )

    def _run_health(
        self, *args: str, stdin_bytes: bytes | None = None, overlay: str | None = None
    ) -> subprocess.CompletedProcess[bytes]:
        env = dict(os.environ)
        if overlay is not None:
            env["SISO_OVERLAY"] = overlay
        return subprocess.run(
            [sys.executable, str(HEALTH_BIN), *args],
            input=stdin_bytes,
            capture_output=True,
            env=env,
        )

    def _read_journal(self) -> list[dict]:
        journal = self.install_root / "journal.jsonl"
        if not journal.is_file():
            return []
        return [json.loads(line) for line in journal.read_text(encoding="utf-8").splitlines() if line.strip()]

    # --- 1. Ed25519 cryptographic correctness ---
    def test_ed25519_verify_roundtrip_and_malleability_rejection(self):
        msg = b"acme-box canonical manifest payload"
        sig = _sign_ed25519(self.enroll_mod, self.material_a, self.pub_a, msg)
        ok, _ = self.enroll_mod.verify_ed25519_signature(self.pub_a, msg, sig)
        self.assertTrue(ok)

        # Wrong message, wrong pubkey, mutated sig, non-canonical S >= L all rejected.
        self.assertFalse(self.enroll_mod.verify_ed25519_signature(self.pub_a, msg + b"!", sig)[0])
        self.assertFalse(self.enroll_mod.verify_ed25519_signature(self.pub_b, msg, sig)[0])
        bad_sig = bytes([sig[0] ^ 0x01]) + sig[1:]
        self.assertFalse(self.enroll_mod.verify_ed25519_signature(self.pub_a, msg, bad_sig)[0])

        s_val = int.from_bytes(sig[32:], "little")
        non_canonical = sig[:32] + (s_val + self.enroll_mod._L).to_bytes(32, "little")
        self.assertFalse(self.enroll_mod.verify_ed25519_signature(self.pub_a, msg, non_canonical)[0])

        # RFC 8032 Section 7.1 Test Vector 1 (empty message) verifies wire compatibility.
        v1_pub = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
        v1_sig = bytes.fromhex(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
        )
        self.assertTrue(self.enroll_mod.verify_ed25519_signature(v1_pub, b"", v1_sig)[0])
        self.assertFalse(self.enroll_mod.verify_ed25519_signature(v1_pub, b"x", v1_sig)[0])

        # RFC 8032 Section 7.1 Test Vector 2 (1-byte message 0x72) exercises OpenSSL 3 + pure RFC 8032.
        v2_pub = bytes.fromhex("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c")
        v2_sig = bytes.fromhex(
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
            "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"
        )
        self.assertTrue(self.enroll_mod.verify_ed25519_signature(v2_pub, b"\x72", v2_sig)[0])
        self.assertFalse(self.enroll_mod.verify_ed25519_signature(v2_pub, b"\x73", v2_sig)[0])

        # Public key loader handles PEM SPKI, hex, base64, and raw 32-byte files.
        hex_pub = self.tmp / "pub.hex"
        hex_pub.write_text(self.pub_a.hex() + "\n", encoding="utf-8")
        raw_pub = self.tmp / "pub.raw"
        raw_pub.write_bytes(self.pub_a)
        b64_pub = self.tmp / "pub.b64"
        b64_pub.write_text("ed25519:" + base64.b64encode(self.pub_a).decode("ascii"), encoding="utf-8")
        for p in (self.pubkey_pem, hex_pub, raw_pub, b64_pub):
            self.assertEqual(self.enroll_mod.load_ed25519_pubkey(p), self.pub_a)

    # --- 2. Clean dry-run & real A -> B upgrade + manual rollback ---
    def test_dry_run_and_real_a_to_b_upgrade_and_manual_rollback(self):
        m1, _ = self._build_release_bundle("rel-1.0.0", "1.0.0", 1, use_default_health=True)
        m2, _ = self._build_release_bundle("rel-1.1.0", "1.1.0", 2, health_exit=0)

        # Dry-run leaves install_root completely unmutated.
        dry = self._run_enroll(
            "--profile", self.profile,
            "--manifest", str(m1),
            "--pubkey", str(self.pubkey_pem),
            "--install-root", str(self.install_root),
            "--dry-run", "--json",
            overlay="0",
        )
        self.assertEqual(dry.returncode, 0, dry.stdout + dry.stderr)
        dry_data = json.loads(dry.stdout)
        self.assertTrue(dry_data["ok"])
        self.assertTrue(dry_data["dry_run"])
        self.assertEqual(dry_data["action"], "would_enroll")
        self.assertFalse(self.install_root.exists())

        # Enroll A (1.0.0, default siso-client-health supervisor check).
        r1 = self._run_enroll(
            "--profile", self.profile,
            "--manifest", str(m1),
            "--pubkey", str(self.pubkey_pem),
            "--install-root", str(self.install_root),
            "--json",
        )
        self.assertEqual(r1.returncode, 0, r1.stdout + r1.stderr)
        d1 = json.loads(r1.stdout)
        self.assertTrue(d1["ok"])
        self.assertEqual(d1["version"], "1.0.0")
        self.assertEqual(os.readlink(self.install_root / "current"), "releases/1.0.0")
        self.assertFalse((self.install_root / "PENDING").exists())

        # Upgrade A -> B (1.1.0, signed local health probe).
        r2 = self._run_enroll(
            "--profile", self.profile,
            "--manifest", str(m2),
            "--pubkey", str(self.pubkey_pem),
            "--install-root", str(self.install_root),
            "--json",
            overlay="0",
        )
        self.assertEqual(r2.returncode, 0, r2.stdout + r2.stderr)
        d2 = json.loads(r2.stdout)
        self.assertTrue(d2["ok"])
        self.assertEqual(d2["version"], "1.1.0")
        self.assertEqual(d2["previous_version"], "1.0.0")
        self.assertEqual(os.readlink(self.install_root / "current"), "releases/1.1.0")
        self.assertEqual(os.readlink(self.install_root / "previous"), "releases/1.0.0")
        self.assertFalse((self.install_root / "PENDING").exists())

        # Manual --rollback restores A cleanly.
        rb = self._run_enroll(
            "--install-root", str(self.install_root),
            "--rollback", "--json",
        )
        self.assertEqual(rb.returncode, 0, rb.stdout + rb.stderr)
        rb_data = json.loads(rb.stdout)
        self.assertTrue(rb_data["ok"])
        self.assertEqual(rb_data["restored_version"], "1.0.0")
        self.assertEqual(os.readlink(self.install_root / "current"), "releases/1.0.0")

        events = [e["event"] for e in self._read_journal()]
        self.assertEqual(
            events,
            ["activate_started", "activate_succeeded", "activate_started", "activate_succeeded", "rollback_manual"],
        )

    # --- 3. Bad signature rejected BEFORE staging ---
    def test_bad_signature_rejected_before_staging(self):
        # Signed by untrusted key.
        m_wrong_key, _ = self._build_release_bundle(
            "rel-wrong-key", "1.0.0", 1, signing_pair=(self.material_b, self.pub_b)
        )
        proc = self._run_enroll(
            "--profile", self.profile,
            "--manifest", str(m_wrong_key),
            "--pubkey", str(self.pubkey_pem),
            "--install-root", str(self.install_root),
            "--json",
        )
        self.assertNotEqual(proc.returncode, 0)
        self.assertEqual(json.loads(proc.stdout)["error"], "signature_verification_failed")
        self.assertFalse((self.install_root / "releases").exists())

        # Tampered manifest after valid signature.
        m_tampered, _ = self._build_release_bundle("rel-tampered", "1.0.1", 1)
        data = json.loads(m_tampered.read_text(encoding="utf-8"))
        data["version"] = "1.0.9"
        m_tampered.write_text(json.dumps(data), encoding="utf-8")
        proc2 = self._run_enroll(
            "--profile", self.profile,
            "--manifest", str(m_tampered),
            "--pubkey", str(self.pubkey_pem),
            "--install-root", str(self.install_root),
            "--json",
        )
        self.assertNotEqual(proc2.returncode, 0)
        self.assertEqual(json.loads(proc2.stdout)["error"], "signature_verification_failed")
        self.assertFalse((self.install_root / "releases").exists())

        # Missing signature object.
        data.pop("signature", None)
        m_tampered.write_text(json.dumps(data), encoding="utf-8")
        proc3 = self._run_enroll(
            "--profile", self.profile,
            "--manifest", str(m_tampered),
            "--pubkey", str(self.pubkey_pem),
            "--install-root", str(self.install_root),
            "--json",
        )
        self.assertNotEqual(proc3.returncode, 0)
        self.assertEqual(json.loads(proc3.stdout)["error"], "missing_or_unsupported_signature")
        self.assertFalse((self.install_root / "releases").exists())

    # --- 4. Expired manifest, unauthorized downgrade, platform mismatch, hash mismatch, disallowed health cmd ---
    def test_expired_downgrade_platform_hash_and_disallowed_health_rejected(self):
        # Expired manifest.
        m_expired, _ = self._build_release_bundle("rel-expired", "1.0.0", 1, expires_delta_hours=-2)
        p_exp = self._run_enroll(
            "--profile", self.profile,
            "--manifest", str(m_expired),
            "--pubkey", str(self.pubkey_pem),
            "--install-root", str(self.install_root),
            "--json",
        )
        self.assertNotEqual(p_exp.returncode, 0)
        self.assertEqual(json.loads(p_exp.stdout)["error"], "manifest_expired")
        self.assertFalse((self.install_root / "releases").exists())

        # Enroll valid sequence 2 first.
        m_seq2, _ = self._build_release_bundle("rel-seq2", "2.0.0", 2)
        ok_proc = self._run_enroll(
            "--profile", self.profile,
            "--manifest", str(m_seq2),
            "--pubkey", str(self.pubkey_pem),
            "--install-root", str(self.install_root),
            "--json",
        )
        self.assertEqual(ok_proc.returncode, 0, ok_proc.stdout + ok_proc.stderr)

        # Downgrade (seq 1) and replay (seq 2) rejected.
        for label, ver, seq in (("down", "1.9.0", 1), ("replay", "2.0.1", 2)):
            m_bad, _ = self._build_release_bundle(f"rel-{label}", ver, seq)
            p_down = self._run_enroll(
                "--profile", self.profile,
                "--manifest", str(m_bad),
                "--pubkey", str(self.pubkey_pem),
                "--install-root", str(self.install_root),
                "--json",
            )
            self.assertNotEqual(p_down.returncode, 0)
            self.assertEqual(json.loads(p_down.stdout)["error"], "unauthorized_downgrade")
            self.assertFalse((self.install_root / "releases" / ver).exists())

        # Platform/arch mismatch rejected.
        wrong_arch = "x86_64" if self.host_arch == "arm64" else "arm64"
        m_arch, _ = self._build_release_bundle("rel-arch", "2.1.0", 3, target_arch=wrong_arch)
        p_arch = self._run_enroll(
            "--profile", self.profile,
            "--manifest", str(m_arch),
            "--pubkey", str(self.pubkey_pem),
            "--install-root", str(self.install_root),
            "--json",
        )
        self.assertNotEqual(p_arch.returncode, 0)
        self.assertEqual(json.loads(p_arch.stdout)["error"], "platform_mismatch")

        # Artifact SHA-256 mismatch rejected before staging.
        m_hash, worker_src = self._build_release_bundle("rel-hash", "2.2.0", 3)
        worker_src.write_text("#!/bin/sh\necho tampered\n", encoding="utf-8")
        p_hash = self._run_enroll(
            "--profile", self.profile,
            "--manifest", str(m_hash),
            "--pubkey", str(self.pubkey_pem),
            "--install-root", str(self.install_root),
            "--json",
        )
        self.assertNotEqual(p_hash.returncode, 0)
        self.assertEqual(json.loads(p_hash.stdout)["error"], "artifact_sha256_mismatch")
        self.assertFalse((self.install_root / "releases" / "2.2.0").exists())

        # Disallowed health command rejected before staging.
        m_cmd, _ = self._build_release_bundle(
            "rel-bad-cmd",
            "2.3.0",
            3,
            health_check_override={"command": "/bin/sh", "args": ["-c", "true"], "timeout_s": 5},
        )
        p_cmd = self._run_enroll(
            "--profile", self.profile,
            "--manifest", str(m_cmd),
            "--pubkey", str(self.pubkey_pem),
            "--install-root", str(self.install_root),
            "--json",
        )
        self.assertNotEqual(p_cmd.returncode, 0)
        self.assertEqual(json.loads(p_cmd.stdout)["error"], "invalid_health_check")
        self.assertFalse((self.install_root / "releases" / "2.3.0").exists())

    # --- 5. Failed health check triggers automatic rollback to A and quarantines B ---
    def test_failed_health_check_auto_rolls_back_and_quarantines(self):
        m_a, _ = self._build_release_bundle("rel-a", "1.0.0", 1, health_exit=0)
        m_b, _ = self._build_release_bundle("rel-b", "1.1.0", 2, health_exit=17)

        r_a = self._run_enroll(
            "--profile", self.profile,
            "--manifest", str(m_a),
            "--pubkey", str(self.pubkey_pem),
            "--install-root", str(self.install_root),
            "--json",
        )
        self.assertEqual(r_a.returncode, 0, r_a.stdout + r_a.stderr)

        r_b = self._run_enroll(
            "--profile", self.profile,
            "--manifest", str(m_b),
            "--pubkey", str(self.pubkey_pem),
            "--install-root", str(self.install_root),
            "--json",
        )
        self.assertNotEqual(r_b.returncode, 0)
        data = json.loads(r_b.stdout)
        self.assertFalse(data["ok"])
        self.assertEqual(data["action"], "rolled_back")
        self.assertEqual(data["reason"], "health_check_failed")
        self.assertEqual(data["failed_version"], "1.1.0")
        self.assertEqual(data["restored_version"], "1.0.0")
        self.assertTrue(data["quarantined_path"].startswith("quarantine/1.1.0-"))

        self.assertEqual(os.readlink(self.install_root / "current"), "releases/1.0.0")
        self.assertFalse((self.install_root / "releases" / "1.1.0").exists())
        self.assertTrue((self.install_root / data["quarantined_path"]).is_dir())
        self.assertFalse((self.install_root / "PENDING").exists())

        # Re-enrolling the failed sequence (2) is refused because sequence numbers are burned monotonically.
        r_retry = self._run_enroll(
            "--profile", self.profile,
            "--manifest", str(m_b),
            "--pubkey", str(self.pubkey_pem),
            "--install-root", str(self.install_root),
            "--json",
        )
        self.assertNotEqual(r_retry.returncode, 0)
        self.assertEqual(json.loads(r_retry.stdout)["error"], "unauthorized_downgrade")

        # Re-enrolling the quarantined version name even under a higher sequence (3) is still refused.
        m_b_higher, _ = self._build_release_bundle("rel-b-higher", "1.1.0", 3, health_exit=0)
        r_retry_q = self._run_enroll(
            "--profile", self.profile,
            "--manifest", str(m_b_higher),
            "--pubkey", str(self.pubkey_pem),
            "--install-root", str(self.install_root),
            "--json",
        )
        self.assertNotEqual(r_retry_q.returncode, 0)
        self.assertEqual(json.loads(r_retry_q.stdout)["error"], "version_quarantined")

    def test_failed_and_rolled_back_releases_burn_sequence_monotonically(self):
        """A failed install, PENDING crash recovery, or manual rollback never frees a sequence for replay."""
        # 1. Failed health check burns sequence 5 even after auto-rollback to sequence 1.
        m1, _ = self._build_release_bundle("mono-1", "1.0.0", 1, health_exit=0)
        m5_bad, _ = self._build_release_bundle("mono-5-bad", "2.0.0", 5, health_exit=9)
        m5_other, _ = self._build_release_bundle("mono-5-other", "2.0.1", 5, health_exit=0)
        m4_other, _ = self._build_release_bundle("mono-4-other", "1.9.0", 4, health_exit=0)

        r1 = self._run_enroll(
            "--profile", self.profile,
            "--manifest", str(m1),
            "--pubkey", str(self.pubkey_pem),
            "--install-root", str(self.install_root),
            "--json",
        )
        self.assertEqual(r1.returncode, 0, r1.stdout + r1.stderr)

        r5 = self._run_enroll(
            "--profile", self.profile,
            "--manifest", str(m5_bad),
            "--pubkey", str(self.pubkey_pem),
            "--install-root", str(self.install_root),
            "--json",
        )
        self.assertNotEqual(r5.returncode, 0)
        self.assertEqual(json.loads(r5.stdout)["action"], "rolled_back")
        state = json.loads((self.install_root / "state.json").read_text(encoding="utf-8"))
        self.assertEqual(state["active_sequence"], 1)
        self.assertEqual(state["highest_sequence"], 5)

        # Replay of sequence 5 (under a different version name) or sequence 4 is refused.
        for label, bad_manifest in (("same-seq-other-version", m5_other), ("lower-seq", m4_other)):
            with self.subTest(case=label):
                p = self._run_enroll(
                    "--profile", self.profile,
                    "--manifest", str(bad_manifest),
                    "--pubkey", str(self.pubkey_pem),
                    "--install-root", str(self.install_root),
                    "--json",
                )
                self.assertNotEqual(p.returncode, 0)
                self.assertEqual(json.loads(p.stdout)["error"], "unauthorized_downgrade")

        # Lowering or deleting state.json does not free sequence 5 because journal.jsonl preserves it.
        (self.install_root / "state.json").write_text(
            json.dumps({**state, "highest_sequence": 1}), encoding="utf-8"
        )
        p_tampered = self._run_enroll(
            "--profile", self.profile,
            "--manifest", str(m5_other),
            "--pubkey", str(self.pubkey_pem),
            "--install-root", str(self.install_root),
            "--json",
        )
        self.assertNotEqual(p_tampered.returncode, 0)
        self.assertEqual(json.loads(p_tampered.stdout)["error"], "unauthorized_downgrade")

        (self.install_root / "state.json").unlink()
        p_missing = self._run_enroll(
            "--profile", self.profile,
            "--manifest", str(m5_other),
            "--pubkey", str(self.pubkey_pem),
            "--install-root", str(self.install_root),
            "--json",
        )
        self.assertNotEqual(p_missing.returncode, 0)
        self.assertEqual(json.loads(p_missing.stdout)["error"], "unauthorized_downgrade")

        # 2. Interrupted activation (PENDING sentinel) burns its target_sequence (7) monotonically.
        crashed_dir = self.install_root / "releases" / "2.1.0"
        crashed_dir.mkdir(parents=True)
        (self.install_root / "current").unlink()
        os.symlink("releases/2.1.0", self.install_root / "current")
        os.symlink("releases/1.0.0", self.install_root / "previous")
        (self.install_root / "PENDING").write_text(
            json.dumps({
                "target_version": "2.1.0",
                "target_sequence": 7,
                "previous_version": "1.0.0",
                "previous_sequence": 1,
                "started_at": "2026-12-26T00:00:00Z",
            }),
            encoding="utf-8",
        )
        m7_other, _ = self._build_release_bundle("mono-7-other", "2.1.1", 7, health_exit=0)
        r_rec = self._run_enroll(
            "--profile", self.profile,
            "--manifest", str(m7_other),
            "--pubkey", str(self.pubkey_pem),
            "--install-root", str(self.install_root),
            "--json",
        )
        self.assertNotEqual(r_rec.returncode, 0)
        self.assertEqual(json.loads(r_rec.stdout)["action"], "pending_recovered")
        state_after_rec = json.loads((self.install_root / "state.json").read_text(encoding="utf-8"))
        self.assertEqual(state_after_rec["active_sequence"], 1)
        self.assertEqual(state_after_rec["highest_sequence"], 7)
        p7 = self._run_enroll(
            "--profile", self.profile,
            "--manifest", str(m7_other),
            "--pubkey", str(self.pubkey_pem),
            "--install-root", str(self.install_root),
            "--json",
        )
        self.assertNotEqual(p7.returncode, 0)
        self.assertEqual(json.loads(p7.stdout)["error"], "unauthorized_downgrade")

        # 3. Manual rollback from sequence 8 to sequence 1 preserves highest_sequence == 8.
        m8, _ = self._build_release_bundle("mono-8", "3.0.0", 8, health_exit=0)
        r8 = self._run_enroll(
            "--profile", self.profile,
            "--manifest", str(m8),
            "--pubkey", str(self.pubkey_pem),
            "--install-root", str(self.install_root),
            "--json",
        )
        self.assertEqual(r8.returncode, 0, r8.stdout + r8.stderr)
        rb = self._run_enroll("--install-root", str(self.install_root), "--rollback", "--json")
        self.assertEqual(rb.returncode, 0, rb.stdout + rb.stderr)
        state_after_rb = json.loads((self.install_root / "state.json").read_text(encoding="utf-8"))
        self.assertEqual(state_after_rb["active_sequence"], 1)
        self.assertEqual(state_after_rb["highest_sequence"], 8)
        m8_other, _ = self._build_release_bundle("mono-8-other", "3.0.1", 8, health_exit=0)
        p8 = self._run_enroll(
            "--profile", self.profile,
            "--manifest", str(m8_other),
            "--pubkey", str(self.pubkey_pem),
            "--install-root", str(self.install_root),
            "--json",
        )
        self.assertNotEqual(p8.returncode, 0)
        self.assertEqual(json.loads(p8.stdout)["error"], "unauthorized_downgrade")

        # 4. Strictly higher sequence (9) succeeds cleanly.
        m9, _ = self._build_release_bundle("mono-9", "3.1.0", 9, health_exit=0)
        r9 = self._run_enroll(
            "--profile", self.profile,
            "--manifest", str(m9),
            "--pubkey", str(self.pubkey_pem),
            "--install-root", str(self.install_root),
            "--json",
        )
        self.assertEqual(r9.returncode, 0, r9.stdout + r9.stderr)
        self.assertEqual(os.readlink(self.install_root / "current"), "releases/3.1.0")

        # 5. Failed first install on a fresh root still burns its sequence (3).
        fresh_root = self.tmp / "fresh-node"
        m3_bad, _ = self._build_release_bundle("mono-first-bad", "0.1.0", 3, health_exit=5)
        m3_other, _ = self._build_release_bundle("mono-first-other", "0.1.1", 3, health_exit=0)
        r_first = self._run_enroll(
            "--profile", self.profile,
            "--manifest", str(m3_bad),
            "--pubkey", str(self.pubkey_pem),
            "--install-root", str(fresh_root),
            "--json",
        )
        self.assertNotEqual(r_first.returncode, 0)
        fresh_state = json.loads((fresh_root / "state.json").read_text(encoding="utf-8"))
        self.assertEqual(fresh_state["highest_sequence"], 3)
        r_first_replay = self._run_enroll(
            "--profile", self.profile,
            "--manifest", str(m3_other),
            "--pubkey", str(self.pubkey_pem),
            "--install-root", str(fresh_root),
            "--json",
        )
        self.assertNotEqual(r_first_replay.returncode, 0)
        self.assertEqual(json.loads(r_first_replay.stdout)["error"], "unauthorized_downgrade")

    # --- 6. Simulated crash mid-activation (PENDING sentinel) auto-recovers to A ---
    def test_pending_sentinel_crash_auto_recovers_to_a(self):
        m_a, _ = self._build_release_bundle("rel-a-crash", "1.0.0", 1, health_exit=0)
        m_c, _ = self._build_release_bundle("rel-c-after", "1.2.0", 3, health_exit=0)

        r_a = self._run_enroll(
            "--profile", self.profile,
            "--manifest", str(m_a),
            "--pubkey", str(self.pubkey_pem),
            "--install-root", str(self.install_root),
            "--json",
        )
        self.assertEqual(r_a.returncode, 0, r_a.stdout + r_a.stderr)

        # Simulate crash mid-activation of 1.1.0: release dir exists, symlinks swapped, PENDING left behind.
        crashed_dir = self.install_root / "releases" / "1.1.0"
        crashed_dir.mkdir(parents=True)
        (crashed_dir / "partial.txt").write_text("interrupted\n", encoding="utf-8")
        os.symlink("releases/1.0.0", self.install_root / "previous")
        (self.install_root / "current").unlink()
        os.symlink("releases/1.1.0", self.install_root / "current")
        (self.install_root / "PENDING").write_text(
            json.dumps(
                {
                    "target_version": "1.1.0",
                    "target_sequence": 2,
                    "previous_version": "1.0.0",
                    "previous_sequence": 1,
                    "started_at": "2026-12-26T00:00:00Z",
                }
            ),
            encoding="utf-8",
        )

        # Steady-state health collector detects PENDING as 1 failed service.
        h_pending = self._run_health("--collect", "--install-root", str(self.install_root))
        self.assertEqual(h_pending.returncode, 0)
        self.assertEqual(json.loads(h_pending.stdout)["services_failed"], 1)

        # Next enroll run auto-recovers to 1.0.0, quarantines 1.1.0, clears PENDING, exits non-zero.
        r_rec = self._run_enroll(
            "--profile", self.profile,
            "--manifest", str(m_c),
            "--pubkey", str(self.pubkey_pem),
            "--install-root", str(self.install_root),
            "--json",
        )
        self.assertNotEqual(r_rec.returncode, 0)
        rec = json.loads(r_rec.stdout)
        self.assertFalse(rec["ok"])
        self.assertEqual(rec["action"], "pending_recovered")
        self.assertEqual(rec["failed_version"], "1.1.0")
        self.assertEqual(rec["restored_version"], "1.0.0")
        self.assertTrue(rec["quarantined_path"].startswith("quarantine/1.1.0-"))
        self.assertEqual(os.readlink(self.install_root / "current"), "releases/1.0.0")
        self.assertFalse((self.install_root / "releases" / "1.1.0").exists())
        self.assertFalse((self.install_root / "PENDING").exists())

        # Subsequent clean upgrade to 1.2.0 succeeds!
        r_c = self._run_enroll(
            "--profile", self.profile,
            "--manifest", str(m_c),
            "--pubkey", str(self.pubkey_pem),
            "--install-root", str(self.install_root),
            "--json",
        )
        self.assertEqual(r_c.returncode, 0, r_c.stdout + r_c.stderr)
        self.assertEqual(os.readlink(self.install_root / "current"), "releases/1.2.0")

    # --- 7. Disk-floor exhaustion refused cleanly ---
    def test_disk_floor_exhaustion_refused_cleanly(self):
        m_huge, _ = self._build_release_bundle("rel-huge", "1.0.0", 1, min_free_mib=999_999_999_999)
        proc = self._run_enroll(
            "--profile", self.profile,
            "--manifest", str(m_huge),
            "--pubkey", str(self.pubkey_pem),
            "--install-root", str(self.install_root),
            "--json",
        )
        self.assertNotEqual(proc.returncode, 0)
        data = json.loads(proc.stdout)
        self.assertFalse(data["ok"])
        self.assertEqual(data["error"], "disk_floor_exhausted")
        self.assertFalse((self.install_root / "releases").exists())

    # --- 8. Strict 5-integer telemetry collector & adversarial validator ---
    def test_telemetry_collect_roundtrip_and_service_counts(self):
        status_dir = self.tmp / "svc-status"
        status_dir.mkdir()
        (status_dir / "acme-sync.status").write_text("healthy\n", encoding="utf-8")
        (status_dir / "acme-worker.status").write_text("failed\n", encoding="utf-8")
        allow_file = self.tmp / "allowlist.json"
        allow_file.write_text(json.dumps(["acme-sync", "acme-worker"]), encoding="utf-8")

        for ov in (None, "0"):
            col = self._run_health(
                "--collect",
                "--path", str(self.tmp),
                "--status-dir", str(status_dir),
                "--allowlist", str(allow_file),
                "--service", "acme-sync",
                "--service", "acme-worker",
                overlay=ov,
            )
            self.assertEqual(col.returncode, 0, col.stderr.decode("utf-8", "replace"))
            raw = col.stdout.strip()
            self.assertLessEqual(len(raw), 512)
            parsed = json.loads(raw.decode("utf-8"))
            self.assertEqual(
                set(parsed.keys()),
                {"disk_free_mib", "disk_total_mib", "cpu_percent", "services_healthy", "services_failed"},
            )
            self.assertEqual(parsed["services_healthy"], 1)
            self.assertEqual(parsed["services_failed"], 1)
            for val in parsed.values():
                self.assertIs(type(val), int)
                self.assertGreaterEqual(val, 0)
            self.assertLessEqual(parsed["cpu_percent"], 100)
            self.assertLessEqual(parsed["disk_free_mib"], parsed["disk_total_mib"])

            # Pipe collected bytes directly into --validate -
            val_proc = self._run_health("--validate", "-", "--json", stdin_bytes=raw, overlay=ov)
            self.assertEqual(val_proc.returncode, 0, val_proc.stdout.decode("utf-8", "replace"))
            self.assertTrue(json.loads(val_proc.stdout.decode("utf-8"))["ok"])

        # Unlisted service is refused by allowlist.
        denied = self._run_health(
            "--collect",
            "--status-dir", str(status_dir),
            "--allowlist", str(allow_file),
            "--service", "unlisted-svc",
        )
        self.assertEqual(denied.returncode, 2)

    def test_telemetry_validator_rejects_adversarial_payloads(self):
        base = {
            "disk_free_mib": 1024,
            "disk_total_mib": 4096,
            "cpu_percent": 25,
            "services_healthy": 2,
            "services_failed": 0,
        }
        # Sanity: baseline valid via file path and stdin.
        valid_file = self.tmp / "valid-telemetry.json"
        valid_file.write_text(json.dumps(base), encoding="utf-8")
        self.assertEqual(self._run_health("--validate", str(valid_file), "--json").returncode, 0)

        adversarial_dicts = [
            # Extra keys carrying identifying or sensitive fields.
            {**base, "hostname": "acme-box.example.invalid"},
            {**base, "path": "/var/lib/client-node"},
            {**base, "log": "stack trace line 1"},
            {**base, "user": "operator"},
            {**base, "args": ["--flag"]},
            {**base, "extra": 1},
            # Missing required keys.
            {k: v for k, v in base.items() if k != "cpu_percent"},
            {},
            # Wrong types: strings, floats, booleans, None, lists, objects.
            {**base, "cpu_percent": "25"},
            {**base, "cpu_percent": 25.5},
            {**base, "cpu_percent": 25.0},
            {**base, "services_healthy": True},
            {**base, "services_failed": False},
            {**base, "disk_free_mib": None},
            {**base, "disk_total_mib": [4096]},
            {**base, "disk_total_mib": {"mib": 4096}},
            # Negative values & domain invariant violations.
            {**base, "disk_free_mib": -1},
            {**base, "disk_total_mib": -1},
            {**base, "cpu_percent": -1},
            {**base, "services_healthy": -1},
            {**base, "services_failed": -1},
            {**base, "cpu_percent": 101},
            {**base, "disk_free_mib": 5000, "disk_total_mib": 4096},
        ]

        for idx, bad in enumerate(adversarial_dicts):
            with self.subTest(case=idx, payload=bad):
                raw = json.dumps(bad).encode("utf-8")
                ok, cleaned, errors = self.health_mod.validate_telemetry_bytes(raw)
                self.assertFalse(ok)
                self.assertIsNone(cleaned)
                self.assertTrue(errors)

        # Spot-check CLI subprocess rejection for extra key, bool value, and oversized payload.
        for label, cli_raw in (
            ("extra_hostname", json.dumps({**base, "hostname": "acme-box.example.invalid"}).encode("utf-8")),
            ("bool_val", json.dumps({**base, "services_healthy": True}).encode("utf-8")),
            ("oversized", ((" " * 420) + json.dumps(base)).encode("utf-8")),
        ):
            with self.subTest(cli_case=label):
                proc = self._run_health("--validate", "-", "--json", stdin_bytes=cli_raw)
                self.assertEqual(proc.returncode, 1, proc.stdout.decode("utf-8", "replace"))
                self.assertFalse(json.loads(proc.stdout.decode("utf-8"))["ok"])

        # Raw adversarial payloads: oversized (>512 bytes), duplicate keys, non-object JSON, malformed JSON, empty.
        padded = (" " * 420) + json.dumps(base)
        self.assertGreater(len(padded.encode("utf-8")), 512)
        dup_key = (
            b'{"disk_free_mib":1,"disk_free_mib":2,"disk_total_mib":10,'
            b'"cpu_percent":5,"services_healthy":1,"services_failed":0}'
        )
        for label, raw in (
            ("oversized", padded.encode("utf-8")),
            ("duplicate_key", dup_key),
            ("array", b"[1,2,3,4,5]"),
            ("scalar", b"42"),
            ("malformed", b"{not-json"),
            ("empty", b""),
            ("invalid_utf8", b"\xff\xfe\xfd"),
        ):
            with self.subTest(raw_case=label):
                ok, cleaned, errors = self.health_mod.validate_telemetry_bytes(raw)
                self.assertFalse(ok)
                self.assertIsNone(cleaned)
                self.assertTrue(errors)


if __name__ == "__main__":
    unittest.main()
