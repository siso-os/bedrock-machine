"""Synthetic canaries and independent planted-failure assertions, with no network I/O."""
import base64
import copy
import datetime as dt
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "core"))
from disk_os.local_admission import (enforce_drift_interlock, inspect_platform, render_platform_policy,
                                     verify_admission)
from disk_os.local_admission.contracts import CHECKS, SCHEMA, canonical
from disk_os.local_admission.observer import PROBES
from disk_os.release_receiver import ed25519
from disk_os.release_receiver.disk import Disk, sha256_file
from disk_os.release_receiver.state import PAUSE_SCHEMA, stamp
from disk_os.release_receiver.trust import KEYS_SCHEMA, canonical_bytes, strict_json
from tests.test_release_receiver import PowerCut, public_key, sign


def load_tests(loader, tests, pattern):
    # The inspection and tests/run.py enumerate top-level test_*.py only.
    # Run precisely those same named cases in focused discovery.
    return loader.loadTestsFromName("tests.test_admission")


def commands(platform):
    if platform == "linux":
        return {
            ("ip", "-j", "link", "show"): '[{"ifname":"lo"}]',
            ("ip", "-j", "-4", "route", "show", "table", "all"): '[{"dst":"127.0.0.0/8","dev":"lo"}]',
            ("ip", "-j", "-6", "route", "show", "table", "all"): '[{"dst":"::1","dev":"lo"}]',
            ("cat", "/etc/resolv.conf"): "nameserver 127.0.0.1\n",
        }
    header = "Routing tables\nDestination Gateway Flags Netif Expire\n"
    return {
        ("ifconfig", "-l"): "lo0\n",
        ("netstat", "-rn", "-f", "inet"): header + "127 127.0.0.1 UCS lo0\n",
        ("netstat", "-rn", "-f", "inet6"): header + "::1 ::1 UHL lo0\n",
        ("scutil", "--dns"): "resolver #1\n  nameserver[0] : ::1\n",
    }


def profile(platform):
    observations = inspect_platform(platform, runner=commands(platform).__getitem__)
    return dict(**observations, doh=[], dot=[], ipv6_default_deny=True, guest_forwarding=False,
                proxy=False, vpn=False, relay=False, ice_servers=[], model=["http://[::1]:9000"],
                telemetry=[], update=[], crash_upload=[], network_required=False)


def signed(record):
    envelope = dict(key_id="sample", admission=copy.deepcopy(record))
    envelope["signature"] = base64.b64encode(sign("sample", canonical_bytes(envelope))).decode()
    return envelope


class AdmissionCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # On macOS /usr/bin/openssl may be LibreSSL. Use Homebrew OpenSSL 3 for this suite.
        if sys.platform == "darwin":
            for folder in ("/opt/homebrew/opt/openssl@3/bin", "/usr/local/opt/openssl@3/bin"):
                if (Path(folder) / "openssl").is_file():
                    cls.enterClassContext(patch.dict(os.environ, PATH=folder + os.pathsep + os.environ["PATH"]))
                    ed25519._openssl.cache_clear()
                    cls.addClassCleanup(ed25519._openssl.cache_clear)
                    break

    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.state, self.candidate = self.root / "state", self.root / "release"
        self.state.mkdir()
        self.candidate.mkdir()
        self.artifact = self.candidate / "sample.bin"
        self.artifact.write_bytes(b"offline content")
        self.policy = self.root / "operator.rules"
        self.keys = self.root / "keys.json"
        key = "ed25519:" + base64.b64encode(public_key("sample")).decode()
        self.keys.write_bytes(canonical(dict(schema=KEYS_SCHEMA, keys={"sample": dict(status="active", public_key=key)})))
        self.kwargs = dict(run="run-1", host_profile="isolated", artifact=self.artifact, policy=self.policy,
                           keys=self.keys, candidate=self.candidate, state=self.state)
        self.now = dt.datetime(2026, 1, 1, tzinfo=dt.timezone.utc)
        self.seal = self.state / "ADMISSION_SEALED.json"
        self.pause = self.state / "OUTBOUND_PAUSED.json"
        self.prepare("linux")

    def prepare(self, platform, now=None):
        now = now or self.now
        rules = render_platform_policy(platform)
        self.policy.write_text(rules)
        binding = dict(run="run-1", host_profile="isolated", artifact_sha256=sha256_file(self.artifact),
                       policy_digest=sha256_file(self.policy), issued_at=stamp(now - dt.timedelta(seconds=30)),
                       expires_at=stamp(now + dt.timedelta(minutes=2)))
        inner = dict(pid=21, enabled=True, alive=True, denials={p: [i, i+1] for i, p in enumerate(PROBES)})
        outer = dict(pid=22, enabled=True, alive=True, independent=True, scope="non_loopback",
                     packets=0, bytes=0, unexpected_attempts=0)
        self.proof = dict(**binding, profile=profile(platform), rules=rules, candidate_pid=20,
                          local_positive_control=True, inner=inner, outer=outer)
        self.record = dict(schema=SCHEMA, **binding, observer_proof=self.proof,
                           checks=list(CHECKS), verdict="ADMIT", reasons=[])

    def verify(self, envelope=None, **overrides):
        return verify_admission(signed(self.record) if envelope is None else envelope, now=self.now,
                                **{**self.kwargs, **overrides})

    def denied(self, reason, envelope=None, **overrides):
        result = self.verify(envelope, **overrides)
        self.assertEqual((result["verdict"], result["reasons"]), ("DENY", [reason]))

    def plant(self, target, reason, **changes):
        # Re-sign each independent fault. Otherwise signature rejection hides a dead check.
        for field, value in changes.items():
            with self.subTest(field=field, value=value), patch.dict(target, {field: value}):
                self.denied(reason)

    def run_cli(self, payload, root=ROOT):
        path = self.root / "signed.json"
        path.write_bytes(payload)
        args = [sys.executable, "-m", "disk_os.local_admission", "verify", "--json", "--admission", str(path)]
        for key, value in self.kwargs.items():
            args.extend(["--" + key.replace("_", "-"), str(value)])
        result = subprocess.run(args, cwd=root, capture_output=True, timeout=15,
                                env={**os.environ, "PYTHONPATH": str(root / "core")})
        self.assertEqual(result.stderr, b"")
        return result.returncode, strict_json(result.stdout)

    def interlock(self, event=None, **kwargs):
        return enforce_drift_interlock(self.record, event, state=self.state, **{"now": self.now, **kwargs})

    def assert_held(self):
        self.assertEqual(strict_json(self.seal.read_bytes())["verdict"], "HALT")
        hold = strict_json(self.pause.read_bytes())
        self.assertEqual((hold["schema"], hold["paused"], hold["reason"]), (PAUSE_SCHEMA, True, "admission_sealed"))
        self.assertEqual(self.verify()["verdict"], "HALT")
        self.assertEqual(self.interlock()["verdict"], "HALT")

    def cut_power(self, step):
        def cut(name):
            if step == name:
                raise PowerCut(name)

        with self.assertRaises(PowerCut):
            self.interlock("policy_changed", disk=Disk(tick=cut))
        self.assertEqual(self.verify()["verdict"], "HALT")
        self.assertEqual(self.interlock()["verdict"], "HALT")
        self.assert_held()
