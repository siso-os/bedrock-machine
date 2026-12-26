"""Named admission cases for the repository's top-level inventory and CI."""
import base64
import datetime as dt
import os
import subprocess
from unittest.mock import ANY, patch

from tests.local_admission import test_local_admission as cases
from disk_os import release
from disk_os.local_admission import contracts, inspect_platform, parse_platform_policy, render_platform_policy
from disk_os.local_admission.observer import PROBES
from disk_os.local_admission.profile import validate_profile
from disk_os.release_receiver import ed25519
from disk_os.release_receiver.errors import Refused
from disk_os.release_receiver.state import Home, stamp
from disk_os.release_receiver.trust import KEYS_SCHEMA, strict_json


class Admission(cases.AdmissionCase):
    def test_signed_admission_for_each_platform(self):
        for platform in ("linux", "darwin"):
            with self.subTest(platform=platform):
                self.prepare(platform)
                with patch("socket.socket", side_effect=AssertionError("network access")):
                    self.assertEqual(self.verify(), self.record)
                self.assertFalse(list(self.state.iterdir()))

    def test_disabled_or_dead_inner(self):
        self.plant(self.proof["inner"], "REJECT_DISABLED_OBSERVER", enabled=False, alive=False, pid=20)

    def test_disabled_dead_or_dependent_outer(self):
        for pid in (20, 21):
            self.plant(self.proof["outer"], "REJECT_OUTER_OBSERVER_DEAD", pid=pid)
        self.plant(self.proof["outer"], "REJECT_OUTER_OBSERVER_DEAD",
                   enabled=False, alive=False, independent=False, scope="loopback")

    def test_required_positive_local_control(self):
        self.plant(self.proof, "REJECT_MISSING_LOCAL_POSITIVE_CONTROL", local_positive_control=False)
        del self.proof["local_positive_control"]
        self.denied("REJECT_MISSING_LOCAL_POSITIVE_CONTROL")

    def test_each_probe_must_advance_its_counter(self):
        self.assertEqual(PROBES, ("ipv4", "ipv6", "dns", "http", "websocket", "udp_ice", "child_process"))
        counters = self.proof["inner"]["denials"]
        for i, probe in enumerate(PROBES):
            for pair in ([i, i], [i, i+2], [0, True], [99, 100]):
                self.plant(counters, "REJECT_UNOBSERVED_BLOCKED_PROBE", **{probe: pair})
            with self.subTest(missing=probe), patch.dict(counters):
                del counters[probe]
                self.denied("REJECT_UNOBSERVED_BLOCKED_PROBE")

    def test_zero_packets_and_bytes_and_attempts(self):
        for value in (1, -1, False, None):
            self.plant(self.proof["outer"], "REJECT_OUTBOUND_PACKET_DETECTED",
                       packets=value, bytes=value, unexpected_attempts=value)

    def test_ipv6_deny_required(self):
        self.plant(self.proof["profile"], "REJECT_MISSING_IPV6_CONTROL", ipv6_default_deny=False)
        del self.proof["profile"]["ipv6_default_deny"]
        self.denied("REJECT_MISSING_IPV6_CONTROL")

    def test_external_routes(self):
        for dest, link in (("default", "eth0"), ("0.0.0.0/0", "lo"), ("::/0", "lo"),
                           ("192.0.2.1", "lo"), ("127.0.0.1", "eth0")):
            self.plant(self.proof["profile"], "REJECT_EXTERNAL_ROUTE", routes=[dict(destination=dest, interface=link)])

    def test_guest_bridge(self):
        self.plant(self.proof["profile"], "REJECT_GUEST_BRIDGE", guest_forwarding=True)

    def test_dns_doh_and_dot(self):
        self.plant(self.proof["profile"], "REJECT_PUBLIC_DNS", dns=["192.0.2.53"],
                   doh=["https://resolver.invalid/dns-query"], dot=["tls://[2001:db8::53]:853"])

    def test_proxy_vpn_and_relay(self):
        self.plant(self.proof["profile"], "REJECT_UNAPPROVED_PROXY_OR_VPN", proxy=True, vpn=True,
                   relay="ws://relay.invalid", interfaces=["lo", "utun1"])

    def test_ice_stun_or_turn(self):
        for server in ("stun:relay.invalid", "turn:relay.invalid", "stun:127.0.0.1"):
            self.plant(self.proof["profile"], "REJECT_PUBLIC_ICE", ice_servers=[server])

    def test_endpoints_must_be_local_literals(self):
        for url in ("https://sink.invalid", "http://127.0.0.1@sink.invalid", "https://[2001:db8::1]",
                    "//127.0.0.1", "http://[::1]sink.invalid"):
            self.plant(self.proof["profile"], "REJECT_REMOTE_ENDPOINT", model=[url], update=[url],
                       telemetry=[url], crash_upload=[url])

    def test_offline_install_only(self):
        self.plant(self.proof["profile"], "REJECT_NETWORK_REQUIRED", network_required=True)

    def test_missing_unknown_and_ill_typed_profile_fields(self):
        self.plant(self.proof["profile"], "REJECT_INVALID_PROFILE", extra=True)
        self.plant(self.proof["profile"], "REJECT_NETWORK_REQUIRED", network_required=0)
        del self.proof["profile"]["telemetry"]
        self.denied("REJECT_INVALID_PROFILE")

    def test_expired_future_and_malformed_times(self):
        for key, value in (("expires_at", stamp(self.now)), ("expires_at", "2020-01-01T00:00:00Z"),
                           ("issued_at", "2026-01-01T00:00:00.1Z"), ("issued_at", "2026-01-01"),
                           ("expires_at", "never"), ("expires_at", "2026-02-31T00:00:00Z")):
            with self.subTest(key=key, value=value), patch.dict(self.record, {key: value}), patch.dict(self.proof, {key: value}):
                self.denied("REJECT_STALE_PROOF")

    def test_no_proof_replay_across_artifact_policy_run_host_or_lifetime(self):
        reason = "REJECT_PROOF_BINDING_MISMATCH"
        self.plant(self.proof, reason, run="run-2", host_profile="another", artifact_sha256="a"*64,
                   policy_digest="b"*64, issued_at=stamp(self.now), expires_at="2030-01-01T00:00:00Z")
        self.denied(reason, run="run-2")
        self.denied(reason, host_profile="another")
        self.plant(self.proof, reason, rules=self.proof["rules"] + "\n")
        self.policy.write_bytes(self.policy.read_bytes() + b"\n")
        self.denied(reason)
        self.prepare("linux")
        self.artifact.write_bytes(b"substituted")
        self.denied(reason)

    def test_authority_cannot_be_supplied_by_candidate(self):
        for name in ("policy", "keys"):
            original = self.kwargs[name]
            inside = self.candidate / name
            inside.write_bytes(original.read_bytes())
            link = self.root / (name + ".link")
            link.symlink_to(inside)
            hardlink = self.root / (name + ".hard")
            os.link(inside, hardlink)
            for path in (inside, link, hardlink):
                with self.subTest(path=path):
                    self.denied("REJECT_POLICY_INSIDE_CANDIDATE", **{name: path})

    def test_signature_covers_full_record_and_both_verifiers_must_agree(self):
        tampered = cases.signed(self.record)
        tampered["admission"]["observer_proof"]["inner"]["pid"] = 42
        malleable = cases.signed(self.record)
        raw = base64.b64decode(malleable["signature"])
        s = int.from_bytes(raw[32:], "little") + ed25519.L  # same equation, s out of range
        malleable["signature"] = base64.b64encode(raw[:32] + s.to_bytes(32, "little")).decode()
        exe = "/trusted/openssl"
        for answer in (False, None):
            with (patch.object(contracts, "_openssl3", return_value=exe),
                  patch.object(contracts, "_verify_openssl3", return_value=answer) as openssl):
                self.denied("REJECT_INVALID_SIGNATURE")
                openssl.assert_called_with(exe, ANY, ANY, ANY)
        with patch.object(contracts, "_openssl3", return_value=exe), patch.object(contracts, "_verify_openssl3", return_value=True):
            self.assertEqual(self.verify(require_openssl=True), self.record)
            for envelope in (tampered, malleable):
                self.denied("REJECT_INVALID_SIGNATURE", envelope)
        # Stock macOS has only LibreSSL. The strict RFC 8032 check decides alone, unless told otherwise.
        with patch.object(contracts, "_openssl3", return_value=None), patch.object(contracts, "_verify_openssl3") as openssl:
            self.assertEqual(self.verify(), self.record)
            for envelope in (tampered, malleable):
                self.denied("REJECT_INVALID_SIGNATURE", envelope)
            self.denied("REJECT_OPENSSL_REQUIRED", require_openssl=True)
            openssl.assert_not_called()
        for envelope in (tampered, malleable):  # whatever this machine has
            self.denied("REJECT_INVALID_SIGNATURE", envelope)

    def test_small_order_key_signs_nothing_without_openssl(self):
        # The identity point with R = identity and s = 0 passes a lax check for every message.
        identity = (1).to_bytes(32, "little")
        key = "ed25519:" + base64.b64encode(identity).decode()
        self.keys.write_bytes(cases.canonical(dict(schema=KEYS_SCHEMA, keys={"sample": dict(status="active", public_key=key)})))
        envelope = dict(key_id="sample", admission=self.record, signature=base64.b64encode(identity + bytes(32)).decode())
        with patch.object(contracts, "_openssl3", return_value=None):
            self.denied("REJECT_INVALID_SIGNATURE", envelope)

    def test_only_openssl_3_taking_raw_input_cross_checks(self):
        def answering(version, usage):
            return lambda argv, **_: subprocess.CompletedProcess(argv, 0, version if argv[1] == "version" else "", usage)

        self.addCleanup(contracts._is_openssl3.cache_clear)
        for version, usage, found in (("LibreSSL 3.3.6", "-rawin", False), ("OpenSSL 1.1.1w", "-rawin", False),
                                      ("OpenSSL 3.0.13", "-pubin", False), ("OpenSSL 3.0.13", "-rawin", True)):
            for path in ("/usr/bin/openssl", None):  # the receiver's choice from PATH, else Homebrew's
                with (self.subTest(version=version, usage=usage, path=path),
                      patch.object(ed25519, "_openssl", return_value=path),
                      patch.object(subprocess, "run", answering(version, usage))):
                    contracts._is_openssl3.cache_clear()
                    self.assertEqual(contracts._openssl3(), (path or contracts.OPENSSL3[0]) if found else None)

    def test_untrusted_key_and_incomplete_contract(self):
        self.plant(self.record, "REJECT_INVALID_ADMISSION", schema="other", surprise=True)
        self.plant(self.record, "REJECT_NOT_ADMITTED", checks=[], reasons=["fault"], verdict="HALT")
        self.keys.write_bytes(self.keys.read_bytes().replace(b"active", b"revoked"))
        self.denied("revoked_key")

    def test_drift_is_sticky_and_holds_effects_first(self):
        self.assertEqual(self.interlock()["verdict"], "ADMIT")
        for event in ("policy_changed", "observer_stopped", "unexpected_outbound_attempt", "proof_expired"):
            with self.subTest(event=event):
                self.assertEqual(self.interlock(event)["verdict"], "HALT")
                self.assert_held()
                original = self.seal.read_bytes()
                self.assertEqual(strict_json(original)["run"], self.record["run"])
                self.pause.unlink()
                self.assert_held_after_restart()
                self.assertEqual(self.seal.read_bytes(), original)
                self.seal.unlink()
                self.assert_held_after_restart()
                # Only the operator removes both records after reconciliation.
                self.seal.unlink()
                self.pause.unlink()
                self.assertEqual(self.verify()["verdict"], "ADMIT")

    def assert_held_after_restart(self):
        self.assertEqual(self.interlock()["verdict"], "HALT")
        self.assert_held()

    def test_interlock_checks_expiry_without_event(self):
        self.assertEqual(self.interlock(now=self.now + dt.timedelta(minutes=2))["reasons"], ["REJECT_STALE_PROOF"])
        self.assert_held()

    def test_interlock_preserves_other_hold_history(self):
        Home(self.state, cases.Disk()).pause(self.now, "existing")
        self.interlock("observer_stopped")
        self.assert_held()
        self.assertEqual(strict_json(self.pause.read_bytes())["events"][0]["reason"], "existing")

    def test_power_cut_during_pause(self):
        self.cut_power("mid write OUTBOUND_PAUSED.json")

    def test_power_cut_between_hold_and_seal(self):
        self.cut_power("after write OUTBOUND_PAUSED.json")

    def test_power_cut_during_seal(self):
        self.cut_power("mid write ADMISSION_SEALED.json")

    def test_sealing_during_verification_blocks_admission(self):
        original = ed25519.verify_pure

        def seal_during_check(*args):
            self.interlock("observer_stopped")
            return original(*args)

        with patch.object(ed25519, "verify_pure", seal_during_check):
            self.assertEqual(self.verify()["verdict"], "HALT")

    def test_unexpected_evidence_and_missing_observations_fail_closed(self):
        self.plant(self.proof, "REJECT_INVALID_OBSERVER_PROOF", extra="unknown")
        del self.proof["outer"]["bytes"]
        self.denied("REJECT_OUTBOUND_PACKET_DETECTED")

    def test_platform_rules_reject_missing_drop_missing_loopback_and_pass_any(self):
        for platform, drop4, drop6, allow, permissive in (
            ("linux", "ipv4 counter drop", "ipv6 counter drop", "ip6 saddr", "accept"),
            ("darwin", "quick inet all", "quick inet6 all", "lo0 inet6", "pass out quick all"),
        ):
            self.prepare(platform)
            rules = render_platform_policy(platform)
            parsed = parse_platform_policy(platform, rules)
            self.assertTrue(parsed["ipv4_default_deny"] and parsed["ipv6_default_deny"])
            self.assertEqual(parsed["loopback"], "lo" if platform == "linux" else "lo0")
            for part in (drop4, drop6, allow, None):
                with self.subTest(platform=platform, part=part):
                    bad = ("\n".join(line for line in rules.splitlines() if part not in line)
                           if part else permissive + "\n" + rules)
                    reason = "REJECT_MISSING_IPV6_CONTROL" if part == drop6 else "REJECT_INVALID_PLATFORM_POLICY"
                    self.plant(self.proof, reason, rules=bad)

    def test_inspectors_reject_external_routes_and_resolvers(self):
        for platform, route, dns in (
            ("linux", '[{"dst":"default","dev":"eth0"}]', "nameserver 192.0.2.53"),
            ("darwin", "Destination Gateway Flags Netif\ndefault 192.0.2.1 UG en0", "nameserver[1] : 192.0.2.53"),
        ):
            commands = cases.commands(platform)
            for index, bad, reason in ((1, route, "REJECT_EXTERNAL_ROUTE"), (3, dns, "REJECT_PUBLIC_DNS")):
                with self.subTest(platform=platform, index=index), patch.dict(commands, {list(commands)[index]: bad}):
                    observed = inspect_platform(platform, runner=commands.__getitem__)
                    with self.assertRaisesRegex(Refused, reason):
                        validate_profile({**cases.profile(platform), **observed})
            with self.assertRaisesRegex(Refused, "REJECT_INSPECTION_FAILED"):
                inspect_platform(platform, runner={}.__getitem__)

    def test_cli_checks_real_bytes_and_strict_json_and_holds(self):
        self.now = dt.datetime.now(dt.timezone.utc)
        self.prepare("linux")
        payload = cases.canonical(cases.signed(self.record))
        self.assertEqual(self.run_cli(payload), (0, self.record))
        required = (0, self.record) if contracts._openssl3() else (1, dict(verdict="DENY", reasons=["REJECT_OPENSSL_REQUIRED"]))
        self.assertEqual(self.run_cli(payload, extra=["--require-openssl"]), required)
        self.assertEqual(self.run_cli(b'{"key_id":"a","key_id":"b"}')[0], 1)
        self.interlock("policy_changed")
        code, result = self.run_cli(payload)
        self.assertEqual((code, result["verdict"]), (4, "HALT"))

    def test_installed_release_contains_a_working_verifier(self):
        installed = self.root / "installed"
        for name, data in release._payload(cases.ROOT).items():
            path = installed / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        self.prepare("linux", dt.datetime.now(dt.timezone.utc))
        self.assertEqual(self.run_cli(cases.canonical(cases.signed(self.record)), installed), (0, self.record))
