"""The Agency OS client: one release for everybody, ring by ring, and nothing private on the way back."""
from __future__ import annotations

import base64
import contextlib
import datetime as dt
import hashlib
import http.server
import io
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import threading
import unittest
import urllib.error

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "core"))
from disk_os.agency import contract, faults, rings
from disk_os.agency.client import Agency
from disk_os.release_receiver.disk import Disk
from disk_os.release_receiver.errors import NeedsHuman, Refused
from disk_os.release_receiver.trust import canonical_bytes, manifest_digest
from tests.test_release_receiver import ARCH, MIGRATE_V2, SYSTEM, Box, CutDisk, PowerCut, program, public_key, sign

REPO = Path(__file__).resolve().parents[1]
TARGET = f"{SYSTEM}-{ARCH}"
NOW = dt.datetime(2027, 3, 1, 12, 30, tzinfo=dt.timezone.utc)
KEY = "ed25519:" + base64.b64encode(public_key("a")).decode()
KEY_ID = contract.key_id(KEY)
SETTINGS = {"version": "latest", "ring": 0, "packs": ["orders", "chat"], "release_url": "https://releases.example.com/agency", "public_key": KEY}
# Put together from pieces, so that the check for private text in this repository can read this file too.
MAIL, PHONE = "jane.doe" + "@" + "mail.com", "+44 20 " + "7946 0958"
PLANTED = {
    "email": (MAIL, f"Failed for {MAIL}"),
    "phone": (PHONE, "07700" + "900123", "(212) 555-" + "0187"),
    "url": ("https://shop.example.com/reset?token=abc123", "/login?session=9f8e7d", "postgres://app:pw@db/orders"),
    "sql": ("SELECT name, card FROM customers", "update users set name = 'Jane'", "DELETE FROM orders"),
    "free_text": ("Jane said the invoice is wrong", "call me back\nplease"),
    "not_allowed": ("Jane", "jane-doe-ltd!", "", "127.0.0.1"),
}


def ring(opened: object = None, soak: int = 24, need: int = 2, reports: int = 0, bad: int = 0) -> dict:
    return {"opened_at": opened and opened.strftime("%Y-%m-%dT%H:%M:%SZ"), "soak_hours": soak, "min_reports": need, "reports": reports, "faults": bad}


def rollout(rings_now: list, **fields: object) -> dict:
    return {"schema": "siso.agency-rollout/1", "key_id": KEY_ID, "channel": "stable", "version": "1.0.0", "sequence": 1, "revision": 1,
            "issued_at": "2027-03-01T12:00:00Z", "expires_at": "2027-03-02T12:00:00Z", "manifests": {TARGET: "0" * 64},
            "packs": ["chat", "orders"], "max_fault_bp": 200, "halted": False, "rings": rings_now, **fields}


def proven(hours: int = 200) -> dict:
    return ring(NOW - dt.timedelta(hours=hours), reports=50)


def report(**fields: object) -> dict:
    return {"release_version": "1.0.0", "ring": 0, "os_pack_ids": ["chat"], "fault_fingerprint": "a" * 64, "error_code": "APP_CRASH", "count": 1,
            "window_start": "2027-03-01T12:00:00Z", "health_ints": {"uptime_h": 1, "latency_bucket": 2, "status_code": 500}, **fields}


QUIET = {"fault_fingerprint": faults.NO_FAULT, "error_code": "NONE", "count": 0}


class Refusals(unittest.TestCase):
    def refuses(self, code: str, call, *args, **options) -> Refused:
        with self.assertRaises(Refused) as caught:
            call(*args, **options)
        self.assertEqual(caught.exception.code, code, caught.exception.detail)
        return caught.exception


class Settings(Refusals):
    def test_four_lines_are_enough(self) -> None:
        settings = contract.validate({name: SETTINGS[name] for name in contract.SCHEMA["required"]})
        self.assertEqual((settings["channel"], settings["packs"], settings["own_dir"], settings["brand_dir"]), ("stable", [], "own", "brand"))
        settings["packs"].append("x")
        self.assertEqual(contract.SCHEMA["properties"]["packs"]["default"], [])

    def test_bad_settings_are_named(self) -> None:
        for field, values in {
            "ring": (-1, 4, True, "0", 1.0), "version": ("", "v1", "1.0", "1.0.0\n", "1.0.0-jane", 1), "channel": ("Beta", "../x"),
            "packs": ("orders", ["Orders"], ["a b"], ["orders", "orders"], [1]), "own_dir": ("../own", "/etc", "own/../..", ".", "", "a//b"),
            "brand_dir": ("..",), "release_url": ("http://example.com/x", "https://a@example.com/x", "https://example.com/x?token=1", "https://"),
            "public_key": ("ed25519:abc", "a" * 64, KEY + "\n"), "schema": ("siso.agency/2",),
        }.items():
            for value in values:
                with self.subTest(field=field, value=value):
                    with self.assertRaises(Refused):
                        contract.validate({**SETTINGS, field: value})

    def test_missing_and_unknown_fields_are_refused(self) -> None:
        for name in contract.SCHEMA["required"]:
            left = {key: value for key, value in SETTINGS.items() if key != name}
            self.assertEqual(self.refuses("agency_json_invalid", contract.validate, left).detail["missing"], [name])
        self.assertEqual(self.refuses("agency_json_invalid", contract.validate, {**SETTINGS, "client_name": "x"}).detail["unknown"], ["client_name"])


class Rings(Refusals):
    def test_each_ring_waits_for_the_ones_before(self) -> None:
        fresh = NOW - dt.timedelta(hours=1)
        for name, now_rings, mine, why, at in (
            ("first ring takes it at once", [ring(NOW), ring(), ring(), ring()], 0, None, None),
            ("nothing is open yet", [ring(), ring(), ring(), ring()], 0, "ring_not_open", 0),
            ("opens later", [ring(NOW + dt.timedelta(hours=1)), ring(), ring(), ring()], 0, "ring_not_open", 0),
            ("still soaking", [ring(fresh, reports=9), ring(fresh), ring(), ring()], 1, "soaking", 0),
            ("silence is not health", [ring(NOW - dt.timedelta(days=9), reports=1), ring(fresh), ring(), ring()], 1, "too_few_reports", 0),
            ("soaked but not opened", [proven(), ring(), ring(), ring()], 1, "ring_not_open", 1),
            ("a middle ring is missing", [proven(), ring(), ring(fresh), ring()], 2, "earlier_ring_not_open", 1),
            ("a middle ring soaks", [proven(), ring(fresh, reports=9), ring(fresh), ring(fresh)], 3, "soaking", 1),
            ("everybody", [proven(), proven(), proven(), ring(fresh)], 3, None, None),
        ):
            with self.subTest(name):
                got = rings.decide(rollout(now_rings), mine, NOW)
                self.assertEqual((got["eligible"], got.get("why"), got.get("at_ring")), (why is None, why, at))

    def test_faults_in_any_ring_stop_everybody(self) -> None:
        for bad_ring in range(4):
            now_rings = [proven() for _ in range(4)]
            now_rings[bad_ring] = {**proven(), "faults": 2}  # 4 in 100, and the limit is 2
            for mine in range(4):
                got = rings.decide(rollout(now_rings), mine, NOW)
                self.assertEqual(got, {"eligible": False, "why": "halted_by_faults", "at_ring": bad_ring})
        self.assertTrue(rings.decide(rollout([{**proven(), "faults": 1}] * 4), 3, NOW)["eligible"], "exactly at the limit")
        self.assertFalse(rings.decide(rollout([proven()] * 4, halted=True), 0, NOW)["eligible"])
        self.assertFalse(rings.decide(rollout([ring(NOW, bad=1), ring(), ring(), ring()]), 0, NOW)["eligible"], "faults and no good report")

    def test_advance_opens_one_ring_at_a_time_and_a_halt_stays(self) -> None:
        record = rollout([ring(), ring(), ring(), ring()])
        at, good = NOW, []
        for number in range(4):
            record = rings.advance(record, good, at)
            self.assertEqual([one["opened_at"] is not None for one in record["rings"]], [n <= number for n in range(4)])
            self.assertEqual(record["revision"], number + 2)
            self.assertEqual(rings.advance(record, good, at + dt.timedelta(hours=23))["rings"][-1]["opened_at"], record["rings"][-1]["opened_at"])
            good += [report(ring=number, window_start=faults.hour(at + dt.timedelta(hours=h)), **QUIET) for h in (0, 1)]
            at += dt.timedelta(hours=25)
        halted = rings.advance(record, [*good, report(ring=3, window_start=faults.hour(at))], at)
        self.assertTrue(halted["halted"])
        self.assertTrue(rings.advance(halted, good, at)["halted"], "the faults are gone from the file, the halt is not")

    def test_a_halted_release_opens_no_further_ring(self) -> None:
        start = NOW - dt.timedelta(hours=30)
        record = rollout([ring(start), ring(), ring(), ring()])
        seen = [report(window_start=faults.hour(start + dt.timedelta(hours=h)), **QUIET) for h in range(5)]
        self.assertIsNotNone(rings.advance(record, seen, NOW)["rings"][1]["opened_at"])
        after = rings.advance(record, [*seen, report(window_start=faults.hour(start))], NOW)
        self.assertEqual((after["halted"], after["rings"][1]["opened_at"]), (True, None))

    def test_other_versions_and_older_reports_do_not_count(self) -> None:
        record = rollout([ring(NOW), ring(), ring(), ring()])
        got = rings.advance(record, [report(release_version="0.9.0"), report(window_start="2027-03-01T11:00:00Z"), report(ring=1), report(**QUIET)], NOW)
        self.assertEqual((got["rings"][0]["reports"], got["rings"][0]["faults"], got["halted"]), (1, 0, False))

    def test_a_record_of_the_wrong_shape_is_refused(self) -> None:
        fine = rollout([proven()] * 4)
        rings.check(fine)
        for change in ({"rings": [proven()] * 3}, {"rings": [{**proven(), "x": 1}] * 4}, {"rings": [{**proven(), "soak_hours": 0}] * 4},
                       {"rings": [{**proven(), "min_reports": 0}] * 4}, {"rings": [{**proven(), "opened_at": "soon"}] * 4}, {"halted": 0},
                       {"expires_at": "2027-04-01T00:00:00Z"}, {"expires_at": "2027-03-01T12:00:00Z"}, {"manifests": {}}, {"manifests": {"x": "y"}},
                       {"packs": ["A B"]}, {"max_fault_bp": 10_001}, {"revision": 0}, {"version": "1"}, {"extra": 1}):
            with self.subTest(change=change):
                self.refuses("rollout_invalid", rings.check, {**fine, **change})


class Private(Refusals):
    """Planted personal data. Every one of these must stop the report, in every field, and must not be repeated in the refusal."""

    def test_a_good_report_passes(self) -> None:
        for good in (report(), report(**QUIET), report(os_pack_ids=[]), report(release_version="2.10.3-rc.1")):
            self.assertEqual(faults.parse(faults.encode(good)), good)

    def test_planted_personal_data_is_refused_in_every_field(self) -> None:
        for kind, values in PLANTED.items():
            for value in values:
                for field in sorted(faults.FIELDS):
                    for planted in (value, [value], {"uptime_h": value}):
                        with self.subTest(kind=kind, field=field, shape=type(planted).__name__):
                            got = self.refuses("report_refused", faults.validate, report(**{field: planted}))
                            self.assertEqual(got.detail["field"], field)
                            if kind != "not_allowed":
                                self.assertEqual(got.detail["kind"], kind)
                            if value:
                                self.assertNotIn(value, json.dumps(got.detail))

    def test_unknown_keys_are_refused_and_not_repeated(self) -> None:
        for key, kind in ((MAIL, "email"), ("message", "not_allowed"), ("hostname", "not_allowed"), ("client", "not_allowed"), ("stack trace", "free_text")):
            got = self.refuses("report_refused", faults.validate, {**report(), key: 1})
            self.assertEqual(got.detail, {"field": "unknown_key", "kind": kind})
        nested = {**report()["health_ints"], "user_id": 7}
        self.refuses("report_refused", faults.validate, report(health_ints=nested))
        for name in faults.FIELDS:
            left = {key: value for key, value in report().items() if key != name}
            self.assertEqual(self.refuses("report_refused", faults.validate, left).detail, {"field": name, "kind": "missing"})

    def test_values_that_almost_fit_are_refused(self) -> None:
        for field, values in {
            "ring": (True, 4, -1, 1.0), "count": (-1, True, 1_000_001, 0), "error_code": ("NONE", "JANE_DOE", "app_crash"),
            "fault_fingerprint": ("A" * 64, "a" * 63, "a" * 64 + "\n", faults.NO_FAULT), "window_start": ("2027-03-01T12:34:56Z", "2027-03-01"),
            "release_version": ("1.0.0-jane", "1.0.0\n", "1.0.0+jane.doe"), "os_pack_ids": (["b", "a"], ["a1", "a1"], ["jane" * 20], "chat"),
            "health_ints": ({}, {"uptime_h": 1, "latency_bucket": 10, "status_code": 200}, {"uptime_h": 1, "latency_bucket": 1, "status_code": 1e2}),
        }.items():
            for value in values:
                with self.subTest(field=field, value=value):
                    self.refuses("report_refused", faults.validate, report(**{field: value}))

    def test_bytes_with_a_second_reading_are_refused(self) -> None:
        text = faults.encode(report()).decode()
        for raw in (text[:-1] + ',"count":2}', text.replace('"count":1', '"count":1.0'), text.replace('"count":1', '"count":NaN'), "[]", "", text + " " * 5000,
                    "[" * 3000):
            self.refuses("report_refused", faults.parse, raw.encode())

    def test_a_private_pack_name_never_leaves(self) -> None:
        made = faults.make("1.0.0", 1, ["orders", "jane-doe-ltd"], ["orders", "chat"], NOW)
        self.assertEqual(made["os_pack_ids"], ["orders"])
        self.assertEqual(made["window_start"], "2027-03-01T12:00:00Z")
        self.refuses("report_refused", faults.validate, report(os_pack_ids=["jane-doe-ltd"]), ["orders"])

    def test_one_fault_has_one_fingerprint_whoever_hit_it(self) -> None:
        python = ('Traceback (most recent call last):\n  File "{home}/app/orders.py", line {line}, in save\n    db.write(row)\n'
                  '  File "{home}/app/store.py", line 9, in write\nValueError: {words}\n')
        script = "TypeError: {words}\n    at save ({home}/app/orders.ts:{line}:7)\n    at async Store.write (file://{home}/app/store.ts:9:1)\n"
        for trace in (python, script):
            one = faults.fingerprint(trace.format(home="/srv/one", line=10, words=f"no such customer {MAIL}"))
            two = faults.fingerprint(trace.format(home="/opt/two", line=12, words="SELECT 1 FROM x"))
            self.assertEqual(one, two)
            self.assertNotEqual(one, faults.fingerprint(trace.replace("save", "load").format(home="/srv/one", line=10, words="")))
        own = 'File "/x/bundles/own-0a1b/{name}.py", line 3, in {name}\nKeyError: 1\n'
        self.assertEqual(faults.fingerprint(own.format(name="jane_invoices")), faults.fingerprint(own.format(name="other")))

    def test_words_get_no_fingerprint(self) -> None:
        for kind, values in PLANTED.items():
            for value in values:
                if value != "Jane":  # one plain word looks like a rule code; it is hashed on the machine and matches nothing
                    with self.subTest(kind=kind, value=value):
                        got = self.refuses("fault_not_recognised", faults.fingerprint, value)
                        self.assertNotIn(value or "-", json.dumps(got.detail))
        self.assertEqual(len(faults.fingerprint("bedrock/no-raw-sql")), 64)


class Host:
    """Stands in for the release address: files in a folder."""

    def __init__(self, folder: Path) -> None:
        self.folder, self.asked = folder, []

    def open(self, request, timeout):
        name = request.full_url.rsplit("/", 1)[1]
        self.asked.append(name)
        try:
            return io.BytesIO((self.folder / name).read_bytes())
        except FileNotFoundError:
            raise urllib.error.HTTPError(request.full_url, 404, "", {}, io.BytesIO()) from None


class Client(Box, Refusals):
    """One client: a tiny repository with agency.json, own/ and brand/, and an install folder."""

    def setUp(self) -> None:
        super().setUp()
        self.now, self.host = NOW, self.base / "host"
        self.client = self.base / "client"
        for name, text in {"own/invoice.py": "print('ours')", "own/bin/job": "#!/bin/sh\n", "brand/logo.svg": "<svg/>"}.items():
            path = self.client / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
        (self.client / "own/bin/job").chmod(0o755)
        self.host.mkdir()
        (self.root / "keys.json").unlink()
        self.configure(profile="agency-os")
        self.settings()
        self.opener = Host(self.host)
        self.agency().init()

    def settings(self, **more) -> None:
        (self.client / "agency.json").write_text(json.dumps({**SETTINGS, **more}))

    def agency(self, **options) -> Agency:
        return Agency(self.client, self.root, now=lambda: self.now, disk=Disk(full_sync=False), opener=self.opener, **options)

    def publish(self, sequence: int = 1, rings_now: list = None, seed: str = "a", edit: dict = {}, **fields) -> dict:
        path = self.release(sequence, **{"key_id": KEY_ID, "profile": "agency-os", "artifact_name": "agency-os.tar.gz", "seed": seed, **fields})
        shutil.copy2(path.parent / "app.tar.gz", self.host / "agency-os.tar.gz")
        shutil.copy2(path, self.host / f"agency-os-{TARGET}.json")
        manifest = json.loads(path.read_text())
        return self.roll(rings_now, **{"version": manifest["version"], "sequence": sequence, "revision": sequence * 100,
                                       "manifests": {TARGET: manifest_digest(manifest)}, **edit})

    def roll(self, rings_now: list = None, seed: str = "a", **fields) -> dict:
        record = rollout(rings_now or [ring(NOW - dt.timedelta(minutes=5)), ring(), ring(), ring()], **fields)
        record["signature"] = base64.b64encode(sign(seed, canonical_bytes(record))).decode()
        (self.host / "agency-rollout-stable.json").write_text(json.dumps(record))
        return record

    def takes(self, sequence: int = 1, **options) -> dict:
        code, receipt = self.agency().upgrade(**options)
        self.assertEqual((code, receipt["action"]), (0, "applied"), receipt)
        self.assertEqual(self.running(), f"code {sequence}")
        return receipt

    def files(self, folder: Path) -> dict:
        return {path.relative_to(folder).as_posix(): (path.stat().st_mode, path.stat().st_mtime_ns, path.read_bytes())
                for path in folder.rglob("*") if path.is_file()}

    def waiting(self) -> list:
        return [(one["error_code"], one["release_version"], one["count"]) for one in self.agency().spool.peek()]


class Upgrade(Client):
    def test_a_first_release_then_the_next_then_back(self) -> None:
        before = self.files(self.client)
        self.publish(1)
        self.takes(1)
        self.publish(2, migrate=MIGRATE_V2, db_migration_mode="expand-compatible", schema_version=2)
        self.takes(2)
        self.assertEqual(self.data()[0][1], 2)
        code, receipt = self.agency().rollback()
        self.assertEqual((code, self.running(), self.data()[0][1]), (0, "code 1", 1), receipt)
        self.assertEqual(self.files(self.client), before, "the client's own files were read and never written")
        self.assertEqual(self.agency().upgrade()[1]["why"], "sequence_already_used", "a timer must not undo what a person did")
        self.assertEqual(self.waiting(), [("UPGRADE_ROLLED_BACK", "2.0.0", 1)])

    def test_nothing_is_written_or_run_before_the_signatures_hold(self) -> None:
        evil = {"health": "open('/dev/null')"}
        for name, code, plant in (
            ("rollout signed by a stranger", "signature_invalid", lambda: (self.publish(1, **evil), self.roll(seed="stranger"))),
            ("rollout changed after signing", "signature_invalid", lambda: (self.publish(1), self.tamper("agency-rollout-stable.json", "sequence", 9))),
            ("manifest signed by a stranger", "signature_invalid", lambda: self.publish(1, seed="stranger")),
            ("manifest the rollout does not name", "manifest_not_in_rollout", lambda: self.publish(1, edit={"manifests": {TARGET: "b" * 64}})),
            ("other bytes in the artifact", "artifact_sha256_mismatch", lambda: (self.publish(1), (self.host / "agency-os.tar.gz").write_bytes(b"x"))),
            ("old record", "rollout_expired", lambda: self.publish(1, edit={"issued_at": "2027-02-27T12:00:00Z", "expires_at": "2027-02-28T12:00:00Z"})),
            ("no build for this machine", "no_release_for_this_machine", lambda: self.publish(1, edit={"manifests": {"linux-x86_64" if TARGET != "linux-x86_64" else "darwin-arm64": "b" * 64}})),
            ("a pack nobody signed", "pack_not_in_release", lambda: self.publish(1, edit={"packs": ["chat"]})),
        ):
            with self.subTest(name):
                shutil.rmtree(self.root / "telemetry", ignore_errors=True)
                plant()
                self.refuses(code, self.agency().upgrade)
                self.assertEqual(list((self.root / "releases").iterdir()), [])
                self.assertEqual(self.state() if (self.root / "state.json").exists() else None, None, "no sequence number was used")
                (self.root / "rollout-seen.json").unlink(missing_ok=True)

    def tamper(self, name: str, field: str, value: object) -> None:
        data = json.loads((self.host / name).read_text())
        (self.host / name).write_text(json.dumps({**data, field: value}))

    def test_a_replayed_record_cannot_hide_a_halt(self) -> None:
        self.publish(1)
        old = (self.host / "agency-rollout-stable.json").read_bytes()
        self.publish(1, edit={"halted": True, "revision": 101})
        self.assertEqual(self.agency().upgrade()[1]["why"], "halted")
        (self.host / "agency-rollout-stable.json").write_bytes(old)
        self.refuses("rollout_replayed", self.agency().upgrade)

    def test_a_closed_ring_and_a_pinned_version_hold(self) -> None:
        self.publish(1)
        self.settings(ring=1)
        code, receipt = self.agency().upgrade()
        self.assertEqual((code, receipt["action"], receipt["why"], receipt["at_ring"]), (0, "held", "soaking", 0))
        self.assertEqual(self.opener.asked, ["agency-rollout-stable.json"], "a held client downloads no release")
        self.settings(version="3.0.0")
        self.assertEqual(self.agency().upgrade()[1]["why"], "pinned_to_another_version")
        self.settings(version="1.0.0")
        self.takes(1)
        self.assertEqual(self.agency().upgrade()[1]["action"], "already_current")

    def test_a_bad_migration_is_found_before_anything_stops(self) -> None:
        stops = self.base / "stops"
        self.configure(profile="agency-os", service_stop=["/bin/sh", "-c", f"echo stop >> {stops}"])
        self.publish(1)
        self.takes(1)
        used, before, highest = stops.read_text(), self.data(), self.state()["highest_sequence"]
        for name, migrate in (("fails", "db.execute('DROP TABLE orders')\nsys.exit(3)"), ("removes the database", "db.close(); os.unlink(path)")):
            with self.subTest(name):
                self.publish(2, migrate=migrate, db_migration_mode="expand-compatible")
                self.refuses("rehearsal_failed", self.agency().upgrade)
                self.assertEqual((stops.read_text(), self.data(), self.running(), self.state()["highest_sequence"]), (used, before, "code 1", highest))
                self.assertEqual(list((self.root / "incoming").iterdir()), [])
        self.assertEqual(self.waiting(), [("REHEARSAL_FAILED", "2.0.0", 2)])

    def test_the_rehearsal_sees_own_code_and_the_migrated_copy(self) -> None:
        check = ("assert os.environ['SISO_REHEARSAL'] == '1' and path != %r\n"
                 "assert db.execute('PRAGMA user_version').fetchone()[0] == 2\n"
                 "text = open(os.path.join(os.environ['SISO_OWN_DIR'], 'invoice.py')).read()\nsys.exit('old_call' in text)") % str(self.db)
        new = dict(migrate=MIGRATE_V2, db_migration_mode="expand-compatible", schema_version=2, files={"bin/rehearse": program(check)})
        self.publish(1)
        self.takes(1)
        (self.client / "own/invoice.py").write_text("old_call()")
        self.agency().mount()
        self.publish(2, **new)
        self.assertEqual(self.refuses("rehearsal_failed", self.agency().upgrade).detail["why"], "own_check")
        (self.client / "own/invoice.py").write_text("new_call()")
        self.assertEqual(self.agency().status()[1]["waiting_to_be_mounted"], ["own"])
        self.agency().mount()
        self.takes(2)

    def test_a_failed_health_check_goes_back_and_is_counted_for_the_new_release(self) -> None:
        self.publish(1)
        self.takes(1)
        self.publish(2, health="sys.exit(1)")
        code, receipt = self.agency().upgrade()
        self.assertEqual((code, receipt["action"], self.running()), (3, "rolled_back", "code 1"), receipt)
        self.assertEqual(self.waiting(), [("UPGRADE_ROLLED_BACK", "2.0.0", 1)])

    def test_a_dry_run_leaves_no_trace(self) -> None:
        self.publish(1)
        before = self.files(self.root)
        code, receipt = self.agency().upgrade(dry_run=True)
        self.assertEqual((code, receipt["action"]), (0, "would_apply"))
        self.assertEqual(self.files(self.root), before)

    def test_a_revoked_or_unknown_pinned_key_stops_upgrades(self) -> None:
        self.publish(1)
        self.trust({KEY_ID: ("revoked", "a"), "next": ("active", "b")})
        self.refuses("pinned_key_not_trusted", self.agency().upgrade)
        self.trust({"next": ("active", "b")})
        self.refuses("pinned_key_not_trusted", self.agency().upgrade)
        self.refuses("pinned_key_not_trusted", self.agency().init)  # init never adds a key to a list that exists

    def test_a_halt_waits_for_a_person(self) -> None:
        self.publish(1)
        self.takes(1)
        (self.root / "HALTED_NEEDS_HUMAN.json").write_text("{}")
        with self.assertRaises(NeedsHuman):
            self.agency().upgrade()


class Beside(Client):
    def test_two_clients_run_the_same_core_with_different_own_code(self) -> None:
        self.publish(1)
        self.takes(1)
        first = self.agency().status()[1]
        (self.client / "own/invoice.py").write_text("print('somebody else')")
        self.root.rename(self.base / "first-machine")
        self.root.mkdir()
        self.configure(profile="agency-os")
        old = os.umask(0o077)
        self.addCleanup(os.umask, old)
        self.agency().init()
        self.takes(1)
        second = self.agency().status()[1]
        self.assertEqual(first["core"]["core_sha256"], second["core"]["core_sha256"])
        self.assertNotEqual(first["mounts"]["own"], second["mounts"]["own"])
        self.assertEqual(first["mounts"]["brand"], second["mounts"]["brand"])

    def test_core_and_bundles_are_read_only_and_changes_show(self) -> None:
        self.publish(1)
        self.takes(1)
        mounts = json.loads((self.root / "mounts.json").read_text())
        own = self.root / "bundles" / mounts["own"]
        for path in (self.root / "current/app.txt", own / "invoice.py", own):
            self.assertEqual(path.stat().st_mode & 0o222, 0, path)
        self.assertTrue(own.joinpath("bin/job").stat().st_mode & 0o100, "a program stays a program")
        self.assertEqual(self.agency().status()[0], 0)
        (self.root / "current/app.txt").chmod(0o644)
        (self.root / "current/app.txt").write_text("patched by hand")
        code, receipt = self.agency().status()
        self.assertEqual((code, receipt["ok"], receipt["core"]["changed"]), (1, False, ["app.txt"]))

    def test_python_caches_are_neither_copied_nor_damage(self) -> None:
        name = self.agency().mount()[1]["own"]
        (self.client / "own/__pycache__").mkdir()
        (self.client / "own/__pycache__/invoice.pyc").write_text("cache")
        self.assertEqual(self.agency().mount()[1]["own"], name)
        own = self.root / "bundles" / name
        own.chmod(0o755)
        (own / "__pycache__").mkdir()
        (own / "__pycache__/invoice.pyc").write_text("cache")
        self.assertEqual(self.agency().status()[1]["damaged"], [])
        (own / "extra.py").write_text("x")
        self.assertEqual(self.agency().status()[1]["damaged"], ["own"])

    def test_an_upgrade_that_patches_own_code_is_undone(self) -> None:
        self.publish(1)
        self.takes(1)
        before = self.files(self.client)
        patch = ("own = os.path.join(os.environ['SISO_OWN_DIR'], 'invoice.py')\nos.chmod(own, 0o644)\nopen(own, 'w').write('ours now')")
        self.publish(2, health=patch)
        code, receipt = self.agency().upgrade()
        self.assertEqual((code, receipt.get("error"), self.running()), (3, "release_changed_the_clients_files", "code 1"))
        self.assertEqual(self.files(self.client), before)
        self.assertEqual(self.agency().status()[1]["damaged"], ["own"])
        self.agency().mount()
        self.assertEqual(self.agency().status()[1]["damaged"], [])

    def test_a_release_that_changes_itself_is_undone(self) -> None:
        self.publish(1)
        self.takes(1)
        self.publish(2, health="os.chmod('app.txt', 0o644)\nopen('app.txt', 'w').write('x')")
        self.assertEqual(self.agency().upgrade()[1]["error"], "release_changed_its_own_files")
        self.assertEqual(self.running(), "code 1")

    def test_a_changed_release_is_not_gone_back_to(self) -> None:
        for sequence in (1, 2):
            self.publish(sequence)
            self.takes(sequence)
        (self.root / "previous/cache").write_text("left by the app")
        self.assertEqual(self.agency().rollback(dry_run=True)[0], 0, "a file the app added is no reason to refuse")
        (self.root / "previous/app.txt").chmod(0o644)
        (self.root / "previous/app.txt").write_text("patched")
        self.refuses("previous_release_was_changed", self.agency().rollback)
        self.assertEqual(self.running(), "code 2")

    def test_own_folders_that_lead_elsewhere_are_refused(self) -> None:
        (self.client / "own/link").symlink_to("/etc/hostname")
        self.refuses("folder_has_links", self.agency().mount)
        (self.client / "own/link").unlink()
        outside = self.base / "outside"
        outside.mkdir()
        (self.client / "elsewhere").symlink_to(outside)
        self.settings(own_dir="elsewhere")
        self.refuses("folder_outside_the_client", self.agency().mount)
        self.settings(own_dir="none-yet")
        self.assertIsNone(self.agency().mount()[1]["own"])


class Cut(Client):
    """Power lost at any step leaves a whole release and whole bundles. Each test takes every third step, so together they take all."""

    def test_power_cut_at_steps_0_3_6(self) -> None:
        self.cut_from(0)

    def test_power_cut_at_steps_1_4_7(self) -> None:
        self.cut_from(1)

    def test_power_cut_at_steps_2_5_8(self) -> None:
        self.cut_from(2)

    def cut_from(self, first: int) -> None:
        self.publish(1)
        self.takes(1)
        self.publish(2, migrate=MIGRATE_V2, db_migration_mode="expand-compatible", schema_version=2)
        (self.client / "own/invoice.py").write_text("print('changed')")
        before, saved, at, ends = self.files(self.client), self.base / "saved", first, set()
        kept = {self.root: saved / "root", self.db.parent: saved / "data"}
        for live, copy in kept.items():
            shutil.copytree(live, copy, symlinks=True)
        while True:
            disk = CutDisk(at)
            try:
                agency = self.agency()
                agency.receiver.disk = agency.receiver.home.disk = agency.home.disk = agency.disk = agency.spool.disk = disk
                agency.mount()
                agency.upgrade()
            except PowerCut:
                pass
            if not disk.dead:
                break
            with self.subTest(step=at, name=disk.steps[-1]):
                self.agency().receiver.recover()
                self.agency().mount()
                code, receipt = self.agency().upgrade()
                self.assertEqual(code, 0, receipt)
                code, receipt = self.agency().status()
                self.assertEqual((code, receipt["damaged"], receipt["core"]["changed"], receipt["waiting_to_be_mounted"]), (0, [], [], []), receipt)
                self.assertIn((self.running(), self.data()[0][1]), (("code 1", 1), ("code 2", 2)))
                self.assertEqual(self.files(self.client), before)
                ends.add(self.running())
            for live, copy in kept.items():
                live.rename(self.base / f"{live.name}-{at}")
                shutil.copytree(copy, live, symlinks=True)
            at += 3
        self.assertGreater(at, 40)
        self.assertEqual(ends, {"code 1", "code 2"})


class Reports(Client):
    def serve(self, answers: list) -> tuple:
        got = []

        class Collector(http.server.BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                got.append((dict(self.headers), self.rfile.read(int(self.headers["Content-Length"]))))
                self.send_response(answers.pop(0) if answers else 204)
                self.send_header("Location", "/elsewhere")
                self.end_headers()

            def log_message(self, *args) -> None:
                pass

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Collector)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return f"http://127.0.0.1:{server.server_port}/faults", got

    def test_only_the_eight_fields_are_sent_and_nothing_twice(self) -> None:
        self.publish(1)
        self.takes(1)
        trace = f'Traceback:\n  File "/srv/app/orders.py", line 3, in save\nValueError: {MAIL} {PHONE}\n'
        for _ in range(3):
            self.agency().fault("DATABASE_ERROR", trace)
        for path in (self.root / "telemetry").iterdir():
            self.assertNotIn(MAIL.encode(), path.read_bytes())
        url, got = self.serve([])
        agency = self.agency(production=False)
        self.assertEqual(agency.report(None)[1]["changed"], False)
        self.assertEqual(agency.report(url, uptime_h=5, latency_ms=80, status_code=200)[1]["sent"], 2)
        fault, heartbeat = (faults.parse(body, ["chat", "orders"]) for _, body in got)
        self.assertEqual((fault["error_code"], fault["count"], fault["ring"], fault["os_pack_ids"]), ("DATABASE_ERROR", 3, 0, ["chat", "orders"]))
        self.assertEqual((heartbeat["error_code"], heartbeat["health_ints"]), ("NONE", {"uptime_h": 5, "latency_bucket": 2, "status_code": 200}))
        self.assertLessEqual(set(got[0][0]), {"Accept-Encoding", "Content-Length", "Host", "User-Agent", "Content-Type", "Connection"})
        self.assertEqual(agency.report(url)[1]["sent"], 0, "one heartbeat an hour")
        self.now += dt.timedelta(hours=1)
        self.assertEqual(agency.report(url)[1]["sent"], 1)

    def test_a_collector_that_fails_or_redirects_loses_nothing(self) -> None:
        self.publish(1)
        self.takes(1)
        self.agency().fault("TIMEOUT", "orders/too-slow")
        for answer in (500, 302):
            url, got = self.serve([answer])
            self.assertEqual(self.refuses("report_not_sent", self.agency(production=False).report, url).detail, {"status": answer})
            self.assertEqual((len(got), self.waiting()), (1, [("TIMEOUT", "1.0.0", 1)]))
        self.refuses("source_not_https", self.agency().report, url)

    def test_a_torn_line_and_a_full_spool(self) -> None:
        self.publish(1)
        self.takes(1)
        self.agency().fault("TIMEOUT", "orders/too-slow")
        spool = self.agency().spool
        with open(spool.waiting, "ab") as handle:
            handle.write(b'{"count": 1, "ema')
        self.assertEqual(self.waiting(), [("TIMEOUT", "1.0.0", 1)])
        with open(spool.waiting, "ab") as handle:
            handle.write(b"x" * (1 << 20))
        self.refuses("fault_spool_full", self.agency().fault, "TIMEOUT", "orders/too-slow")

    def test_a_bad_release_stops_at_the_first_ring_by_itself(self) -> None:
        """The whole loop: ring 0 fails, its report is counted, and ring 1 is never offered the release."""
        self.publish(1)
        self.takes(1)
        opened = NOW - dt.timedelta(hours=30)
        self.publish(2, [ring(opened), ring(), ring(), ring()], health="sys.exit(1)")
        record = json.loads((self.host / "agency-rollout-stable.json").read_text())
        self.assertEqual(self.agency().upgrade()[0], 3)
        sent = [one for one in self.agency().report(None)[1]["reports"]]
        quiet = [report(release_version="2.0.0", window_start=faults.hour(opened + dt.timedelta(hours=h)), **QUIET) for h in range(20)]
        after = rings.advance(record, [*quiet, *sent], NOW)
        self.assertTrue(after["halted"])
        self.roll(after["rings"], **{name: value for name, value in after.items() if name not in ("rings", "signature")})
        self.settings(ring=1)
        self.assertEqual(self.agency().upgrade()[1]["why"], "halted_by_faults")
        self.assertIsNotNone(rings.advance(record, quiet, NOW)["rings"][1]["opened_at"], "without the fault ring 1 would have opened")


class Command(Client):
    def run_cli(self, *args: str, stdin: str = "") -> tuple:
        done = subprocess.run([sys.executable, str(REPO / "bin/agency"), *args, "--json"], capture_output=True, text=True, input=stdin, timeout=120,
                              cwd=self.client, env={**os.environ, "SISO_RELEASE_ROOT": str(self.root)})
        self.assertNotIn("Traceback", done.stderr)
        return done.returncode, json.loads(done.stdout)

    def test_a_client_from_start_to_rollback(self) -> None:
        stamp = dt.datetime.now(dt.timezone.utc) - dt.timedelta(minutes=5)
        life = {"issued_at": stamp.strftime("%Y-%m-%dT%H:%M:%SZ"), "expires_at": (stamp + dt.timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ")}
        first = [ring(stamp), ring(), ring(), ring()]
        self.assertEqual(self.run_cli("check")[1]["key_id"], KEY_ID)
        self.assertEqual(self.run_cli("schema")[1], contract.SCHEMA)
        for sequence in (1, 2):
            self.publish(sequence, first, edit=life)
            code, receipt = self.run_cli("upgrade", "--from", str(self.host))
            self.assertEqual((code, receipt["action"]), (0, "applied"), receipt)
        self.assertEqual(self.run_cli("fault", "--code", "TIMEOUT", stdin=f"late for {MAIL}")[1]["error"], "fault_not_recognised")
        self.assertEqual(self.run_cli("fault", "--code", "TIMEOUT", stdin="orders/too-slow")[0], 0)
        self.assertEqual(self.run_cli("rollback")[0], 0)
        status = self.run_cli("status")[1]
        self.assertEqual(status.get("active", {}).get("version"), "1.0.0", status)
        reports = self.base / "reports.jsonl"
        sent = self.run_cli("report")[1]["reports"]
        reports.write_text("".join(json.dumps(one) + "\n" for one in [*sent, {**sent[0], "client": "jane"}]))
        code, receipt = self.run_cli("advance", "--rollout", str(self.host / "agency-rollout-stable.json"), "--reports", str(reports))
        self.assertEqual((code, receipt["refused_reports"], receipt["rollout"]["halted"]), (0, 1, True))
        self.assertNotIn("signature", receipt["rollout"])
        self.assertEqual(self.run_cli("upgrade", "--from", str(self.base / "nowhere"))[1]["error"], "release_file_unreadable")


if __name__ == "__main__":
    unittest.main()
