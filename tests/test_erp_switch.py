"""Signed switch integration against real PostgreSQL grants, writes and crashes."""
import base64
import contextlib
import dataclasses
import datetime as dt
import io
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from tests.local_admission.test_local_admission import admission_record, signed
from tests.pg_fixture import primary, proof
from tests.test_release_receiver import Box, PowerCut, sign
from disk_os.erp_switch import cli, control
from disk_os.erp_switch.contract import Admission, read_only_probe
from disk_os.erp_switch.supervisor import PHASES, Supervisor
from disk_os.production_box import preset
from disk_os.pg_recovery.pg import binaries
from disk_os.pg_recovery.proof import digest
from disk_os.release_receiver.disk import Disk, sha256_file
from disk_os.release_receiver.engine import Receiver
from disk_os.release_receiver.errors import NeedsHuman, Refused
from disk_os.release_receiver.trust import canonical_bytes, manifest_digest

OLD, NEW = "1.0.0-seq1", "2.0.0-seq2"


def healthy(request):
    return dict(request, allowed_status=200, denied_status=403, writes=0, job_leases=0, outbound_effects=0)


def descriptor(manifest, previous_sha, source, store, recovery, **change):
    doc = dict(schema="Compatibility.v1", key_id=manifest["key_id"], sequence=manifest["sequence"],
               manifest_digest=manifest_digest(manifest), artifact_sha256=manifest["artifact_sha256"],
               previous_artifact_sha256=previous_sha, source_plan_digest=sha256_file(source),
               store_plan_digest=sha256_file(store), recovery_set_digest=recovery, schema_min=1, schema_max=1,
               old_reader_compatible=True)
    doc.update(change)
    doc["signature"] = base64.b64encode(sign("a", canonical_bytes(doc))).decode()
    return doc


class Profile(unittest.TestCase):
    def test_postgres_is_never_a_sqlite_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            data = root / "data"
            data.mkdir()
            (data / "PG_VERSION").write_text("16")
            for option in ("db_path", "library_dir"):
                for value in (data, data / "base", "postgres://example/db", "postgresql://example/db", "host=local dbname=x"):
                    with self.subTest(option=option, value=value), self.assertRaisesRegex(Refused, "postgresql_as_sqlite"):
                        Receiver(root / "install", **{option: value})
                with self.assertRaisesRegex(Refused, "code_only"):
                    Supervisor(Receiver(root / "install", **{option: root / "other"}), None)
                with contextlib.redirect_stdout(io.StringIO()) as out:
                    code = cli.main(["recover", "--root", str(root), "--socket", str(root), "--user", "test",
                                     "--database", "sample", "--json", "--" + option.replace("_", "-"), str(data)])
                    self.assertEqual((code, json.loads(out.getvalue())["error"]), (1, "code_only_required"))

    def test_probe_requires_both_routes_identity_schema_and_zero_attempts(self):
        for key, bad in (("release_id", "old"), ("allowed_status", 401), ("denied_status", 200), ("schema_version", True),
                         ("read_only", False), ("writes", 1), ("job_leases", 1), ("outbound_effects", 1), ("nonce", "stale")):
            with self.subTest(key=key), self.assertRaises(Refused):
                read_only_probe(lambda request: {**healthy(request), key: bad}, NEW, "a" * 64, 1)
        with self.assertRaises(Refused):
            read_only_probe(lambda request: {"ok": True}, NEW, "a" * 64, 1)


class Switch(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.pg, cls.base = cls.enterClassContext(primary())
        control.install(cls.pg, 1)
        cls.pg.sql("""
            CREATE ROLE app LOGIN;
            CREATE TABLE public.leases (id int);
            CREATE TABLE public.effects (id int);
            GRANT SELECT, INSERT, UPDATE, DELETE ON public.items, public.leases, public.effects TO app;
        """)
        for table, kind in (("items", "business"), ("leases", "jobs"), ("effects", "effects")):
            cls.pg.sql(f"""CREATE TRIGGER writer_guard BEFORE INSERT OR UPDATE OR DELETE OR TRUNCATE
                       ON public.{table} FOR EACH STATEMENT EXECUTE FUNCTION public.bedrock_writer_guard('{kind}')""")
        cls.writer = dataclasses.replace(cls.pg, user="app")
        cls.recovery = proof(cls.pg, cls.base)
        cls.box = Box()
        cls.box.build(cls.base / "case", database=False)
        cls.box.configure(db_path=None, library_dir=None)
        cls.source, cls.store = cls.base / "source", cls.base / "store"
        cls.source.write_bytes(b"source plan")
        cls.store.write_bytes(b"store plan")
        cls.first, cls.second = cls.box.release(1), cls.box.release(2)
        cls.old_sha = sha256_file(cls.first.parent / "app.tar.gz")
        cls.seed = cls.box.root
        sup = Supervisor(Receiver(cls.seed, disk=Disk(full_sync=False)), cls.pg)
        sup.apply(**cls.inputs(cls.first))
        sup.reconcile(1)

    @classmethod
    def inputs(cls, path, probe=healthy, **change):
        doc = descriptor(json.loads(path.read_bytes()), None if path == cls.first else cls.old_sha,
                         cls.source, cls.store, cls.recovery, **change)
        file = path.parent / "compat.json"
        file.write_text(json.dumps(doc))
        return dict(manifest=path, artifact=path.parent / "app.tar.gz", descriptor=file,
                    source_plan=cls.source, store_plan=cls.store, recovery=cls.base / "proof",
                    files=cls.base / "files", probe=probe)

    def setUp(self):
        self.reset()

    def reset(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())) / "install"
        shutil.copytree(self.seed, self.root, symlinks=True)
        self.pg.sql(f"""UPDATE public.bedrock_switch_control SET writer_epoch=1, writer='{OLD}',
                     schema_version=1, jobs_enabled=true, effects_enabled=true""")
        self.sup = self.supervisor()

    def supervisor(self, tick=None):
        return Supervisor(Receiver(self.root, disk=Disk(tick=tick, full_sync=False)), self.pg)

    def cut(self, phase, **change):
        def stop(step):
            if step == "switch " + phase:
                raise PowerCut(step)
        with self.assertRaises(PowerCut):
            self.supervisor(stop).apply(**self.inputs(self.second, **change))

    def write(self, epoch, release, table="items", row=23):
        values = f"{row},decode('ff0001', 'hex')" if table == "items" else str(row)
        self.writer.sql(f"""SET bedrock.writer_epoch = '{epoch}'; SET bedrock.release_id = '{release}';
                            INSERT INTO public.{table} VALUES ({values})""")

    def test_health_alone_does_not_open_and_jobs_precede_effects(self):
        def inspect(step):
            if step == "switch COMMITTED_CLOSED":
                self.assertEqual(control.read(self.pg), control.closed(1, 1))
            if step == "switch ACTIVE":
                self.assertFalse(control.read(self.pg)["jobs_enabled"])
        args = self.inputs(self.second)
        self.assertEqual(self.supervisor(inspect).apply(**args)["action"], "JOBS_ENABLED")
        self.write(2, NEW, "leases")
        with self.assertRaises(Refused):
            self.write(2, NEW, "effects")
        with self.assertRaises(Refused):
            self.sup.reconcile(1)
        self.sup.reconcile(2)
        self.write(2, NEW, "effects")
        self.assertEqual(self.supervisor().recover()["action"], "EFFECTS_RECONCILED")
        with self.assertRaisesRegex(Refused, "sequence_not_newer"):
            self.sup.apply(**args)

    def admission(self, now):
        rules = self.root / "operator.rules"
        envelope = self.root / "evidence.json"
        record = admission_record("linux", self.second.parent / "app.tar.gz", rules, self.sup.receiver.profile, now)
        envelope.write_text(json.dumps(signed(record, "rel-a", "a")))
        return Admission(envelope, rules, "run-1")

    def test_admission_tampered_while_closed_reverses_before_intent(self):
        now = dt.datetime(2026, 1, 1, tzinfo=dt.timezone.utc)
        admission = self.admission(now)
        seen = []

        def tamper(step):
            seen.append(step)
            if step == "switch COMMITTED_CLOSED":
                self.assertEqual(control.read(self.pg), control.closed(1, 1))
                evidence = json.loads(admission.envelope.read_bytes())
                evidence["admission"]["observer_proof"]["inner"]["pid"] = 42
                admission.envelope.write_text(json.dumps(evidence))

        supervisor = self.supervisor(tamper)
        supervisor.receiver.now = lambda: now
        with self.assertRaisesRegex(Refused, "REJECT_INVALID_SIGNATURE"):
            supervisor.apply(**self.inputs(self.second), admission=admission)
        self.assertIn("switch COMMITTED_CLOSED", seen)
        self.assertNotIn("switch OPEN_INTENT", seen)
        self.assertEqual(self.sup.recover(), dict(action="REVERSED", writer_epoch=1, possible_writes=False))
        self.assertEqual(control.read(self.pg), dict(control.closed(1, 1), writer=OLD))
        self.assertEqual(self.sup._pointer(), OLD)
        with self.assertRaises(Refused):
            self.write(2, NEW)

    def test_admission_expiry_during_probe_is_checked_while_fenced(self):
        now = dt.datetime(2026, 1, 1, tzinfo=dt.timezone.utc)
        admission = self.admission(now)
        seen = []
        supervisor = self.supervisor(seen.append)
        supervisor.receiver.now = lambda: now

        def expire(request):
            nonlocal now
            now += dt.timedelta(minutes=2)
            return healthy(request)

        with self.assertRaisesRegex(Refused, "REJECT_STALE_PROOF"):
            supervisor.apply(**self.inputs(self.second, expire), admission=admission)
        self.assertNotIn("switch OPEN_INTENT", seen)
        self.assertEqual(self.sup._read()["phase"], "REVERSED")

    def test_production_policy_and_admission_inputs_fail_closed_before_staging(self):
        policy = self.root / "policy.json"
        policy.write_text(json.dumps(preset()))
        args = self.inputs(self.second)
        admission = self.admission(self.sup.receiver.now())
        with self.assertRaisesRegex(Refused, "admission_required"):
            self.sup.apply(**args, disk_policy=policy)
        with self.assertRaisesRegex(Refused, "unprotected_production_path"):
            self.sup.apply(**args, disk_policy=policy, admission=admission)
        with self.assertRaisesRegex(Refused, "REJECT_PROOF_BINDING_MISMATCH"):
            self.sup.apply(**args, admission=dataclasses.replace(admission, run="other"), dry_run=True)
        admission.envelope.write_text('{"verdict":"ADMIT","verdict":"ADMIT"}')
        with self.assertRaisesRegex(Refused, "REJECT_INVALID_ADMISSION"):
            self.sup.apply(**args, admission=admission)
        self.assertEqual(self.sup.home.state()["highest_sequence"], 1)
        self.assertEqual(control.read(self.pg)["writer"], OLD)

    def test_interrupted_admission_seal_stops_legacy_switch(self):
        (self.root / ".ADMISSION_SEALED.json.new").touch()
        with self.assertRaisesRegex(NeedsHuman, "persistent_hold"):
            self.sup.apply(**self.inputs(self.second))
        self.assert_halted()

    def test_due_job_rejects_probe_before_open(self):
        seen = []
        def probe(request):
            self.assertEqual(self.sup._read()["phase"], "PROBE_READ_ONLY")
            self.assertEqual(control.read(self.pg), control.closed(1, 1))
            self.assertEqual(self.pg.sql("BEGIN READ ONLY; SHOW transaction_read_only; COMMIT"), "on")
            for table in ("items", "leases", "effects"):
                with self.assertRaises(Refused):
                    self.write(2, NEW, table)
            return dict(healthy(request), job_leases=1)
        with self.assertRaisesRegex(Refused, "read_only_probe_failed"):
            self.supervisor(seen.append).apply(**self.inputs(self.second, probe))
        self.assertNotIn("switch OPEN_INTENT", seen)
        self.assertEqual(self.sup._pointer(), OLD)
        self.assertFalse(self.sup._read()["possible_writes"])
        self.assertEqual(control.read(self.pg)["writer"], OLD)
        self.assertEqual(self.sup.home.state()["highest_sequence"], 2)

    def test_all_durable_cuts_and_grant_ack_gap(self):
        for phase in (*PHASES[:-1], "GRANTED"):
            with self.subTest(phase=phase):
                self.reset()
                self.cut(phase)
                result = self.supervisor().recover()
                self.assertEqual(result["action"], "REVERSED")
                possible = phase in ("OPEN_INTENT", "GRANTED", "ACTIVE", "JOBS_ENABLED")
                self.assertIs(result["possible_writes"], possible)
                actual = control.read(self.pg)
                self.assertEqual(actual, dict(control.closed(3 if possible else 1, 1), writer=OLD))
                self.assertEqual(self.sup._pointer(), OLD)
                self.assertEqual(self.supervisor().recover(), result)
                with self.assertRaises(Refused):
                    self.write(2, NEW)

    def test_intent_without_ack_already_reserves_an_epoch(self):
        self.cut("OPEN_INTENT")
        self.assertTrue(self.sup._read()["possible_writes"])
        self.assertEqual(control.read(self.pg)["writer"], "")
        result = self.sup.recover()
        self.assertEqual(result["writer_epoch"], 3)
        self.assertFalse(control.read(self.pg)["effects_enabled"])

    def test_interrupted_reconciliation_does_not_release_effects(self):
        self.sup.apply(**self.inputs(self.second))
        def cut(step):
            if step == "switch RECONCILING":
                raise PowerCut(step)
        with self.assertRaises(PowerCut):
            self.supervisor(cut).reconcile(2)
        self.assert_halted()

    def test_post_acknowledgement_reversal_preserves_bytes(self):
        before = self.pg.identity()
        self.cut("ACTIVE")
        self.write(2, NEW, row=42)
        self.pg.sql("CREATE TABLE public.additive_object(id int)")
        result = self.supervisor().recover()
        self.assertEqual((result["writer_epoch"], self.sup._pointer()), (3, OLD))
        self.assertEqual(self.pg.identity(), before)
        self.assertEqual(self.pg.sql("SELECT encode(value, 'hex') FROM public.items WHERE id=42"), "ff0001")
        self.assertEqual(self.pg.sql("SELECT count(*) FROM public.additive_object"), "0")
        self.write(3, OLD)
        for epoch, writer in ((1, OLD), (2, NEW), (2, OLD)):
            with self.assertRaises(Refused):
                self.write(epoch, writer)

    def assert_halted(self):
        for _ in range(2):
            with self.assertRaises(NeedsHuman):
                self.supervisor().recover()
            self.assertTrue((self.root / "OUTBOUND_PAUSED.json").exists())
            self.assertTrue((self.root / "HALTED_NEEDS_HUMAN.json").exists())
            self.assertFalse(control.read(self.pg)["writer"])
            self.assertFalse(control.read(self.pg)["effects_enabled"])

    def test_incompatible_halts_after_intent_and_after_ack(self):
        for phase in ("OPEN_INTENT", "GRANTED", "ACTIVE"):
            with self.subTest(phase=phase):
                self.reset()
                self.cut(phase, old_reader_compatible=False)
                if phase == "ACTIVE":
                    self.write(2, NEW, row=47)
                self.assert_halted()
                self.assertTrue(self.sup._read()["possible_writes"])
        self.assertEqual(self.pg.sql("SELECT encode(value, 'hex') FROM public.items WHERE id=47"), "ff0001")

    def test_ambiguous_pointer_epoch_or_journal_stays_halted(self):
        for kind in ("pointer", "epoch", "journal", "prior"):
            with self.subTest(kind=kind):
                self.reset()
                self.cut("ACTIVE")
                if kind == "pointer":
                    self.sup.home.point("current", OLD)
                elif kind == "epoch":
                    self.pg.sql("UPDATE public.bedrock_switch_control SET writer_epoch=9")
                elif kind == "prior":
                    (self.root / "releases" / OLD / "app.txt").write_bytes(b"damaged")
                else:
                    self.sup.path.write_bytes(b"{")
                self.assert_halted()

    def test_stale_session_and_reconnect_are_fenced(self):
        with subprocess.Popen([binaries() / "psql", "-XqAt", "-h", self.pg.socket, "-U", "app", "-d", "postgres",
                               "-p", str(self.pg.port)], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, text=True) as session:
            session.stdin.write(f"SET bedrock.writer_epoch='1'; SET bedrock.release_id='{OLD}'; SELECT 1;\n")
            session.stdin.flush()
            self.assertEqual(session.stdout.readline().strip(), "1")
            self.sup.apply(**self.inputs(self.second))
            out, _ = session.communicate("INSERT INTO public.items VALUES (77,NULL);\n", timeout=10)
            self.assertIn("writer fenced", out)
        self.assertEqual(self.pg.sql("SELECT count(*) FROM public.items WHERE id=77"), "0")
        with self.assertRaises(Refused):
            self.write(1, OLD)
        with self.assertRaises(Refused):
            self.write(1, NEW)
        self.write(2, NEW)
        self.assertEqual(self.sup.reverse()["writer_epoch"], 3)

    def test_digest_swaps_stale_receipts_and_migration_are_refused_before_hooks(self):
        calls = []
        args = self.inputs(self.second, calls.append)
        for key in ("source_plan", "store_plan", "artifact"):
            with self.subTest(key=key), self.assertRaises(Refused):
                self.sup.apply(**{**args, key: self.base / "files/sidecars/index"})
        for key in ("recovery_set_digest", "source_plan_digest", "store_plan_digest", "artifact_sha256"):
            with self.subTest(key=key), self.assertRaises(Refused):
                self.sup.apply(**self.inputs(self.second, calls.append, **{key: "a" * 64}))
        args = self.inputs(self.second, calls.append)
        other = self.box.release(5)
        with self.assertRaisesRegex(Refused, "incompatible_release"):
            self.sup.apply(**{**args, "manifest": other, "artifact": other.parent / "app.tar.gz"})
        tampered = json.loads(args["descriptor"].read_bytes())
        tampered["old_reader_compatible"] = False
        args["descriptor"].write_text(json.dumps(tampered))
        with self.assertRaisesRegex(Refused, "invalid_compatibility_signature"):
            self.sup.apply(**args)
        with self.assertRaisesRegex(Refused, "code_only_required"):
            self.sup.apply(**self.inputs(self.box.release(6, db_migration_mode="expand-compatible"), calls.append))
        self.assertEqual(calls, [])
        self.assertEqual(self.sup.home.state()["highest_sequence"], 1)
        self.assertEqual(self.sup._pointer(), OLD)

    def test_uncommitted_write_pins_the_grant(self):
        with subprocess.Popen([binaries() / "psql", "-XqAt", "-h", self.pg.socket, "-U", "app", "-d", "postgres",
                               "-p", str(self.pg.port)], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, text=True) as session:
            session.stdin.write(f"BEGIN; SET LOCAL bedrock.writer_epoch='1'; SET LOCAL bedrock.release_id='{OLD}';"
                                " INSERT INTO public.items VALUES (88,NULL); SELECT 1;\n")
            session.stdin.flush()
            try:
                self.assertEqual(session.stdout.readline().strip(), "1")
                with self.assertRaises(Refused):
                    self.pg.sql("SELECT 1 FROM public.bedrock_switch_control FOR UPDATE NOWAIT")
            finally:
                session.communicate("COMMIT;\n", timeout=10)
        self.assertEqual(self.pg.sql("SELECT 1 FROM public.bedrock_switch_control FOR UPDATE NOWAIT"), "1")
        self.assertEqual(self.pg.sql("SELECT count(*) FROM public.items WHERE id=88"), "1")

    def test_recovery_rechecks_signature_even_with_valid_journal_checksum(self):
        self.cut("ACTIVE", old_reader_compatible=False)
        record = self.sup._read()
        record["descriptor"]["old_reader_compatible"] = True
        self.sup.path.write_text(json.dumps({**record, "checksum": digest(record)}))
        self.assert_halted()

    def test_cli_dry_run_switch_reconcile_and_recover(self):
        adapter = self.root.parent / "probe"
        adapter.write_text(f"""#!{sys.executable} -I
import json, os, sys
request = json.load(sys.stdin)
assert os.environ['PGOPTIONS'] == '-c default_transaction_read_only=on'
print(json.dumps(dict(request, allowed_status=200, denied_status=403, writes=0, job_leases=0, outbound_effects=0)))
""")
        adapter.chmod(0o700)
        args = self.inputs(self.second)
        args["probe"] = adapter
        admission = self.admission(self.sup.receiver.now())
        policy = self.root / "policy.json"
        policy.write_text(json.dumps(preset(protect=[str(self.base), str(self.root)])))
        args.update(disk_policy=policy, admission=admission.envelope, admission_policy=admission.rules,
                    admission_run=admission.run)
        options = [word for key, path in args.items() for word in ("--" + key.replace("_", "-"), str(path))]
        def invoke(*words):
            with contextlib.redirect_stdout(io.StringIO()) as out:
                code = cli.main([*words, "--socket", str(self.pg.socket), "--user", self.pg.user,
                                 "--database", self.pg.database, "--root", str(self.root), "--json"])
                self.assertEqual(code, 0, out.getvalue())
                return json.loads(out.getvalue())["action"]
        original = self.sup.path.read_bytes()
        self.assertEqual(invoke("apply", "--dry-run", *options), "would_switch")
        self.assertEqual(original, self.sup.path.read_bytes())
        self.assertEqual(invoke("apply", *options), "JOBS_ENABLED")
        self.assertEqual(invoke("reconcile", "--writer-epoch", "2"), "EFFECTS_RECONCILED")
        self.assertEqual(invoke("recover"), "EFFECTS_RECONCILED")
        self.assertEqual(invoke("reverse"), "REVERSED")

    def test_one_lock_and_no_sqlite_bypass(self):
        with self.sup.receiver._alone(postgres=True):
            with self.assertRaisesRegex(Refused, "another_run_is_active"):
                self.supervisor().recover()
        with self.assertRaisesRegex(Refused, "postgresql_supervisor_required"):
            Receiver(self.root).apply(manifest=self.second)
