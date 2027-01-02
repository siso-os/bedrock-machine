"""One client machine: the shared release, the client's own folders beside it, and the way between releases.

The release receiver does the installing and the going back. This adds what is particular to Agency OS: the ring, a rehearsal
before anything stops, a sealed core, and `own/` and `brand/` as copies that no release program can change for good.

    <root>/current/                   the core, the same bytes for every client
    <root>/bundles/own-<hash>/        the client's own code, as `agency mount` found it
    <root>/mounts.json                which bundle and which packs the app loads
"""
from __future__ import annotations

import contextlib
import datetime as dt
import io
import os
from pathlib import Path
import platform
import tempfile
from typing import Any, Callable, Dict, List, Optional, Tuple

from ..release_receiver import archive, database, library
from ..release_receiver.disk import Disk
from ..release_receiver.engine import EXIT_NEEDS_HUMAN, EXIT_OK, EXIT_WENT_BACK, Answer, Receiver, utc_now
from ..release_receiver.errors import NeedsHuman, Refused
from ..release_receiver.fetch import Fetcher
from ..release_receiver.state import Json
from ..release_receiver.trust import KEYS_SCHEMA, MANIFEST_MAX_BYTES, KeyStore, arch_name, platform_name, read_manifest
from ..release_receiver import ed25519
from . import contract, faults, rings

PROFILE = "agency-os"
MOUNTS_SCHEMA = "siso.agency-mounts/1"
SEAL = ".agency-seal.json"
REHEARSE = "bin/rehearse"
KINDS = ("own", "brand")
# A bad source is the release's fault only when the signed rollout named other bytes.
_RELEASE_FAULTS = {"signature_invalid": "RELEASE_REFUSED", "artifact_sha256_mismatch": "RELEASE_REFUSED",
                   "manifest_not_in_rollout": "RELEASE_REFUSED", "rehearsal_failed": "REHEARSAL_FAILED"}


def contents(tree: library.Tree) -> library.Tree:
    """A folder as its names, its bytes and what may be run. The same on every machine, whatever its umask."""
    out = {}
    for path, entry in tree.items():
        kind, *rest = entry.split(" ")
        out[path] = entry if kind == "link" else kind if kind == "dir" else f"file {'x' if int(rest[0], 8) & 0o111 else '-'} {rest[1]}"
    return out


def uncached(tree: library.Tree) -> library.Tree:
    """Without the caches Python leaves beside code. As root it writes them even into a read-only bundle, and that is no damage."""
    return {path: entry for path, entry in tree.items() if "__pycache__" not in path.split("/")}


def read_only(folder: Path, folders: bool) -> None:
    for path in [*folder.rglob("*"), folder]:
        if path.is_file() or folders:
            path.chmod(path.stat().st_mode & 0o555)


class AgencyReceiver(Receiver):
    """The release receiver, with a rehearsal in front, a seal on the core and `own/` beside it."""

    # ------------------------------------------------------------ own/ and brand/

    @property
    def mounts_file(self) -> Path:
        return self.home.root / "mounts.json"

    def mounts(self) -> Json:
        mounts = self.home.read(self.mounts_file)
        if mounts is None:
            raise Refused("nothing_mounted", next="run agency init")
        if mounts.get("schema") != MOUNTS_SCHEMA:
            raise NeedsHuman("unreadable_record", file=self.mounts_file.name)
        return mounts

    def bundle(self, kind: str) -> Optional[Path]:
        name = self.mounts()[kind]
        return self.home.root / "bundles" / name if name else None

    def damaged_bundles(self) -> List[str]:
        """Bundles are named after their content, so a changed one gives itself away."""
        return [kind for kind in KINDS for path in [self.bundle(kind)] if path and path.name != self._bundle_name(kind, library.scan(path))]

    def _bundle_name(self, kind: str, tree: library.Tree) -> str:
        return f"{kind}-{library.digest(contents(uncached(tree)))[:32]}"

    def source_name(self, kind: str, client: Path, folder: str) -> Tuple[Optional[str], Path, library.Tree]:
        """What mounting the client's folder now would be called. A folder that is not there is fine: nothing is mounted."""
        source, inside = self._outside(str(client / folder), f"{kind}_dir"), Path(os.path.realpath(client))
        assert source is not None
        if inside not in source.parents:
            raise Refused("folder_outside_the_client", field=f"{kind}_dir")
        tree = uncached(library.scan(source))
        links = sorted(path for path, entry in tree.items() if entry.startswith("link "))
        if links:  # a link could lead into the core, or to a file nobody meant to ship
            raise Refused("folder_has_links", field=f"{kind}_dir", links=links[:5])
        return (self._bundle_name(kind, tree) if tree else None), source, tree

    def mount(self, client: Path, folders: Dict[str, str], packs: List[str]) -> Json:
        """Copy the client's folders beside the core and switch to them in one step. The client's own files are only read."""
        with self._alone():
            bundles = self.home.root / "bundles"
            self.disk.mkdir(bundles)
            for leftover in bundles.glob(".partial-*"):
                self.disk.discard(leftover)
            mounts: Json = {"schema": MOUNTS_SCHEMA, "core": "current", "packs": sorted(packs)}
            for kind in KINDS:
                mounts[kind], source, tree = self.source_name(kind, client, folders[kind])
                if not mounts[kind]:
                    continue
                target, partial = bundles / mounts[kind], bundles / f".partial-{kind}"
                if target.exists() and self._bundle_name(kind, library.scan(target)) != target.name:
                    target.chmod(0o755)  # macOS moves no folder it may not write to
                    self.disk.rename(target, bundles / f"damaged-{self.now().strftime('%Y%m%dT%H%M%SZ')}-{target.name}")
                if not target.exists():
                    library.mirror(source, partial, tree, self.disk)
                    if self._bundle_name(kind, library.scan(partial)) != target.name:
                        raise Refused("folder_changed_during_mount", field=f"{kind}_dir")
                    self.disk.rename(partial, target)
                read_only(target, folders=True)
            before = self.home.read(self.mounts_file)
            if before != mounts:
                self.disk.write_json(self.mounts_file, mounts)
                self.home.journal(self.now(), "mounted", **{kind: mounts[kind] for kind in KINDS}, packs=mounts["packs"])
            return {"changed": before != mounts, **{kind: mounts[kind] for kind in KINDS}, "packs": mounts["packs"]}

    # ------------------------------------------------------------ the core

    def _run(self, argv: List[str], cwd: Path, rec: Json, timeout: int, log: str, **paths: Any) -> bool:
        beside = {f"SISO_{kind.upper()}_DIR": self.bundle(kind) for kind in KINDS}
        return super()._run(argv, cwd, rec, timeout, log, SISO_AGENCY_MOUNTS=self.mounts_file, **beside, **paths)

    def _install(self, manifest: Json, package: Path, *rest: Any) -> Answer:
        self._rehearse(manifest, package)
        return super()._install(manifest, package, *rest)

    def _rehearse(self, manifest: Json, package: Path) -> None:
        """Run the next release's migration on a copy while the old release still serves. Until this passes, nothing stops, no
        sequence number is used up and no live file changes."""
        files = archive.inspect(package)
        if "migrate" not in manifest and REHEARSE not in files:
            return
        room = self.home.incoming / "rehearsal"
        rec = {"version": manifest["version"], "sequence": manifest["sequence"],
               "release_id": f"{manifest['version']}-seq{manifest['sequence']}"}
        try:
            self.disk.mkdir(room, 0o700)
            archive.unpack(package, room / "release", self.disk)
            folder = room / "library" if self.library else None
            if self.library and folder:
                library.mirror(self.library, folder, library.scan(self.library, self._skip(self.db)), self.disk, self._skip(self.db))
            db = room / "db.sqlite" if self.db else None
            if self.db and db:
                database.snapshot(self.db, db, self.disk)
            steps = [(manifest["migrate"], "migration")] if "migrate" in manifest else []
            steps += [({"command": REHEARSE}, "own_check")] if REHEARSE in files else []
            for spec, what in steps:
                if not self._run([str(room / "release" / spec["command"]), *spec.get("args", [])], room / "release", rec, spec.get("timeout_s", 600),
                                 "rehearsal", SISO_REHEARSAL="1", SISO_DB_PATH=db, SISO_LIBRARY_DIR=folder):
                    raise Refused("rehearsal_failed", why=what)
            if db and database.snapshot(db, room / "after.sqlite", self.disk)["content"] == database.ABSENT and "migrate" in manifest:
                raise Refused("rehearsal_failed", why="the migration left no database")
        except Refused as refusal:
            if refusal.code == "rehearsal_failed":
                raise
            raise Refused("rehearsal_failed", why=refusal.code) from None
        except Exception as error:  # a rehearsal that could not finish proves nothing, so it counts as failed
            raise Refused("rehearsal_failed", why=type(error).__name__) from None
        finally:
            self.disk.discard(room)
        self.home.journal(self.now(), "rehearsed", release_id=rec["release_id"], sequence=rec["sequence"])

    def _stage(self, rec: Json, manifest: Json, package: Path) -> None:
        super()._stage(rec, manifest, package)
        release = self.home.releases / rec["release_id"]
        read_only(release, folders=False)
        self.disk.write_json(release / SEAL, {"files": self._core(release)})

    def _healthy(self, rec: Json) -> bool:
        healthy = super()._healthy(rec)
        if self.core_changes(rec["release_id"])["changed"]:
            raise Refused("release_changed_its_own_files")
        if self.damaged_bundles():
            raise Refused("release_changed_the_clients_files")
        return healthy

    def _core(self, release: Path) -> library.Tree:
        return {path: entry for path, entry in contents(library.scan(release)).items() if path not in (archive.META_NAME, SEAL)}

    def core_changes(self, release_id: str) -> Json:
        """The core against the seal written when it was unpacked. `core_sha256` is the same for every client of a release."""
        release = self.home.releases / release_id
        seal = self.home.read(release / SEAL)
        if seal is None:
            return {"changed": [SEAL], "added": [], "core_sha256": None}
        want, have = seal["files"], self._core(release)
        return {"changed": sorted(path for path in want if have.get(path) != want[path])[:20],
                "added": sorted(set(have) - set(want))[:20], "core_sha256": library.digest(want)}


class Agency:
    """`agency.json` on one side, the install folder on the other."""

    def __init__(self, client: Path, root: Path, *, now: Callable[[], dt.datetime] = utc_now, disk: Optional[Disk] = None,
                 opener: Any = None, production: bool = True) -> None:
        client = Path(os.path.realpath(client))
        self.client, self.settings, self.now, self.production = client, contract.load(client / "agency.json"), now, production
        self.receiver = AgencyReceiver(root, profile=PROFILE, sources=[self.settings["release_url"]], now=now, disk=disk, opener=opener)
        self.home, self.disk = self.receiver.home, self.receiver.disk
        self.fetcher = Fetcher(self.receiver.sources, True, opener)
        self.spool = faults.Spool(self.home.root / "telemetry", self.disk)
        self.seen_file = self.home.root / "rollout-seen.json"

    # ------------------------------------------------------------ set up

    def init(self) -> Answer:
        """First run on a machine: trust the key in agency.json, then mount. Nothing here replaces a file that exists."""
        root, made = self.home.root, []
        self.home.make()
        for path, data in ((self.receiver.keys_file, {"schema": KEYS_SCHEMA, "keys": {contract.key_id(self.settings["public_key"]): {
                "status": "active", "public_key": self.settings["public_key"]}}}), (root / "config.json", {"profile": PROFILE})):
            if not path.exists():
                self.disk.write_json(path, data)
                made.append(path.name)
        self._keys()
        return EXIT_OK, {"ok": True, "action": "initialised", "created": made, "key_id": contract.key_id(self.settings["public_key"]),
                         **self._mount()}

    def _mount(self) -> Json:
        return self.receiver.mount(self.client, self._folders(), self.settings["packs"])

    def _folders(self) -> Dict[str, str]:
        return {kind: self.settings[f"{kind}_dir"] for kind in KINDS}

    def mount(self) -> Answer:
        return EXIT_OK, {"ok": True, "action": "mounted", **self._mount()}

    def _keys(self) -> KeyStore:
        """`keys.json` decides, so a key can be replaced or revoked. agency.json must name one it still trusts."""
        keys, pinned = KeyStore.load(self.receiver.keys_file), ed25519.parse_public_key(self.settings["public_key"])
        states = {entry["status"] for entry in keys.keys.values() if entry["public_key"] == pinned}
        if not states or "revoked" in states:
            raise Refused("pinned_key_not_trusted", why="public_key in agency.json is missing from keys.json or revoked there")
        return keys

    # ------------------------------------------------------------ upgrade and rollback

    def _get(self, name: str, folder: Optional[Path]) -> bytes:
        out = io.BytesIO()
        if folder is None:
            self.fetcher.get(self.settings["release_url"], name, out, MANIFEST_MAX_BYTES)
            return out.getvalue()
        try:
            with open(folder / name, "rb") as handle:
                return handle.read(MANIFEST_MAX_BYTES + 1)
        except OSError as error:
            raise Refused("release_file_unreadable", name=name, why=type(error).__name__) from None

    def _seen(self) -> Json:
        return self.home.read(self.seen_file) or {"revisions": {}, "packs": []}

    def _rollout(self, keys: KeyStore, folder: Optional[Path], dry_run: bool) -> Json:
        channel, seen = self.settings["channel"], self._seen()
        rollout = rings.read_rollout(self._get(f"agency-rollout-{channel}.json", folder), keys, self.now(), channel)
        newest = seen["revisions"].get(channel, 0)
        if rollout["revision"] < newest:  # an older record may still say "open" about a release that was stopped since
            raise Refused("rollout_replayed", revision=rollout["revision"], newest=newest)
        if not dry_run:
            self.home.make()
            self.disk.write_json(self.seen_file, {"revisions": {**seen["revisions"], channel: rollout["revision"]}, "packs": rollout["packs"]})
        return rollout

    def upgrade(self, *, folder: Optional[Path] = None, allow_breaking_stop: bool = False, dry_run: bool = False) -> Answer:
        if self.home.halted_file.exists():
            raise NeedsHuman("halted")
        if self.home.pending_file.exists():
            if dry_run:
                raise Refused("recovery_needed_first")
            code, receipt = self.receiver.recover()
            if code:
                return code, receipt
        self.receiver.mounts()
        keys = self._keys()
        rollout = self._rollout(keys, folder, dry_run)
        target = f"{platform_name(platform.system())}-{arch_name(platform.machine())}"
        release = {"version": rollout["version"], "ring": self.settings["ring"]}
        if target not in rollout["manifests"]:
            raise Refused("no_release_for_this_machine", machine=target)
        decision, active = rings.decide(rollout, self.settings["ring"], self.now()), self._active()
        if active and active["manifest_sha256"] == rollout["manifests"][target]:
            stopped = decision.get("why", "").startswith("halted")
            return EXIT_OK, {"ok": True, "action": "already_current", "changed": False, **release, **({"release_was_halted": True} if stopped else {})}
        pin = contract.pinned_version(self.settings)
        if pin and pin != rollout["version"]:
            decision = {"eligible": False, "why": "pinned_to_another_version", "pinned": pin}
        elif decision["eligible"] and rollout["sequence"] <= self.home.state()["highest_sequence"]:
            decision = {"eligible": False, "why": "sequence_already_used"}  # it failed here, or somebody went back from it
        if not decision.pop("eligible"):
            return EXIT_OK, {"ok": True, "action": "held", "changed": False, **release, **decision}
        absent = sorted(set(self.settings["packs"]) - set(rollout["packs"]))
        if absent:
            raise Refused("pack_not_in_release", packs=absent)
        try:
            code, receipt = self._apply(keys, rollout, target, folder, allow_breaking_stop, dry_run)
        except Refused as refusal:
            if refusal.code in _RELEASE_FAULTS and not dry_run:
                self._note(rollout["version"], _RELEASE_FAULTS[refusal.code], refusal.code)
            raise
        if code in (EXIT_WENT_BACK, EXIT_NEEDS_HUMAN):
            self._note(rollout["version"], "UPGRADE_ROLLED_BACK" if code == EXIT_WENT_BACK else "UPGRADE_HALTED",
                       str(receipt.get("error") or receipt.get("reason")))
        return code, {**receipt, **release}

    def _apply(self, keys: KeyStore, rollout: Json, target: str, folder: Optional[Path], allow_breaking_stop: bool, dry_run: bool) -> Answer:
        raw = self._get(f"agency-os-{target}.json", folder)
        manifest = read_manifest(raw, keys, self.now())
        if (manifest["_digest"], manifest["version"], manifest["sequence"]) != (
                rollout["manifests"][target], rollout["version"], rollout["sequence"]):
            raise Refused("manifest_not_in_rollout")
        with tempfile.TemporaryDirectory(prefix="agency-") as temp:
            file = Path(temp, "manifest.json")
            file.write_bytes(raw)
            return self.receiver.apply(manifest=file, artifact=folder / manifest["artifact_name"] if folder else None,
                                       allow_breaking_stop=allow_breaking_stop, dry_run=dry_run)

    def rollback(self, *, keep_live_data: bool = False, operator: Optional[str] = None, dry_run: bool = False) -> Answer:
        before, previous = self._active(), self.home.pointer("previous")
        if previous and self.receiver.core_changes(previous)["changed"]:
            raise Refused("previous_release_was_changed", files=self.receiver.core_changes(previous)["changed"])
        code, receipt = self.receiver.rollback(keep_live_data=keep_live_data, operator=operator, dry_run=dry_run)
        if before and not dry_run:
            self._note(before["version"], "UPGRADE_ROLLED_BACK" if code == EXIT_OK else "UPGRADE_HALTED", "manual_rollback")
        return code, receipt

    def _active(self) -> Optional[Json]:
        return self.receiver._summary(self.home.pointer("current"))

    # ------------------------------------------------------------ status and reports

    def status(self) -> Answer:
        """What runs, whether it is still what was signed, and what waits. Changes nothing."""
        code, receipt = self.receiver.status()
        current, damaged = self.home.pointer("current"), self.receiver.damaged_bundles()
        core = self.receiver.core_changes(current) if current else None
        mounts = self.receiver.mounts()
        unmounted = [kind for kind, folder in self._folders().items() if self.receiver.source_name(kind, self.client, folder)[0] != mounts[kind]]
        good = not damaged and not (core and core["changed"])
        return code or (EXIT_OK if good else 1), {
            **receipt, "ok": receipt["ok"] and good, "ring": self.settings["ring"], "channel": self.settings["channel"], "core": core,
            "mounts": {kind: mounts[kind] for kind in KINDS}, "packs": mounts["packs"], "damaged": damaged,
            "waiting_to_be_mounted": unmounted, "reports_waiting": len(self.spool.peek())}

    def _report(self, version: str, **facts: Any) -> Json:
        return faults.make(version, self.settings["ring"], self.settings["packs"], self._seen()["packs"], self.now(), **facts)

    def _note(self, version: str, code: str, rule: str) -> None:
        """Remember an upgrade fault for the next report. Failing to note it must never change how the upgrade ended."""
        with contextlib.suppress(Refused, OSError):
            self.spool.record(self._report(version, code=code, fault=faults.fingerprint(f"upgrade/{rule}"), count=1))

    def _running(self) -> str:
        active = self._active()
        if not active:
            raise Refused("nothing_installed")
        return str(active["version"])

    def fault(self, code: str, text: str, status_code: int = 0) -> Answer:
        """Keep one fault. The text is read here, turned into a hash and forgotten."""
        report = self._report(self._running(), code=code, fault=faults.fingerprint(text), count=1, health={"status_code": status_code})
        self.spool.record(report)
        return EXIT_OK, {"ok": True, "action": "fault_kept", "changed": True, "fault_fingerprint": report["fault_fingerprint"]}

    def report(self, url: Optional[str], *, uptime_h: int = 0, latency_ms: Optional[int] = None, status_code: int = 0) -> Answer:
        """Without an address this only shows what would be sent, word for word."""
        heartbeat = self._report(self._running(), health={
            "uptime_h": uptime_h, "latency_bucket": faults.latency_bucket(latency_ms), "status_code": status_code})
        if not url:
            return EXIT_OK, {"ok": True, "action": "would_report", "changed": False, "reports": [*self.spool.peek(), heartbeat]}
        sent = self.spool.flush(heartbeat, lambda one: faults.post(url, one, self._seen()["packs"], production=self.production))
        return EXIT_OK, {"ok": True, "action": "reported", "changed": bool(sent), "sent": sent}
