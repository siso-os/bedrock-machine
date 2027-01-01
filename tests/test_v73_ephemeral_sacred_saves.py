"""Regression tests for sacred path globs, non-credential .npmrc and clean tracked
sensitive files in ephemeral sessions, parent mtime preservation during held-session
bulk hibernation, bulk_hibernation_roots, and offending-path reporting in archive.preserve."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from disk_os import archive, autopilot, catalog, ephemeral
from disk_os.leases import LeaseStore
from disk_os.policy import Policy


def _write(path: str | Path, data: str | bytes = "x\n") -> str:
    p = str(path)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    mode = "wb" if isinstance(data, bytes) else "w"
    with open(p, mode, **({} if isinstance(data, bytes) else {"encoding": "utf-8"})) as fh:
        fh.write(data)
    return p


def _age(path: str, hours: float) -> None:
    ts = time.time() - hours * 3600.0
    for cur, dirs, files in os.walk(path, topdown=False):
        for name in files + dirs:
            os.utime(os.path.join(cur, name), (ts, ts), follow_symlinks=False)
    os.utime(path, (ts, ts))


def _git(cwd: str | Path, *args: str) -> str:
    env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "Example Dev",
        "GIT_AUTHOR_EMAIL": "dev@example.com",
        "GIT_COMMITTER_NAME": "Example Dev",
        "GIT_COMMITTER_EMAIL": "dev@example.com",
        "GIT_TERMINAL_PROMPT": "0",
    }
    r = subprocess.run(["git", "-C", str(cwd), *args], env=env, capture_output=True, text=True, check=True)
    return r.stdout.strip()


class TestSacredPathGlobs(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.mkdtemp(prefix="diskos_v73_sacred_")
        self.root = os.path.realpath(self.tmp)
        self.store = LeaseStore(os.path.join(self.root, "state.sqlite"))

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_sacred_globs_protect_matching_subtrees_and_ancestors_without_shielding_sibling_scratch(self) -> None:
        conv = os.path.join(self.root, "userdata", "providers", "alpha", "p1", "conversations", "c1.pb")
        sysgen = os.path.join(self.root, "userdata", "providers", "alpha", "p1", "brain", "b1", ".system_generated", "log.jsonl")
        scratch = os.path.join(self.root, "userdata", "providers", "alpha", "p1", "brain", "b1", "scratch", "app", "node_modules")
        _write(conv, "conv")
        _write(sysgen, "log")
        _write(os.path.join(scratch, "pkg.js"), "1")

        pol = Policy(
            sacred_paths=(
                os.path.join(self.root, "userdata", "providers", "*", "*", "conversations"),
                os.path.join(self.root, "userdata", "providers", "*", "*", "brain", "*", ".system_generated"),
            ),
            cache_paths=(os.path.join(self.root, "userdata"),),
        )
        # L0 wins on exact and nested matches beneath globbed sacred patterns.
        self.assertEqual(pol.classify(conv)[0], "L0")
        self.assertEqual(pol.classify(sysgen)[0], "L0")
        # Sibling scratch path is NOT matched by the sacred glob.
        self.assertNotEqual(pol.classify(scratch)[0], "L0")
        # Ancestor dirs know sacred globs live beneath them (so cache prune refuses to delete parent).
        self.assertTrue(pol.has_sacred_under(os.path.join(self.root, "userdata")))
        self.assertTrue(pol.has_sacred_under(os.path.join(self.root, "userdata", "providers", "alpha", "p1", "brain", "b1")))
        self.assertFalse(pol.has_sacred_under(os.path.join(self.root, "userdata", "providers", "alpha", "p1", "brain", "b1", "scratch")))
        # Catalog zone classification also respects globbed sacred paths.
        self.assertEqual(catalog.classify_zone(conv, self.root, pol), "Z0_SACRED")
        self.assertEqual(catalog.classify_zone(sysgen, self.root, pol), "Z0_SACRED")
        # L1 cache pruner MUST refuse a directory containing a glob-sacred descendant.
        _age(os.path.join(self.root, "userdata"), 72.0)
        res = autopilot.prune_l1_caches(pol, self.store, min_age_hours=24.0, dry_run=False)
        self.assertTrue(os.path.isfile(conv))
        self.assertTrue(os.path.isfile(sysgen))
        self.assertEqual(res["pruned_count"], 0)


class TestEphemeralNpmrcTrackedAndMtime(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.mkdtemp(prefix="diskos_v73_eph_")
        self.root = os.path.realpath(self.tmp)
        self.container = os.path.join(self.root, "sessions")
        os.makedirs(self.container)
        self.store = LeaseStore(os.path.join(self.root, "state", "state.sqlite"))

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_benign_npmrc_reaped_while_credential_npmrc_held(self) -> None:
        benign = os.path.join(self.container, "sess-benign-npmrc")
        _write(os.path.join(benign, "app", ".npmrc"), "# repo settings\nshamefully-hoist=true\nauto-install-peers=true\nregistry=https://registry.npmjs.org/\n")
        _age(benign, 72.0)

        cred = os.path.join(self.container, "sess-cred-npmrc")
        _write(os.path.join(cred, "app", ".npmrc"), "//registry.npmjs.org/:_authToken=example_placeholder_value\n")
        _age(cred, 72.0)

        url_cred = os.path.join(self.container, "sess-url-cred-npmrc")
        _write(os.path.join(url_cred, "app", ".npmrc"), "registry=https://user:pass@registry.example.invalid/\n")
        _age(url_cred, 72.0)

        pol = Policy(ephemeral_roots=(self.container,), policy_source="test")
        with (
            mock.patch("disk_os.ephemeral.discover_live_proc_paths", return_value=set()),
            mock.patch("disk_os.ephemeral.discover_service_referenced_paths", return_value=set()),
        ):
            res = ephemeral.prune_ephemeral_sessions(pol, self.store, min_idle_hours=48.0, dry_run=False)

        self.assertFalse(os.path.exists(benign), f"benign .npmrc session should be reaped: {res}")
        self.assertTrue(os.path.exists(cred), "credential .npmrc MUST stay held fail-closed")
        self.assertTrue(os.path.exists(url_cred), "embedded-URL credential .npmrc MUST stay held fail-closed")
        held_map = {os.path.realpath(h["path"]): h["reason"] for h in res["held"]}
        self.assertEqual(held_map.get(cred), "sensitive-file:.npmrc")
        self.assertEqual(held_map.get(url_cred), "sensitive-file:.npmrc")

    def test_clean_tracked_env_in_pushed_repo_reaped_while_dirty_or_untracked_env_held(self) -> None:
        origin = os.path.join(self.root, "origin.git")
        seed = os.path.join(self.root, "seed")
        _git(self.root, "init", "-q", "--bare", "-b", "main", origin)
        _git(self.root, "init", "-q", "-b", "main", seed)
        _git(seed, "remote", "add", "origin", origin)
        _write(os.path.join(seed, "box", "release.env"), "PUBLIC_FLAG=1\n")
        _git(seed, "add", ".")
        _git(seed, "commit", "-qm", "init")
        _git(seed, "push", "-q", "origin", "main")

        # 1. Clean clone with unmodified tracked release.env -> reaped.
        s_clean = os.path.join(self.container, "sess-clean-tracked-env")
        subprocess.run(["git", "clone", "-q", origin, os.path.join(s_clean, "repo")], check=True)
        _age(s_clean, 72.0)

        # 2. Clone with locally modified tracked release.env -> MUST stay held!
        s_dirty = os.path.join(self.container, "sess-dirty-tracked-env")
        subprocess.run(["git", "clone", "-q", origin, os.path.join(s_dirty, "repo")], check=True)
        _write(os.path.join(s_dirty, "repo", "box", "release.env"), "PUBLIC_FLAG=2\n")
        _age(s_dirty, 72.0)

        # 3. Clone with untracked local .env -> MUST stay held!
        s_untracked = os.path.join(self.container, "sess-untracked-env")
        subprocess.run(["git", "clone", "-q", origin, os.path.join(s_untracked, "repo")], check=True)
        _write(os.path.join(s_untracked, "repo", ".env.local"), "LOCAL_VALUE=keep\n")
        _age(s_untracked, 72.0)

        pol = Policy(ephemeral_roots=(self.container,), policy_source="test")
        with (
            mock.patch("disk_os.ephemeral.discover_live_proc_paths", return_value=set()),
            mock.patch("disk_os.ephemeral.discover_service_referenced_paths", return_value=set()),
        ):
            res = ephemeral.prune_ephemeral_sessions(pol, self.store, min_idle_hours=48.0, dry_run=False)

        self.assertFalse(os.path.exists(s_clean), f"clean tracked .env in pushed repo should reap: {res}")
        self.assertTrue(os.path.exists(s_dirty), "dirty tracked .env MUST stay held")
        self.assertTrue(os.path.exists(s_untracked), "untracked .env.local MUST stay held")
        held_map = {os.path.realpath(h["path"]): h["reason"] for h in res["held"]}
        self.assertEqual(held_map.get(s_dirty), "sensitive-file:release.env")
        self.assertEqual(held_map.get(s_untracked), "sensitive-file:.env.local")

    def test_held_session_bulk_hibernation_preserves_parent_dir_mtime(self) -> None:
        sess = os.path.join(self.container, "sess-held-mtime")
        parent = os.path.join(sess, "scratchpad", "app")
        _write(os.path.join(sess, "scratchpad", ".env"), "KEEP=1\n")
        _write(os.path.join(parent, "package.json"), "{}\n")
        _write(os.path.join(parent, "node_modules", "pkg", "bundle.js"), b"x" * (2 << 20))
        _age(sess, 72.0)
        before_mtime = os.lstat(parent).st_mtime

        pol = Policy(ephemeral_roots=(self.container,), policy_source="test")
        with (
            mock.patch("disk_os.ephemeral.discover_live_proc_paths", return_value=set()),
            mock.patch("disk_os.ephemeral.discover_service_referenced_paths", return_value=set()),
        ):
            res = ephemeral.prune_ephemeral_sessions(pol, self.store, min_idle_hours=48.0, dry_run=False)

        self.assertEqual(res["hibernated_bulk_count"], 1)
        self.assertFalse(os.path.exists(os.path.join(parent, "node_modules")))
        after_mtime = os.lstat(parent).st_mtime
        self.assertAlmostEqual(after_mtime, before_mtime, delta=1.0)


class TestBulkHibernationRootsAndArchiveError(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.mkdtemp(prefix="diskos_v73_bulk_")
        self.root = os.path.realpath(self.tmp)
        self.store = LeaseStore(os.path.join(self.root, "state", "state.sqlite"))

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_bulk_hibernation_roots_sheds_only_idle_safe_bulk_dirs_and_respects_L0_and_activity(self) -> None:
        brain_a = os.path.join(self.root, "providers", "tool", "acct", "brain", "conv-a", "scratch")
        brain_b = os.path.join(self.root, "providers", "tool", "acct", "brain", "conv-b", "scratch")
        sysgen = os.path.join(self.root, "providers", "tool", "acct", "brain", "conv-a", ".system_generated")
        _write(os.path.join(sysgen, "logs", "transcript.jsonl"), "keep-me\n")
        # 1. Idle build subdir with node_modules -> hibernated; scripts/tarballs stay intact!
        old_app = os.path.join(brain_a, "build-v1")
        _write(os.path.join(old_app, "verify.sh"), "#!/bin/sh\necho ok\n")
        _write(os.path.join(old_app, "node_modules", "dep", "big.js"), b"a" * (2 << 20))
        _age(old_app, 18.0)

        # 2. Subdir whose nested src/ was touched 10 minutes ago -> MUST NOT hibernate!
        active_app = os.path.join(brain_a, "build-active")
        _write(os.path.join(active_app, "node_modules", "dep", "big.js"), b"b" * (2 << 20))
        _write(os.path.join(active_app, "src", "index.ts"), "export const x = 1;\n")
        _age(active_app, 18.0)
        _write(os.path.join(active_app, "src", "index.ts"), "export const x = 2;\n")

        # 3. Bulk dir containing a secret file -> MUST NOT hibernate (fail-closed)!
        secret_app = os.path.join(brain_b, "build-secret")
        _write(os.path.join(secret_app, "node_modules", ".env"), "SECRET=keep\n")
        _write(os.path.join(secret_app, "node_modules", "big.js"), b"c" * (2 << 20))
        _age(secret_app, 24.0)

        pol_path = os.path.join(self.root, "policy.json")
        with open(pol_path, "w", encoding="utf-8") as fh:
            json.dump(
                {
                    "sacred_paths": [
                        os.path.join(self.root, "providers", "*", "*", "brain", "*", ".system_generated"),
                    ],
                    "bulk_hibernation_roots": [
                        {
                            "root": os.path.join(self.root, "providers", "*", "*", "brain", "*", "scratch"),
                            "min_idle_hours": 6.0,
                        }
                    ],
                },
                fh,
            )
        pol = Policy.load(pol_path)
        before_old_mtime = os.lstat(old_app).st_mtime

        with (
            mock.patch("disk_os.ephemeral.discover_live_proc_paths", return_value=set()),
            mock.patch("disk_os.ephemeral.discover_service_referenced_paths", return_value=set()),
        ):
            dry = ephemeral.hibernate_bulk_roots(pol, self.store, dry_run=True)
            self.assertEqual(dry["hibernated_bulk_count"], 1)
            self.assertTrue(os.path.isdir(os.path.join(old_app, "node_modules")))

            app = ephemeral.hibernate_bulk_roots(pol, self.store, dry_run=False)

        self.assertEqual(app["hibernated_bulk_count"], 1)
        self.assertGreaterEqual(app["hibernated_bulk_bytes"], 2 << 20)
        self.assertFalse(os.path.exists(os.path.join(old_app, "node_modules")))
        self.assertTrue(os.path.isfile(os.path.join(old_app, "verify.sh")))
        self.assertAlmostEqual(os.lstat(old_app).st_mtime, before_old_mtime, delta=1.0)
        self.assertTrue(os.path.isdir(os.path.join(active_app, "node_modules")), "active sibling src/ must protect node_modules")
        self.assertTrue(os.path.isfile(os.path.join(secret_app, "node_modules", ".env")), "bulk dir with secret must stay untouched")
        self.assertTrue(os.path.isfile(os.path.join(sysgen, "logs", "transcript.jsonl")))

    def test_preserve_error_names_offending_sensitive_tracked_file(self) -> None:
        origin = Path(self.root) / "origin.git"
        repo = Path(self.root) / "repo"
        _git(self.root, "init", "-q", "--bare", "-b", "main", str(origin))
        _git(self.root, "init", "-q", "-b", "main", str(repo))
        _git(repo, "remote", "add", "origin", str(origin))
        _write(repo / "config" / "box.env", "MODE=initial\n")
        _git(repo, "add", ".")
        _git(repo, "commit", "-qm", "init")
        _git(repo, "push", "-q", "origin", "main")
        _write(repo / "config" / "box.env", "MODE=changed-value\n")

        pol = Policy(worktree_roots=(self.root,), tenant="siso")
        with self.assertRaisesRegex(archive.ArchiveError, r"sensitive tracked change: config/box\.env"):
            archive.preserve(str(repo), pol, self.store, "siso", [])

    def test_autopilot_runs_bulk_hibernation_roots_and_invalidates_v1_held_cache(self) -> None:
        # 1. Stale v1 held cache MUST be ignored after upgrade to v2.
        cache_path = os.path.join(os.path.dirname(self.store.db_path), ephemeral.EPHEMERAL_HELD_CACHE_FILENAME)
        _write(
            cache_path,
            json.dumps(
                {
                    "version": 1,
                    "entries": {
                        "/tmp/old": {"ts": time.time(), "reason": "sensitive-file:.npmrc", "sig": [1, 1, 1]},
                    },
                }
            ),
        )
        self.assertEqual(ephemeral._load_held_cache(cache_path, time.time()), {})

        # 2. Autopilot sessions phase executes bulk_hibernation_roots and folds reclaimed bytes into l1_sessions.
        scratch = os.path.join(self.root, "agent-scratch", "s1")
        _write(os.path.join(scratch, "run.sh"), "echo hi\n")
        _write(os.path.join(scratch, "node_modules", "pkg", "index.js"), b"z" * (2 << 20))
        _age(scratch, 24.0)
        pol_path = os.path.join(self.root, "autopilot-policy.json")
        _write(
            pol_path,
            json.dumps({"bulk_hibernation_roots": [{"root": os.path.join(self.root, "agent-scratch", "*"), "min_idle_hours": 6.0}]}),
        )
        pol = Policy.load(pol_path)
        with (
            mock.patch("disk_os.ephemeral.discover_live_proc_paths", return_value=set()),
            mock.patch("disk_os.ephemeral.discover_service_referenced_paths", return_value=set()),
        ):
            res = autopilot.run_autopilot(
                pol,
                self.store,
                apply=True,
                file_issues=False,
                runs_path=os.path.join(self.root, "runs.jsonl"),
                skip_audit=True,
            )
        self.assertEqual(res["l1_sessions"]["bulk_roots_hibernated_count"], 1)
        self.assertGreaterEqual(res["l1_sessions"]["bulk_roots_hibernated_bytes"], 2 << 20)
        self.assertGreaterEqual(res["summary"]["l1_sessions_reclaimed_bytes"], 2 << 20)
        self.assertFalse(os.path.exists(os.path.join(scratch, "node_modules")))
        self.assertTrue(os.path.isfile(os.path.join(scratch, "run.sh")))


if __name__ == "__main__":
    unittest.main()
