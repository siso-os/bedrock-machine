<!-- Generated from docs/agents.in.md. Edit that template and run python3 -B bin/emit-site-facts.py. -->
# Bedrock Machine

This machine kernel guards disk and memory, reports health, installs signed releases and verifies PostgreSQL recovery. Client machines run it without a coding agent.

Tracked inventory · 14 bin commands · 1090 tests · 28 planted faults

## Where to work

- Follow the import rules in `layers.json`. Put standard-library Python in `core/`, host tasks in `ops/` and small command entry points in `bin/`. Nothing may use `_archive/`.
- Start with `docs/ARCHITECTURE.md`. See `docs/RELEASE-RECEIVER.md` for signed installs and `docs/POSTGRESQL.md` for recovery proofs and code switches.
- Keep coding-agent names, code and dependencies out of all three shipped folders. Keep private addresses, home paths, credentials and personal or client names out of every file, including tests.
- Show the plan before deletion and require `--apply`. If rollback safety is uncertain, stop for a person. Test new safety rules with planted faults.
- Pin copied or adapted sources in `SOURCES.json` with the full upstream commit.

## Before pushing

Use Python 3.12+, a C compiler, Git 2.54+ for checkout hooks and PostgreSQL 16+ tools on PATH. On Linux, see the README for the Btrfs and restic setup. A skip fails the suite. Use `tests/only_on.py` for OS-specific cases.

```sh
python3 -B tests/run.py boundary
TZ=UTC python3 -B tests/run.py
python3 -B bin/emit-site-facts.py --check-tree
gitleaks git --redact --no-banner .
```

After editing `docs/agents.in.md`, run `python3 -B bin/emit-site-facts.py` to refresh `ECOSYSTEM.json`, `site-facts.json` and this page. Other changes leave them and the timings receipt alone: `--check-tree` lets them lag, and `release/*` refreshes them for the strict `--check`. Use `--native` to print native facts. The check reads the pinned receipt without timing anything. Use `--measure-timings` only for an intentional sandbox measurement after changing the timed code or workload.
