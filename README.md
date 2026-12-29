<p align="center">
  <a href="https://disk-os.sisolabs.space">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/siso-os/bedrock-machine/media/hero-dark.webp">
      <source media="(prefers-color-scheme: light)" srcset="https://raw.githubusercontent.com/siso-os/bedrock-machine/media/hero-light.webp">
      <img src="https://raw.githubusercontent.com/siso-os/bedrock-machine/media/hero-dark.webp" width="100%" alt="Bedrock Machine terminal demo showing host pressure, dry-run hibernation, 24h quarantine undo, signed release status, and site-facts check">
    </picture>
  </a>
</p>

<h1 align="center">Bedrock Machine</h1>

<p align="center"><strong>Cut the power mid-migration. Your server still boots clean, never double-sends, and undoes any cleanup in 10 ms.</strong></p>

<p align="center">
  Fail-closed disk, memory, and Ed25519-signed release kernel for Linux and macOS — Python 3.11+ standard library only, zero runtime dependencies, zero coding-agent code.
</p>

<p align="center">
  <a href="https://disk-os.sisolabs.space"><strong>Disk OS Site</strong></a> ·
  <a href="#10-second-proof">10-Second Proof</a> ·
  <a href="#measured-proof">Measured Proof</a> ·
  <a href="docs/RELEASE-RECEIVER.md">Release Receiver</a> ·
  <a href="https://www.sisolabs.space">SISO Labs</a>
</p>

<p align="center">
  <a href="https://github.com/siso-os/bedrock-machine/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/siso-os/bedrock-machine/ci.yml?branch=main&label=CI&style=flat-square" alt="CI status"></a>
  <a href="site-facts.json"><img src="https://img.shields.io/badge/dynamic/json?url=https%3A%2F%2Fraw.githubusercontent.com%2Fsiso-os%2Fbedrock-machine%2Fmain%2Fsite-facts.json&query=%24.counts.tests&label=tests&color=ff6a2b&style=flat-square" alt="Live test count from site-facts.json"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-111110?style=flat-square" alt="MIT License"></a>
</p>

---

## 10-Second Proof

Requires `git` and Python 3.11+ — nothing to `pip install`. Every command below is read-only:

```bash
git clone https://github.com/siso-os/bedrock-machine.git && cd bedrock-machine
bin/siso-disk pressure                 # disk, RAM, swap, CPU & VM sparse-disk pressure
bin/siso-release-receive --help        # Ed25519-signed atomic release receiver & crash recover
bin/siso-client-health --collect       # 5 whole-number host metrics (no names, paths, or logs)
python3 bin/emit-site-facts.py --check # verify live repo counts against site-facts.json
```

For PostgreSQL hosts, see the [production box policy and switch admission requirements](docs/POSTGRESQL.md#production-box-policy).

To preview or install user-level background timers, read what is protected in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md#the-disk-and-memory-engine-coredisk_os) and add your own folders to `sacred_paths` in `policy.json` first:

```bash
bin/siso-disk install-agent --profile linux-vps --dry-run   # or mac-server / mac-client / linux-workstation
bin/siso-disk install-agent --profile linux-vps
```

---

## Measured Proof

Every count below is emitted directly from this checkout by [`bin/emit-site-facts.py`](bin/emit-site-facts.py) and enforced on every push in [`.github/workflows/ci.yml`](.github/workflows/ci.yml).

| Guarantee / Check | Measured Result | Contract / Bar | Machine-Readable Receipt |
|---|---|---|---|
| Automated test suite (Linux + macOS CI parity) | **954** tests across **75** files (**906** shared · **23** Linux-only · **25** macOS-only) | `0` failed, `0` skipped (any skip fails CI) | [`site-facts.json`](site-facts.json) |
| Planted safety-bug proof (`test_planted_bugs.py`) | **11 / 11** planted release-receiver bugs + **3 / 3** client-enroll sequence bugs + **14 / 14** PostgreSQL faults caught | Every mutant fails its test; clean code passes | [`tests/test_planted_bugs.py`](tests/test_planted_bugs.py) |
| Runtime dependencies & kernel boundary fence | **0** external runtime deps · **0** coding-agent refs in `core/`, `ops/`, `bin/` · **0** layer violations | Python 3.11+ stdlib only; `layers.json` holds | [`tests/test_boundary.py`](tests/test_boundary.py) |
| Power-cut crash recovery & outbound hold | Cut off at every disk write (`CutDisk` fault injection); restores or halts with `OUTBOUND_PAUSED.json` | Never overwrites post-flip writes; never double-sends | [`docs/RELEASE-RECEIVER.md`](docs/RELEASE-RECEIVER.md) |
| Sandbox timings (disposable tempdir, no host edits) | Atomic quarantine undo, health collection, release status and disk diagnosis on the [recorded platform](docs/receipts/machine-timings.json) | Reproducible via `bin/emit-site-facts.py --measure-timings` | [`docs/receipts/machine-timings.json`](docs/receipts/machine-timings.json) |

> **Honest boundary:** Power-cut resilience is proven by injecting `CutDisk` faults at every disk write and verifying `recover` restores or halts safely. It has not yet been tested by pulling physical AC power on live hardware.

---

## Inside the Box (6-Folder Architecture)

Enforced on every commit by [`layers.json`](layers.json) and [`tests/test_boundary.py`](tests/test_boundary.py):

| Folder | Role | Allowed Dependencies |
|---|---|---|
| [`core/`](core/disk_os) | Disk/memory engine (`core/disk_os`), Ed25519 release receiver (`core/disk_os/release_receiver`), optional C11 & Rust helpers (`core/native`) | None (Python stdlib / Rust `std` only) |
| [`ops/`](ops) | Single-purpose host tools (`client_enroll.py`, `client_health.py`, `vm_admit.py`, `can-move`, `timeout`) | `core/` |
| [`bin/`](bin) | **9** CLI entrypoints + deterministic [`emit-site-facts.py`](bin/emit-site-facts.py) | `core/`, `ops/` |
| [`tests/`](tests) | **954** tests, boundary gates, OS parity markers ([`only_on.py`](tests/only_on.py)), planted-bug proof | `core/`, `ops/`, `bin/` |
| [`docs/`](docs) | [Architecture](docs/ARCHITECTURE.md), [Release Receiver](docs/RELEASE-RECEIVER.md), [ADR 0001](docs/decisions/0001-bedrock-machine-kernel.md), timing receipts | None |
| [`_archive/`](_archive/README.md) | Retired code | Forbidden — nothing may import it |

### Commands

| Command | What it does |
|---|---|
| `bin/siso-disk` | Pressure probe, fail-closed L0–L4 policy cleanup (`--apply` required to delete), L1.5 dry-run hibernation, 24h quarantine & instant `undo` |
| `bin/siso-release-receive` | Fetches Ed25519-signed releases (no inbound shell), backs up SQLite + library, migrates a copy, flips atomically, halts with `OUTBOUND_PAUSED.json` on ambiguity |
| [PostgreSQL commands](docs/POSTGRESQL.md) | Prove logical restore and physical WAL replay on disposable clusters, then supervise code-only switches with a fenced writer epoch |
| `bin/siso-client-enroll` | Signed A/B release supervisor for stateless host tools; burns sequence numbers monotonically across auto-rollback, `PENDING` recovery, and manual rollback |
| `bin/siso-client-health` | Emits strictly 5 whole numbers (`disk_free_mib`, `disk_total_mib`, `cpu_percent`, `services_healthy`, `services_failed`) — zero hostnames, paths, or logs |
| `bin/siso-vm-admit` | Admits a Lima VM only when host memory headroom fits |
| `bin/can-move` / `bin/timeout` | Guards git worktree moves from breaking linked clones; portable GNU `timeout` for macOS |

### Schedule foreground jobs

Use the same private state directory and budgets (whole CPU cores and MiB) for every caller on a host.

```bash
turn() { python3 ops/turn_scheduler.py --state "$HOME/.local/state/turns" --budget-cpu 4 --budget-ram 4096 "$@"; }
turn run --cpu 2 --ram 1024 checks -- python3 -B tests/run.py boundary
turn status
turn run checks -- python3 -B tests/run.py boundary
```

[TurnScheduler](ops/turn_scheduler.py) reserves both resources atomically. A busy host returns exit 4. Omitted sizes use each kind's
p95 over the last five runs (change with `--window`), initially the full budget. CPU and memory peaks are sampled estimates.
For manual reservations use `id=$(turn acquire --pid "$$" --cpu 1 --ram 512 checks)` and `turn release "$id"`.

For CPU placement, use `with CpuPool(directory, 4).acquire(2) as cpuset:` from [ops.cpu_pool](ops/cpu_pool.py)
and pass the resulting range to the job runtime while holding the context. These reservations are cooperative.
Before starting a disposable service, [verify_cgroup(unit_text, manager_path)](core/disk_os/cgroup_swap_guard.py)
checks the merged service settings and the manager's `cgroup.controllers`. Inspect `ok` and the per-check `findings` for fixes.

### Bounded Streaming Log Secret Scrubber (`core/native/log-scrub/`)

[`siso-log-scrub`](core/native/log-scrub/Cargo.toml) is an optional, zero-dependency, MIT-licensed Rust (`std`-only, `#![deny(unsafe_code)]`) stdin-to-stdout log secret scrubber designed for pipelines that cannot trust upstream log lines:

- **Hard 64 KiB per-line memory bound (`MAX_LINE = 65_536`):** drains oversized lines cleanly through the next `\n` without allocating and emits `[oversized log line omitted]`, preventing multi-GB line-flood OOMs.
- **Three ordered redaction passes:** URL embedded credentials (`scheme://user:pass@host`) and sensitive query/fragment tokens (`?token=`, `?key=`, `?secret=`, cloud signatures), `Authorization` / `Proxy-Authorization` headers (`Bearer`, `Basic`, and related schemes), and structured secret key/value fields (JSON, logfmt, headers, `password`, `secret`, `token`, `api_key`, `stream_key`, `private_key`, etc.) replaced with `<redacted>`.
- **Byte-for-byte preservation:** non-secret lines, CRLF/LF line endings, and arbitrary non-UTF-8 bytes pass through untouched without panicking.

Build, verify offline, and pipe logs through it:

```bash
cargo test --manifest-path core/native/log-scrub/Cargo.toml --offline --locked
cargo clippy --manifest-path core/native/log-scrub/Cargo.toml --offline --locked --all-targets
cargo build --release --manifest-path core/native/log-scrub/Cargo.toml --offline --locked
some-service 2>&1 | core/native/log-scrub/target/release/siso-log-scrub
```

---

## SISO Labs Family

| Repository | On a Client Box? | Role |
|---|---|---|
| [`siso-os/siso-ecosystem`](https://github.com/siso-os/siso-ecosystem) | Small parts only | Bedrock code kernel — proves code is right before it ships |
| **siso-os/bedrock-machine** | **Yes (this repo)** | Machine kernel — keeps disk/memory healthy and installs signed releases (`disk-os.sisolabs.space`; `bedrock-machine.sisolabs.space` upcoming) |
| `siso-os/agency-os` *(upcoming)* | Yes | Business OS — the client application this kernel backs up and updates |
| [`siso-os/agent-os`](https://github.com/siso-os/agent-os) | Never | Runs coding agents on engineering machines |
| [`siso-os/great-library`](https://github.com/siso-os/great-library) | Never needed | Offline engineering reference shelves read while building |

---

## Run the Tests

For the [Bedrock CI contract](bedrock-ci.json), check out [Bedrock v3.43.0](https://github.com/siso-os/siso-ecosystem/tree/v3.43.0) at `../bedrock` and use Node 22.18+. Keep the compile cache outside the six repository folders.

```bash
NODE_COMPILE_CACHE="$HOME/.cache/bedrock-node" node ../bedrock/bin/siso-ci.ts run --clock pr
```

The `edit` clock checks boundaries. The `pr` and `trunk` clocks also check the two workflow pins and engine checkout, then verify that each downgrade fails.

```bash
python3 tests/run.py                   # full parallel suite (a skip fails the run)
python3 bin/emit-site-facts.py --check # verify zero drift on site-facts.json
gitleaks dir .                         # secret scan
```

Needs Git 2.54+ for the checkout hook tests, [`gitleaks`](https://github.com/gitleaks/gitleaks), a C compiler and PostgreSQL 16 or newer. On Linux also `restic` and a Btrfs `TMPDIR` mounted with `user_subvol_rm_allowed` (see [`.github/workflows/ci.yml`](.github/workflows/ci.yml)).

---

## License & Trademarks

Licensed under the [MIT License](LICENSE). **SISO®** and **SISO Labs®** names and marks remain trademarks of SISO Labs ([TRADEMARK.md](TRADEMARK.md)). Origin commits and licenses for every imported file are pinned in [`SOURCES.json`](SOURCES.json).

[Disk OS Site](https://disk-os.sisolabs.space) · `bedrock-machine.sisolabs.space` *(upcoming)* · [SISO Labs](https://www.sisolabs.space) · [site-facts.json](site-facts.json) · [ARCHITECTURE.md](docs/ARCHITECTURE.md)
