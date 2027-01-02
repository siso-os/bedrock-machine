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

<p align="center"><strong>Cut the power mid-migration. Your server still boots clean, never double-sends, and undoes any cleanup in milliseconds.</strong></p>

<p align="center">
  The deterministic, sandboxed machine kernel and 3-clock execution layer underneath <a href="https://github.com/siso-os/siso-ecosystem">Bedrock</a> — fail-closed disk &amp; memory guards, PostgreSQL recovery proofs, and Ed25519-signed release delivery for Linux and macOS. Python 3.11+ standard library only, zero runtime dependencies, zero coding-agent code.
</p>

<p align="center">
  <a href="https://disk-os.sisolabs.space"><strong>Disk OS Site</strong></a> ·
  <a href="#why-bedrock-machine-exists">Why It Exists</a> ·
  <a href="#10-second-proof">10-Second Proof</a> ·
  <a href="#what-is-inside-and-proven">Measured Proof</a> ·
  <a href="#what-it-beats">What It Beats</a> ·
  <a href="docs/RELEASE-RECEIVER.md">Release Receiver</a> ·
  <a href="https://www.sisolabs.space">SISO Labs</a>
</p>

<p align="center">
  <a href="https://github.com/siso-os/bedrock-machine/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/siso-os/bedrock-machine/ci.yml?branch=main&label=CI&style=flat-square" alt="CI status"></a>
  <a href="site-facts.json"><img src="https://img.shields.io/badge/dynamic/json?url=https%3A%2F%2Fraw.githubusercontent.com%2Fsiso-os%2Fbedrock-machine%2Fmain%2Fsite-facts.json&query=%24.counts.tests&label=tests&color=ff6a2b&style=flat-square" alt="Live test count from site-facts.json"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-111110?style=flat-square" alt="MIT License"></a>
</p>

---

## Why Bedrock Machine Exists

Bedrock splits safety into two kernels: [`siso-ecosystem`](https://github.com/siso-os/siso-ecosystem) proves code before it leaves engineering, and **Bedrock Machine** keeps the target machine alive, clean, and recoverable after code ships.

Most production outages on client boxes come from the same four unguarded edges: disks filling up until cleanup scripts delete live state, SSH-pushed deploys crashing mid-migration, backups that were never restored against real PostgreSQL tools, and unpinned CI checks that silently drift. Bedrock Machine replaces ad-hoc host scripts with a fail-closed kernel that runs on Linux and macOS without a coding agent or third-party runtime packages, verified under Bedrock's 3-clock contract (`edit`, `pr`, `trunk`) in [`bedrock-ci.json`](bedrock-ci.json).

---

## 10-Second Proof

Requires `git` and Python 3.11+ — nothing to `pip install`. Every command below is read-only:

```bash
git clone https://github.com/siso-os/bedrock-machine.git && cd bedrock-machine
bin/siso-disk pressure                      # disk, RAM, swap, CPU & VM sparse-disk pressure
bin/siso-release-receive --help             # Ed25519-signed atomic release receiver & crash recover
bin/siso-client-health --collect            # 5 whole-number host metrics (no names, paths, or logs)
python3 -B bin/emit-site-facts.py --check-tree   # render live repo counts; site-facts.json & ECOSYSTEM.json must agree
node .github/frontdoor-counts.mjs --check   # verify README live counts and zero dead relative links
```

For PostgreSQL hosts, see the [production box policy and switch admission requirements](docs/POSTGRESQL.md#production-box-policy).

To preview or install user-level background timers, read what is protected in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md#the-disk-and-memory-engine-coredisk_os) and add your own folders to `sacred_paths` in `policy.json` first:

```bash
bin/siso-disk install-agent --profile linux-vps --dry-run   # or mac-server / mac-client / linux-workstation
bin/siso-disk install-agent --profile linux-vps
```

---

## What Is Inside and Proven

Every count below is computed live from disk by [`.github/frontdoor-counts.mjs`](.github/frontdoor-counts.mjs) (`--write` / `--check`) and cross-verified by [`bin/emit-site-facts.py`](bin/emit-site-facts.py) on every push in [`.github/workflows/ci.yml`](.github/workflows/ci.yml).

<!-- frontdoor-counts:start -->
| Guarantee / Inventory | Live Measured Result | Contract / Bar | Machine-Readable Receipt |
|---|---|---|---|
| Automated Python test suite (Linux + macOS CI parity) | **1247** tests across **94** files (**1197** shared · **25** Linux-only · **25** macOS-only) | `0` failed, `0` skipped (any skip fails CI) | [`site-facts.json`](site-facts.json) |
| Native helpers & Rust workspace crates | **2** Rust crates ([`siso-log-scrub`](core/native/log-scrub/Cargo.toml), [`siso-uptime-agent`](core/native/uptime-agent/Cargo.toml), **91** `#[test]` cases) + **2** optional C11 helpers | Zero external crate deps; `#![forbid(unsafe_code)]` | [`tests/test_rust_tools.py`](tests/test_rust_tools.py) |
| Planted safety-bug proof (`test_planted_bugs.py`) | **39 / 39** mutants caught (**11** release-receiver · **3** client-enroll · **14** PostgreSQL · **11** agency client) | Every mutant fails its test; clean code passes | [`tests/test_planted_bugs.py`](tests/test_planted_bugs.py) |
| Shipped surface & kernel boundary fence | **19** `bin/` commands + **4** core module CLIs (**23** capabilities) · **0** runtime deps · **0** coding-agent refs | Python 3.11+ stdlib only; **6**-layer [`layers.json`](layers.json) holds | [`tests/test_boundary.py`](tests/test_boundary.py) |
| Proof, gate & inspection scripts (3-clock CI) | **4** gate/emitter scripts · **3** clocks (`edit` · `pr` · `trunk`) · **5** pinned upstream sources | Zero-drift Bedrock **v3.51.2** (`7dd13bd80480`, **3** pin consumers, `max_drift: 0`) | [`bedrock-ci.json`](bedrock-ci.json) · [`wiring-gate.config.json`](wiring-gate.config.json) |
| Power-cut crash recovery & outbound hold | Cut off at every disk write (`CutDisk` fault injection); restores or halts with `OUTBOUND_PAUSED.json` | Never overwrites post-flip writes; never double-sends | [`docs/RELEASE-RECEIVER.md`](docs/RELEASE-RECEIVER.md) |
| Sandbox timings (disposable tempdir, no host edits) | **4** sandbox benchmarks (`8.94 ms` quarantine undo on `linux/aarch64` / Python 3.14) | Reproducible via `bin/emit-site-facts.py --measure-timings` | [`docs/receipts/machine-timings.json`](docs/receipts/machine-timings.json) |
<!-- frontdoor-counts:end -->

> **Honest boundary & aims:** Power-cut resilience is proven by injecting `CutDisk` faults at every disk write and verifying `recover` restores or halts safely; it has not yet been tested by pulling physical AC power on live hardware. Published sandbox timings reflect the [recorded receipt platform](docs/receipts/machine-timings.json) and vary by host hardware. The goal is deterministic, zero-dependency host safety across Linux and macOS client boxes; `bedrock-machine.sisolabs.space` and `siso-os/agency-os` remain upcoming.

---

## What It Beats

| Failure Mode | Typical Host Script / Pipeline | Bedrock Machine (Proven Property) | Evidence |
|---|---|---|---|
| **Disk cleanup under pressure** | Blind `rm -rf` cron jobs with no undo and no check for open DBs or dirty repos | Fail-closed L0–L4 policy (`--apply` required), open-file/lease/dirty-worktree guards, and 24h atomic quarantine with measured millisecond `undo` | [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) · [`docs/receipts/machine-timings.json`](docs/receipts/machine-timings.json) |
| **Mid-deploy crash or bad rollback** | Inbound SSH push scripts that migrate in place, risk overwriting post-flip writes, or replay old releases | Pull-only Ed25519-signed receiver (key rotation/revocation, monotonic sequence burn), migrate-a-copy + atomic flip, and `OUTBOUND_PAUSED.json` halt on ambiguity | [`docs/RELEASE-RECEIVER.md`](docs/RELEASE-RECEIVER.md) · [`tests/test_planted_bugs.py`](tests/test_planted_bugs.py) |
| **Untested PostgreSQL backups & switches** | Nightly `pg_dump` files never restored until an incident, with no writer fence during cutover | Real `pg_restore` and physical WAL replay proofs on disposable clusters, plus code-only switch supervision with a fenced writer epoch | [`docs/POSTGRESQL.md`](docs/POSTGRESQL.md) · [`tests/test_planted_bugs.py`](tests/test_planted_bugs.py) |
| **Unbounded log redaction pipes** | Regex wrappers that buffer multi-GB single lines until OOM or mangle non-UTF-8 bytes | Zero-dep Rust [`siso-log-scrub`](core/native/log-scrub/Cargo.toml) (`#![forbid(unsafe_code)]`) capped at 64 KiB/line with byte-for-byte non-secret passthrough; `supervise` also restarts the service a bounded number of times | [`tests/test_rust_tools.py`](tests/test_rust_tools.py) |
| **Silent doc, pin, or boundary drift** | Hand-edited README numbers, dead links, and unpinned CI actions that rot silently | Deterministic [`emit-site-facts.py`](bin/emit-site-facts.py), [`frontdoor-counts.mjs`](.github/frontdoor-counts.mjs), [`check-pin-drift.mjs`](.github/check-pin-drift.mjs), and [`test_boundary.py`](tests/test_boundary.py) failing non-zero on drift | [`wiring-gate.config.json`](wiring-gate.config.json) · [`ECOSYSTEM.json`](ECOSYSTEM.json) |

---

## Inside the Box (6-Folder Architecture)

Enforced on every commit by [`layers.json`](layers.json) and [`tests/test_boundary.py`](tests/test_boundary.py):

<!-- frontdoor-counts:start:architecture -->
| Folder | Role | Allowed Dependencies |
|---|---|---|
| [`core/`](core/disk_os) | **114** Python modules (`core/disk_os`, Ed25519 release receiver, PostgreSQL recovery & ERP switch), **2** optional C11 helpers & **2** Rust crates (`core/native`) | None (Python stdlib / Rust `std` only) |
| [`ops/`](ops) | **8** single-purpose host tools (`client_enroll.py`, `client_health.py`, `turn_scheduler.py`, `cpu_pool.py`, `vm_admit.py`, `can-move`, `timeout`) | `core/` |
| [`bin/`](bin) | **19** CLI entrypoints + [`check-repo.py`](bin/check-repo.py) & deterministic [`emit-site-facts.py`](bin/emit-site-facts.py) | `core/`, `ops/` |
| [`tests/`](tests) | **1247** Python tests across **94** files, boundary gates, OS parity markers ([`only_on.py`](tests/only_on.py)), **39** planted-bug proofs | `core/`, `ops/`, `bin/` |
| [`docs/`](docs) | [Architecture](docs/ARCHITECTURE.md), [Release Receiver](docs/RELEASE-RECEIVER.md), [Agency client](docs/AGENCY.md), [PostgreSQL](docs/POSTGRESQL.md), [ADR 0001](docs/decisions/0001-bedrock-machine-kernel.md), timing receipts | None |
| [`_archive/`](_archive/README.md) | Retired code | Forbidden — nothing may import it |
<!-- frontdoor-counts:end:architecture -->

### Commands

| Command | What it does |
|---|---|
| `bin/siso-disk` | Pressure probe, fail-closed L0–L4 policy cleanup (`--apply` required to delete), L1.5 dry-run hibernation, 24h quarantine & instant `undo` |
| `bin/siso-release-receive` | Fetches Ed25519-signed releases (no inbound shell), backs up SQLite + library, migrates a copy, flips atomically, halts with `OUTBOUND_PAUSED.json` on ambiguity |
| `bin/agency` | One signed Agency OS release for every client: opens ring by ring, stops itself on faults, rehearses the migration before anything stops, keeps `own/` apart from the core, one-command `rollback`, private fault reports ([guide](docs/AGENCY.md)) |
| [PostgreSQL commands](docs/POSTGRESQL.md) | Prove logical restore and physical WAL replay on disposable clusters, then supervise code-only switches with a fenced writer epoch |
| `bin/siso-client-enroll` | Signed A/B release supervisor for stateless host tools; burns sequence numbers monotonically across auto-rollback, `PENDING` recovery, and manual rollback |
| `bin/siso-client-health` | Emits strictly 5 whole numbers (`disk_free_mib`, `disk_total_mib`, `cpu_percent`, `services_healthy`, `services_failed`) — zero hostnames, paths, or logs |
| `bin/siso-machine-doctor` | Post-migration host-readiness verifier (`siso.machine-doctor/1`): OS/Python/SQLite/disk headroom, broken symlinks, stale override kill-switches, optional systemd & SQLite rollback drill |
| `bin/siso-log-scrub` | Removes secrets from a log stream, or runs a service behind that scrubber with a bounded number of restarts (`supervise`) |
| `bin/siso-uptime-agent` | Read-only watchdog: kernel pressure, out-of-memory kills, local HTTP and socket probes; prints scrubbed `siso-machine/incident-packet@1` lines ([guide](docs/UPTIME-AGENT.md)) |
| `bin/siso-vm-admit` | Admits a Lima VM only when host memory headroom fits |
| `bin/can-move` / `bin/timeout` | Guards git worktree moves from breaking linked clones; portable GNU `timeout` for macOS |

### Deliver Agency OS to a Client

A client repository is an `agency.json`, `own/` and `brand/`. Every client runs the same signed core; its own code is mounted beside it.

```bash
export SISO_RELEASE_ROOT=/srv/agency
bin/agency init        # once: trust the key in agency.json, mount own/ and brand/
bin/agency upgrade     # from a timer: installs when this client's ring is open
bin/agency rollback    # back to the release before
bin/agency report      # show, word for word, the fault report that --send would send
```

The next ring opens only after the one before was open long enough, sent enough good reports and stayed under the fault limit. A report holds eight
fixed fields. Anything that looks like a person, an address, SQL or plain words is refused whole. [docs/AGENCY.md](docs/AGENCY.md) has
`agency.json`, the rollout record and how to publish.

### Schedule Foreground Jobs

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

[`siso-log-scrub`](core/native/log-scrub/Cargo.toml) is a zero-dependency, MIT-licensed Rust (`std`-only, `#![forbid(unsafe_code)]`) log secret scrubber designed for pipelines that cannot trust upstream log lines:

- **Hard 64 KiB per-line memory bound (`MAX_LINE = 65_536`):** drains oversized lines cleanly through the next `\n` without allocating and emits `[oversized log line omitted]`, preventing multi-GB line-flood OOMs.
- **Three ordered redaction passes:** URL embedded credentials (`scheme://user:pass@host`) and sensitive query/fragment tokens (`?token=`, `?key=`, `?secret=`, cloud signatures), `Authorization` / `Proxy-Authorization` headers (`Bearer`, `Basic`, and related schemes), and structured secret key/value fields (JSON, logfmt, headers, `password`, `secret`, `token`, `api_key`, `stream_key`, `private_key`, etc.) replaced with `<redacted>`.
- **Byte-for-byte preservation:** non-secret lines, CRLF/LF line endings, and arbitrary non-UTF-8 bytes pass through untouched without panicking.

Pipe logs through it, or let it run the service. The first use builds it with `cargo` (Rust 1.89 or newer). Without a build it exits 69 and passes nothing through:

```bash
some-service 2>&1 | bin/siso-log-scrub
bin/siso-log-scrub supervise --max-restarts 3 --window-ms 60000 -- some-service --port 8080
```

`supervise` scrubs stdout and stderr separately and ends with the service's own exit code. If the supervisor stops for any reason, even `SIGKILL`,
the service gets `SIGTERM`, its last lines are still scrubbed, and it is killed after `--grace-ms`. The supervisor itself ends at once,
so use `KillMode=process` under systemd, as [siso-uptime-agent.service](ops/systemd/siso-uptime-agent.service) does.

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

<!-- frontdoor-counts:start:bedrock-pin -->
For the [Bedrock CI contract](bedrock-ci.json) (**3** clocks: `edit`, `pr`, `trunk`; **3** zero-drift pin consumers in [`wiring-gate.config.json`](wiring-gate.config.json)), check out [Bedrock v3.51.2](https://github.com/siso-os/siso-ecosystem/tree/v3.51.2) (`7dd13bd80480`) at `../bedrock` and use Node 22.18+. Keep the compile cache outside the 6 repository folders.
<!-- frontdoor-counts:end:bedrock-pin -->

```bash
NODE_COMPILE_CACHE="$HOME/.cache/bedrock-node" node ../bedrock/bin/siso-ci.ts run --clock pr
```

The `edit` clock checks boundaries. The `pr` and `trunk` clocks also check the workflow pins and engine checkout, then verify that each downgrade fails.

```bash
python3 -B tests/run.py                     # full parallel suite (a skip fails the run)
python3 -B tests/run.py --no-zygote         # same suite, a fresh interpreter per part instead of Linux forks (slower; use it to rule the forks out)
python3 -B bin/emit-site-facts.py --check-tree   # render the tree; generated files must agree (release/* runs the byte-exact --check)
node .github/frontdoor-counts.mjs --check   # verify README live counts & relative links (--write to refresh)
gitleaks git --redact --no-banner .         # secret scan
```

Needs Git 2.54+ for the checkout hook tests, [`gitleaks`](https://github.com/gitleaks/gitleaks), a C compiler, `cargo` (Rust 1.89 or newer), Node.js for the front-door and pin gates, and PostgreSQL 16 or newer. On Linux also `restic` and a Btrfs `TMPDIR` mounted with `user_subvol_rm_allowed` (see [`.github/workflows/ci.yml`](.github/workflows/ci.yml)).

---

## License & Trademarks

Licensed under the [MIT License](LICENSE). **SISO®** and **SISO Labs®** names and marks remain trademarks of SISO Labs ([TRADEMARK.md](TRADEMARK.md)). Origin commits and licenses for every imported file are pinned in [`SOURCES.json`](SOURCES.json).

[Disk OS Site](https://disk-os.sisolabs.space) · `bedrock-machine.sisolabs.space` *(upcoming)* · [SISO Labs](https://www.sisolabs.space) · [site-facts.json](site-facts.json) · [ECOSYSTEM.json](ECOSYSTEM.json) · [ARCHITECTURE.md](docs/ARCHITECTURE.md)
