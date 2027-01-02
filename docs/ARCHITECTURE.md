# Architecture

Bedrock Machine is what a machine needs to stay up and to change safely. It is one of the two kernels of Bedrock: the other,
[`siso-ecosystem`](https://github.com/siso-os/siso-ecosystem), proves that code is right before it ships. This one looks after the machine it ships to.

## Folders

```text
core/      disk, memory and release code      uses nothing else here
ops/       tools for one host task            may use core
bin/       the commands                       may use core and ops
tests/     every check, and planted faults    may use all three
docs/      how it works and why
_archive/  retired code                       nothing may use it
```

[layers.json](../layers.json) holds these rules and [tests/test_boundary.py](../tests/test_boundary.py) checks them on every push.

## The disk and memory engine: `core/disk_os`

- **Reading.** `pressure.py` and `capacity.py` read the disk, memory, swap and processors. `fleet.py` turns the reading into a band: OK,
  WARN, HIGH, CRIT or EMERG. A probe that fails reports "unknown", never "fine".
- **Guarding.** `gate.py` lets as many heavy jobs start as fit in memory. `spaces.py` gives a command a folder of its own that is removed
  afterwards. `move_guard.py` refuses to move a folder that others depend on.
- **Cleaning.** `autopilot.py` removes what can be rebuilt. Before that it checks for unsaved work, open files, running services and leases.
  When one of those checks cannot answer, the folder stays. A folder that a tool fetches at a pinned version can go with its finished
  copy: name it in `finished_copies.fetched` as `{"folder": "app/kit", "stamp": "app/.kit-stamp"}`. Anything in it newer than the stamp stays.
- **Policy.** `policy.json` on the machine names what may be cleaned and what never may (`sacred_paths`). Without that file nothing is deleted.

Only `~/.siso/userdata`, `~/.siso/backups` and system folders are protected by name. **Put every other folder that must never be
cleaned in `sacred_paths`**, above all if you come from `siso-disk-os`, whose defaults also named the folders of some desktop applications.

`core/native` holds two optional C programs that make scans faster and Linux file moves safer. They are compiled on the machine when a
compiler is there. Without one, Python does the reading.

It also holds two Rust programs, with no dependencies and no unsafe code. `log-scrub` removes secrets from logs and can supervise the service that
writes them. `uptime-agent` watches the machine and its local services and prints incident packets. `rust_tools.py` builds each one on first use
and hands over to it. There is no fallback: a command that cannot run its helper stops, so no log passes through unscrubbed.

On a Btrfs disk `spaces.py` makes each folder a subvolume. Linux lets a normal user delete one only when the disk is mounted with
`user_subvol_rm_allowed`. Without that option, or root, an expired space stays in quarantine and the command ends with an error.

## The release receiver: `core/disk_os/release_receiver`

It checks a signature, backs up the database, migrates a copy, swaps one link, checks health, and goes back if that is safe. If it cannot
prove that, it stops for a person. [RELEASE-RECEIVER.md](RELEASE-RECEIVER.md) has the details.

## The Agency OS client: `core/disk_os/agency`

It puts four things around the receiver: rings that open one after the other, a rehearsal on a copy before anything stops, the client's own
code in read-only bundles beside the core, and fault reports that hold no personal data. It adds steps to the receiver's own
`_install`, `_stage` and `_healthy`, so there is still one signature check and one way back. [AGENCY.md](AGENCY.md) has the details.

## Two ways to install a release

| | `siso-release-receive` | `siso-client-enroll` |
|---|---|---|
| Use it for | Any app that keeps data | A tool with no data of its own |
| Database and library | Backed up, migrated on a copy, restored if needed | Not looked at |
| Keys | Several, with rotation and revocation | One |
| Number of a failed release | Used up for good | Used up for good (monotonic sequence burned in `state.json` and `journal.jsonl`; failed version name also stays quarantined) |
| Source | Fetches from several places | A folder already on the machine |

Use the receiver when in doubt.

## No coding agent

A client's machine runs this with no coding agent installed. The boundary test looks for agent names and folders in `core/`, `ops/` and
`bin/` and fails on any of them. The parts of `siso-disk-os` that serve agents stayed behind; [SOURCES.json](../SOURCES.json) lists each
one and why.

## How it fits with the others

| Repository | On a client's machine? | What it does with this one |
|---|---|---|
| [`siso-ecosystem`](https://github.com/siso-os/siso-ecosystem) (Bedrock) | The small parts it needs | Proves the code that this one later installs |
| `siso-os/agency-os` *(upcoming)* | Yes | The product this one installs, backs up and keeps running |
| [`agent-os`](https://github.com/siso-os/agent-os) | Never | Runs coding agents on our own machines |
| [`great-library`](https://github.com/siso-os/great-library) | Never needed | Read while building |

Why it is a repository of its own: [decision 0001](decisions/0001-bedrock-machine-kernel.md).
