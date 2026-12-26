# Bedrock Machine

Keeps a machine's disk and memory healthy, and installs signed releases on it without risking the data. For Linux and macOS.

[![ci](https://github.com/siso-os/bedrock-machine/actions/workflows/ci.yml/badge.svg)](https://github.com/siso-os/bedrock-machine/actions/workflows/ci.yml)
![tests](https://img.shields.io/badge/dynamic/json?url=https%3A%2F%2Fraw.githubusercontent.com%2Fsiso-os%2Fbedrock-machine%2Fmain%2Fsite-facts.json&query=%24.counts.tests&label=tests)
![planted bugs caught](https://img.shields.io/badge/dynamic/json?url=https%3A%2F%2Fraw.githubusercontent.com%2Fsiso-os%2Fbedrock-machine%2Fmain%2Fsite-facts.json&query=%24.counts.plantedBugs&label=planted%20bugs%20caught)
![runtime dependencies](https://img.shields.io/badge/dynamic/json?url=https%3A%2F%2Fraw.githubusercontent.com%2Fsiso-os%2Fbedrock-machine%2Fmain%2Fsite-facts.json&query=%24.counts.runtimeDependencies&label=runtime%20dependencies)
![license](https://img.shields.io/badge/license-MIT-blue)

A small business's software often runs on one machine. If its disk fills up or an update goes wrong, the business stops. This repository
handles both, and needs nothing on the machine but Python.

## Try it

You need git and Python 3.11 or later. These commands only read:

```bash
git clone https://github.com/siso-os/bedrock-machine.git
cd bedrock-machine
bin/siso-disk doctor                 # what is wrong with this machine's disk, memory and git stores
bin/siso-client-health --collect     # five numbers: disk free, disk size, processor, services up, services down
bin/siso-vm-admit status             # memory used by Lima virtual machines, against a limit
```

To keep watch, see what an install would do, then install it for your user:

```bash
bin/siso-disk install-agent --profile linux-vps --dry-run    # on a Mac: mac-server or mac-client
bin/siso-disk install-agent --profile linux-vps
```

There is also `linux-workstation`. The install writes a policy file and starts timers that clean
up what can be rebuilt. **Before you install, read what it protects** in
[ARCHITECTURE.md](docs/ARCHITECTURE.md#the-disk-and-memory-engine-coredisk_os), and add your own folders to `sacred_paths` in the policy.

## What is in it

| Command | What it does |
|---|---|
| `siso-disk` | Finds what fills a disk, and removes only what can be rebuilt. Deleting needs `--apply` |
| `siso-release-receive` | Installs a signed release: backs up the database, migrates a copy, checks health, goes back if that is safe |
| `siso-client-enroll` | A simpler installer for tools that keep no data |
| `siso-client-health` | Five whole numbers about a machine. No names, paths or logs |
| `siso-vm-admit` | Starts a virtual machine only when its memory fits |
| `can-move` | Says whether moving a folder would break a git repository somewhere else |
| `timeout` | The GNU command, for a Mac that has none |

`born` and `siso-vault-serve` are helpers that `siso-disk` starts by itself.

## Install releases safely

[RELEASE-RECEIVER.md](docs/RELEASE-RECEIVER.md) covers setup, signing, replacing a key, and what to do when a machine stops and asks for a
person. The short version:

- The machine fetches. Nothing connects in.
- It trusts an Ed25519 signature, never a server.
- A release number that was tried once is never accepted again.
- It never overwrites data that somebody saved after the update. It stops and asks.

It has been tested by cutting the install off at every disk write. It has not been tested by pulling the plug on a real machine.

## Run the tests

```bash
python3 tests/run.py
```

This needs git, [gitleaks](https://github.com/gitleaks/gitleaks) and a C compiler; on Linux also restic and a Btrfs folder as `TMPDIR`,
mounted with `user_subvol_rm_allowed` ([ci.yml](.github/workflows/ci.yml) makes one). A skipped test fails the run. Tests that exist only for the other operating system are listed by name.

## The family

| Repository | What it is |
|---|---|
| [bedrock](https://github.com/siso-os/bedrock) | Checks that prove code is right, and small parts to build with |
| **bedrock-machine** | This one. Keeps the machine up and its releases safe |
| [agency-os](https://github.com/siso-os/agency-os) | The software a business runs on |
| [agent-os](https://github.com/siso-os/agent-os) | Runs coding agents. Never needed on a client's machine |
| [great-library](https://github.com/siso-os/great-library) | Parts, data and ideas to look things up in while building |

Website: [bedrock-machine.sisolabs.space](https://bedrock-machine.sisolabs.space/) · Numbers: [site-facts.json](site-facts.json) ·
How it is built: [ARCHITECTURE.md](docs/ARCHITECTURE.md) · Where the code came from: [SOURCES.json](SOURCES.json)

[MIT License](LICENSE). The SISO names are covered in [TRADEMARK.md](TRADEMARK.md).
