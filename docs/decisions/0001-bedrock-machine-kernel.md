# 0001. The machine kernel has its own repository

Date: 2026-12-26 · Status: accepted

## Decision

Code that keeps a machine alive lives in `siso-os/bedrock-machine`: disk and memory guards, host health, and the receiver that installs
signed releases. It holds no coding-agent code, uses only the Python standard library, and runs with everything else from SISO Labs absent.

## Why

- **A client's machine must not need our tools for building software.** `sisodias/siso` ADR-0031, "Four domains, and the one rule that
  places everything", asks one question: switch a thing off on a client's production machine, does the business stop? Disk guards and the
  release receiver answer yes. Coding agents answer no, so they live in `agent-os`.
- **A bad check and a bad machine release do different harm.** A bad check turns a pull request red. A bad machine release takes a business
  offline. `siso-os/siso-ecosystem` [ADR-012](https://github.com/siso-os/siso-ecosystem/blob/main/docs/adr/ADR-012-bedrock-two-kernels-three-artifacts.md)
  splits Bedrock into a code kernel and a machine kernel for that reason, each with its own releases.

ADR-012 kept the machine kernel in `siso-os/siso-disk-os` for the time being. That repository also holds shell hooks and tools for coding
agents. This one starts clean and copies only the machine parts. The source repository is unchanged and still works.

## What follows

- `tests/test_boundary.py` fails when a coding agent's name or a wrong import appears.
- Hosting (`packages/online` in `sisodias/siso`) belongs here too. It is a pointer in `SOURCES.json` until it moves.
- `siso-client-enroll` and `siso-release-receive` overlap. Both came across. [ARCHITECTURE.md](../ARCHITECTURE.md) says when to use which.

## What would change this

A client feature that has shipped and needs a coding agent on the machine to work, or a release receiver that cannot be tested without the
code kernel in the same repository.
