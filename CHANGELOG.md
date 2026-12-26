# Changelog

The host engine keeps the version number it had in `siso-os/siso-disk-os`, so a machine that moves across never looks like a downgrade.

## v5.1.0

### Upgrades

#### The code has a new home

- Why: disk, memory and release code now ships apart from anything a coding agent uses, so a client machine runs it alone.
- Do: clone this repository and run `bin/siso-disk install-agent --profile <profile>`.
- Only when: the machine runs an install from `siso-os/siso-disk-os`.
- Restarts: the `siso-disk` timers restart. Nothing else does.
- Check: `siso-disk --version` prints a version and `siso-disk doctor` prints no error.

### Fresh installs only

#### Name your own durable folders

- Why: this build protects only `~/.siso/userdata`, `~/.siso/backups` and the usual system folders by name.
- Do: add every other folder that must never be cleaned to `sacred_paths` in `policy.json`.
- Only when: the machine keeps data that cannot be rebuilt.
- Restarts: none.
- Check: `siso-disk explain <folder>` answers L0.
