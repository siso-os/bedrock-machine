# Bedrock Machine: working in this repository

It keeps a machine's disk and memory healthy and installs signed releases on it. Client machines run it with no coding agent installed.

## Where things go

`core/` → `ops/` → `bin/`, and `tests/` over all of them. [layers.json](layers.json) says what each folder may use.

- Disk, memory and release code goes in `core/`. It uses only the Python standard library.
- A tool for one host task goes in `ops/`, with a small command for it in `bin/`.
- Retired code goes in `_archive/`. Nothing may use it.

## Before you push

```bash
python3 tests/run.py            # everything, side by side. A skip counts as a failure
python3 tests/run.py receiver   # only files with that word in their name
bin/emit-site-facts.py          # after any change to code or tests
gitleaks dir .
```

## Rules

1. No coding-agent code, name or folder in `core/`, `ops/` or `bin/`.
2. No private address, home folder, person or client name in any file, tests included. A path or a limit of one machine is a setting.
3. A command that deletes shows its plan first and changes something only with `--apply`.
4. When the receiver cannot prove that going back is safe, it stops for a person. Never turn that into a guess.
5. A new safety rule comes with a planted bug in [tests/test_planted_bugs.py](tests/test_planted_bugs.py).
6. Code from elsewhere gets an entry in [SOURCES.json](SOURCES.json) with its full commit.
7. A test for one operating system is marked with [tests/only_on.py](tests/only_on.py). A missing tool is no reason to skip.
