#!/usr/bin/env python3
"""Run the repository's layer, privacy, source and standard-library checks."""
from pathlib import Path
import subprocess
import sys

if __name__ == "__main__":
    root = Path(__file__).resolve().parents[1]
    raise SystemExit(subprocess.call([sys.executable, "tests/run.py", "boundary"], cwd=root))
