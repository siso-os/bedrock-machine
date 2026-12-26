#!/usr/bin/env python3
"""Run every test file in its own process, a few at a time. A failure, a skip or an empty file fails the run.

  python3 tests/run.py            every file
  python3 tests/run.py receiver   only files whose name contains a word
  TEST_JOBS=2 python3 tests/run.py
"""
from __future__ import annotations

import ast
import concurrent.futures
import os
import pathlib
import re
import subprocess
import sys
import tempfile
import time

TESTS = pathlib.Path(__file__).resolve().parent
ROOT = TESTS.parent
TIMEOUT_S = 600
SPLIT = ("release_receiver", "v29", "v33", "v34", "v36", "v40", "v43", "v47", "v51")  # slow files, run class by class
FIRST = ("PowerCuts", "v47", "v40", "v51", "v43", "release_receiver", "v29", "v36", "v33", "v59", "v22")


def units(path: pathlib.Path) -> list[str]:
    name = f"tests.{path.stem}"
    if not any(word in path.name for word in SPLIT):
        return [name]
    return [f"{name}.{c.name}" for c in ast.parse(path.read_text()).body if isinstance(c, ast.ClassDef)
            and any(isinstance(f, ast.FunctionDef) and f.name.startswith("test") for f in c.body)]


def run_unit(name: str, cache: str) -> dict:
    """The test gets an empty home, so it never reads or changes the settings of the machine it runs on."""
    started = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="home-") as home, tempfile.TemporaryFile("w+") as log:
        home = os.path.realpath(home)  # on a Mac the temporary folder can be a link
        os.mkdir(os.path.join(home, ".cache"))
        env = {k: v for k, v in os.environ.items() if not k.startswith(("SISO_", "XDG_"))}
        env.update(TZ="UTC", PYTHONDONTWRITEBYTECODE="1", HOME=home, XDG_CACHE_HOME=cache,
                   PYTHONPATH=os.pathsep.join((str(ROOT / "core"), str(ROOT))))
        try:
            code = subprocess.run([sys.executable, "-m", "unittest", name], cwd=ROOT, env=env, stdout=log,
                                  stderr=subprocess.STDOUT, timeout=TIMEOUT_S).returncode
        except subprocess.TimeoutExpired:
            code = 124
        log.seek(0)
        text = log.read()
    ran = re.search(r"^Ran (\d+) tests?", text, re.M)
    skipped = re.search(r"skipped=(\d+)", text)
    away = re.findall(r"^not for this machine: (.+)$", text, re.M)
    out = {"name": name.removeprefix("tests."), "ran": int(ran.group(1)) if ran else 0, "away": away, "text": text,
           "skipped": int(skipped.group(1)) if skipped else 0, "seconds": time.monotonic() - started}
    empty = not out["ran"]
    # Python 3.12 and later exit 5 when a file has no test for this system. That is fine only when the file says so.
    out["bad"] = bool(out["skipped"] or (not away if empty else code) or code not in (0, 5))
    return out


def main(words: list[str]) -> int:
    files = [p for p in sorted(TESTS.glob("test_*.py")) if not words or any(w in p.name for w in words)]
    work = [u for p in files for u in units(p)]
    work.sort(key=lambda u: next((i for i, word in enumerate(FIRST) if word in u), len(FIRST)))
    jobs = int(os.environ.get("TEST_JOBS") or min(6, os.cpu_count() or 1))
    started = time.monotonic()
    results = []
    with tempfile.TemporaryDirectory(prefix="cache-") as cache, concurrent.futures.ThreadPoolExecutor(jobs) as pool:
        for r in pool.map(lambda unit: run_unit(unit, cache), work):
            results.append(r)
            print(f"{'FAIL' if r['bad'] else 'ok  '} {r['name']}: {r['ran']} run, {r['skipped']} skipped, "
                  f"{r['seconds']:.1f}s", flush=True)
            if r["bad"]:
                print(r["text"][-6000:], flush=True)
    away = sorted({name for r in results for name in r["away"]})
    for name in away:
        print(f"not for this machine: {name}")
    failed = [r["name"] for r in results if r["bad"]]
    print(f"\n{sum(r['ran'] for r in results)} tests run, {sum(r['skipped'] for r in results)} skipped, "
          f"{len(away)} for another operating system, {len(failed)} of {len(work)} parts failed, "
          f"{time.monotonic() - started:.0f}s")
    return 1 if failed or not work else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
