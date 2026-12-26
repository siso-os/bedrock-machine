"""Mark a test that exists for one operating system. Elsewhere it is not loaded, and tests/run.py prints its name.

A skip hides a check that should have run, so tests/run.py fails on any skip. Use this only when the thing under test does
not exist on the other system: a launchd unit, a Btrfs ioctl. A missing tool is not a reason. Install the tool.
"""
from __future__ import annotations

import sys
import unittest


def only_on(condition: bool):
    def mark(item):
        if condition:
            return item
        names = [n for n in vars(item) if n.startswith("test")] if isinstance(item, type) else [""]
        for name in names:
            parts = (item.__module__.split(".")[-1], item.__qualname__, name)
            print("not for this machine:", ".".join(filter(None, parts)), file=sys.stderr)
        # An empty class, so that a run that asks for it by name still finds it.
        return type(item.__name__, (unittest.TestCase,), {}) if isinstance(item, type) else None
    return mark


LINUX = only_on(sys.platform == "linux")
MAC = only_on(sys.platform == "darwin")
