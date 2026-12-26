"""The rules that keep this repository safe to run on a client machine and safe to publish.

1. layers.json holds: core uses nothing here, ops may use core, bin may use both, nobody uses _archive.
2. core, ops and bin hold no coding-agent code, so a machine runs this with no agent installed.
3. No file holds a private address, a home folder, a secret or a private name.

The words this file looks for are put together from pieces, so it can check itself. Private names cannot be listed in a
public file: they come from PRIVATE_TERMS (one per line, or split by commas), set on the machine that publishes. Do not make
it a CI secret: GitHub blanks secrets out of its public logs, and the gaps would show the names.
"""
from __future__ import annotations

import ast
import json
import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LAYERS = json.loads((ROOT / "layers.json").read_text())
SHIPPED = ("core", "ops", "bin")
AGENT_WORDS = re.compile("|".join(("cla" + "ude", "co" + "dex", r"(?<![a-z0-9])t" + r"3(?![a-z0-9])", "t3" + "code", "her" + "dr", "agent" + "[-_]os",
                                   "open" + "code", "anthro" + "pic", "open" + "ai", "gem" + "ini", "copi" + "lot",
                                   "mcp" + "_server", "model" + "context" + "protocol")), re.I)
PRIVATE = {
    "private network address": re.compile(r"(?<![\d.])(?:100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}"
                                          r"|10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})(?![\d.])"),
    "tailnet host": re.compile(r"\b[\w-]+\.[\w-]+\.ts\." + "net\\b"),
    "home folder": re.compile("/Us" + r"ers/|/home/(?!example\b|user\b|me\b|<|\{)[a-z]\w+"),
    "email address": re.compile(r"\b[\w.+-]+@(?!example\.|users\.noreply\.|github\.com|host\b|t\b)[\w-]+\.(?:com|net|org|io|space|dev)\b"),
    "secret": re.compile(r"-----BEGIN [A-Z ]*PRIVATE" + r" KEY-----|\bgh[pousr]_[A-Za-z0-9]{30,}|\bAKIA[0-9A-Z]{16}\b|\bsk-[A-Za-z0-9_-]{24,}|\bAIza[\w-]{30,}"),
}


def files(root: Path = ROOT):
    if (root / ".git").exists():
        names = subprocess.run(["git", "-C", str(root), "ls-files", "-co", "--exclude-standard"], capture_output=True,
                               text=True, check=True).stdout.splitlines()
        return [root / n for n in names if (root / n).is_file()]
    return [p for p in root.rglob("*") if p.is_file() and "__pycache__" not in p.parts]


def private_terms() -> list:
    return [t.strip() for t in re.split(r"[\n,]", os.environ.get("PRIVATE_TERMS", "")) if t.strip()]


def layer_of(name: str, root: Path):
    """The folder a module name comes from, when it is one of ours."""
    first = name.split(".")[0]
    if first in LAYERS["layers"]:
        return first
    for folder in LAYERS["layers"]:
        if (root / folder / f"{first}.py").is_file() or (root / folder / first).is_dir():
            return folder
    return None


def broken_imports(root: Path = ROOT) -> list:
    out = []
    for path in files(root):
        folder = path.relative_to(root).parts[0]
        if folder not in LAYERS["layers"] or folder == "tests":
            continue
        text = path.read_text(errors="replace")
        may = {folder, *LAYERS["layers"][folder]["mayUse"]}
        used = set()
        if path.suffix == ".py" or text.startswith("#!/usr/bin/env python3"):
            for node in ast.walk(ast.parse(text)):
                if isinstance(node, ast.Import):
                    used |= {layer_of(a.name, root) for a in node.names}
                elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
                    used.add(layer_of(node.module, root))
        elif folder != "docs" and folder != "_archive":  # a shell script names what it starts
            used |= {name for name in LAYERS["layers"] if re.search(rf"\.\./{name}/", text)}
        out += [f"{path.relative_to(root)} uses {name}" for name in sorted(used - may - {None})]
    return out


def agent_words(root: Path = ROOT) -> list:
    return [f"{p.relative_to(root)}:{n}" for p in files(root) if p.relative_to(root).parts[0] in SHIPPED
            for n, line in enumerate(p.read_text(errors="replace").splitlines(), 1) if AGENT_WORDS.search(line)]


def private_text(root: Path = ROOT, terms=None) -> list:
    """Says where and what kind, never the text itself: a CI log is public."""
    terms = private_terms() if terms is None else terms
    rules = dict(PRIVATE)
    if terms:
        rules["private name"] = re.compile(r"(?<![A-Za-z0-9])(?:" + "|".join(map(re.escape, terms)) + r")(?![A-Za-z0-9])", re.I)
    return [f"{p.relative_to(root)}:{n}: {what}" for p in files(root)
            for n, line in enumerate(p.read_text(errors="replace").splitlines(), 1)
            for what, rule in rules.items() if rule.search(line)]


class Boundary(unittest.TestCase):
    def test_layers_hold(self) -> None:
        self.assertEqual(broken_imports(), [])

    def test_at_most_six_folders_and_each_is_named(self) -> None:
        folders = {p.relative_to(ROOT).parts[0] for p in files() if len(p.relative_to(ROOT).parts) > 1} - {".github"}
        self.assertLessEqual(len(folders), 6)
        self.assertEqual(folders, set(LAYERS["layers"]))

    def test_nothing_uses_the_archive(self) -> None:
        self.assertTrue(LAYERS["layers"]["_archive"]["forbidden"])
        self.assertFalse([k for k, v in LAYERS["layers"].items() if "_archive" in v["mayUse"]])

    def test_no_coding_agent_in_what_ships(self) -> None:
        self.assertEqual(agent_words(), [])

    def test_nothing_private(self) -> None:
        self.assertEqual(private_text(), [])

    def test_only_the_standard_library(self) -> None:
        import sys
        ours = {p.stem for f in SHIPPED for p in (ROOT / f).rglob("*.py")} | {"disk_os", "release_receiver"}
        names = set()
        for path in files():
            if path.relative_to(ROOT).parts[0] in SHIPPED and path.suffix == ".py":
                for node in ast.walk(ast.parse(path.read_text())):
                    if isinstance(node, ast.Import):
                        names |= {a.name.split(".")[0] for a in node.names}
                    elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
                        names.add(node.module.split(".")[0])
        self.assertEqual(names - ours - set(sys.stdlib_module_names), set())

    def test_every_source_is_pinned(self) -> None:
        for source in json.loads((ROOT / "SOURCES.json").read_text())["sources"]:
            with self.subTest(source["name"]):
                self.assertRegex(source["commit"], r"^[0-9a-f]{40}$")
                self.assertIn(source["mode"], ("copied", "parameterized", "pointer"))
                self.assertTrue(source["license"])
                for entry in source["files"]:
                    if entry.get("to"):
                        self.assertTrue((ROOT / entry["to"]).exists(), entry["to"])

    def test_links_in_the_documents_lead_somewhere(self) -> None:
        for path in files():
            if path.suffix == ".md":
                for link in re.findall(r"\]\((?!https?://|#|mailto:)([^)#]+)", path.read_text()):
                    with self.subTest(f"{path.relative_to(ROOT)} -> {link}"):
                        self.assertTrue((path.parent / link).resolve().is_relative_to(ROOT))
                        self.assertTrue((path.parent / link).exists())


class TheGateItself(unittest.TestCase):
    """Each fault is put in a small copy, and the gate must see it."""

    def plant(self, name: str, text: str) -> Path:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        for folder, file in (("core", "engine.py"), ("ops", "host.py"), ("_archive", "old.py")):
            (root / folder).mkdir()
            (root / folder / file).write_text("")
        (root / name).parent.mkdir(exist_ok=True)
        (root / name).write_text(text)
        return root

    def test_a_wrong_import_is_seen(self) -> None:
        self.assertEqual(broken_imports(self.plant("core/engine.py", "import host\n")), ["core/engine.py uses ops"])
        self.assertEqual(broken_imports(self.plant("ops/host.py", "from old import x\n")), ["ops/host.py uses _archive"])
        self.assertEqual(broken_imports(self.plant("ops/host.py", "def f():\n    from _archive import old\n")), ["ops/host.py uses _archive"])
        self.assertEqual(broken_imports(self.plant("ops/run", "#!/bin/sh\nexec ../_archive/old.py\n")), ["ops/run uses _archive"])
        self.assertEqual(broken_imports(self.plant("ops/host.py", "import engine\n")), [])

    def test_a_coding_agent_is_seen(self) -> None:
        for word in ("~/.cla" + "ude/settings.json", "co" + "dex exec", "T3 " + "Code", "is_durable_" + "t3", "t3" + "-native", "agent" + "_os.run()"):
            with self.subTest(word):
                self.assertEqual(agent_words(self.plant("ops/host.py", f"# {word}\n")), ["ops/host.py:1"])

    def test_private_text_is_seen(self) -> None:
        for text, what in (("100." + "101.102.103", "private network address"), ("192." + "168.1.20", "private network address"),
                           ("/Us" + "ers/somebody/x", "home folder"), ("/home/" + "somebody/x", "home folder"),
                           ("box.tail1234.ts." + "net", "tailnet host"), ("somebody@" + "mail.com", "email address"),
                           ("gh" + "p_" + "a" * 36, "secret"), ("made by Example Client", "private name")):
            with self.subTest(what):
                got = private_text(self.plant("docs/a.md", text), ["Example Client"])
                self.assertEqual(got, [f"docs/a.md:1: {what}"])


if __name__ == "__main__":
    unittest.main()
