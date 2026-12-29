"""Real stdio JSON-RPC 2.0 tests for bin/siso-disk-mcp."""
from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
MCP_BIN = ROOT / "bin" / "siso-disk-mcp"

sys.path.insert(0, str(ROOT / "core"))
from disk_os import release  # noqa: E402


def _run_session(lines: list[str], *, timeout: float = 90.0) -> tuple[subprocess.CompletedProcess[str], list[dict]]:
    proc = subprocess.run(
        [str(MCP_BIN)],
        input="\n".join(lines) + "\n",
        capture_output=True,
        text=True,
        timeout=timeout,
        env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
    )
    responses = [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]
    return proc, responses


class TestSisoDiskMcp(unittest.TestCase):
    def test_executable_and_included_in_release_manifest(self) -> None:
        self.assertTrue(MCP_BIN.is_file())
        self.assertTrue(os.access(MCP_BIN, os.X_OK), "bin/siso-disk-mcp must be executable")
        self.assertIn("bin/siso-disk-mcp", release.PUBLIC_FILES)
        self.assertIn("core/disk_os/disk_mcp.py", release.PUBLIC_FILES)

    def test_initialize_list_and_call_all_read_only_tools(self) -> None:
        with tempfile.TemporaryDirectory(prefix="disk-mcp-test-") as td:
            reqs = [
                json.dumps({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {
                        "protocolVersion": "2025-03-26",
                        "capabilities": {},
                        "clientInfo": {"name": "test-client", "version": "0.1"},
                    },
                }),
                json.dumps({
                    "jsonrpc": "2.0",
                    "method": "notifications/initialized",
                    "params": {},
                }),
                json.dumps({"jsonrpc": "2.0", "id": 2, "method": "ping"}),
                json.dumps({"jsonrpc": "2.0", "id": 3, "method": "tools/list", "params": {}}),
                json.dumps({
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": {"name": "disk_status", "arguments": {"path": td, "timeout_s": 60}},
                }),
                json.dumps({
                    "jsonrpc": "2.0",
                    "id": 5,
                    "method": "tools/call",
                    "params": {"name": "disk_budget", "arguments": {"path": td, "jobs": 1, "sample_cpu": False, "timeout_s": 60}},
                }),
                json.dumps({
                    "jsonrpc": "2.0",
                    "id": 6,
                    "method": "tools/call",
                    "params": {"name": "disk_worktrees", "arguments": {"path": td, "mode": "dirty", "timeout_s": 60}},
                }),
            ]
            proc, responses = _run_session(reqs)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            # Notification produces no response; 6 request IDs -> 6 responses.
            self.assertEqual([r["id"] for r in responses], [1, 2, 3, 4, 5, 6])

            # 1. initialize
            init_res = responses[0]["result"]
            self.assertEqual(init_res["protocolVersion"], "2025-03-26")
            self.assertEqual(init_res["serverInfo"]["name"], "siso-disk-mcp")
            self.assertIn("tools", init_res["capabilities"])

            # 2. ping
            self.assertEqual(responses[1]["result"], {})

            # 3. tools/list
            tools = {t["name"]: t for t in responses[2]["result"]["tools"]}
            self.assertEqual(set(tools.keys()), {"disk_status", "disk_budget", "disk_worktrees"})
            for tool in tools.values():
                self.assertTrue(tool["annotations"]["readOnlyHint"])
                self.assertFalse(tool["annotations"]["destructiveHint"])

            # 4. disk_status
            status_res = responses[3]["result"]
            self.assertFalse(status_res["isError"], status_res)
            status_data = json.loads(status_res["content"][0]["text"])
            self.assertTrue(status_data["tool_ok"])
            self.assertEqual(status_data["cli"]["schema"], "siso-disk.cli.v1")
            self.assertIn("path_usage", status_data)
            self.assertEqual(status_data["structuredContent"] if "structuredContent" in status_data else status_res["structuredContent"], status_data)

            # 5. disk_budget
            budget_res = responses[4]["result"]
            self.assertFalse(budget_res["isError"], budget_res)
            budget_data = json.loads(budget_res["content"][0]["text"])
            self.assertIn(budget_data["exit_code"], (0, 3))
            self.assertEqual(budget_data["cli"]["schema"], "siso-disk.cli.v1")
            self.assertIn("decision", budget_data["cli"]["data"])

            # 6. disk_worktrees
            wt_res = responses[5]["result"]
            self.assertFalse(wt_res["isError"], wt_res)
            wt_data = json.loads(wt_res["content"][0]["text"])
            self.assertTrue(wt_data["tool_ok"])
            self.assertEqual(wt_data["cli"]["schema"], "siso-disk.cli.v1")
            self.assertIn("blockers", wt_data["cli"]["data"])

    def test_disk_worktrees_finished_dry_run_never_mutates(self) -> None:
        with tempfile.TemporaryDirectory(prefix="disk-mcp-wt-") as td:
            marker = Path(td) / "keep.txt"
            marker.write_text("do not delete\n", encoding="utf-8")
            reqs = [
                json.dumps({
                    "jsonrpc": "2.0",
                    "id": 10,
                    "method": "tools/call",
                    "params": {"name": "disk_worktrees", "arguments": {"path": td, "mode": "finished", "budget_s": 5}},
                }),
            ]
            proc, responses = _run_session(reqs)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(len(responses), 1)
            res = responses[0]["result"]
            self.assertFalse(res["isError"], res)
            payload = res["structuredContent"]
            self.assertFalse(payload["cli"]["data"]["apply"])
            self.assertTrue(marker.is_file())

    def test_malformed_json_unknown_method_and_invalid_tool_errors(self) -> None:
        reqs = [
            "{this is not valid json",
            json.dumps([1, 2, 3]),
            json.dumps({"jsonrpc": "1.0", "id": 1, "method": "ping"}),
            json.dumps({"jsonrpc": "2.0", "id": 2, "method": "does/not/exist"}),
            json.dumps({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "nope", "arguments": {}}}),
            json.dumps({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {"name": "disk_status", "arguments": {"path": "/nonexistent-bedrock-mcp-probe-dir"}},
            }),
        ]
        proc, responses = _run_session(reqs)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(len(responses), 6)
        self.assertEqual(responses[0]["error"]["code"], -32700)
        self.assertEqual(responses[1]["error"]["code"], -32600)
        self.assertEqual(responses[2]["error"]["code"], -32600)
        self.assertEqual(responses[3]["error"]["code"], -32601)
        self.assertEqual(responses[4]["error"]["code"], -32602)
        self.assertTrue(responses[5]["result"]["isError"])
        self.assertFalse(responses[5]["result"]["structuredContent"]["tool_ok"])

    def test_content_length_framing_roundtrip(self) -> None:
        body = json.dumps({"jsonrpc": "2.0", "id": 7, "method": "ping"}).encode("utf-8")
        frame = f"Content-Length: {len(body)}\r\n\r\n".encode("ascii") + body
        proc = subprocess.run(
            [str(MCP_BIN)],
            input=frame,
            capture_output=True,
            timeout=15.0,
            env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
        )
        self.assertEqual(proc.returncode, 0, proc.stderr.decode("utf-8", "replace"))
        self.assertTrue(proc.stdout.startswith(b"Content-Length: "))
        header, payload = proc.stdout.split(b"\r\n\r\n", 1)
        length = int(header.decode("ascii").split(":", 1)[1].strip())
        self.assertEqual(len(payload), length)
        decoded = json.loads(payload.decode("utf-8"))
        self.assertEqual(decoded, {"jsonrpc": "2.0", "id": 7, "result": {}})


if __name__ == "__main__":
    unittest.main()
