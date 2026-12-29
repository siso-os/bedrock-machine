"""Zero-dependency stdio JSON-RPC 2.0 server exposing read-only Disk OS tools.

Exposes three strictly read-only inspection tools wrapping ``siso-disk`` with
bounded timeouts and structured JSON results:
- ``disk_status``: storage audit (``fast-audit``, ``doctor``, or ``pressure``)
- ``disk_budget``: disk, RAM, and CPU admission check (``capacity``)
- ``disk_worktrees``: dry-run worktree report (``finished``, ``dirty``, or ``plan``)

Never passes ``--apply`` or ``--fix`` and never mutates host state.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from typing import Any, BinaryIO

from disk_os.release import VERSION

SERVER_NAME = "siso-disk-mcp"
DEFAULT_PROTOCOL_VERSION = "2024-11-05"
MAX_FRAME_BYTES = 1024 * 1024

JSONRPC_PARSE_ERROR = -32700
JSONRPC_INVALID_REQUEST = -32600
JSONRPC_METHOD_NOT_FOUND = -32601
JSONRPC_INVALID_PARAMS = -32602
JSONRPC_INTERNAL_ERROR = -32603

_PROFILES = (
    "linux-vps",
    "linux-workstation",
    "mac-client",
    "mac-client-local-only",
    "mac-server",
)
_STATUS_MODES = ("fast-audit", "doctor", "pressure")
_WORKTREE_MODES = ("finished", "dirty", "plan")

TOOLS: tuple[dict[str, Any], ...] = (
    {
        "name": "disk_status",
        "description": (
            "Read-only host and directory storage inspection wrapping siso-disk "
            "(fast-audit, doctor, or pressure). Never passes --apply or --fix."
        ),
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "path": {
                    "type": "string",
                    "description": "Optional existing directory path to inspect.",
                },
                "mode": {
                    "type": "string",
                    "enum": list(_STATUS_MODES),
                    "default": "fast-audit",
                    "description": "Read-only inspection mode.",
                },
                "timeout_s": {
                    "type": "number",
                    "minimum": 1,
                    "maximum": 120,
                    "default": 45,
                    "description": "Subprocess timeout in seconds (1..120).",
                },
            },
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "disk_budget",
        "description": (
            "Read-only disk, RAM, and CPU admission budget check wrapping "
            "siso-disk capacity. Returns structured JSON for both ready and "
            "deferred (exit 3) decisions."
        ),
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "path": {
                    "type": "string",
                    "default": ".",
                    "description": "Existing directory on the target filesystem.",
                },
                "jobs": {
                    "type": "integer",
                    "minimum": 1,
                    "default": 1,
                    "description": "Concurrent workers requested.",
                },
                "disk_gib": {
                    "type": "number",
                    "minimum": 0,
                    "default": 0,
                    "description": "Peak incremental disk use per worker in GiB.",
                },
                "ram_gib": {
                    "type": "number",
                    "minimum": 0,
                    "default": 0,
                    "description": "Peak RAM per worker in GiB.",
                },
                "floor": {
                    "type": "number",
                    "minimum": 0,
                    "description": "Optional override disk floor in GiB.",
                },
                "profile": {
                    "type": "string",
                    "enum": list(_PROFILES),
                    "description": "Optional host role profile for default disk floor.",
                },
                "sample_cpu": {
                    "type": "boolean",
                    "default": False,
                    "description": "Include a one-second processor sample (default false).",
                },
                "timeout_s": {
                    "type": "number",
                    "minimum": 1,
                    "maximum": 120,
                    "default": 45,
                    "description": "Subprocess timeout in seconds (1..120).",
                },
            },
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "disk_worktrees",
        "description": (
            "Read-only dry-run worktree report wrapping siso-disk (finished, "
            "dirty, or plan). Never passes --apply and never deletes files."
        ),
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "path": {
                    "type": "string",
                    "description": "Optional existing directory root to inspect for worktrees.",
                },
                "mode": {
                    "type": "string",
                    "enum": list(_WORKTREE_MODES),
                    "default": "finished",
                    "description": "Read-only worktree inspection subcommand.",
                },
                "policy": {
                    "type": "string",
                    "description": "Optional path to an existing Disk OS policy JSON file.",
                },
                "budget_s": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 60,
                    "default": 15,
                    "description": "Seconds budget for finished-worktree inspection (1..60).",
                },
                "timeout_s": {
                    "type": "number",
                    "minimum": 1,
                    "maximum": 120,
                    "default": 45,
                    "description": "Subprocess timeout in seconds (1..120).",
                },
            },
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
)


def _is_python_script(path: Path) -> bool:
    try:
        with path.open("rb") as fh:
            head = fh.readline(128)
    except OSError:
        return False
    return head.startswith(b"#!") and b"python" in head.lower()


def resolve_siso_disk_cmd() -> list[str]:
    """Locate the siso-disk entrypoint across repo checkouts, release tarballs, and installed envs."""
    candidates: list[Path] = []
    env_bin = os.environ.get("SISO_DISK_BIN")
    if env_bin:
        candidates.append(Path(env_bin))
    if sys.argv and sys.argv[0]:
        try:
            candidates.append(Path(sys.argv[0]).resolve().with_name("siso-disk"))
        except OSError:
            pass
    repo_bin = Path(__file__).resolve().parents[2] / "bin" / "siso-disk"
    candidates.append(repo_bin)
    found = shutil.which("siso-disk")
    if found:
        candidates.append(Path(found))

    for cand in candidates:
        if cand.is_file():
            if _is_python_script(cand):
                return [sys.executable, "-B", str(cand)]
            if os.access(cand, os.X_OK):
                return [str(cand)]

    return [sys.executable, "-B", "-c", "from disk_os.cli import main; raise SystemExit(main())"]


def _clamp_timeout(raw: Any, default: float) -> float:
    if raw is None:
        return default
    if type(raw) not in (int, float) or raw <= 0:
        raise ValueError("timeout_s must be a positive number")
    return float(max(1.0, min(120.0, raw)))


def _resolve_existing_dir(raw: Any, field: str) -> str:
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError(f"{field} must be a non-empty directory path")
    p = Path(raw).expanduser().resolve()
    if not p.is_dir():
        raise ValueError(f"{field} does not exist or is not a directory")
    return str(p)


def _run_siso_disk(
    args: list[str],
    *,
    timeout_s: float,
    ok_codes: tuple[int, ...] = (0,),
) -> tuple[bool, dict[str, Any]]:
    cmd = resolve_siso_disk_cmd() + args
    env = {
        **os.environ,
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout_s,
            shell=False,
            env=env,
        )
    except subprocess.TimeoutExpired:
        return False, {"ok": False, "error": "timeout", "timeout_s": timeout_s, "command": args[0] if args else ""}
    except OSError as exc:
        return False, {"ok": False, "error": f"exec_failed: {exc}"}

    raw_out = proc.stdout.strip()
    parsed: Any = None
    if raw_out:
        try:
            parsed = json.loads(raw_out)
        except json.JSONDecodeError:
            parsed = None

    if isinstance(parsed, dict):
        result: dict[str, Any] = {
            "tool_ok": proc.returncode in ok_codes,
            "exit_code": proc.returncode,
            "cli": parsed,
        }
        return proc.returncode in ok_codes, result

    stderr_snippet = proc.stderr.strip()[:512]
    return False, {
        "tool_ok": False,
        "exit_code": proc.returncode,
        "error": "non_json_cli_output",
        "stderr": stderr_snippet,
    }


def _call_disk_status(arguments: dict[str, Any]) -> tuple[bool, dict[str, Any]]:
    mode = arguments.get("mode", "fast-audit")
    if mode not in _STATUS_MODES:
        raise ValueError(f"mode must be one of: {', '.join(_STATUS_MODES)}")
    timeout_s = _clamp_timeout(arguments.get("timeout_s"), 45.0)
    raw_path = arguments.get("path")
    target_path = _resolve_existing_dir(raw_path, "path") if raw_path is not None else None

    if mode == "fast-audit":
        cli_args = ["fast-audit", "--json"]
        if target_path is not None:
            cli_args.extend(["--roots", target_path])
        ok, payload = _run_siso_disk(cli_args, timeout_s=timeout_s)
        if target_path is not None and ok:
            usage = shutil.disk_usage(target_path)
            payload["path_usage"] = {
                "path": target_path,
                "total_bytes": usage.total,
                "used_bytes": usage.used,
                "free_bytes": usage.free,
            }
        return ok, payload

    with tempfile.TemporaryDirectory(prefix="siso-disk-mcp-") as td:
        cli_args = [
            mode,
            "--db",
            os.path.join(td, "index.sqlite"),
            "--state-db",
            os.path.join(td, "state.sqlite"),
            "--json",
        ]
        ok, payload = _run_siso_disk(cli_args, timeout_s=timeout_s)
        if target_path is not None and ok:
            usage = shutil.disk_usage(target_path)
            payload["path_usage"] = {
                "path": target_path,
                "total_bytes": usage.total,
                "used_bytes": usage.used,
                "free_bytes": usage.free,
            }
        return ok, payload


def _call_disk_budget(arguments: dict[str, Any]) -> tuple[bool, dict[str, Any]]:
    timeout_s = _clamp_timeout(arguments.get("timeout_s"), 45.0)
    target_path = _resolve_existing_dir(arguments.get("path", "."), "path")

    jobs = arguments.get("jobs", 1)
    if type(jobs) is not int or jobs < 1:
        raise ValueError("jobs must be an integer >= 1")
    disk_gib = arguments.get("disk_gib", 0)
    if type(disk_gib) not in (int, float) or disk_gib < 0:
        raise ValueError("disk_gib must be a number >= 0")
    ram_gib = arguments.get("ram_gib", 0)
    if type(ram_gib) not in (int, float) or ram_gib < 0:
        raise ValueError("ram_gib must be a number >= 0")

    cli_args = [
        "capacity",
        "--path",
        target_path,
        "--jobs",
        str(jobs),
        "--disk-gib",
        str(disk_gib),
        "--ram-gib",
        str(ram_gib),
        "--json",
    ]
    if "floor" in arguments and arguments["floor"] is not None:
        floor = arguments["floor"]
        if type(floor) not in (int, float) or floor < 0:
            raise ValueError("floor must be a number >= 0")
        cli_args.extend(["--floor", str(floor)])
    if "profile" in arguments and arguments["profile"] is not None:
        profile = arguments["profile"]
        if profile not in _PROFILES:
            raise ValueError(f"profile must be one of: {', '.join(_PROFILES)}")
        cli_args.extend(["--profile", profile])
    sample_cpu = arguments.get("sample_cpu", False)
    if type(sample_cpu) is not bool:
        raise ValueError("sample_cpu must be a boolean")
    if not sample_cpu:
        cli_args.append("--no-cpu")

    # Exit code 3 means capacity decision != "ready", still a valid structured JSON budget result.
    return _run_siso_disk(cli_args, timeout_s=timeout_s, ok_codes=(0, 3))


def _call_disk_worktrees(arguments: dict[str, Any]) -> tuple[bool, dict[str, Any]]:
    mode = arguments.get("mode", "finished")
    if mode not in _WORKTREE_MODES:
        raise ValueError(f"mode must be one of: {', '.join(_WORKTREE_MODES)}")
    timeout_s = _clamp_timeout(arguments.get("timeout_s"), 45.0)
    budget_s = arguments.get("budget_s", 15)
    if type(budget_s) is not int or not (1 <= budget_s <= 60):
        raise ValueError("budget_s must be an integer between 1 and 60")

    raw_path = arguments.get("path")
    target_path = _resolve_existing_dir(raw_path, "path") if raw_path is not None else None
    raw_policy = arguments.get("policy")
    explicit_policy: str | None = None
    if raw_policy is not None:
        if not isinstance(raw_policy, str) or not raw_policy.strip():
            raise ValueError("policy must be a non-empty file path")
        p = Path(raw_policy).expanduser().resolve()
        if not p.is_file():
            raise ValueError("policy file does not exist")
        explicit_policy = str(p)

    with tempfile.TemporaryDirectory(prefix="siso-disk-mcp-wt-") as td:
        db_path = os.path.join(td, "index.sqlite")
        state_db = os.path.join(td, "state.sqlite")
        policy_path = explicit_policy
        if policy_path is None and target_path is not None:
            policy_path = os.path.join(td, "policy.json")
            policy_doc: dict[str, Any] = {
                "worktree_roots": [target_path],
                "sacred_paths": [],
                "finished_copies": {"landed_hours": 1},
            }
            Path(policy_path).write_text(json.dumps(policy_doc), encoding="utf-8")

        cli_args = [mode, "--db", db_path, "--state-db", state_db, "--json"]
        if policy_path is not None:
            cli_args.extend(["--policy", policy_path])
        if mode == "finished":
            cli_args.extend(["--budget", str(budget_s)])
        return _run_siso_disk(cli_args, timeout_s=timeout_s)


_HANDLERS = {
    "disk_status": _call_disk_status,
    "disk_budget": _call_disk_budget,
    "disk_worktrees": _call_disk_worktrees,
}


def _jsonrpc_result(req_id: Any, result: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _jsonrpc_error(req_id: Any, code: int, message: str, data: Any = None) -> dict[str, Any]:
    err: dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        err["data"] = data
    return {"jsonrpc": "2.0", "id": req_id, "error": err}


def handle_message(message: Any) -> dict[str, Any] | None:
    """Process one decoded JSON-RPC 2.0 request or notification."""
    if not isinstance(message, dict):
        return _jsonrpc_error(None, JSONRPC_INVALID_REQUEST, "Invalid Request: expected JSON object")

    has_id = "id" in message
    req_id = message.get("id")
    if message.get("jsonrpc") != "2.0":
        return _jsonrpc_error(req_id, JSONRPC_INVALID_REQUEST, "Invalid Request: jsonrpc must be '2.0'")

    method = message.get("method")
    if not isinstance(method, str) or not method:
        return _jsonrpc_error(req_id, JSONRPC_INVALID_REQUEST, "Invalid Request: method must be a string")

    params = message.get("params")
    if params is None:
        params = {}
    elif not isinstance(params, dict):
        if not has_id:
            return None
        return _jsonrpc_error(req_id, JSONRPC_INVALID_PARAMS, "Invalid params: expected object")

    # Notifications (no id) must not produce a JSON-RPC response.
    if method == "notifications/initialized" or (not has_id and method.startswith("notifications/")):
        return None
    if not has_id:
        return None

    if method == "initialize":
        proto = params.get("protocolVersion")
        if not isinstance(proto, str) or not proto.strip():
            proto = DEFAULT_PROTOCOL_VERSION
        return _jsonrpc_result(
            req_id,
            {
                "protocolVersion": proto,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": SERVER_NAME, "version": VERSION},
            },
        )

    if method == "ping":
        return _jsonrpc_result(req_id, {})

    if method == "tools/list":
        return _jsonrpc_result(req_id, {"tools": list(TOOLS)})

    if method == "tools/call":
        name = params.get("name")
        if not isinstance(name, str) or name not in _HANDLERS:
            return _jsonrpc_error(req_id, JSONRPC_INVALID_PARAMS, f"Unknown tool: {name!r}")
        arguments = params.get("arguments")
        if arguments is None:
            arguments = {}
        if not isinstance(arguments, dict):
            return _jsonrpc_error(req_id, JSONRPC_INVALID_PARAMS, "Tool arguments must be a JSON object")
        try:
            ok, payload = _HANDLERS[name](arguments)
        except ValueError as exc:
            err_payload = {"tool_ok": False, "error": str(exc)}
            return _jsonrpc_result(
                req_id,
                {
                    "content": [{"type": "text", "text": json.dumps(err_payload, sort_keys=True)}],
                    "structuredContent": err_payload,
                    "isError": True,
                },
            )
        except Exception as exc:  # pragma: no cover - defensive guard
            return _jsonrpc_error(req_id, JSONRPC_INTERNAL_ERROR, f"Tool execution error: {exc}")

        return _jsonrpc_result(
            req_id,
            {
                "content": [{"type": "text", "text": json.dumps(payload, sort_keys=True)}],
                "structuredContent": payload,
                "isError": not ok,
            },
        )

    return _jsonrpc_error(req_id, JSONRPC_METHOD_NOT_FOUND, f"Method not found: {method}")


def _read_frame(stdin: BinaryIO) -> tuple[bytes | None, str]:
    """Read one JSON-RPC message (newline-delimited or Content-Length framed)."""
    while True:
        line = stdin.readline(MAX_FRAME_BYTES + 1)
        if not line:
            return None, "line"
        if len(line) > MAX_FRAME_BYTES:
            return b"", "oversized"
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.lower().startswith(b"content-length:"):
            try:
                length = int(stripped.split(b":", 1)[1].strip())
            except ValueError:
                return b"", "bad-header"
            if length <= 0 or length > MAX_FRAME_BYTES:
                return b"", "oversized"
            while True:
                hdr = stdin.readline(4096)
                if not hdr or hdr in (b"\r\n", b"\n"):
                    break
            body = stdin.read(length)
            return body, "lsp"
        return stripped, "line"


def _write_frame(stdout: BinaryIO, payload: dict[str, Any], style: str) -> None:
    encoded = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    if style == "lsp":
        header = f"Content-Length: {len(encoded)}\r\n\r\n".encode("ascii")
        stdout.write(header + encoded)
    else:
        stdout.write(encoded + b"\n")
    stdout.flush()


def serve_stdio(stdin: BinaryIO | None = None, stdout: BinaryIO | None = None) -> int:
    """Serve JSON-RPC 2.0 requests over stdio until EOF."""
    in_stream = stdin if stdin is not None else sys.stdin.buffer
    out_stream = stdout if stdout is not None else sys.stdout.buffer

    while True:
        raw, style = _read_frame(in_stream)
        if raw is None:
            return 0
        if style == "oversized":
            _write_frame(out_stream, _jsonrpc_error(None, JSONRPC_INVALID_REQUEST, "Frame exceeds size limit"), "line")
            continue
        if style == "bad-header":
            _write_frame(out_stream, _jsonrpc_error(None, JSONRPC_PARSE_ERROR, "Invalid Content-Length header"), "line")
            continue
        try:
            decoded = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            _write_frame(out_stream, _jsonrpc_error(None, JSONRPC_PARSE_ERROR, "Parse error: invalid JSON"), style)
            continue
        response = handle_message(decoded)
        if response is not None:
            _write_frame(out_stream, response, style)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=SERVER_NAME,
        description="Zero-dependency stdio JSON-RPC 2.0 server exposing read-only Disk OS tools.",
    )
    parser.add_argument("--version", action="version", version=f"{SERVER_NAME} {VERSION}")
    return parser


def main(argv: list[str] | None = None) -> int:
    build_parser().parse_args(argv)
    return serve_stdio()


if __name__ == "__main__":
    raise SystemExit(main())
