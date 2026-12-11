#!/usr/bin/env python3
"""Stdio MCP server wrapping AWS ltm-power's ltm/bin/ltm.py CLI."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Callable

SERVER_INFO = {"name": "hydra-ltm", "version": "1.0.0"}
PROTOCOL_VERSION = "2024-11-05"


def _resolve_root(cli_root: str | None) -> Path:
    if cli_root:
        return Path(cli_root).expanduser().resolve()
    return Path(__file__).resolve().parent.parent.parent


def _run_ltm(project_root: Path, args: list[str]) -> Any:
    ltm_py = project_root / "ltm" / "bin" / "ltm.py"
    proc = subprocess.run(
        [sys.executable, str(ltm_py), *args],
        cwd=project_root,
        capture_output=True,
        text=True,
        timeout=15,
    )
    stdout = proc.stdout.strip()
    stderr = proc.stderr.strip()
    if proc.returncode not in (0, 2):  # 2 = degraded health/validate exit code
        raise RuntimeError(stderr or stdout or f"ltm.py exited with {proc.returncode}")
    if not stdout:
        return {"ok": True, "stderr": stderr} if stderr else {"ok": True}
    try:
        return json.loads(stdout)
    except json.JSONDecodeError:
        return {"raw": stdout}


def _handle_recall(project_root: Path, arguments: dict[str, Any]) -> dict[str, Any]:
    limit = int(arguments.get("limit", 10))
    return {
        "files": _run_ltm(project_root, ["files", "--limit", str(limit)]),
        "sessions": _run_ltm(project_root, ["sessions", "--limit", "5"]),
        "checkpoints": _run_ltm(project_root, ["checkpoints", "--limit", "5"]),
        "decisions": _run_ltm(project_root, ["decisions", "--limit", str(limit)]),
        "open_threads": _run_ltm(project_root, ["threads", "--status", "open"]),
    }


def _handle_checkpoint(project_root: Path, arguments: dict[str, Any]) -> dict[str, Any]:
    payload = {
        "summary": arguments.get("summary", ""),
        "changed_files": arguments.get("changed_files", []),
        "decisions": arguments.get("decisions", []),
        "open_threads": arguments.get("open_threads", []),
        "next_actions": arguments.get("next_actions", []),
    }
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as fh:
            json.dump(payload, fh)
            tmp_path = Path(fh.name)
        created = _run_ltm(project_root, ["checkpoint", "--from-json", str(tmp_path)])
    finally:
        if tmp_path is not None:
            tmp_path.unlink(missing_ok=True)
    regen = _run_ltm(project_root, ["regenerate"])
    return {"checkpoint": created, "regenerate": regen}


def _handle_decisions(project_root: Path, arguments: dict[str, Any]) -> Any:
    args = ["decisions", "--limit", str(int(arguments.get("limit", 10)))]
    if arguments.get("days") is not None:
        args.extend(["--days", str(int(arguments["days"]))])
    return _run_ltm(project_root, args)


def _handle_search(project_root: Path, arguments: dict[str, Any]) -> Any:
    term = str(arguments["term"])
    args = ["search", term, "--limit", str(int(arguments.get("limit", 10)))]
    if arguments.get("days") is not None:
        args.extend(["--days", str(int(arguments["days"]))])
    return _run_ltm(project_root, args)


def _handle_files(project_root: Path, arguments: dict[str, Any]) -> Any:
    args = ["files", "--limit", str(int(arguments.get("limit", 15)))]
    if arguments.get("days") is not None:
        args.extend(["--days", str(int(arguments["days"]))])
    return _run_ltm(project_root, args)


def _handle_sessions(project_root: Path, arguments: dict[str, Any]) -> Any:
    session_id = arguments.get("session_id")
    if session_id:
        args = ["show", str(session_id), "--limit", str(int(arguments.get("limit", 10)))]
        if arguments.get("summary_only"):
            args.append("--summary")
        return _run_ltm(project_root, args)
    args = ["sessions", "--limit", str(int(arguments.get("limit", 5)))]
    if arguments.get("days") is not None:
        args.extend(["--days", str(int(arguments["days"]))])
    return _run_ltm(project_root, args)


def _handle_threads(project_root: Path, arguments: dict[str, Any]) -> Any:
    status = str(arguments.get("status", "open"))
    return _run_ltm(project_root, ["threads", "--status", status])


def _handle_capture_turn(project_root: Path, _arguments: dict[str, Any]) -> Any:
    return _run_ltm(project_root, ["capture-turn"])


def _handle_health(project_root: Path, _arguments: dict[str, Any]) -> dict[str, Any]:
    return {
        "health": _run_ltm(project_root, ["health"]),
        "validate": _run_ltm(project_root, ["validate"]),
    }


TOOLS: list[dict[str, Any]] = [
    {
        "name": "ltm_recall",
        "description": "Orient on the project by returning recent files, sessions, checkpoints, decisions, and open threads.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "limit": {"type": "integer", "minimum": 1, "maximum": 50, "default": 10},
            },
        },
    },
    {
        "name": "ltm_checkpoint",
        "description": "Save a durable milestone checkpoint with summary, changed files, decisions (with rationale), open threads, and next actions.",
        "inputSchema": {
            "type": "object",
            "required": ["summary", "decisions"],
            "properties": {
                "summary": {"type": "string"},
                "changed_files": {"type": "array", "items": {"type": "string"}},
                "decisions": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "required": ["decision", "rationale"],
                        "properties": {
                            "decision": {"type": "string"},
                            "rationale": {"type": "string"},
                        },
                    },
                },
                "open_threads": {"type": "array", "items": {"type": "string"}},
                "next_actions": {"type": "array", "items": {"type": "string"}},
            },
        },
    },
    {
        "name": "ltm_decisions",
        "description": "List recorded architectural and product decisions from checkpoints.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "limit": {"type": "integer", "minimum": 1, "maximum": 50, "default": 10},
                "days": {"type": "integer", "minimum": 1},
            },
        },
    },
    {
        "name": "ltm_search",
        "description": "Search across LTM events, checkpoints, sessions, and threads.",
        "inputSchema": {
            "type": "object",
            "required": ["term"],
            "properties": {
                "term": {"type": "string"},
                "limit": {"type": "integer", "minimum": 1, "maximum": 20, "default": 10},
                "days": {"type": "integer", "minimum": 1},
            },
        },
    },
    {
        "name": "ltm_files",
        "description": "List recently touched project files tracked by LTM.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "limit": {"type": "integer", "minimum": 1, "maximum": 50, "default": 15},
                "days": {"type": "integer", "minimum": 1},
            },
        },
    },
    {
        "name": "ltm_sessions",
        "description": "List recent LTM sessions, or inspect a specific session when session_id is provided.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "session_id": {"type": "string"},
                "summary_only": {"type": "boolean", "default": False},
                "limit": {"type": "integer", "minimum": 1, "maximum": 50, "default": 5},
                "days": {"type": "integer", "minimum": 1},
            },
        },
    },
    {
        "name": "ltm_threads",
        "description": "List open, resolved, or all tracked threads.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "status": {"type": "string", "enum": ["open", "resolved", "all"], "default": "open"},
            },
        },
    },
    {
        "name": "ltm_capture_turn",
        "description": "Record a turn event for current git changes into LTM.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "ltm_health",
        "description": "Check LTM ledger integrity, freshness, and validation status.",
        "inputSchema": {"type": "object", "properties": {}},
    },
]

TOOL_HANDLERS: dict[str, Callable[[Path, dict[str, Any]], Any]] = {
    "ltm_recall": _handle_recall,
    "ltm_checkpoint": _handle_checkpoint,
    "ltm_decisions": _handle_decisions,
    "ltm_search": _handle_search,
    "ltm_files": _handle_files,
    "ltm_sessions": _handle_sessions,
    "ltm_threads": _handle_threads,
    "ltm_capture_turn": _handle_capture_turn,
    "ltm_health": _handle_health,
}


def _reply(msg_id: Any, result: dict[str, Any]) -> None:
    payload = {"jsonrpc": "2.0", "id": msg_id, "result": result}
    sys.stdout.write(json.dumps(payload, separators=(",", ":")) + "\n")
    sys.stdout.flush()


def _error(msg_id: Any, code: int, message: str) -> None:
    payload = {"jsonrpc": "2.0", "id": msg_id, "error": {"code": code, "message": message}}
    sys.stdout.write(json.dumps(payload, separators=(",", ":")) + "\n")
    sys.stdout.flush()


def _handle_request(project_root: Path, req: dict[str, Any]) -> None:
    method = req.get("method")
    msg_id = req.get("id")
    params = req.get("params") or {}

    if msg_id is None:
        return  # notification

    if method == "initialize":
        _reply(
            msg_id,
            {
                "protocolVersion": params.get("protocolVersion", PROTOCOL_VERSION),
                "capabilities": {"tools": {}},
                "serverInfo": SERVER_INFO,
            },
        )
    elif method == "ping":
        _reply(msg_id, {})
    elif method == "tools/list":
        _reply(msg_id, {"tools": TOOLS})
    elif method == "tools/call":
        name = params.get("name", "")
        handler = TOOL_HANDLERS.get(name)
        if handler is None:
            _error(msg_id, -32602, f"Unknown tool: {name}")
            return
        try:
            data = handler(project_root, params.get("arguments") or {})
            _reply(
                msg_id,
                {"content": [{"type": "text", "text": json.dumps(data, indent=2)}]},
            )
        except Exception as exc:
            _reply(
                msg_id,
                {
                    "isError": True,
                    "content": [{"type": "text", "text": f"LTM error: {exc}"}],
                },
            )
    else:
        _error(msg_id, -32601, f"Method not found: {method}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Stdio MCP server for project LTM")
    parser.add_argument("--project-root", help="Path to repository containing ltm/")
    args = parser.parse_args()
    project_root = _resolve_root(args.project_root)

    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except json.JSONDecodeError as exc:
            _error(None, -32700, f"Parse error: {exc}")
            continue
        _handle_request(project_root, req)


if __name__ == "__main__":
    main()
