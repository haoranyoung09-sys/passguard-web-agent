"""Lightweight stdio MCP (Model Context Protocol) server for PassGuard Web Agent.

Supports Operator-Locked mode (`--lock-contract <yaml>` or `PASSGUARD_LOCK_CONTRACT`)
so the human operator locks the session's security contract at startup and the
LLM cannot widen domains, disable write confirmation, or bypass read-only limits.
Never writes non-JSON-RPC output to stdout.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import safe_browser  # noqa: E402
from security import TaskContract  # noqa: E402


def build_tools(locked_contract: Path | None = None) -> list[dict[str, Any]]:
    """Build MCP tool schema; hides policy-override fields when contract is locked."""
    if locked_contract is not None:
        start_props: dict[str, Any] = {
            "profile": {"type": "string", "default": "default"},
        }
        start_desc = (
            "Start an isolated PassGuard browser session bound strictly to the "
            f"operator-locked contract ({locked_contract.name})."
        )
    else:
        start_props = {
            "profile": {"type": "string", "default": "default"},
            "allow_domains": {"type": "string", "default": ""},
            "read_only": {"type": "boolean", "default": False},
            "ephemeral": {"type": "boolean", "default": False},
            "ttl": {"type": "integer"},
            "contract": {"type": "string", "default": ""},
        }
        start_desc = "Start an isolated, contract-scoped PassGuard browser session."

    return [
        {
            "name": "passguard_start",
            "description": start_desc,
            "inputSchema": {"type": "object", "properties": start_props},
        },
        {
            "name": "passguard_goto",
            "description": "Navigate to an allowlisted URL.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "profile": {"type": "string", "default": "default"},
                    "url": {"type": "string"},
                },
                "required": ["url"],
            },
        },
        {
            "name": "passguard_back",
            "description": "Navigate back in browser history.",
            "inputSchema": {
                "type": "object",
                "properties": {"profile": {"type": "string", "default": "default"}},
            },
        },
        {
            "name": "passguard_tabs",
            "description": "List open browser tabs and active tab index.",
            "inputSchema": {
                "type": "object",
                "properties": {"profile": {"type": "string", "default": "default"}},
            },
        },
        {
            "name": "passguard_switch_tab",
            "description": "Switch the active browser tab by index.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "profile": {"type": "string", "default": "default"},
                    "index": {"type": "integer"},
                },
                "required": ["index"],
            },
        },
        {
            "name": "passguard_snapshot",
            "description": "Extract visible interactive DOM refs (@e1, @e2...) wrapped as untrusted content.",
            "inputSchema": {
                "type": "object",
                "properties": {"profile": {"type": "string", "default": "default"}},
            },
        },
        {
            "name": "passguard_click",
            "description": "Click an interactive ref; high-risk actions trigger an OOB native dialog.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "profile": {"type": "string", "default": "default"},
                    "ref": {"type": "string"},
                },
                "required": ["ref"],
            },
        },
        {
            "name": "passguard_fill",
            "description": "Fill a non-password input by ref (blocked for passwords & cross-site taint).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "profile": {"type": "string", "default": "default"},
                    "ref": {"type": "string"},
                    "value": {"type": "string"},
                },
                "required": ["ref", "value"],
            },
        },
        {
            "name": "passguard_select",
            "description": "Select an option in a <select> dropdown by ref.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "profile": {"type": "string", "default": "default"},
                    "ref": {"type": "string"},
                    "value": {"type": "string"},
                },
                "required": ["ref", "value"],
            },
        },
        {
            "name": "passguard_press",
            "description": "Press a keyboard key (e.g. Enter, Escape, Tab).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "profile": {"type": "string", "default": "default"},
                    "key": {"type": "string"},
                },
                "required": ["key"],
            },
        },
        {
            "name": "passguard_scroll",
            "description": "Scroll the current viewport (down, up, top, bottom).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "profile": {"type": "string", "default": "default"},
                    "direction": {"type": "string", "default": "down"},
                    "amount": {"type": "integer", "default": 600},
                },
            },
        },
        {
            "name": "passguard_wait",
            "description": "Wait for a CSS selector to become visible or for network idle.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "profile": {"type": "string", "default": "default"},
                    "selector": {"type": "string", "default": ""},
                    "timeout_ms": {"type": "integer", "default": 5000},
                },
            },
        },
        {
            "name": "passguard_text",
            "description": "Extract redacted, injection-checked visible page text.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "profile": {"type": "string", "default": "default"},
                    "max_chars": {"type": "integer", "default": 12000},
                },
            },
        },
        {
            "name": "passguard_links",
            "description": "Extract structured Moodle module sections and links wrapped as untrusted content.",
            "inputSchema": {
                "type": "object",
                "properties": {"profile": {"type": "string", "default": "default"}},
            },
        },
        {
            "name": "passguard_captions",
            "description": "Extract allowlisted caption tracks or visible transcripts wrapped as untrusted content.",
            "inputSchema": {
                "type": "object",
                "properties": {"profile": {"type": "string", "default": "default"}},
            },
        },
        {
            "name": "passguard_download",
            "description": "Safely download allowlisted courseware within contract roots and extensions.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "profile": {"type": "string", "default": "default"},
                    "url": {"type": "string", "default": ""},
                    "ref": {"type": "string", "default": ""},
                    "out_dir": {"type": "string", "default": ""},
                    "filename": {"type": "string", "default": ""},
                },
            },
        },
        {
            "name": "passguard_stop",
            "description": "Close the browser session (and wipe profile if ephemeral).",
            "inputSchema": {
                "type": "object",
                "properties": {"profile": {"type": "string", "default": "default"}},
            },
        },
    ]


def _call_tool(
    name: str,
    args: dict[str, Any],
    locked_contract: Path | None = None,
    rules_path: Path | None = None,
) -> dict[str, Any]:
    profile = str(args.get("profile", "default"))
    if name == "passguard_start":
        if locked_contract is not None:
            ns = argparse.Namespace(
                profile=profile,
                contract=str(locked_contract),
                allow_domains="",
                read_only=False,
                ephemeral=False,
                ttl=None,
                no_confirm_writes=False,
                no_downloads=False,
                download_root=[],
                headless=False,
                rules=str(rules_path or safe_browser.DEFAULT_RULES_PATH),
            )
        else:
            ns = argparse.Namespace(
                profile=profile,
                contract=str(args.get("contract", "")),
                allow_domains=str(args.get("allow_domains", "")),
                read_only=bool(args.get("read_only", False)),
                ephemeral=bool(args.get("ephemeral", False)),
                ttl=args.get("ttl"),
                no_confirm_writes=False,
                no_downloads=False,
                download_root=[],
                headless=False,
                rules=str(rules_path or safe_browser.DEFAULT_RULES_PATH),
            )
        # quiet=True ensures zero non-JSON-RPC output leaks onto MCP stdout
        rc = safe_browser.cmd_start(ns, quiet=True)
        return {
            "ok": rc == 0,
            "profile": profile,
            "locked_contract": str(locked_contract) if locked_contract else None,
        }
    if name == "passguard_goto":
        return safe_browser.rpc_call(profile, "/goto", {"url": args["url"]})
    if name == "passguard_back":
        return safe_browser.rpc_call(profile, "/back")
    if name == "passguard_tabs":
        return safe_browser.rpc_call(profile, "/tabs")
    if name == "passguard_switch_tab":
        return safe_browser.rpc_call(profile, "/switch-tab", {"index": int(args["index"])})
    if name == "passguard_snapshot":
        return safe_browser.rpc_call(profile, "/snapshot")
    if name == "passguard_click":
        return safe_browser.rpc_call(profile, "/click", {"ref": args["ref"]})
    if name == "passguard_fill":
        return safe_browser.rpc_call(profile, "/fill", {"ref": args["ref"], "value": args["value"]})
    if name == "passguard_select":
        return safe_browser.rpc_call(profile, "/select", {"ref": args["ref"], "value": args["value"]})
    if name == "passguard_press":
        return safe_browser.rpc_call(profile, "/press", {"key": args["key"]})
    if name == "passguard_scroll":
        return safe_browser.rpc_call(
            profile,
            "/scroll",
            {"direction": args.get("direction", "down"), "amount": int(args.get("amount", 600))},
        )
    if name == "passguard_wait":
        return safe_browser.rpc_call(
            profile,
            "/wait",
            {"selector": args.get("selector", ""), "timeout_ms": int(args.get("timeout_ms", 5000))},
        )
    if name == "passguard_text":
        return safe_browser.rpc_call(
            profile, "/text", {"max_chars": int(args.get("max_chars", 12000))}
        )
    if name == "passguard_links":
        return safe_browser.rpc_call(profile, "/links")
    if name == "passguard_captions":
        return safe_browser.rpc_call(profile, "/captions")
    if name == "passguard_download":
        return safe_browser.rpc_call(
            profile,
            "/download",
            {
                "url": str(args.get("url", "")),
                "ref": str(args.get("ref", "")),
                "out_dir": str(args.get("out_dir", "")),
                "filename": str(args.get("filename", "")),
            },
        )
    if name == "passguard_stop":
        return safe_browser.rpc_call(profile, "/stop")
    raise ValueError(f"Unknown tool: {name}")


def handle_request(
    req: dict[str, Any],
    locked_contract: Path | None = None,
    rules_path: Path | None = None,
) -> dict[str, Any] | None:
    req_id = req.get("id")
    method = req.get("method", "")
    params = req.get("params") or {}

    if method == "notifications/initialized":
        return None
    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "passguard-web-agent", "version": "0.4.0"},
            },
        }
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": build_tools(locked_contract)}}
    if method == "tools/call":
        tool_name = params.get("name", "")
        tool_args = params.get("arguments") or {}
        try:
            res = _call_tool(tool_name, tool_args, locked_contract=locked_contract, rules_path=rules_path)
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps(res, ensure_ascii=False)}],
                    "isError": not bool(res.get("ok", True)),
                },
            }
        except Exception as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": f"ERROR: {exc}"}],
                    "isError": True,
                },
            }
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="PassGuard Web Agent stdio MCP server.")
    parser.add_argument(
        "--lock-contract",
        default=os.environ.get("PASSGUARD_LOCK_CONTRACT", ""),
        help="Lock all sessions to this YAML task contract (hides policy args from LLM).",
    )
    parser.add_argument(
        "--rules",
        default=str(safe_browser.DEFAULT_RULES_PATH),
        help="Path to rules.yaml.",
    )
    args = parser.parse_args()

    locked_contract: Path | None = None
    if args.lock_contract:
        locked_contract = Path(args.lock_contract).resolve()
        # Validate YAML upfront so misconfiguration fails immediately on stderr
        TaskContract.from_yaml(locked_contract)

    rules_path = Path(args.rules).resolve()

    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except json.JSONDecodeError:
            continue
        resp = handle_request(req, locked_contract=locked_contract, rules_path=rules_path)
        if resp is not None:
            sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
            sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
