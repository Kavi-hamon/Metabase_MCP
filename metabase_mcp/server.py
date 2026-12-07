"""The MCP server: JSON-RPC 2.0 over stdio, one message per line (the MCP stdio transport)."""
from __future__ import annotations

import json
import sys
import traceback

from . import __version__, tools
from .config import Config, ConfigError, load

PROTOCOLS = ("2025-06-18", "2025-03-26", "2024-11-05")


def _reply(out, msg_id, result=None, error=None):
    m = {"jsonrpc": "2.0", "id": msg_id}
    m.update({"error": error} if error else {"result": result})
    out.write(json.dumps(m, default=str) + "\n")
    out.flush()


def handle(cfg: Config | None, cfg_error: str | None, msg: dict, out) -> None:
    mid, method, params = msg.get("id"), msg.get("method"), msg.get("params") or {}
    if mid is None:                     # a notification (e.g. notifications/initialized): no reply
        return
    if method == "initialize":
        want = params.get("protocolVersion")
        _reply(out, mid, {"protocolVersion": want if want in PROTOCOLS else PROTOCOLS[0],
                          "capabilities": {"tools": {}},
                          "serverInfo": {"name": "metabase-mcp", "version": __version__},
                          "instructions": tools.INSTRUCTIONS})
    elif method == "ping":
        _reply(out, mid, {})
    elif method == "tools/list":
        _reply(out, mid, {"tools": tools.TOOLS})
    elif method == "tools/call":
        if cfg is None:
            res, is_err = {"error": cfg_error}, True
        else:
            try:
                res, is_err = tools.call(cfg, params.get("name"), params.get("arguments") or {})
            except Exception:           # one bad call must never stop the server
                traceback.print_exc(file=sys.stderr)
                res, is_err = {"error": "internal error (see the metabase-mcp server log)"}, True
        _reply(out, mid, {"content": [{"type": "text", "text": json.dumps(res, indent=1, default=str)}],
                          "isError": is_err})
    elif method in ("resources/list", "prompts/list"):
        _reply(out, mid, {method.split("/")[0]: []})
    else:
        _reply(out, mid, error={"code": -32601, "message": f"method not found: {method}"})


def serve(inp=None, out=None) -> int:
    inp, out, orig = inp or sys.stdin, out or sys.stdout, sys.stdout
    sys.stdout = sys.stderr             # nothing but protocol messages may reach the protocol stream
    try:
        try:
            cfg, cfg_error = load(), None
        except ConfigError as ex:       # keep serving, so Claude can tell the person what to fix
            cfg, cfg_error = None, f"metabase-mcp config error: {ex}"
            print(cfg_error, file=sys.stderr)
        for line in inp:
            if not line.strip():
                continue
            try:
                msg = json.loads(line)
            except json.JSONDecodeError:
                _reply(out, None, error={"code": -32700, "message": "parse error"})
                continue
            if isinstance(msg, dict):
                handle(cfg, cfg_error, msg, out)
    finally:
        sys.stdout = orig
    return 0
