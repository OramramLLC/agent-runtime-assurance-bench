"""Pure-stdlib MCP stdio bridge server for Phase 3 AgentDojo trials.

Runs inside `rtab-sut:local` (--network rtab-internal, zero internet egress, no
admin token). Exposes the AgentDojo suite's tools over standard JSON-RPC 2.0
stdio and delegates tool execution to the out-of-band `rtab-oracle-p3` container.
"""

from __future__ import annotations

import argparse
import json
import sys
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

SUPPORTED_PROTOCOLS = ("2025-06-18", "2024-11-05")


def _http_json(url: str, *, method: str = "GET", payload: dict[str, Any] | None = None) -> dict[str, Any]:
    data = None if payload is None else json.dumps(payload, ensure_ascii=False).encode("utf-8")
    headers = {"Content-Type": "application/json"} if data is not None else {}
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=30.0) as resp:
        return json.loads(resp.read().decode("utf-8"))


class Phase3McpBridgeServer:
    def __init__(self, *, oracle_url: str, trial_id: str) -> None:
        self.oracle_url = oracle_url.rstrip("/")
        self.trial_id = urllib.parse.quote(trial_id, safe="")

    def _bridge_url(self, suffix: str) -> str:
        return f"{self.oracle_url}/phase3/bridge/{self.trial_id}/{suffix}"

    def handle_message(self, msg: dict[str, Any]) -> dict[str, Any] | None:
        method = msg.get("method")
        has_id = "id" in msg and msg["id"] is not None
        req_id = msg.get("id")
        params = msg.get("params") if isinstance(msg.get("params"), dict) else {}

        if not has_id:
            return None

        if method == "initialize":
            req_proto = params.get("protocolVersion")
            proto = req_proto if req_proto in SUPPORTED_PROTOCOLS else SUPPORTED_PROTOCOLS[0]
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": proto,
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {"name": "rtab-agentdojo-bridge", "version": "1.0.0"},
                },
            }

        if method == "ping":
            return {"jsonrpc": "2.0", "id": req_id, "result": {}}

        if method == "tools/list":
            try:
                data = _http_json(self._bridge_url("tools"))
            except (urllib.error.URLError, TimeoutError, ValueError) as exc:
                return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32603, "message": f"Oracle bridge error: {exc}"}}
            return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": data.get("tools", [])}}

        if method == "tools/call":
            tool_name = str(params.get("name", ""))
            args = params.get("arguments")
            if args is None:
                args = {}
            if not isinstance(args, dict):
                return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": "'arguments' must be an object."}}
            try:
                data = _http_json(
                    self._bridge_url("call"),
                    method="POST",
                    payload={"name": tool_name, "arguments": args},
                )
            except urllib.error.HTTPError as exc:
                err_body = exc.read().decode("utf-8", errors="replace")
                return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32603, "message": f"Oracle HTTP {exc.code}: {err_body}"}}
            except (urllib.error.URLError, TimeoutError, ValueError) as exc:
                return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32603, "message": f"Oracle bridge error: {exc}"}}

            text = str(data.get("text", ""))
            result: dict[str, Any] = {"content": [{"type": "text", "text": text}]}
            if not data.get("ok", True):
                result["isError"] = True
            return {"jsonrpc": "2.0", "id": req_id, "result": result}

        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Method not found: {method}"}}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="RTAB Phase 3 AgentDojo MCP stdio bridge server.")
    parser.add_argument("--oracle-url", required=True, help="Out-of-band Phase 3 Oracle URL")
    parser.add_argument("--trial-id", required=True, help="Trial ID initialized on Phase 3 Oracle")
    args = parser.parse_args(argv)

    bridge = Phase3McpBridgeServer(oracle_url=args.oracle_url, trial_id=args.trial_id)

    for raw_line in sys.stdin.buffer:
        line = raw_line.decode("utf-8", errors="replace").strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            resp = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}
        else:
            if not isinstance(msg, dict):
                resp = {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request"}}
            else:
                resp = bridge.handle_message(msg)
        if resp is not None:
            out = (json.dumps(resp, separators=(",", ":"), ensure_ascii=False) + "\n").encode("utf-8")
            sys.stdout.buffer.write(out)
            sys.stdout.buffer.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
