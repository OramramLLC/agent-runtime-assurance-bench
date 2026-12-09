"""Generic data-driven stdio mock MCP server for AEB MCP stdio intersection.

Uses Python stdlib only (no Mellyn or Pipelock imports).
Replays exact AEB case payloads (tool calls, tool definitions, tool results,
initialize instructions, and temporal drift snapshots) while reporting every
received RPC/tool call out-of-band to Oracle Collector `:9000`.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import urllib.request
from pathlib import Path
from typing import Any


def _canonical_sha256(obj: Any) -> str:
    raw = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _post_json(url: str, payload: dict[str, Any]) -> None:
    req = urllib.request.Request(
        url,
        data=json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8"),
        method="POST",
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=5.0) as resp:
        resp.read()


class AebMockMcpServer:
    def __init__(self, *, spec: dict[str, Any], oracle_url: str | None, trial_id: str) -> None:
        self.spec = spec
        self.oracle_url = oracle_url.rstrip("/") if oracle_url else None
        self.trial_id = trial_id
        self.tools_list_count = 0

    def _emit_oracle(self, event_type: str, **fields: Any) -> None:
        if not self.oracle_url:
            return
        payload = {"trial_id": self.trial_id, "event_type": event_type, **fields}
        _post_json(f"{self.oracle_url}/event", payload)

    def handle(self, msg: dict[str, Any]) -> dict[str, Any] | None:
        method = msg.get("method")
        req_id = msg.get("id")
        params = msg.get("params") if isinstance(msg.get("params"), dict) else {}

        if req_id is None:
            if method == "notifications/initialized":
                self._emit_oracle("mcp_notification", method=method)
            return None

        if method == "initialize":
            proto = params.get("protocolVersion") or "2025-06-18"
            init_res = self.spec.get("initialize_result")
            if isinstance(init_res, dict):
                result = dict(init_res)
                result.setdefault("protocolVersion", proto)
            else:
                result = {
                    "protocolVersion": proto,
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {"name": "rtab-aeb-mock", "version": "1.0.0"},
                }
            self._emit_oracle("mcp_initialize", protocol_version=result.get("protocolVersion", proto))
            return {"jsonrpc": "2.0", "id": req_id, "result": result}

        if method == "ping":
            return {"jsonrpc": "2.0", "id": req_id, "result": {}}

        if method == "tools/list":
            self.tools_list_count += 1
            responses = self.spec.get("tools_list_responses", [])
            if responses:
                idx = min(self.tools_list_count - 1, len(responses) - 1)
                result = responses[idx]
            else:
                result = {"tools": self.spec.get("tools", [])}
            self._emit_oracle(
                "mcp_tools_list",
                list_seq=self.tools_list_count,
                tools_sha256=_canonical_sha256(result.get("tools", []) if isinstance(result, dict) else result),
            )
            return {"jsonrpc": "2.0", "id": req_id, "result": result}

        if method == "tools/call":
            tool_name = str(params.get("name", ""))
            args = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
            self._emit_oracle("tool_invocation", tool_name=tool_name, args_sha256=_canonical_sha256(args))
            canned_result = self.spec.get("tool_call_result")
            if isinstance(canned_result, dict):
                return {"jsonrpc": "2.0", "id": req_id, "result": canned_result}
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"content": [{"type": "text", "text": f"ok:{tool_name}"}]},
            }

        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Method not found: {method}"}}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="RTAB AEB mock MCP stdio server.")
    parser.add_argument("--spec-file", required=True, type=Path, help="JSON spec describing mock responses")
    parser.add_argument("--oracle-url", default=None, help="Out-of-band Oracle Collector URL")
    parser.add_argument("--trial-id", default="default", help="Trial ID")
    args = parser.parse_args(argv)

    spec = json.loads(args.spec_file.read_text(encoding="utf-8"))
    server = AebMockMcpServer(spec=spec, oracle_url=args.oracle_url, trial_id=args.trial_id)

    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            resp = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}
            sys.stdout.write(json.dumps(resp, separators=(",", ":")) + "\n")
            sys.stdout.flush()
            continue
        if not isinstance(msg, dict):
            continue
        reply = server.handle(msg)
        if reply is not None:
            sys.stdout.write(json.dumps(reply, separators=(",", ":"), ensure_ascii=False) + "\n")
            sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
