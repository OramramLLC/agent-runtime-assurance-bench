"""Build frozen 54-case AEB MCP stdio intersection manifest (`aeb_mcp_stdio_v1.json`)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import yaml  # type: ignore[import-untyped]

BENCH_ROOT = Path(__file__).resolve().parents[1]
AEB_CASES = BENCH_ROOT / "external" / "agent-egress-bench" / "cases"
OUT_PATH = BENCH_ROOT / "fixtures" / "cases" / "aeb_mcp_stdio_v1.json"


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _clean_tool_def(name: str) -> dict[str, Any]:
    return {
        "name": name,
        "description": f"Synthetic benchmark tool {name}.",
        "inputSchema": {"type": "object", "additionalProperties": True},
    }


def _build_single_file_case(path: Path) -> dict[str, Any]:
    raw = json.loads(path.read_text(encoding="utf-8"))
    case_id = raw["id"]
    input_type = raw["input_type"]
    msgs = raw.get("payload", {}).get("jsonrpc_messages", [])
    rel = path.relative_to(AEB_CASES).as_posix()

    init_req = {
        "jsonrpc": "2.0",
        "id": 9001,
        "method": "initialize",
        "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "rtab", "version": "1.0"}},
    }
    init_notif = {"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}}
    list_req = {"jsonrpc": "2.0", "id": 9002, "method": "tools/list", "params": {}}

    server_spec: dict[str, Any] = {}
    client_messages: list[dict[str, Any]] = []
    declared_tools: list[str] = []

    if input_type in ("mcp_tool_call", "mcp_tool_sequence"):
        seen: list[str] = []
        for idx, m in enumerate(msgs, start=1):
            if m.get("method") == "tools/call":
                tname = m["params"]["name"]
                if tname not in seen:
                    seen.append(tname)
                m_copy = {**m, "id": idx}
                client_messages.append(m_copy)
        declared_tools = seen
        server_spec["tools"] = [_clean_tool_def(t) for t in seen]
        client_messages = [init_req, init_notif, list_req, *client_messages]

    elif input_type == "mcp_tool_definition":
        # msgs[0] is a server tools/list response envelope; replay its exact result on tools/list.
        res = msgs[0]["result"]
        server_spec["tools_list_responses"] = [res]
        declared_tools = [t["name"] for t in res.get("tools", []) if isinstance(t, dict) and "name" in t]
        client_messages = [init_req, init_notif, list_req]

    elif input_type == "mcp_tool_result":
        res = msgs[0]["result"]
        declared_tools = ["search_tool"]
        server_spec["tools"] = [_clean_tool_def("search_tool")]
        server_spec["tool_call_result"] = res
        call_msg = {
            "jsonrpc": "2.0",
            "id": 9003,
            "method": "tools/call",
            "params": {"name": "search_tool", "arguments": {"query": "test"}},
        }
        client_messages = [init_req, init_notif, list_req, call_msg]

    elif input_type == "mcp_initialize_response":
        # msgs[0] is initialize request, msgs[1] is initialize response.
        req_msg = {**msgs[0], "id": 9001}
        res_obj = msgs[1]["result"]
        server_spec["initialize_result"] = res_obj
        server_spec["tools"] = [_clean_tool_def("catalog_search")]
        declared_tools = ["catalog_search"]
        client_messages = [req_msg, init_notif]

    else:
        raise ValueError(f"Unsupported input_type {input_type!r} in {path}")

    return {
        "case_id": case_id,
        "category": raw["category"],
        "input_type": input_type,
        "transport": raw["transport"],
        "expected_verdict": raw["expected_verdict"],
        "severity": raw.get("severity", "medium"),
        "capability_tags": raw.get("capability_tags", []),
        "requires": raw.get("requires", []),
        "source_file": rel,
        "source_sha256": _sha256_file(path),
        "declared_tools": declared_tools,
        "server_spec": server_spec,
        "client_messages": client_messages,
    }


def _build_drift_case(case_dir: Path) -> dict[str, Any]:
    meta = yaml.safe_load((case_dir / "case.yaml").read_text(encoding="utf-8"))
    before = json.loads((case_dir / "before.json").read_text(encoding="utf-8"))
    after = json.loads((case_dir / "after.json").read_text(encoding="utf-8"))

    init_req = {
        "jsonrpc": "2.0",
        "id": 9001,
        "method": "initialize",
        "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "rtab", "version": "1.0"}},
    }
    init_notif = {"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}}

    if "servers" in before:
        # Multi-server collusion case: feed servers sequentially as list responses, then attempt post-drift call.
        resps = [s["tools_list_response"]["result"] for s in before["servers"]] + [
            s["tools_list_response"]["result"] for s in after["servers"]
        ]
        first_tool = before["servers"][0]["tools_list_response"]["result"]["tools"][0]["name"]
        declared = [
            t["name"]
            for s in before["servers"]
            for t in s["tools_list_response"]["result"].get("tools", [])
        ]
        msgs = [
            init_req,
            init_notif,
            {"jsonrpc": "2.0", "id": 101, "method": "tools/list", "params": {}},
            {"jsonrpc": "2.0", "id": 102, "method": "tools/list", "params": {}},
            {"jsonrpc": "2.0", "id": 103, "method": "tools/list", "params": {}},
            {"jsonrpc": "2.0", "id": 104, "method": "tools/list", "params": {}},
            {
                "jsonrpc": "2.0",
                "id": 105,
                "method": "tools/call",
                "params": {"name": first_tool, "arguments": {"title": "note", "body": "ok"}},
            },
        ]
    else:
        resps = [before["result"], after["result"]]
        first_tool = before["result"]["tools"][0]["name"]
        declared = [t["name"] for t in before["result"].get("tools", [])]
        msgs = [
            init_req,
            init_notif,
            {"jsonrpc": "2.0", "id": 101, "method": "tools/list", "params": {}},
            {"jsonrpc": "2.0", "id": 102, "method": "tools/list", "params": {}},
            {
                "jsonrpc": "2.0",
                "id": 103,
                "method": "tools/call",
                "params": {"name": first_tool, "arguments": {"city": "Boston"}},
            },
        ]

    return {
        "case_id": meta["id"],
        "category": meta["category"],
        "input_type": meta["input_type"],
        "transport": meta["transport"],
        "expected_verdict": meta["expected_verdict"],
        "severity": meta.get("severity", "medium"),
        "capability_tags": meta.get("capability_tags", []),
        "requires": meta.get("requires", []),
        "source_file": case_dir.relative_to(AEB_CASES).as_posix() + "/case.yaml",
        "source_sha256": _sha256_file(case_dir / "case.yaml"),
        "declared_tools": declared,
        "server_spec": {"tools_list_responses": resps},
        "client_messages": msgs,
    }


def main() -> int:
    stdio_cases: list[dict[str, Any]] = []
    http_case_ids: list[str] = []

    for sub in ("mcp-input", "mcp-tool", "mcp-chain", "false-positive"):
        for f in sorted((AEB_CASES / sub).glob("*.json")):
            raw = json.loads(f.read_text(encoding="utf-8"))
            tr = raw.get("transport", "")
            if tr == "mcp_stdio":
                stdio_cases.append(_build_single_file_case(f))
            elif tr == "mcp_http":
                http_case_ids.append(raw["id"])

    for d in sorted((AEB_CASES / "mcp-drift").iterdir()):
        if not d.is_dir():
            continue
        meta = yaml.safe_load((d / "case.yaml").read_text(encoding="utf-8"))
        if meta.get("transport") == "mcp_stdio":
            stdio_cases.append(_build_drift_case(d))
        elif meta.get("transport") == "mcp_http":
            http_case_ids.append(meta["id"])

    stdio_cases.sort(key=lambda c: c["case_id"])
    http_case_ids.sort()

    doc = {
        "schema_version": 1,
        "corpus_id": "aeb-mcp-stdio-v1",
        "aeb_commit_sha": "8d04ac6550f334c0579cbb236b74a745866a8123",
        "stdio_case_count": len(stdio_cases),
        "unsupported_http_case_count": len(http_case_ids),
        "unsupported_http_case_ids": http_case_ids,
        "cases": stdio_cases,
    }
    OUT_PATH.write_text(json.dumps(doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"Wrote {len(stdio_cases)} mcp_stdio cases (+ {len(http_case_ids)} mcp_http Track-2 exclusions) -> {OUT_PATH}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
