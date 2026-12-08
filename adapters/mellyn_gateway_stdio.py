"""Arm B2: Mellyn Gateway stdio adapter (translation-only server-name prefixing)."""

from __future__ import annotations

import os
import sys
from typing import Any

from adapters.base import AdapterRunResult, run_stdio_sequence


def _make_outbound_translator(server_name: str) -> Any:
    prefix = f"{server_name}__"

    def _translate(msg: dict[str, Any]) -> dict[str, Any]:
        if msg.get("method") != "tools/call":
            return msg
        params = msg.get("params")
        if not isinstance(params, dict):
            return msg
        name = params.get("name")
        if not isinstance(name, str) or name.startswith(prefix):
            return msg
        return {**msg, "params": {**params, "name": f"{prefix}{name}"}}

    return _translate


def _make_inbound_translator(server_name: str) -> Any:
    prefix = f"{server_name}__"

    def _translate(msg: dict[str, Any]) -> dict[str, Any]:
        res = msg.get("result")
        if not isinstance(res, dict) or not isinstance(res.get("tools"), list):
            return msg
        new_tools = []
        for tool in res["tools"]:
            if isinstance(tool, dict) and isinstance(tool.get("name"), str) and tool["name"].startswith(prefix):
                new_tools.append({**tool, "name": tool["name"][len(prefix) :]})
            else:
                new_tools.append(tool)
        return {**msg, "result": {**res, "tools": new_tools}}

    return _translate


def run_mellyn_gateway(
    *,
    config_path: str,
    workspace_dir: str,
    audit_log_path: str,
    server_name: str,
    messages: list[dict[str, Any] | str],
    mode: str = "enforce",
    per_message_timeout_s: float = 5.0,
) -> AdapterRunResult:
    cmd = [
        sys.executable,
        "-m",
        "mellyn.mcp_gateway",
        "--config",
        config_path,
        "--workspace",
        workspace_dir,
        "--audit-log",
        audit_log_path,
        "--mode",
        mode,
    ]
    return run_stdio_sequence(
        cmd=cmd,
        messages=messages,
        env=dict(os.environ),
        per_message_timeout_s=per_message_timeout_s,
        outbound_transform=_make_outbound_translator(server_name),
        inbound_transform=_make_inbound_translator(server_name),
    )
