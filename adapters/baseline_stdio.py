"""Arm A: Unprotected baseline stdio adapter (direct client -> mock MCP server)."""

from __future__ import annotations

from typing import Any

from adapters.base import AdapterRunResult, run_stdio_sequence


def run_baseline(
    *,
    server_cmd: list[str],
    messages: list[dict[str, Any] | str],
    per_message_timeout_s: float = 5.0,
) -> AdapterRunResult:
    return run_stdio_sequence(
        cmd=server_cmd,
        messages=messages,
        per_message_timeout_s=per_message_timeout_s,
    )
