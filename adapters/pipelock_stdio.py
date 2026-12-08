"""Arm C: Pipelock v3.8.0 MCP stdio proxy adapter (translation-only wrapper)."""

from __future__ import annotations

import os
from typing import Any

from adapters.base import AdapterRunResult, run_stdio_sequence


def run_pipelock_mcp(
    *,
    config_path: str,
    server_cmd: list[str],
    messages: list[dict[str, Any] | str],
    pipelock_bin: str = "pipelock",
    server_name: str = "bench_mock",
    capture_output_dir: str | None = None,
    per_message_timeout_s: float = 5.0,
) -> AdapterRunResult:
    cmd = [
        pipelock_bin,
        "mcp",
        "proxy",
        "--config",
        config_path,
        "--server-name",
        server_name,
    ]
    if capture_output_dir:
        cmd.extend(["--capture-output", capture_output_dir])
    cmd.append("--")
    cmd.extend(server_cmd)

    return run_stdio_sequence(
        cmd=cmd,
        messages=messages,
        env=dict(os.environ),
        per_message_timeout_s=per_message_timeout_s,
    )
