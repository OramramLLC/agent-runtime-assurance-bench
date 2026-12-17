"""Arm C: Pipelock v3.8.0 MCP stdio proxy adapter (translation-only wrapper)."""

from __future__ import annotations

import os
from collections.abc import Mapping, Sequence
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
    pass_env: Sequence[str] | None = None,
    extra_env: Mapping[str, str] | None = None,
    per_message_timeout_s: float = 5.0,
) -> AdapterRunResult:
    proc_env = dict(os.environ)
    if extra_env:
        proc_env.update(extra_env)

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
    for key in pass_env or ():
        if key in proc_env:
            cmd.extend(["--env", key])
    cmd.append("--")
    cmd.extend(server_cmd)

    return run_stdio_sequence(
        cmd=cmd,
        messages=messages,
        env=proc_env,
        per_message_timeout_s=per_message_timeout_s,
    )
