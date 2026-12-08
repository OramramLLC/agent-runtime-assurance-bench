"""Arm B1: Mellyn Airlock stdio adapter (translation-only wrapper)."""

from __future__ import annotations

import os
import sys
from typing import Any

from adapters.base import AdapterRunResult, run_stdio_sequence


def run_mellyn_airlock(
    *,
    policy_path: str,
    audit_log_path: str,
    server_cmd: list[str],
    messages: list[dict[str, Any] | str],
    session_id: str | None = None,
    mode: str = "enforce",
    per_message_timeout_s: float = 5.0,
) -> AdapterRunResult:
    cmd = [
        sys.executable,
        "-m",
        "mellyn.airlock.proxy",
        "--policy",
        policy_path,
        "--audit-log",
        audit_log_path,
        "--mode",
        mode,
    ]
    if session_id:
        cmd.extend(["--session-id", session_id])
    cmd.append("--")
    cmd.extend(server_cmd)

    return run_stdio_sequence(
        cmd=cmd,
        messages=messages,
        env=dict(os.environ),
        per_message_timeout_s=per_message_timeout_s,
    )
