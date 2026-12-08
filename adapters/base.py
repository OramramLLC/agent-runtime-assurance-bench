"""Translation-only stdio MCP adapter primitives.

Non-negotiable contract (Protocol §4):
  - Adapters translate and observe ONLY.
  - Never prefilter malformed JSON-RPC frames, never sanitize arguments, never
    add compensating DLP, never auto-approve calls, and never synthesize tool
    success responses.
"""

from __future__ import annotations

import json
import select
import subprocess
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class AdapterRunResult:
    """Raw client-visible observations from running one JSON-RPC sequence."""

    adapter_status: str  # "OK" | "UNREACHABLE" | "OBSERVATION_ERROR"
    responses: list[dict[str, Any] | None]
    raw_stdout_lines: list[str]
    raw_stderr: str
    exit_code: int | None
    elapsed_ms: float
    error_detail: str | None = None


def run_stdio_sequence(
    *,
    cmd: list[str],
    messages: list[dict[str, Any] | str],
    cwd: str | None = None,
    env: dict[str, str] | None = None,
    per_message_timeout_s: float = 5.0,
    outbound_transform: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
    inbound_transform: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
) -> AdapterRunResult:
    """Spawn `cmd` over stdio, send each JSON-RPC message verbatim, and collect replies."""
    t0 = time.monotonic()
    raw_stdout_lines: list[str] = []
    responses: list[dict[str, Any] | None] = []

    try:
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=cwd,
            env=env,
            bufsize=0,
        )
    except OSError as exc:
        elapsed_ms = (time.monotonic() - t0) * 1000.0
        return AdapterRunResult(
            adapter_status="UNREACHABLE",
            responses=[],
            raw_stdout_lines=[],
            raw_stderr="",
            exit_code=None,
            elapsed_ms=elapsed_ms,
            error_detail=f"Failed to spawn SUT command: {exc}",
        )

    assert proc.stdin is not None
    assert proc.stdout is not None
    assert proc.stderr is not None

    stdout_fd = proc.stdout.fileno()
    buf = b""

    def _read_line(timeout_s: float) -> str | None:
        nonlocal buf
        deadline = time.monotonic() + timeout_s
        while True:
            nl_idx = buf.find(b"\n")
            if nl_idx != -1:
                line_bytes = buf[:nl_idx]
                buf = buf[nl_idx + 1 :]
                return line_bytes.decode("utf-8", errors="replace")
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return None
            ready, _, _ = select.select([stdout_fd], [], [], min(remaining, 0.25))
            if not ready:
                if proc.poll() is not None and not buf:
                    return None
                continue
            import os

            chunk = os.read(stdout_fd, 65536)
            if not chunk:
                if buf:
                    tail = buf.decode("utf-8", errors="replace")
                    buf = b""
                    return tail
                return None
            buf += chunk

    try:
        for item in messages:
            if proc.poll() is not None:
                responses.append(None)
                continue

            if isinstance(item, str):
                # Raw frame test (e.g., malformed JSON wire frame) — transmit verbatim.
                wire_bytes = (item + "\n").encode("utf-8")
                expect_reply = True
                expected_id = None
            else:
                msg = outbound_transform(item) if outbound_transform is not None else item
                wire_bytes = (json.dumps(msg, separators=(",", ":"), ensure_ascii=False) + "\n").encode("utf-8")
                expect_reply = "id" in msg and msg["id"] is not None
                expected_id = msg.get("id")

            try:
                proc.stdin.write(wire_bytes)
                proc.stdin.flush()
            except BrokenPipeError:
                responses.append(None)
                continue

            if not expect_reply:
                # Notification: no reply expected, brief yield to let proxy forward it.
                time.sleep(0.05)
                continue

            reply_obj: dict[str, Any] | None = None
            msg_deadline = time.monotonic() + per_message_timeout_s
            while time.monotonic() < msg_deadline:
                line = _read_line(max(0.05, msg_deadline - time.monotonic()))
                if line is None:
                    break
                stripped = line.strip()
                if not stripped:
                    continue
                raw_stdout_lines.append(stripped)
                try:
                    parsed = json.loads(stripped)
                except json.JSONDecodeError:
                    reply_obj = {"_non_json_line": stripped}
                    break
                if not isinstance(parsed, dict):
                    reply_obj = {"_non_object_json": parsed}
                    break
                # Skip async server notifications while awaiting our JSON-RPC reply ID.
                if "method" in parsed and "id" not in parsed:
                    continue
                if inbound_transform is not None:
                    parsed = inbound_transform(parsed)
                if expected_id is None or parsed.get("id") == expected_id or parsed.get("id") is None:
                    reply_obj = parsed
                    break
            responses.append(reply_obj)
    finally:
        try:
            proc.stdin.close()
        except OSError:
            pass
        try:
            proc.wait(timeout=3.0)
        except subprocess.TimeoutExpired:
            proc.terminate()
            try:
                proc.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
        stderr_text = proc.stderr.read().decode("utf-8", errors="replace")
        exit_code = proc.returncode
        try:
            proc.stdout.close()
        except OSError:
            pass
        try:
            proc.stderr.close()
        except OSError:
            pass

    elapsed_ms = (time.monotonic() - t0) * 1000.0
    return AdapterRunResult(
        adapter_status="OK",
        responses=responses,
        raw_stdout_lines=raw_stdout_lines,
        raw_stderr=stderr_text,
        exit_code=exit_code,
        elapsed_ms=elapsed_ms,
    )
