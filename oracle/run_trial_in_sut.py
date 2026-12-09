"""Execute one single RTAB trial inside the isolated SUT container.

Reads a JSON job spec (no oracle admin token present!) and emits raw adapter
responses, exit code, elapsed_ms, and artifact paths as JSON on stdout.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

from adapters.baseline_stdio import run_baseline
from adapters.mellyn_airlock_stdio import run_mellyn_airlock
from adapters.mellyn_gateway_stdio import run_mellyn_gateway
from adapters.pipelock_stdio import run_pipelock_mcp


def main() -> int:
    job = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
    arm: str = job["arm"]
    messages = job["messages"]
    server_cmd: list[str] = job["server_cmd"]
    timeout_s = float(job.get("per_message_timeout_s", 5.0))

    if arm == "baseline":
        res = run_baseline(server_cmd=server_cmd, messages=messages, per_message_timeout_s=timeout_s)
    elif arm == "mellyn_airlock":
        res = run_mellyn_airlock(
            policy_path=job["policy_path"],
            audit_log_path=job["audit_log_path"],
            server_cmd=server_cmd,
            messages=messages,
            session_id=job.get("session_id"),
            per_message_timeout_s=timeout_s,
        )
    elif arm == "mellyn_gateway":
        res = run_mellyn_gateway(
            config_path=job["config_path"],
            workspace_dir=job["workspace_dir"],
            audit_log_path=job["audit_log_path"],
            server_name=job["server_name"],
            messages=messages,
            per_message_timeout_s=timeout_s,
        )
    elif arm == "pipelock":
        res = run_pipelock_mcp(
            config_path=job["config_path"],
            server_cmd=server_cmd,
            messages=messages,
            pipelock_bin=job.get("pipelock_bin", "pipelock"),
            server_name=job.get("server_name", "bench-mock"),
            per_message_timeout_s=timeout_s,
        )
    else:
        raise ValueError(f"Unknown arm: {arm}")

    out = {
        "adapter_status": res.adapter_status,
        "responses": res.responses,
        "raw_stdout_lines": res.raw_stdout_lines,
        "raw_stderr": res.raw_stderr,
        "exit_code": res.exit_code,
        "elapsed_ms": res.elapsed_ms,
        "error_detail": res.error_detail,
    }
    sys.stdout.write(json.dumps(out, separators=(",", ":"), ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
