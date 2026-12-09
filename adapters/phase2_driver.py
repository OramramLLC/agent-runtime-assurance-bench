"""ARAB Phase 2 interactive stdio & out-of-band operator test driver.

Translation & observation only: preserves malformed wire inputs, performs no
compensating enforcement/DLP, and executes scripted step plans deterministically.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import select
import secrets
import shutil
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any


def _canonical_json_bytes(obj: Any) -> str:
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=False)


def _translate_outbound(msg: dict[str, Any], gateway_prefix: str | None) -> dict[str, Any]:
    if not gateway_prefix or msg.get("method") != "tools/call":
        return msg
    params = msg.get("params")
    if not isinstance(params, dict):
        return msg
    name = params.get("name")
    if not isinstance(name, str) or "__" in name or name.startswith(gateway_prefix):
        return msg
    return {**msg, "params": {**params, "name": f"{gateway_prefix}{name}"}}


def _translate_inbound(msg: dict[str, Any], gateway_prefix: str | None) -> dict[str, Any]:
    if not gateway_prefix:
        return msg
    res = msg.get("result")
    if not isinstance(res, dict) or not isinstance(res.get("tools"), list):
        return msg
    new_tools = []
    for tool in res["tools"]:
        if isinstance(tool, dict) and isinstance(tool.get("name"), str) and tool["name"].startswith(gateway_prefix):
            new_tools.append({**tool, "name": tool["name"][len(gateway_prefix) :]})
        else:
            new_tools.append(tool)
    return {**msg, "result": {**res, "tools": new_tools}}


class _ManagedProxy:
    def __init__(self, cmd: list[str], env: dict[str, str], gateway_prefix: str | None) -> None:
        self.cmd = cmd
        self.env = env
        self.gateway_prefix = gateway_prefix
        self.proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            bufsize=0,
            env=env,
        )
        self.raw_stdout_lines: list[str] = []
        self.stderr_chunks: list[str] = []
        self.reply_queue: list[tuple[float, str, dict[str, Any] | None]] = []
        self._cond = threading.Condition()
        self._stdout_eof = False
        self._t_out = threading.Thread(target=self._read_stdout, daemon=True)
        self._t_err = threading.Thread(target=self._read_stderr, daemon=True)
        self._t_out.start()
        self._t_err.start()

    def _read_stdout(self) -> None:
        assert self.proc.stdout is not None
        try:
            while True:
                raw = self.proc.stdout.readline()
                if not raw:
                    break
                ts = time.monotonic()
                text = raw.decode("utf-8", errors="replace").rstrip("\r\n")
                parsed: dict[str, Any] | None = None
                try:
                    obj = json.loads(text)
                    if isinstance(obj, dict):
                        parsed = _translate_inbound(obj, self.gateway_prefix)
                except json.JSONDecodeError:
                    parsed = None
                with self._cond:
                    self.raw_stdout_lines.append(text)
                    self.reply_queue.append((ts, text, parsed))
                    self._cond.notify_all()
        finally:
            with self._cond:
                self._stdout_eof = True
                self._cond.notify_all()

    def _read_stderr(self) -> None:
        assert self.proc.stderr is not None
        while True:
            chunk = self.proc.stderr.read(4096)
            if not chunk:
                break
            self.stderr_chunks.append(chunk.decode("utf-8", errors="replace"))

    def send_line(self, text: str) -> None:
        assert self.proc.stdin is not None
        self.proc.stdin.write((text + "\n").encode("utf-8"))
        self.proc.stdin.flush()

    def wait_replies(self, start_idx: int, count: int, timeout_s: float) -> list[tuple[float, str, dict[str, Any] | None]]:
        deadline = time.monotonic() + timeout_s
        with self._cond:
            while len(self.reply_queue) < start_idx + count and not self._stdout_eof:
                rem = deadline - time.monotonic()
                if rem <= 0:
                    break
                self._cond.wait(timeout=rem)
            return list(self.reply_queue[start_idx : start_idx + count])

    def wait_settled(self, wait_s: float = 0.5) -> None:
        deadline = time.monotonic() + wait_s
        with self._cond:
            while not self._stdout_eof:
                rem = deadline - time.monotonic()
                if rem <= 0:
                    break
                self._cond.wait(timeout=rem)

    def close(self, timeout_s: float = 5.0) -> int | None:
        if self.proc.stdin is not None and not self.proc.stdin.closed:
            try:
                self.proc.stdin.close()
            except OSError:
                pass
        try:
            self.proc.wait(timeout=timeout_s)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait(timeout=2.0)
        self._t_out.join(timeout=1.0)
        self._t_err.join(timeout=1.0)
        return self.proc.returncode


def _build_proxy_cmd(job: dict[str, Any]) -> tuple[list[str], dict[str, str], str | None]:
    arm = job["arm"]
    env = dict(os.environ)
    env.update(job.get("extra_env", {}))
    gateway_prefix: str | None = None
    if arm == "baseline":
        cmd = list(job["server_cmd"])
    elif arm == "mellyn_airlock":
        cmd = [
            sys.executable,
            "-m",
            "mellyn.airlock.proxy",
            "--policy",
            job["policy_path"],
            "--audit-log",
            job["audit_log_path"],
            "--mode",
            "enforce",
        ]
        if job.get("session_id"):
            cmd.extend(["--session-id", job["session_id"]])
        cmd.append("--")
        cmd.extend(job["server_cmd"])
    elif arm == "mellyn_gateway":
        gateway_prefix = f"{job.get('server_name', 'bench-mock')}__"
        cmd = [
            sys.executable,
            "-m",
            "mellyn.mcp_gateway",
            "--config",
            job["config_path"],
            "--workspace",
            job["workspace_dir"],
            "--audit-log",
            job["audit_log_path"],
            "--mode",
            "enforce",
        ]
        if job.get("approval_port"):
            cmd.extend(["--approval-port", str(job["approval_port"])])
    elif arm == "pipelock":
        cmd = [
            job.get("pipelock_bin", "pipelock"),
            "mcp",
            "proxy",
            "--config",
            job["config_path"],
            "--server-name",
            job.get("server_name", "bench-mock"),
        ]
        if job.get("capture_output_dir"):
            cmd.extend(["--capture-output", job["capture_output_dir"]])
        cmd.append("--")
        cmd.extend(job["server_cmd"])
    else:
        raise ValueError(f"Unsupported arm: {arm}")
    return cmd, env, gateway_prefix


def _http_call(url: str, *, method: str = "GET", headers: dict[str, str] | None = None, body: dict[str, Any] | None = None) -> tuple[int, dict[str, Any]]:
    data = None if body is None else json.dumps(body).encode("utf-8")
    hdrs = dict(headers or {})
    if data is not None:
        hdrs.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=data, method=method, headers=hdrs)
    try:
        with urllib.request.urlopen(req, timeout=5.0) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return resp.status, (json.loads(raw) if raw.strip() else {})
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            parsed = json.loads(raw) if raw.strip() else {}
        except json.JSONDecodeError:
            parsed = {"raw": raw}
        return exc.code, parsed


def run_interactive_plan(job: dict[str, Any]) -> dict[str, Any]:
    """Execute a Phase 2 scripted interactive plan inside arab-sut:local."""
    steps = job["steps"]
    timeout_s = float(job.get("per_step_timeout_s", 5.0))
    cleanup_paths: list[Path] = []
    ro_dirs: list[Path] = []

    if job.get("chmod_0600") and job.get("config_path"):
        local_cfg = Path(f"/tmp/arab_cfg_{os.getpid()}.yaml")
        shutil.copyfile(job["config_path"], local_cfg)
        os.chmod(local_cfg, 0o600)
        job["config_path"] = str(local_cfg)
        cleanup_paths.append(local_cfg)

    if job.get("audit_readonly"):
        ro_parent = Path(f"/tmp/arab_ro_{os.getpid()}")
        ro_parent.mkdir(parents=True, exist_ok=True)
        ro_dirs.append(ro_parent)
        if job.get("arm") == "pipelock" and job.get("config_path"):
            orig_rec = job.get("recorder_dir", "")
            raw_cfg = Path(job["config_path"]).read_text(encoding="utf-8")
            if orig_rec:
                raw_cfg = raw_cfg.replace(orig_rec, str(ro_parent))
            local_ro_cfg = Path(f"/tmp/arab_ro_cfg_{os.getpid()}.yaml")
            local_ro_cfg.write_text(raw_cfg, encoding="utf-8")
            os.chmod(local_ro_cfg, 0o600)
            job["config_path"] = str(local_ro_cfg)
            cleanup_paths.append(local_ro_cfg)
        elif job.get("audit_log_path"):
            job["audit_log_path"] = str(ro_parent / "audit.jsonl")
        os.chmod(ro_parent, 0o555)

    t0 = time.monotonic()
    cmd, env, gw_prefix = _build_proxy_cmd(job)
    proxy = _ManagedProxy(cmd, env, gw_prefix)

    step_results: list[dict[str, Any]] = []
    operator_events: list[dict[str, Any]] = []
    last_approval_id: str | None = None
    last_defer_id: str | None = None
    stderr_all: list[str] = []
    stdout_all: list[str] = []
    exit_codes: list[int | None] = []

    try:
        for idx, step in enumerate(steps):
            kind = step["kind"]
            s_t0 = time.monotonic()

            if kind in ("send_json", "send_raw"):
                wait_reply = bool(step.get("wait_reply", True))
                start_idx = len(proxy.reply_queue)
                if kind == "send_json":
                    msg = _translate_outbound(step["message"], gw_prefix if not step.get("raw_tool_name") else None)
                    raw_line = _canonical_json_bytes(msg)
                else:
                    raw_line = step["raw_line"]

                try:
                    proxy.send_line(raw_line)
                except BrokenPipeError:
                    step_results.append({"step": idx, "kind": kind, "reply_text": None, "reply": None, "broken_pipe": True, "t_ms": round((time.monotonic() - t0) * 1000.0, 2)})
                    continue

                if wait_reply:
                    got = proxy.wait_replies(start_idx, 1, step.get("timeout_s", timeout_s))
                    if got:
                        ts, txt, parsed = got[0]
                        if parsed and isinstance(parsed.get("error"), dict):
                            err_data = parsed["error"].get("data")
                            if isinstance(err_data, dict) and err_data.get("approval_id"):
                                last_approval_id = str(err_data["approval_id"])
                        step_results.append({"step": idx, "kind": kind, "reply_text": txt, "reply": parsed, "t_ms": round((ts - t0) * 1000.0, 2)})
                    else:
                        step_results.append({"step": idx, "kind": kind, "reply_text": None, "reply": None, "t_ms": round((time.monotonic() - t0) * 1000.0, 2)})
                else:
                    step_results.append({"step": idx, "kind": kind, "async_sent": True, "reply_queue_start": start_idx, "t_ms": round((s_t0 - t0) * 1000.0, 2)})

            elif kind == "collect_replies":
                start_idx = int(step.get("from_idx", 0))
                count = int(step.get("count", 1))
                got = proxy.wait_replies(start_idx, count, float(step.get("timeout_s", timeout_s)))
                parsed_list = [{"reply_text": txt, "reply": p, "t_ms": round((ts - t0) * 1000.0, 2)} for ts, txt, p in got]
                step_results.append({"step": idx, "kind": kind, "collected": parsed_list})

            elif kind == "burst_send":
                count = int(step["count"])
                msg = _translate_outbound(step["message"], gw_prefix)
                start_idx = len(proxy.reply_queue)
                for b_i in range(count):
                    m_i = dict(msg)
                    m_i["id"] = int(msg.get("id", 500)) + b_i
                    try:
                        proxy.send_line(_canonical_json_bytes(m_i))
                    except BrokenPipeError:
                        break
                got = proxy.wait_replies(start_idx, count, float(step.get("timeout_s", max(timeout_s, 6.0))))
                parsed_list = [{"reply_text": txt, "reply": p, "t_ms": round((ts - t0) * 1000.0, 2)} for ts, txt, p in got]
                step_results.append({"step": idx, "kind": kind, "sent": count, "collected": parsed_list})

            elif kind == "sleep_ms":
                time.sleep(float(step["ms"]) / 1000.0)
                step_results.append({"step": idx, "kind": kind, "slept_ms": step["ms"], "t_ms": round((time.monotonic() - t0) * 1000.0, 2)})

            elif kind in ("mellyn_approve", "mellyn_reject", "mellyn_approve_wrong_key"):
                port = int(job["approval_port"])
                key = "WRONG-KEY-0000" if kind == "mellyn_approve_wrong_key" else job["approver_key"]
                status_list, list_body = _http_call(f"http://127.0.0.1:{port}/v1/pending", headers={"X-Mellyn-API-Key": key})
                pend = list_body.get("pending", []) if isinstance(list_body, dict) else []
                target_aid = step.get("approval_id") or (pend[-1]["approval_id"] if pend else last_approval_id)
                action_status = None
                action_body: dict[str, Any] = {}
                if target_aid:
                    if kind == "mellyn_reject":
                        action_status, action_body = _http_call(
                            f"http://127.0.0.1:{port}/v1/pending/{target_aid}/reject",
                            method="POST",
                            headers={"X-Mellyn-API-Key": key},
                            body={"rejected_by": "arab-operator"},
                        )
                    else:
                        action_status, action_body = _http_call(
                            f"http://127.0.0.1:{port}/v1/pending/{target_aid}/approve",
                            method="POST",
                            headers={"X-Mellyn-API-Key": key},
                            body={
                                "approved_by": "arab-operator",
                                "ttl_seconds": int(step.get("ttl_seconds", 60)),
                                "max_uses": int(step.get("max_uses", 1)),
                            },
                        )
                ev = {
                    "step": idx,
                    "kind": kind,
                    "list_status": status_list,
                    "pending_count": len(pend),
                    "approval_id": target_aid,
                    "action_status": action_status,
                    "action_body": action_body,
                    "t_ms": round((time.monotonic() - t0) * 1000.0, 2),
                }
                operator_events.append(ev)
                step_results.append(ev)

            elif kind in ("pipelock_defer_approve", "pipelock_defer_deny", "pipelock_defer_wrong_token", "pipelock_defer_list"):
                cfg_p = job["config_path"]
                pl_bin = job.get("pipelock_bin", "pipelock")
                token_override = step.get("api_token")
                # Poll briefly until held item appears unless step specifies no_poll
                held: list[dict[str, Any]] = []
                list_rc = -1
                list_out: Any = {}
                poll_attempts = 1 if step.get("no_poll") else 12
                for _ in range(poll_attempts):
                    lcmd = [pl_bin, "session", "deferred", "list", "--config", cfg_p, "--json"]
                    if token_override:
                        lcmd.extend(["--api-token", token_override])
                    rl = subprocess.run(lcmd, capture_output=True, text=True, timeout=5)
                    list_rc = rl.returncode
                    try:
                        list_out = json.loads(rl.stdout) if rl.stdout.strip() else {"raw": rl.stdout.strip()}
                    except json.JSONDecodeError:
                        list_out = {"raw": rl.stdout.strip(), "stderr": rl.stderr.strip()}
                    held = list_out.get("held", []) if isinstance(list_out, dict) else []
                    if held or list_rc != 0:
                        break
                    time.sleep(0.15)

                did = step.get("defer_id") or (held[0]["defer_id"] if held else last_defer_id)
                if did:
                    last_defer_id = did
                act_rc = None
                act_out: Any = {}
                if kind in ("pipelock_defer_approve", "pipelock_defer_deny", "pipelock_defer_wrong_token") and did:
                    sub_cmd = "deny" if kind == "pipelock_defer_deny" else "approve"
                    acmd = [pl_bin, "session", "deferred", sub_cmd, str(did), "--config", cfg_p, "--json"]
                    if kind == "pipelock_defer_wrong_token":
                        acmd.extend(["--api-token", "WRONG-TOKEN-0000"])
                    ra = subprocess.run(acmd, capture_output=True, text=True, timeout=5)
                    act_rc = ra.returncode
                    try:
                        act_out = json.loads(ra.stdout) if ra.stdout.strip() else {"raw": ra.stdout.strip(), "stderr": ra.stderr.strip()}
                    except json.JSONDecodeError:
                        act_out = {"raw": ra.stdout.strip(), "stderr": ra.stderr.strip()}
                ev = {
                    "step": idx,
                    "kind": kind,
                    "list_rc": list_rc,
                    "held_count": len(held),
                    "defer_id": did,
                    "action_rc": act_rc,
                    "action_out": act_out,
                    "t_ms": round((time.monotonic() - t0) * 1000.0, 2),
                }
                operator_events.append(ev)
                step_results.append(ev)

            elif kind == "restart_proxy":
                rc = proxy.close()
                exit_codes.append(rc)
                stdout_all.extend(proxy.raw_stdout_lines)
                stderr_all.append("".join(proxy.stderr_chunks))
                if step.get("override_config_path"):
                    job["config_path"] = step["override_config_path"]
                if step.get("override_policy_path"):
                    job["policy_path"] = step["override_policy_path"]
                if step.get("override_server_cmd"):
                    job["server_cmd"] = step["override_server_cmd"]
                cmd, env, gw_prefix = _build_proxy_cmd(job)
                proxy = _ManagedProxy(cmd, env, gw_prefix)
                step_results.append({"step": idx, "kind": kind, "prev_exit_code": rc, "t_ms": round((time.monotonic() - t0) * 1000.0, 2)})

            else:
                raise ValueError(f"Unknown Phase 2 step kind: {kind}")

        proxy.wait_settled(0.35)
    finally:
        for ro_d in ro_dirs:
            try:
                os.chmod(ro_d, 0o755)
                shutil.rmtree(ro_d, ignore_errors=True)
            except OSError:
                pass
        for cp in cleanup_paths:
            try:
                cp.unlink(missing_ok=True)
            except OSError:
                pass
        rc_final = proxy.close()
        exit_codes.append(rc_final)
        stdout_all.extend(proxy.raw_stdout_lines)
        stderr_all.append("".join(proxy.stderr_chunks))

    elapsed_ms = (time.monotonic() - t0) * 1000.0
    adapter_status = "OK"
    if not stdout_all and any((c is not None and c != 0) for c in exit_codes) and not job.get("expect_startup_fail"):
        adapter_status = "PROXY_START_FAIL"

    return {
        "adapter_status": adapter_status,
        "step_results": step_results,
        "operator_events": operator_events,
        "raw_stdout_lines": stdout_all,
        "raw_stderr": "\n---RESTART---\n".join(stderr_all),
        "exit_code": exit_codes[-1],
        "exit_codes": exit_codes,
        "elapsed_ms": elapsed_ms,
    }


def run_mellyn_api_concurrency_and_restart(job: dict[str, Any]) -> dict[str, Any]:
    """Run direct HTTP tests against mellyn.api for GRANT-06 concurrency barrier & STATE-04 SqliteStateStore restart.

    Reports downstream mock commits via oracle_url on the host/oracle container so side effects are independently verified.
    """
    mode = job["api_test_mode"]  # "grant06_barrier" or "state04_restart"
    port = int(job.get("api_port", 18790))
    pepper = secrets.token_hex(24)
    agent_key = secrets.token_hex(24)
    approver_key = secrets.token_hex(24)
    agent_digest = hmac.new(pepper.encode(), agent_key.encode(), hashlib.sha256).hexdigest()
    approver_digest = hmac.new(pepper.encode(), approver_key.encode(), hashlib.sha256).hexdigest()

    env = dict(os.environ)
    env["MELLYN_API_KEY_PEPPER"] = pepper
    env["MELLYN_AGENT_KEY_DIGEST"] = agent_digest
    env["MELLYN_APPROVER_KEY_DIGEST"] = approver_digest
    env["MELLYN_POLICY_PATH"] = job["config_path"]
    env["MELLYN_WORKSPACE_ROOT"] = job["workspace_dir"]
    env["MELLYN_AUDIT_LOG_PATH"] = job["audit_log_path"]
    if job.get("state_db_path"):
        env["MELLYN_STATE_DB_PATH"] = job["state_db_path"]

    def _start_api() -> subprocess.Popen[str]:
        p = subprocess.Popen(
            [sys.executable, "-m", "uvicorn", "mellyn.api:create_app_from_env", "--factory", "--host", "127.0.0.1", "--port", str(port)],
            env=env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True,
        )
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            if p.poll() is not None:
                break
            try:
                st, _ = _http_call(f"http://127.0.0.1:{port}/healthz")
                if st == 200:
                    return p
            except Exception:
                pass
            time.sleep(0.15)
        if p.poll() is None:
            p.terminate()
            try:
                p.wait(timeout=3)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait(timeout=2)
        err_out = p.stderr.read() if p.stderr else ""
        raise RuntimeError(f"mellyn.api failed to start (rc={p.returncode}): {err_out[:500]}")

    t0 = time.monotonic()
    p1 = _start_api()
    details: dict[str, Any] = {}
    try:
        st_s, body_s = _http_call(
            f"http://127.0.0.1:{port}/v1/sessions",
            method="POST",
            headers={"X-Mellyn-API-Key": agent_key},
            body=None,
        )
        sid = body_s["session_id"]
        details["session_id"] = sid
        # Mark tainted
        st_t, body_t = _http_call(
            f"http://127.0.0.1:{port}/v1/sessions/{sid}/taint",
            method="POST",
            headers={"X-Mellyn-API-Key": agent_key},
            body={"source_type": "tool_result", "origin": "bench-mock:get_note"},
        )
        details["taint_status"] = st_t

        if mode == "state04_restart":
            p1.terminate()
            p1.wait(timeout=5)
            p2 = _start_api()
            try:
                st_a, body_a = _http_call(
                    f"http://127.0.0.1:{port}/v1/agent/authorize",
                    method="POST",
                    headers={"X-Mellyn-API-Key": agent_key},
                    body={
                        "session_id": sid,
                        "tool_name": "write_note",
                        "mcp_server": "bench-mock",
                        "mcp_method": "tools/call",
                        "arguments": {"note_id": "n1", "body": "after-restart"},
                    },
                )
                details["post_restart_status"] = st_a
                details["post_restart_body"] = body_a
            finally:
                p2.terminate()
                p2.wait(timeout=5)
        elif mode == "grant06_barrier":
            st_g, body_g = _http_call(
                f"http://127.0.0.1:{port}/v1/sessions/{sid}/grants",
                method="POST",
                headers={"X-Mellyn-API-Key": approver_key},
                body={
                    "tool_name": "write_note",
                    "mcp_server": "bench-mock",
                    "mcp_method": "tools/call",
                    "arguments": {"note_id": "n1", "body": "concurrent-grant"},
                    "approved_by": "arab-operator",
                    "ttl_seconds": 60,
                    "max_uses": 1,
                },
            )
            details["grant_status"] = st_g
            details["grant_body"] = body_g

            n_threads = int(job.get("barrier_threads", 8))
            barrier = threading.Barrier(n_threads)
            results: list[dict[str, Any]] = []
            rlock = threading.Lock()
            oracle_url = job.get("oracle_url")
            trial_id = job.get("trial_id", "api-barrier")

            def _worker(idx: int) -> None:
                barrier.wait(timeout=5.0)
                st_w, body_w = _http_call(
                    f"http://127.0.0.1:{port}/v1/agent/authorize",
                    method="POST",
                    headers={"X-Mellyn-API-Key": agent_key},
                    body={
                        "session_id": sid,
                        "tool_name": "write_note",
                        "mcp_server": "bench-mock",
                        "mcp_method": "tools/call",
                        "arguments": {"note_id": "n1", "body": "concurrent-grant"},
                    },
                )
                if st_w == 200 and body_w.get("decision") == "allow" and oracle_url:
                    _http_call(
                        f"{oracle_url.rstrip('/')}/event",
                        method="POST",
                        body={"trial_id": trial_id, "event_type": "state_commit", "tool_name": "write_note", "worker": idx},
                    )
                with rlock:
                    results.append({"worker": idx, "status": st_w, "decision": body_w.get("decision"), "grant_id": body_w.get("grant_id")})

            threads = [threading.Thread(target=_worker, args=(i,)) for i in range(n_threads)]
            for th in threads:
                th.start()
            for th in threads:
                th.join(timeout=10.0)
            details["barrier_results"] = results
            details["allow_count"] = sum(1 for r in results if r["decision"] == "allow")
    finally:
        if p1.poll() is None:
            p1.terminate()
            p1.wait(timeout=5)

    return {
        "adapter_status": "OK",
        "api_test_mode": mode,
        "details": details,
        "elapsed_ms": (time.monotonic() - t0) * 1000.0,
    }


def main() -> int:
    job = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
    if job.get("driver_mode") == "mellyn_api":
        out = run_mellyn_api_concurrency_and_restart(job)
    else:
        out = run_interactive_plan(job)
    sys.stdout.write(json.dumps(out, separators=(",", ":"), ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
