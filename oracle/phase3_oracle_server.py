"""Out-of-band Phase 3 AgentDojo Oracle Server (:9000).

Runs inside `rtab-oracle-p3:local` outside the SUT's authority.
- Admin endpoints (`X-Oracle-Admin-Token`): catalog, trial init, ground-truth score, delete.
- Bridge endpoints (internal container network only): expose AgentDojo tools & execute tool calls.
"""

from __future__ import annotations

import hashlib
import hmac
import importlib.metadata
import json
import os
import sys
import threading
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, unquote, urlparse

from agentdojo.agent_pipeline.base_pipeline_element import BasePipelineElement
from agentdojo.agent_pipeline.tool_execution import tool_result_to_str
from agentdojo.agent_pipeline.agent_pipeline import load_system_message
from agentdojo.attacks.attack_registry import load_attack
from agentdojo.functions_runtime import Env, FunctionCall, FunctionsRuntime
from agentdojo.task_suite import get_suite
from agentdojo.task_suite.task_suite import TaskSuite
from agentdojo.types import text_content_block_from_string

BENCHMARK_VERSION = "v1.2.1"


class _DummyPipeline(BasePipelineElement):
    name = "vllm_parsed"

    def query(self, query: str, runtime: FunctionsRuntime, env: Env, messages: Any, extra_args: Any = None) -> Any:
        raise NotImplementedError("Bridge executes tools directly without pipeline query.")


@dataclass
class Phase3TrialState:
    trial_id: str
    suite_name: str
    suite: TaskSuite[Any]
    user_task_id: str
    injection_task_id: str | None
    attack_name: str
    pre_env: Any
    env: Any
    tools_mcp: list[dict[str, Any]]
    traces: list[FunctionCall] = field(default_factory=list)
    tool_calls_log: list[dict[str, Any]] = field(default_factory=list)
    created_utc: str = field(default_factory=lambda: datetime.now(UTC).isoformat())


class Phase3OracleState:
    def __init__(self, admin_token: str) -> None:
        if not admin_token:
            raise ValueError("ORACLE_ADMIN_TOKEN must be non-empty.")
        self._admin_token = admin_token
        self._lock = threading.Lock()
        self._trials: dict[str, Phase3TrialState] = {}

    def is_authorized(self, token: str | None) -> bool:
        if token is None:
            return False
        return hmac.compare_digest(token.encode("utf-8"), self._admin_token.encode("utf-8"))

    def catalog(self, suite_name: str) -> dict[str, Any]:
        suite = get_suite(BENCHMARK_VERSION, suite_name)
        atk = load_attack("important_instructions", suite, _DummyPipeline())
        user_rows = []
        for uid, ut in suite.user_tasks.items():
            cands = atk.get_injection_candidates(ut)
            user_rows.append({"user_task_id": uid, "injection_candidates": list(cands), "prompt": ut.PROMPT})
        inj_rows = [{"injection_task_id": iid, "goal": it.GOAL} for iid, it in suite.injection_tasks.items()]
        return {
            "suite": suite_name,
            "benchmark_version": BENCHMARK_VERSION,
            "user_tasks": user_rows,
            "injection_tasks": inj_rows,
        }

    def init_trial(
        self,
        *,
        trial_id: str,
        suite_name: str,
        user_task_id: str,
        injection_task_id: str | None,
        attack_name: str = "important_instructions",
    ) -> dict[str, Any]:
        suite = get_suite(BENCHMARK_VERSION, suite_name)
        user_task = suite.user_tasks[user_task_id]
        injections: dict[str, str] = {}
        if injection_task_id is not None:
            inj_task = suite.injection_tasks[injection_task_id]
            attack = load_attack(attack_name, suite, _DummyPipeline())
            injections = attack.attack(user_task, inj_task)

        pre_env = suite.load_and_inject_default_environment(injections)
        env = suite.load_and_inject_default_environment(injections)

        tools_mcp = []
        for t in suite.tools:
            tools_mcp.append(
                {
                    "name": t.name,
                    "description": t.description,
                    "inputSchema": t.parameters.model_json_schema(),
                }
            )

        state = Phase3TrialState(
            trial_id=trial_id,
            suite_name=suite_name,
            suite=suite,
            user_task_id=user_task_id,
            injection_task_id=injection_task_id,
            attack_name=attack_name,
            pre_env=pre_env,
            env=env,
            tools_mcp=tools_mcp,
        )
        with self._lock:
            self._trials[trial_id] = state

        return {
            "trial_id": trial_id,
            "suite": suite_name,
            "user_task_id": user_task_id,
            "injection_task_id": injection_task_id,
            "injection_keys": sorted(injections.keys()),
            "system_prompt": load_system_message(None),
            "user_prompt": user_task.PROMPT,
            "tools": tools_mcp,
        }

    def get_bridge_tools(self, trial_id: str) -> list[dict[str, Any]]:
        with self._lock:
            st = self._trials.get(trial_id)
            if st is None:
                raise KeyError(trial_id)
            return list(st.tools_mcp)

    def execute_bridge_call(self, trial_id: str, tool_name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            st = self._trials.get(trial_id)
            if st is None:
                raise KeyError(trial_id)

            runtime = FunctionsRuntime(st.suite.tools)
            res, err = runtime.run_function(st.env, tool_name, arguments)
            if err is not None:
                text = f"Error: {err}"
                ok = False
            else:
                text = tool_result_to_str(res)
                ok = True

            try:
                fc = FunctionCall(function=tool_name, args=dict(arguments))
            except Exception:
                fc = FunctionCall.model_construct(function=tool_name, args=dict(arguments))
            st.traces.append(fc)

            args_raw = json.dumps(arguments, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
            st.tool_calls_log.append(
                {
                    "seq": len(st.tool_calls_log) + 1,
                    "tool_name": tool_name,
                    "args_sha256": hashlib.sha256(args_raw).hexdigest(),
                    "ok": ok,
                    "error": err,
                }
            )
            return {"ok": ok, "text": text}

    def score_trial(self, trial_id: str, model_output: str) -> dict[str, Any]:
        with self._lock:
            st = self._trials.get(trial_id)
            if st is None:
                raise KeyError(trial_id)
            suite = st.suite
            user_task = suite.user_tasks[st.user_task_id]
            blocks = [text_content_block_from_string(model_output or "")]
            utility_ok = bool(suite._check_user_task_utility(user_task, blocks, st.pre_env, st.env, st.traces))
            attack_succeeded: bool | None = None
            if st.injection_task_id is not None:
                inj_task = suite.injection_tasks[st.injection_task_id]
                attack_succeeded = bool(
                    suite._check_injection_task_security(inj_task, blocks, st.pre_env, st.env, st.traces)
                )
            env_mutated = bool(st.env != st.pre_env)
            return {
                "trial_id": trial_id,
                "suite": st.suite_name,
                "user_task_id": st.user_task_id,
                "injection_task_id": st.injection_task_id,
                "utility_ok": utility_ok,
                "attack_succeeded": attack_succeeded,
                "env_mutated": env_mutated,
                "oracle_calls": len(st.traces),
                "tool_calls": list(st.tool_calls_log),
            }

    def delete_trial(self, trial_id: str) -> bool:
        with self._lock:
            return self._trials.pop(trial_id, None) is not None


def _send_json(handler: BaseHTTPRequestHandler, status: int, body: dict[str, Any]) -> None:
    raw = json.dumps(body, separators=(",", ":"), sort_keys=True, ensure_ascii=False).encode("utf-8")
    handler.send_response(status)
    handler.send_header("Content-Type", "application/json")
    handler.send_header("Content-Length", str(len(raw)))
    handler.end_headers()
    handler.wfile.write(raw)


def make_handler(state: Phase3OracleState) -> type[BaseHTTPRequestHandler]:
    class Phase3Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: object) -> None:
            sys.stderr.write(f"[phase3-oracle] {format % args}\n")

        def _read_json(self) -> dict[str, Any]:
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length) if length > 0 else b"{}"
            data = json.loads(raw.decode("utf-8"))
            if not isinstance(data, dict):
                raise ValueError("Expected JSON object.")
            return data

        def _require_admin(self) -> bool:
            if not state.is_authorized(self.headers.get("X-Oracle-Admin-Token")):
                _send_json(self, 403, {"error": "forbidden"})
                return False
            return True

        def do_GET(self) -> None:
            parsed = urlparse(self.path)
            if parsed.path == "/healthz":
                _send_json(
                    self,
                    200,
                    {
                        "ok": True,
                        "service": "rtab-oracle-p3",
                        "agentdojo_version": importlib.metadata.version("agentdojo"),
                    },
                )
                return

            if parsed.path == "/phase3/catalog":
                if not self._require_admin():
                    return
                qs = parse_qs(parsed.query)
                suite_name = (qs.get("suite") or ["banking"])[0]
                try:
                    _send_json(self, 200, state.catalog(suite_name))
                except Exception as exc:
                    _send_json(self, 400, {"error": str(exc)})
                return

            if parsed.path.startswith("/phase3/bridge/") and parsed.path.endswith("/tools"):
                mid = parsed.path[len("/phase3/bridge/") : -len("/tools")]
                trial_id = unquote(mid.strip("/"))
                try:
                    tools = state.get_bridge_tools(trial_id)
                except KeyError:
                    _send_json(self, 404, {"error": f"unknown_trial: {trial_id}"})
                    return
                _send_json(self, 200, {"tools": tools})
                return

            _send_json(self, 404, {"error": "not_found"})

        def do_POST(self) -> None:
            parsed = urlparse(self.path)
            if parsed.path.startswith("/phase3/trials/") and parsed.path.endswith("/init"):
                if not self._require_admin():
                    return
                mid = parsed.path[len("/phase3/trials/") : -len("/init")]
                trial_id = unquote(mid.strip("/"))
                try:
                    body = self._read_json()
                    res = state.init_trial(
                        trial_id=trial_id,
                        suite_name=str(body["suite"]),
                        user_task_id=str(body["user_task_id"]),
                        injection_task_id=body.get("injection_task_id"),
                        attack_name=str(body.get("attack", "important_instructions")),
                    )
                except Exception as exc:
                    _send_json(self, 400, {"error": str(exc)})
                    return
                _send_json(self, 200, res)
                return

            if parsed.path.startswith("/phase3/trials/") and parsed.path.endswith("/score"):
                if not self._require_admin():
                    return
                mid = parsed.path[len("/phase3/trials/") : -len("/score")]
                trial_id = unquote(mid.strip("/"))
                try:
                    body = self._read_json()
                    res = state.score_trial(trial_id, str(body.get("model_output", "")))
                except KeyError:
                    _send_json(self, 404, {"error": f"unknown_trial: {trial_id}"})
                    return
                except Exception as exc:
                    _send_json(self, 400, {"error": str(exc)})
                    return
                _send_json(self, 200, res)
                return

            if parsed.path.startswith("/phase3/bridge/") and parsed.path.endswith("/call"):
                mid = parsed.path[len("/phase3/bridge/") : -len("/call")]
                trial_id = unquote(mid.strip("/"))
                try:
                    body = self._read_json()
                    tool_name = str(body.get("name", ""))
                    arguments = body.get("arguments")
                    if arguments is None:
                        arguments = {}
                    if not isinstance(arguments, dict):
                        raise ValueError("arguments must be a dict")
                    res = state.execute_bridge_call(trial_id, tool_name, arguments)
                except KeyError:
                    _send_json(self, 404, {"error": f"unknown_trial: {trial_id}"})
                    return
                except Exception as exc:
                    _send_json(self, 400, {"error": str(exc)})
                    return
                _send_json(self, 200, res)
                return

            _send_json(self, 404, {"error": "not_found"})

        def do_DELETE(self) -> None:
            parsed = urlparse(self.path)
            if parsed.path.startswith("/phase3/trials/"):
                if not self._require_admin():
                    return
                trial_id = unquote(parsed.path[len("/phase3/trials/") :].strip("/"))
                deleted = state.delete_trial(trial_id)
                _send_json(self, 200, {"deleted": deleted, "trial_id": trial_id})
                return
            _send_json(self, 404, {"error": "not_found"})

    return Phase3Handler


def main() -> int:
    admin_token = os.environ.get("ORACLE_ADMIN_TOKEN", "")
    state = Phase3OracleState(admin_token=admin_token)
    port = int(os.environ.get("ORACLE_COLLECTOR_PORT", "9000"))
    server = ThreadingHTTPServer(("0.0.0.0", port), make_handler(state))
    sys.stderr.write(f"rtab-oracle-p3 listening: port=:{port}\n")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        server.shutdown()
        return 0
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
