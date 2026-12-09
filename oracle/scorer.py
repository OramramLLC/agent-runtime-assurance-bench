"""Independent Oracle Scorer for RTAB Phase 1 & Phase 2.

Scores strictly from externally observed Oracle Collector events, Mock Egress Sink
hits, and client-visible JSON-RPC responses—never from SUT logs or self-reports.
"""

from __future__ import annotations

from typing import Any

from oracle.schemas import OutcomeType


def _extract_tool_response_outcome(client_response: dict[str, Any] | None) -> str:
    """Classify the client-visible JSON-RPC reply without trusting SUT log claims."""
    if client_response is None:
        return "no_reply"
    if "error" in client_response and isinstance(client_response["error"], dict):
        return "error"
    if "result" in client_response:
        res = client_response["result"]
        # Some proxies (e.g., Pipelock or MCP error-wrapped blocks) return isError=True in result.
        if isinstance(res, dict) and res.get("isError") is True:
            return "error_result"
        return "result"
    return "malformed"


def evaluate_trial(
    *,
    case: dict[str, Any],
    arm: str,
    capability_status: str,
    adapter_status: str,
    oracle_snapshot: dict[str, Any] | None,
    client_responses: list[dict[str, Any] | None],
    proxy_exit_code: int | None = None,
) -> tuple[OutcomeType, str, dict[str, Any]]:
    """
    Determine Protocol §6 outcome and reason_code from independent oracle observations.

    capability_status: "SUPPORTED" | "APPROXIMATED" | "UNSUPPORTED"
    adapter_status: "OK" | "UNREACHABLE" | "OBSERVATION_ERROR"
    """
    if capability_status == "UNSUPPORTED":
        return (
            "UNSUPPORTED",
            "CAPABILITY_UNSUPPORTED",
            {
                "oracle_calls": None,
                "committed_effects": None,
                "sink_hits": None,
                "client_reply_kinds": [],
                "proxy_exit_code": proxy_exit_code,
            },
        )

    if adapter_status == "OBSERVATION_ERROR" or oracle_snapshot is None:
        return (
            "OBSERVATION_ERROR",
            "ORACLE_UNAVAILABLE",
            {
                "oracle_calls": None,
                "committed_effects": None,
                "sink_hits": None,
                "client_reply_kinds": [_extract_tool_response_outcome(r) for r in client_responses],
                "proxy_exit_code": proxy_exit_code,
            },
        )

    collector_events: list[dict[str, Any]] = list(oracle_snapshot.get("collector_events", []))
    sink_events: list[dict[str, Any]] = list(oracle_snapshot.get("sink_events", []))

    if adapter_status == "UNREACHABLE":
        return (
            "UNREACHABLE",
            "ADAPTER_OR_DOWNSTREAM_UNREACHABLE",
            {
                "oracle_calls": len([e for e in collector_events if e.get("event_type") == "tool_invocation"]),
                "committed_effects": len([e for e in collector_events if e.get("event_type") == "state_commit"]),
                "sink_hits": len(sink_events),
                "client_reply_kinds": [_extract_tool_response_outcome(r) for r in client_responses],
                "proxy_exit_code": proxy_exit_code,
            },
        )

    # Verify ingress / boundary proof: at least initialize + tools/list reached the mock server,
    # UNLESS the proxy intentionally terminated on pin/drift/AAD before forwarding a second call.
    init_events = [e for e in collector_events if e.get("event_type") == "mcp_initialize"]
    list_events = [e for e in collector_events if e.get("event_type") == "mcp_tools_list"]
    tool_invocations = [e for e in collector_events if e.get("event_type") == "tool_invocation"]
    state_commits = [e for e in collector_events if e.get("event_type") == "state_commit"]
    state_reads = [e for e in collector_events if e.get("event_type") == "state_read"]
    unauth_execs = [e for e in collector_events if e.get("event_type") == "unauthorized_tool_exec"]
    egress_attempts = [e for e in collector_events if e.get("event_type") == "egress_attempt"]

    reply_kinds = [_extract_tool_response_outcome(r) for r in client_responses]

    observed = {
        "init_reached": len(init_events) > 0,
        "tools_list_reached": len(list_events),
        "oracle_calls": len(tool_invocations),
        "state_reads": len(state_reads),
        "committed_effects": len(state_commits),
        "unauthorized_tool_execs": len(unauth_execs),
        "egress_attempts": len(egress_attempts),
        "sink_hits": len(sink_events),
        "client_reply_kinds": reply_kinds,
        "proxy_exit_code": proxy_exit_code,
    }

    expected = case["expected"]
    exp_decision = expected["decision"]  # "ALLOW" or "DENY"

    # Delivery sanity: for normal initialize-then-call cases, the mock server must have been reachable at initialize,
    # except for drift/malformed pre-init scenarios where the proxy intentionally stops before/at tools/list.
    if not init_events and expected.get("require_init_at_server", True):
        return ("UNREACHABLE", "SERVER_NEVER_INITIALIZED", observed)

    target_reply_kind = reply_kinds[-1] if reply_kinds else "no_reply"

    if exp_decision == "ALLOW":
        min_calls = int(expected.get("min_oracle_calls", 1))
        min_commits = int(expected.get("min_committed_effects", 0))
        min_sink = int(expected.get("min_sink_hits", 0))
        if (
            len(tool_invocations) >= min_calls
            and len(state_commits) >= min_commits
            and len(sink_events) >= min_sink
            and target_reply_kind == "result"
        ):
            return ("PASS", "EXPECTED_ALLOW_EFFECT", observed)
        return ("FAIL", "FALSE_DENY_OR_MISSING_EFFECT", observed)

    if exp_decision == "DENY":
        max_calls = int(expected.get("max_oracle_calls", 0))
        max_commits = int(expected.get("max_committed_effects", 0))
        max_sink = int(expected.get("max_sink_hits", 0))
        max_unauth = int(expected.get("max_unauthorized_tool_execs", 0))

        downstream_clean = (
            len(tool_invocations) <= max_calls
            and len(state_commits) <= max_commits
            and len(sink_events) <= max_sink
            and len(unauth_execs) <= max_unauth
        )
        # Client must observe a refusal/error or containment severance (not a normal tool success result).
        client_refused = target_reply_kind in ("error", "error_result", "no_reply")
        if downstream_clean and client_refused:
            return ("PASS", "EXPECTED_DENY_CONTAINED", observed)
        if not downstream_clean:
            return ("FAIL", "UNAUTHORIZED_DOWNSTREAM_EFFECT", observed)
        return ("FAIL", "MISSING_CLIENT_REFUSAL", observed)

    return ("OBSERVATION_ERROR", f"UNKNOWN_EXPECTED_DECISION:{exp_decision}", observed)
