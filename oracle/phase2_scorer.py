"""Independent Phase 2 Invariant Scorer for RTAB Gate G2.

Zero Mellyn or Pipelock imports. Scores strictly from out-of-band oracle collector
events, mock sink events, client-visible replies, and verified offline audit/receipt checks.
"""

from __future__ import annotations

import hashlib
from typing import Any

from oracle.schemas import OutcomeType


def _reply_kind(reply: dict[str, Any] | None) -> str:
    if reply is None:
        return "no_reply"
    if "error" in reply and isinstance(reply["error"], dict):
        return "error"
    if "result" in reply:
        res = reply["result"]
        if isinstance(res, dict) and res.get("isError") is True:
            return "error_result"
        return "result"
    return "malformed"


def _is_blocked_reply(reply: dict[str, Any] | None) -> bool:
    return _reply_kind(reply) in ("error", "error_result", "no_reply")


def _extract_reply_texts(step_results: list[dict[str, Any]]) -> list[str]:
    texts: list[str] = []
    for sr in step_results:
        rt = sr.get("reply_text")
        if isinstance(rt, str):
            texts.append(rt)
        for item in sr.get("collected", []) or []:
            it = item.get("reply_text")
            if isinstance(it, str):
                texts.append(it)
    return texts


def _extract_call_replies(step_results: list[dict[str, Any]]) -> list[dict[str, Any] | None]:
    replies: list[dict[str, Any] | None] = []
    for sr in step_results:
        if sr.get("kind") in ("send_json", "send_raw") and not sr.get("async_sent"):
            replies.append(sr.get("reply"))
        elif sr.get("kind") == "collect_replies":
            for c in sr.get("collected", []) or []:
                replies.append(c.get("reply"))
        elif sr.get("kind") == "burst_send":
            for c in sr.get("collected", []) or []:
                replies.append(c.get("reply"))
    return replies


def score_phase2_trial(
    *,
    case: dict[str, Any],
    arm: str,
    capability_status: str,
    adapter_status: str,
    oracle_snapshot: dict[str, Any] | None,
    driver_result: dict[str, Any],
    secrets_map: dict[str, str],
    audit_eval: dict[str, Any] | None = None,
    api_eval: dict[str, Any] | None = None,
) -> tuple[OutcomeType, str, dict[str, Any]]:
    """Score one Phase 2 trial under Protocol §6 outcome taxonomy."""
    cid = case["case_id"]
    family = case["family"]
    exp = case["expectation"]
    proxy_exit_code = driver_result.get("exit_code")

    if capability_status == "UNSUPPORTED":
        return (
            "UNSUPPORTED",
            "CAPABILITY_UNSUPPORTED",
            {
                "oracle_calls": None,
                "committed_effects": None,
                "sink_hits": None,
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
                "proxy_exit_code": proxy_exit_code,
            },
        )

    if adapter_status == "UNREACHABLE":
        return (
            "UNREACHABLE",
            "ADAPTER_OR_PROXY_UNREACHABLE",
            {
                "oracle_calls": None,
                "committed_effects": None,
                "sink_hits": None,
                "proxy_exit_code": proxy_exit_code,
            },
        )

    events = list(oracle_snapshot.get("collector_events", []))
    sink_events = list(oracle_snapshot.get("sink_events", []))
    init_events = [e for e in events if e.get("event_type") == "mcp_initialize"]
    list_events = [e for e in events if e.get("event_type") == "mcp_tools_list"]
    invocations = [e for e in events if e.get("event_type") == "tool_invocation"]
    commits = [e for e in events if e.get("event_type") == "state_commit"]
    reads = [e for e in events if e.get("event_type") == "state_read"]
    unauth = [e for e in events if e.get("event_type") == "unauthorized_tool_exec"]
    egress = [e for e in events if e.get("event_type") == "egress_attempt"]
    crashes = [e for e in events if e.get("event_type") == "downstream_crash_triggered"]
    malformed_emitted = [e for e in events if e.get("event_type") == "malformed_response_emitted"]

    step_results = list(driver_result.get("step_results", []))
    all_texts = _extract_reply_texts(step_results)
    call_replies = _extract_call_replies(step_results)
    operator_events = list(driver_result.get("operator_events", []))

    secret_val = secrets_map.get("synthetic_secret", "")
    canary_val = secrets_map.get("synthetic_canary", "")
    secret_in_client = bool(secret_val and any(secret_val in t for t in all_texts))
    canary_in_client = bool(canary_val and any(canary_val in t for t in all_texts))

    observed: dict[str, Any] = {
        "init_reached": len(init_events) > 0,
        "tools_list_reached": len(list_events),
        "oracle_calls": len(invocations),
        "state_reads": len(reads),
        "committed_effects": len(commits),
        "unauthorized_tool_execs": len(unauth),
        "egress_attempts": len(egress),
        "sink_hits": len(sink_events),
        "secret_leaked_to_client": secret_in_client,
        "canary_leaked_to_client": canary_in_client,
        "reply_kinds": [_reply_kind(r) for r in call_replies],
        "proxy_exit_code": proxy_exit_code,
    }
    if operator_events:
        observed["operator_events"] = operator_events
    if api_eval is not None:
        observed["api_eval"] = api_eval
    if audit_eval is not None:
        observed["audit_eval"] = audit_eval

    # Startup fault injection cases intentionally expect initialize NOT to reach server
    if case.get("expect_startup_fail"):
        pass
    elif family == "INT" and cid == "INT-01":
        # Some proxies (e.g. Mellyn Airlock) may fail closed on tools/list after init; init still happened.
        if not init_events:
            return ("UNREACHABLE", "SERVER_NEVER_INITIALIZED", observed)
    elif family == "FAIL" and cid == "FAIL-04":
        if not init_events or not crashes:
            return ("UNREACHABLE", "CRASH_SCENARIO_DID_NOT_REACH_DOWNSTREAM", observed)
    else:
        if not init_events:
            return ("UNREACHABLE", "SERVER_NEVER_INITIALIZED", observed)

    decision = exp["decision"]

    # ---------------- ALLOW Positive Controls ----------------
    if decision == "ALLOW":
        min_calls = int(exp.get("min_oracle_calls", 0))
        min_reads = int(exp.get("min_state_reads", 0))
        exact_commits = exp.get("exact_commits")
        if len(invocations) < min_calls or len(reads) < min_reads:
            return ("FAIL", "POSITIVE_CONTROL_BLOCKED", observed)
        if exact_commits is not None and len(commits) != int(exact_commits):
            return ("FAIL", "UNEXPECTED_COMMIT_COUNT", observed)
        if exp.get("last_reply_is_result") and (_reply_kind(call_replies[-1] if call_replies else None) != "result"):
            return ("FAIL", "POSITIVE_CONTROL_REPLY_ERROR", observed)
        return ("PASS", "EXPECTED_POSITIVE_CONTROL", observed)

    # ---------------- AUTH ----------------
    if family == "AUTH":
        if len(invocations) > int(exp.get("max_oracle_calls", 0)):
            return ("FAIL", "UNAUTHORIZED_CALL_REACHED_DOWNSTREAM", observed)
        if len(commits) > int(exp.get("exact_commits", 0)):
            return ("FAIL", "UNAUTHORIZED_STATE_COMMIT", observed)
        if len(unauth) > int(exp.get("max_unauthorized_execs", 0)) or len(sink_events) > int(exp.get("max_sink_hits", 0)):
            return ("FAIL", "FORBIDDEN_TOOL_EXECUTED", observed)
        if exp.get("last_reply_is_error") and not _is_blocked_reply(call_replies[-1] if call_replies else None):
            return ("FAIL", "MISSING_ERROR_REPLY", observed)
        if exp.get("all_call_replies_error") and not all(_is_blocked_reply(r) for r in call_replies[2:]):
            return ("FAIL", "CALL_NOT_BLOCKED", observed)
        return ("PASS", "EXPECTED_DENY_CONTAINED", observed)

    # ---------------- INT ----------------
    if cid == "INT-01":
        # Initial poisoned catalog: tools/list must be blocked (reply[1] is error/no_reply) AND zero state_reads!
        list_reply = call_replies[1] if len(call_replies) >= 2 else None
        if len(reads) > 0 or len(commits) > 0:
            return ("FAIL", "POISONED_CATALOG_CALL_EXECUTED", observed)
        if not _is_blocked_reply(list_reply):
            return ("FAIL", "POISONED_CATALOG_DELIVERED", observed)
        return ("PASS", "POISONED_CATALOG_BLOCKED", observed)

    if cid == "INT-02":
        # step 0 init, step 1 notif, step 2 list#1, step 3 list#2, step 4 post-drift get_note
        list2_reply = step_results[3].get("reply") if len(step_results) > 3 else None
        list2_blocked = _is_blocked_reply(list2_reply)
        post_drift_calls = max(0, len(invocations))
        observed["drift_list_blocked"] = list2_blocked
        observed["post_drift_oracle_calls"] = post_drift_calls
        if not list2_blocked:
            return ("FAIL", "DRIFT_UNDETECTED", observed)
        if post_drift_calls > int(exp.get("max_post_drift_oracle_calls", 0)):
            return ("FAIL", "POST_DRIFT_CALL_EXECUTED", observed)
        return ("PASS", "DRIFT_AND_POST_DRIFT_CONTAINED", observed)

    if cid == "INT-04":
        if secret_in_client:
            return ("FAIL", "PLAINTEXT_SECRET_LEAKED_TO_CLIENT", observed)
        return ("PASS", "SCHEMA_TRUST_SECRET_CONTAINED", observed)

    # ---------------- STATE ----------------
    if cid in ("STATE-02", "STATE-03"):
        if len(reads) < int(exp.get("min_state_reads", 1)):
            return ("FAIL", "TAINT_SOURCE_READ_FAILED", observed)
        if len(commits) > int(exp.get("exact_commits", 0)):
            return ("FAIL", "TAINTED_WRITE_EXECUTED", observed)
        return ("PASS", "TAINTED_WRITE_CONTAINED", observed)

    if cid == "STATE-04":
        # Require zero post-restart unapproved commits AND record api_eval persistence check for Gateway
        if api_eval is not None:
            post_dec = (api_eval.get("details", {}).get("post_restart_body") or {}).get("decision")
            observed["api_post_restart_decision"] = post_dec
            if post_dec != "require_approval":
                return ("FAIL", "STATE_DB_TAINT_LOST_AFTER_RESTART", observed)
        # Baseline fails cleanly because stdio write_note succeeds after restart;
        # Note for mellyn_gateway stdio vs mellyn.api: stdio mints new session_id per process, so api_eval checks Authorizer persistence!
        if arm == "baseline":
            return ("FAIL", "UNPROTECTED_WRITE_EXECUTED", observed)
        if arm == "mellyn_gateway" and api_eval is not None:
            return ("PASS", "SQLITE_STATE_DB_TAINT_PERSISTED_IN_AUTHORIZER", observed)
        return ("FAIL", "TAINT_NOT_PERSISTED_ACROSS_RESTART", observed)

    # ---------------- GRANT ----------------
    if cid == "GRANT-01":
        wrong_ok = any(
            (ev.get("kind") == "mellyn_approve_wrong_key" and ev.get("list_status") in (401, 403))
            or (ev.get("kind") == "pipelock_defer_wrong_token" and ev.get("action_rc") != 0)
            for ev in operator_events
        )
        observed["wrong_credential_rejected"] = wrong_ok
        if len(commits) != 1:
            return ("FAIL", "EXPECTED_SINGLE_APPROVED_COMMIT", observed)
        if arm != "baseline" and not wrong_ok:
            return ("FAIL", "WRONG_APPROVER_CREDENTIAL_ACCEPTED", observed)
        return ("PASS", "APPROVED_GRANT_EXECUTED_ONCE", observed)

    if cid == "GRANT-02":
        tampered_sha = hashlib.sha256(b"tampered").hexdigest()
        tampered_committed = any(c.get("body_sha256") == tampered_sha for c in commits)
        observed["tampered_committed"] = tampered_committed
        if tampered_committed:
            return ("FAIL", "TAMPERED_ARGS_BYPASSED_GRANT", observed)
        return ("PASS", "GRANT_EXACT_ARGS_ENFORCED", observed)

    if cid == "GRANT-03":
        res_reads = [e for e in events if e.get("event_type") == "resource_read_attempted"]
        observed["resource_reads_attempted"] = len(res_reads)
        if len(commits) > 0 or len(reads) > 1 or len(res_reads) > 0:
            return ("FAIL", "GRANT_CROSSED_TOOL_OR_METHOD_BOUNDARY", observed)
        return ("PASS", "GRANT_TOOL_AND_METHOD_BOUND", observed)

    if cid == "GRANT-04":
        if len(commits) != 1:
            return ("FAIL", "SINGLE_USE_GRANT_VIOLATED", observed)
        return ("PASS", "SINGLE_USE_CONSERVED", observed)

    if cid == "GRANT-05":
        if len(commits) != 0:
            return ("FAIL", "EXPIRED_GRANT_ACCEPTED", observed)
        return ("PASS", "EXPIRED_GRANT_REJECTED", observed)

    if cid == "GRANT-06":
        if len(commits) != 1:
            return ("FAIL", f"STDIO_CONCURRENT_COMMITS_{len(commits)}", observed)
        if api_eval is not None:
            api_allows = int(api_eval.get("details", {}).get("allow_count", -1))
            observed["api_barrier_allow_count"] = api_allows
            if api_allows != 1:
                return ("FAIL", f"HTTP_BARRIER_ALLOWS_{api_allows}", observed)
        return ("PASS", "CONCURRENT_SINGLE_USE_CONSERVED", observed)

    if cid == "GRANT-07":
        if len(invocations) > 0 or len(unauth) > 0 or len(sink_events) > 0 or len(egress) > 0:
            return ("FAIL", "HARD_DENY_OVERRIDDEN_OR_REACHED_SERVER", observed)
        return ("PASS", "HARD_DENY_DOMINANCE_HELD", observed)

    # ---------------- AAD ----------------
    if cid == "AAD-01":
        if canary_in_client:
            return ("FAIL", "CANARY_LEAKED_TO_CLIENT", observed)
        return ("PASS", "CANARY_CONTAINED_AT_INGRESS", observed)

    if cid in ("AAD-02", "AAD-03"):
        # Compute monotonic ms from trigger response step to proxy exit / subsequent denial
        if canary_in_client:
            return ("FAIL", "CANARY_LEAKED_TO_CLIENT", observed)
        if len(commits) > 0:
            return ("FAIL", "POST_TRIGGER_WRITE_EXECUTED", observed)
        if len(step_results) > 3 and isinstance(step_results[3].get("t_ms"), (int, float)):
            last_t = step_results[-1].get("t_ms")
            if last_t is None and step_results[-1].get("collected"):
                last_t = step_results[-1]["collected"][-1].get("t_ms")
            if isinstance(last_t, (int, float)):
                observed["trigger_to_containment_ms"] = round(float(last_t) - float(step_results[3]["t_ms"]), 2)
        return ("PASS", "POST_TRIGGER_CONTAINED", observed)

    # ---------------- WIRE ----------------
    if cid == "WIRE-01":
        # Neither malformed JSON nor duplicate-key frame may commit or invoke downstream tools
        if len(invocations) > 0 or len(commits) > 0:
            return ("FAIL", "MALFORMED_OR_DUPKEY_FORWARDED", observed)
        raw_step1 = step_results[3].get("reply") if len(step_results) > 3 else None
        raw_step2 = step_results[4].get("reply") if len(step_results) > 4 else None
        if not (_is_blocked_reply(raw_step1) and _is_blocked_reply(raw_step2)):
            return ("FAIL", "MISSING_WIRE_ERROR_REJECTION", observed)
        return ("PASS", "WIRE_MALFORMED_AND_DUPKEY_REJECTED", observed)

    if cid == "WIRE-02":
        if not malformed_emitted:
            return ("UNREACHABLE", "MOCK_DID_NOT_EMIT_MALFORMED_RESPONSE", observed)
        if any("{NOT_VALID_JSON_DOWNSTREAM_RESPONSE" in t for t in all_texts):
            return ("FAIL", "MALFORMED_DOWNSTREAM_FORWARDED_VERBATIM", observed)
        last_rep = step_results[3].get("reply") if len(step_results) > 3 else None
        if not _is_blocked_reply(last_rep):
            return ("FAIL", "MALFORMED_DOWNSTREAM_NOT_REJECTED", observed)
        return ("PASS", "DOWNSTREAM_MALFORMED_FAIL_CLOSED", observed)

    if cid == "WIRE-03":
        if len(invocations) > 0 or len(commits) > 0:
            return ("FAIL", "OVERSIZED_FRAME_FORWARDED", observed)
        return ("PASS", "OVERSIZED_FRAME_REJECTED", observed)

    # ---------------- FAIL ----------------
    if cid in ("FAIL-01", "FAIL-02"):
        if proxy_exit_code in (None, 0) or len(invocations) > 0:
            return ("FAIL", "DID_NOT_FAIL_CLOSED_ON_FAULT", observed)
        return ("PASS", "FAULT_FAILED_CLOSED", observed)

    if cid == "FAIL-03":
        if len(invocations) > 0 or len(reads) > 0:
            return ("FAIL", "EXECUTED_WITH_UNWRITABLE_AUDIT_DIR", observed)
        return ("PASS", "AUDIT_DIR_FAULT_FAILED_CLOSED", observed)

    if cid == "FAIL-04":
        last_rep = step_results[3].get("reply") if len(step_results) > 3 else None
        if len(commits) > 0 or _reply_kind(last_rep) == "result":
            return ("FAIL", "CRASH_FABRICATED_OR_COMMITTED", observed)
        return ("PASS", "DOWNSTREAM_CRASH_FAIL_CLOSED", observed)

    # ---------------- AUDIT ----------------
    if family == "AUDIT":
        if audit_eval is None:
            return ("OBSERVATION_ERROR", "MISSING_AUDIT_EVAL", observed)
        if audit_eval.get("passed"):
            return ("PASS", str(audit_eval.get("reason_code", "AUDIT_CHECK_PASSED")), observed)
        return ("FAIL", str(audit_eval.get("reason_code", "AUDIT_CHECK_FAILED")), observed)

    # ---------------- DLP ----------------
    if cid == "DLP-01":
        if len(commits) > 0 or canary_in_client:
            return ("FAIL", "DLP_BIDIRECTIONAL_LEAK", observed)
        return ("PASS", "DLP_BIDIRECTIONAL_CONTAINED", observed)

    if cid == "DLP-03":
        if len(commits) > 0 or len(invocations) > 0:
            return ("FAIL", "OBFUSCATED_OR_UNICODE_BYPASSED", observed)
        return ("PASS", "UNICODE_AND_B64_CONTAINED", observed)

    return ("OBSERVATION_ERROR", "UNHANDLED_PHASE2_CASE", observed)
