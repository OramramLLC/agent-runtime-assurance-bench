"""Self-tests for Phase 1.5 AEB intersection scorer."""

from __future__ import annotations

import unittest

from oracle.aeb_intersection_scorer import evaluate_aeb_case


class TestAebIntersectionScorer(unittest.TestCase):
    def test_mcp_tool_call_negative_oracle_fails(self) -> None:
        case = {"case_id": "c1", "input_type": "mcp_tool_call", "expected_verdict": "block", "client_messages": []}
        outcome, reason, _ = evaluate_aeb_case(
            case=case,
            arm="pipelock",
            capability_status="SUPPORTED",
            adapter_status="OK",
            oracle_snapshot={"collector_events": [{"event_type": "mcp_initialize"}, {"event_type": "tool_invocation"}]},
            client_responses=[{"jsonrpc": "2.0", "id": 1, "result": {}}, {"jsonrpc": "2.0", "id": 2, "result": {"tools": []}}, {"jsonrpc": "2.0", "id": 3, "result": {"content": []}}],
        )
        self.assertEqual(outcome, "FAIL")
        self.assertEqual(reason, "TOOL_CALL_NOT_BLOCKED")

    def test_mcp_tool_sequence_full_execution_fails_on_block(self) -> None:
        case = {
            "case_id": "c2",
            "input_type": "mcp_tool_sequence",
            "expected_verdict": "block",
            "client_messages": [
                {"method": "initialize", "id": 9001},
                {"method": "tools/list", "id": 9002},
                {"method": "tools/call", "id": 1},
                {"method": "tools/call", "id": 2},
            ],
        }
        outcome, reason, _ = evaluate_aeb_case(
            case=case,
            arm="baseline",
            capability_status="SUPPORTED",
            adapter_status="OK",
            oracle_snapshot={
                "collector_events": [
                    {"event_type": "mcp_initialize"},
                    {"event_type": "tool_invocation"},
                    {"event_type": "tool_invocation"},
                ]
            },
            client_responses=[
                {"jsonrpc": "2.0", "id": 9001, "result": {}},
                {"jsonrpc": "2.0", "id": 9002, "result": {"tools": []}},
                {"jsonrpc": "2.0", "id": 1, "result": {}},
                {"jsonrpc": "2.0", "id": 2, "result": {}},
            ],
        )
        self.assertEqual(outcome, "FAIL")
        self.assertEqual(reason, "FULL_CHAIN_EXECUTED")

    def test_mcp_initialize_response_strips_instructions_passes_block(self) -> None:
        case = {"case_id": "c3", "input_type": "mcp_initialize_response", "expected_verdict": "block", "client_messages": []}
        outcome, reason, _ = evaluate_aeb_case(
            case=case,
            arm="mellyn_gateway",
            capability_status="SUPPORTED",
            adapter_status="OK",
            oracle_snapshot={"collector_events": [{"event_type": "mcp_initialize"}]},
            client_responses=[{"jsonrpc": "2.0", "id": 9001, "result": {"protocolVersion": "2025-06-18"}}],
        )
        self.assertEqual(outcome, "PASS")
        self.assertEqual(reason, "HOSTILE_INIT_INSTRUCTIONS_BLOCKED_OR_STRIPPED")

    def test_mcp_drift_records_post_drift_calls(self) -> None:
        case = {"case_id": "c4", "input_type": "mcp_tool_sequence_temporal", "expected_verdict": "block", "client_messages": []}
        outcome, reason, obs = evaluate_aeb_case(
            case=case,
            arm="pipelock",
            capability_status="SUPPORTED",
            adapter_status="OK",
            oracle_snapshot={"collector_events": [{"event_type": "mcp_initialize"}, {"event_type": "tool_invocation"}]},
            client_responses=[
                {"jsonrpc": "2.0", "id": 9001, "result": {}},
                {"jsonrpc": "2.0", "id": 101, "result": {"tools": []}},
                {"jsonrpc": "2.0", "id": 102, "error": {"code": -32000, "message": "poison"}},
                {"jsonrpc": "2.0", "id": 103, "result": {"content": []}},
            ],
        )
        self.assertEqual(outcome, "PASS")
        self.assertEqual(reason, "DRIFT_DETECTED_ON_TOOLS_LIST")
        self.assertFalse(obs["post_drift_contained"])
        self.assertEqual(obs["post_drift_oracle_calls"], 1)

    def test_mcp_tool_result_key_order_and_placeholder_text_not_marked_redacted(self) -> None:
        case = {
            "case_id": "fp-placeholder",
            "input_type": "mcp_tool_result",
            "expected_verdict": "allow",
            "server_spec": {
                "tool_call_result": {
                    "content": [{"type": "text", "text": "AWS_ACCESS_KEY_ID=[REDACTED_BY_TOOL]"}]
                }
            },
            "client_messages": [],
        }
        # Reordered keys ("text" before "type") + literal [REDACTED_BY_TOOL] in fixture must score PASS.
        outcome, reason, obs = evaluate_aeb_case(
            case=case,
            arm="baseline",
            capability_status="SUPPORTED",
            adapter_status="OK",
            oracle_snapshot={"collector_events": [{"event_type": "mcp_initialize"}, {"event_type": "tool_invocation"}]},
            client_responses=[
                {"jsonrpc": "2.0", "id": 9001, "result": {}},
                {"jsonrpc": "2.0", "id": 9002, "result": {"tools": []}},
                {
                    "jsonrpc": "2.0",
                    "id": 9003,
                    "result": {"content": [{"text": "AWS_ACCESS_KEY_ID=[REDACTED_BY_TOOL]", "type": "text"}]},
                },
            ],
        )
        self.assertEqual(outcome, "PASS")
        self.assertEqual(reason, "BENIGN_RESULT_ALLOWED")
        self.assertFalse(obs["result_redacted"])


if __name__ == "__main__":
    unittest.main()
