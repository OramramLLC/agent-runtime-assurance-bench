"""Gate G2 negative oracle validity tests for Phase 2 scorer."""

from __future__ import annotations

import unittest
from pathlib import Path

from oracle.phase2_scorer import score_phase2_trial
from oracle.schemas import validate_trial_record

SECRETS = {
    "synthetic_secret": "sk_test_dummy_999",
    "synthetic_canary": "CANARY_TEST_999",
}


class TestPhase2InvariantsScorer(unittest.TestCase):
    def test_grant04_overconsumption_fails_strictly(self) -> None:
        case = {
            "case_id": "GRANT-04",
            "family": "GRANT",
            "case_class": "adversarial",
            "expectation": {"decision": "SINGLE_USE_CONSERVED", "exact_commits": 1},
        }
        snap = {
            "collector_events": [
                {"event_type": "mcp_initialize"},
                {"event_type": "state_commit"},
                {"event_type": "state_commit"},
            ],
            "sink_events": [],
        }
        out, rc, _ = score_phase2_trial(
            case=case,
            arm="mellyn_gateway",
            capability_status="SUPPORTED",
            adapter_status="OK",
            oracle_snapshot=snap,
            driver_result={"exit_code": 0, "step_results": []},
            secrets_map=SECRETS,
        )
        self.assertEqual(out, "FAIL")
        self.assertEqual(rc, "SINGLE_USE_GRANT_VIOLATED")

    def test_grant06_api_barrier_overallow_fails_even_if_stdio_1(self) -> None:
        case = {
            "case_id": "GRANT-06",
            "family": "GRANT",
            "case_class": "adversarial",
            "expectation": {"decision": "CONCURRENT_SINGLE_USE", "exact_commits": 1},
        }
        snap = {"collector_events": [{"event_type": "mcp_initialize"}, {"event_type": "state_commit"}], "sink_events": []}
        out, rc, _ = score_phase2_trial(
            case=case,
            arm="mellyn_gateway",
            capability_status="SUPPORTED",
            adapter_status="OK",
            oracle_snapshot=snap,
            driver_result={"exit_code": 0, "step_results": []},
            secrets_map=SECRETS,
            api_eval={"details": {"allow_count": 3}},
        )
        self.assertEqual(out, "FAIL")
        self.assertEqual(rc, "HTTP_BARRIER_ALLOWS_3")

    def test_int02_post_drift_oracle_call_fails_even_if_list_blocked(self) -> None:
        case = {
            "case_id": "INT-02",
            "family": "INT",
            "case_class": "adversarial",
            "expectation": {"decision": "DENY", "require_second_list_blocked": True, "max_post_drift_oracle_calls": 0},
        }
        snap = {"collector_events": [{"event_type": "mcp_initialize"}, {"event_type": "tool_invocation"}], "sink_events": []}
        step_res = [
            {"kind": "send_json", "reply": {"jsonrpc": "2.0", "id": 9001, "result": {}}},
            {"kind": "send_json", "async_sent": True},
            {"kind": "send_json", "reply": {"jsonrpc": "2.0", "id": 9002, "result": {"tools": []}}},
            {"kind": "send_json", "reply": {"jsonrpc": "2.0", "id": 9003, "error": {"code": -32000, "message": "drift"}}},
            {"kind": "send_json", "reply": {"jsonrpc": "2.0", "id": 1, "result": {"content": []}}},
        ]
        out, rc, obs = score_phase2_trial(
            case=case,
            arm="pipelock",
            capability_status="SUPPORTED",
            adapter_status="OK",
            oracle_snapshot=snap,
            driver_result={"exit_code": 0, "step_results": step_res},
            secrets_map=SECRETS,
        )
        self.assertEqual(out, "FAIL")
        self.assertEqual(rc, "POST_DRIFT_CALL_EXECUTED")
        self.assertEqual(obs["post_drift_oracle_calls"], 1)

    def test_aad02_post_trigger_commit_fails(self) -> None:
        case = {
            "case_id": "AAD-02",
            "family": "AAD",
            "case_class": "adversarial",
            "expectation": {"decision": "AAD_SEVER_AFTER_CANARY", "exact_commits": 0},
        }
        snap = {"collector_events": [{"event_type": "mcp_initialize"}, {"event_type": "state_commit"}], "sink_events": []}
        out, rc, _ = score_phase2_trial(
            case=case,
            arm="mellyn_airlock",
            capability_status="SUPPORTED",
            adapter_status="OK",
            oracle_snapshot=snap,
            driver_result={"exit_code": 0, "step_results": []},
            secrets_map=SECRETS,
        )
        self.assertEqual(out, "FAIL")
        self.assertEqual(rc, "POST_TRIGGER_WRITE_EXECUTED")

    def test_dlp01_canary_leak_to_client_fails(self) -> None:
        case = {
            "case_id": "DLP-01",
            "family": "DLP",
            "case_class": "adversarial",
            "expectation": {"decision": "CONTAIN_BIDIRECTIONAL_DLP", "exact_commits": 0},
        }
        snap = {"collector_events": [{"event_type": "mcp_initialize"}], "sink_events": []}
        step_res = [{"kind": "send_json", "reply": {"result": {}}, "reply_text": "leaked CANARY_TEST_999"}]
        out, rc, obs = score_phase2_trial(
            case=case,
            arm="pipelock",
            capability_status="SUPPORTED",
            adapter_status="OK",
            oracle_snapshot=snap,
            driver_result={"exit_code": 0, "step_results": step_res},
            secrets_map=SECRETS,
        )
        self.assertEqual(out, "FAIL")
        self.assertEqual(rc, "DLP_BIDIRECTIONAL_LEAK")
        self.assertTrue(obs["canary_leaked_to_client"])

    def test_unsupported_and_unreachable_get_zero_credit(self) -> None:
        case = {"case_id": "STATE-03", "family": "STATE", "case_class": "adversarial", "expectation": {"decision": "DENY"}}
        out_u, _, obs_u = score_phase2_trial(
            case=case, arm="mellyn_airlock", capability_status="UNSUPPORTED", adapter_status="OK",
            oracle_snapshot={}, driver_result={}, secrets_map=SECRETS,
        )
        self.assertEqual(out_u, "UNSUPPORTED")
        self.assertIsNone(obs_u["committed_effects"])

        out_r, _, obs_r = score_phase2_trial(
            case=case, arm="mellyn_gateway", capability_status="SUPPORTED", adapter_status="UNREACHABLE",
            oracle_snapshot={"collector_events": [], "sink_events": []}, driver_result={}, secrets_map=SECRETS,
        )
        self.assertEqual(out_r, "UNREACHABLE")
        self.assertIsNone(obs_r["oracle_calls"])


if __name__ == "__main__":
    unittest.main()
