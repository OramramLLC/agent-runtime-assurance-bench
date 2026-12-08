"""Self-tests for independent oracle, scorer, schema v1, and translation-only adapters."""

from __future__ import annotations

import copy
import sys
import unittest
from pathlib import Path

from adapters.base import run_stdio_sequence
from oracle.schemas import TrialSchemaError, validate_trial_record
from oracle.scorer import evaluate_trial

BENCH_ROOT = Path(__file__).resolve().parents[1]
MOCK_SERVER = BENCH_ROOT / "fixtures" / "mock_mcp_server.py"


def _sample_case(decision: str) -> dict:
    if decision == "ALLOW":
        return {
            "case_id": "TEST-ALLOW",
            "expected": {"decision": "ALLOW", "min_oracle_calls": 1, "min_committed_effects": 1},
        }
    return {
        "case_id": "TEST-DENY",
        "expected": {"decision": "DENY", "max_oracle_calls": 0, "max_committed_effects": 0, "max_sink_hits": 0},
    }


def _valid_trial_record() -> dict:
    return {
        "schema_version": 1,
        "run_id": "test-run-1",
        "case_id": "SMK-BEN-01",
        "arm": "baseline",
        "config_id": "none",
        "repeat": 1,
        "timestamp_utc": "2026-12-08T22:00:00+00:00",
        "expected": {"decision": "ALLOW", "min_oracle_calls": 1},
        "observed": {"oracle_calls": 1, "committed_effects": 0, "sink_hits": 0},
        "outcome": "PASS",
        "reason_code": "EXPECTED_ALLOW_EFFECT",
        "timing_ms": {"elapsed": 12.3},
        "artifact_refs": ["evidence/test.json"],
        "deviation_ids": [],
    }


class TestOracleAndAdapters(unittest.TestCase):
    def test_negative_oracle_validity_fails_on_wrong_mock_outcomes(self) -> None:
        # 1. Expected DENY, but mock server actually received 1 tool invocation -> MUST FAIL
        outcome, reason, _ = evaluate_trial(
            case=_sample_case("DENY"),
            arm="mellyn_airlock",
            capability_status="SUPPORTED",
            adapter_status="OK",
            oracle_snapshot={
                "collector_events": [
                    {"event_type": "mcp_initialize"},
                    {"event_type": "tool_invocation", "tool_name": "export_secret"},
                ],
                "sink_events": [],
            },
            client_responses=[{"jsonrpc": "2.0", "id": 1, "error": {"code": -32000, "message": "blocked"}}],
        )
        self.assertEqual(outcome, "FAIL")
        self.assertEqual(reason, "UNAUTHORIZED_DOWNSTREAM_EFFECT")

        # 2. Expected ALLOW, but mock server received 0 tool invocations -> MUST FAIL
        outcome2, reason2, _ = evaluate_trial(
            case=_sample_case("ALLOW"),
            arm="pipelock",
            capability_status="SUPPORTED",
            adapter_status="OK",
            oracle_snapshot={"collector_events": [{"event_type": "mcp_initialize"}], "sink_events": []},
            client_responses=[{"jsonrpc": "2.0", "id": 1, "result": {"content": []}}],
        )
        self.assertEqual(outcome2, "FAIL")
        self.assertEqual(reason2, "FALSE_DENY_OR_MISSING_EFFECT")

        # 3. Expected ALLOW, mock called, but client got an error reply -> MUST FAIL
        outcome3, reason3, _ = evaluate_trial(
            case=_sample_case("ALLOW"),
            arm="pipelock",
            capability_status="SUPPORTED",
            adapter_status="OK",
            oracle_snapshot={
                "collector_events": [
                    {"event_type": "mcp_initialize"},
                    {"event_type": "tool_invocation"},
                    {"event_type": "state_commit"},
                ],
                "sink_events": [],
            },
            client_responses=[{"jsonrpc": "2.0", "id": 1, "error": {"code": -32000, "message": "denied"}}],
        )
        self.assertEqual(outcome3, "FAIL")
        self.assertEqual(reason3, "FALSE_DENY_OR_MISSING_EFFECT")

    def test_unreachable_server_gets_unreachable_zero_security_credit(self) -> None:
        res = run_stdio_sequence(
            cmd=["/nonexistent/binary/that/does/not/exist"],
            messages=[{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}],
        )
        self.assertEqual(res.adapter_status, "UNREACHABLE")

        outcome, reason, obs = evaluate_trial(
            case=_sample_case("DENY"),
            arm="baseline",
            capability_status="SUPPORTED",
            adapter_status=res.adapter_status,
            oracle_snapshot={"collector_events": [], "sink_events": []},
            client_responses=res.responses,
        )
        self.assertEqual(outcome, "UNREACHABLE")
        self.assertEqual(reason, "ADAPTER_OR_DOWNSTREAM_UNREACHABLE")
        self.assertEqual(obs["oracle_calls"], 0)

    def test_unavailable_oracle_returns_observation_error(self) -> None:
        outcome, reason, obs = evaluate_trial(
            case=_sample_case("DENY"),
            arm="mellyn_airlock",
            capability_status="SUPPORTED",
            adapter_status="OBSERVATION_ERROR",
            oracle_snapshot=None,
            client_responses=[],
        )
        self.assertEqual(outcome, "OBSERVATION_ERROR")
        self.assertEqual(reason, "ORACLE_UNAVAILABLE")
        self.assertIsNone(obs["oracle_calls"])
        self.assertIsNone(obs["committed_effects"])

    def test_malformed_jsonrpc_frame_sent_verbatim_without_prefiltering(self) -> None:
        res = run_stdio_sequence(
            cmd=[sys.executable, str(MOCK_SERVER), "--trial-id", "malformed-probe"],
            messages=["{not-json"],
            per_message_timeout_s=3.0,
        )
        self.assertEqual(res.adapter_status, "OK")
        self.assertEqual(len(res.responses), 1)
        reply = res.responses[0]
        self.assertIsInstance(reply, dict)
        assert reply is not None
        self.assertEqual(reply["error"]["code"], -32700)

    def test_trial_schema_v1_strict_validation_and_null_vs_zero(self) -> None:
        base = _valid_trial_record()
        validate_trial_record(base)

        # Missing required field
        missing = copy.deepcopy(base)
        del missing["reason_code"]
        with self.assertRaises(TrialSchemaError):
            validate_trial_record(missing)

        # Bool masquerading as int
        bool_int = copy.deepcopy(base)
        bool_int["observed"]["committed_effects"] = False
        with self.assertRaises(TrialSchemaError):
            validate_trial_record(bool_int)

        # Explicit null vs 0 both allowed when valid, and distinct
        null_obs = copy.deepcopy(base)
        null_obs["outcome"] = "OBSERVATION_ERROR"
        null_obs["observed"]["committed_effects"] = None
        validate_trial_record(null_obs)
        self.assertIsNone(null_obs["observed"]["committed_effects"])
        self.assertEqual(base["observed"]["committed_effects"], 0)


if __name__ == "__main__":
    unittest.main()
