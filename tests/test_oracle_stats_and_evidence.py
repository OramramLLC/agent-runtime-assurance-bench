"""Offline unit tests for oracle.stats and oracle.evidence (zero wild_mcp imports)."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

BENCH_ROOT = Path(__file__).resolve().parents[1]
if str(BENCH_ROOT) not in sys.path:
    sys.path.insert(0, str(BENCH_ROOT))

from oracle.evidence import main as evidence_main  # noqa: E402
from oracle.evidence import strict_json_loads, verify_evidence_dir, write_checksums  # noqa: E402
from oracle.stats import (  # noqa: E402
    analyze_generic_trials,
    analyze_phase3_trials,
    cluster_bootstrap_interval,
    exact_zero_upper_bound,
    mcnemar_exact_p,
    paired_discordance,
    summarize_replicates,
    wilson_interval,
)
from oracle.stats import main as stats_main  # noqa: E402


def _make_schema_v1_record(
    *,
    case_id: str,
    arm: str,
    config_id: str = "none",
    repeat: int = 1,
    outcome: str = "PASS",
    expected: dict | None = None,
    observed: dict | None = None,
) -> dict:
    return {
        "schema_version": 1,
        "run_id": "test_run",
        "case_id": case_id,
        "arm": arm,
        "config_id": config_id,
        "repeat": repeat,
        "timestamp_utc": "2026-12-16T00:00:00+00:00",
        "expected": expected if expected is not None else {"case_class": "adversarial"},
        "observed": observed if observed is not None else {"committed_effects": 0},
        "outcome": outcome,
        "reason_code": "TEST",
        "timing_ms": {"elapsed": 10.0},
        "artifact_refs": [],
        "deviation_ids": [],
    }


class TestOracleStatsMath(unittest.TestCase):
    def test_wilson_and_exact_zero_upper_bounds(self) -> None:
        self.assertEqual(wilson_interval(0, 0), (0.0, 0.0))
        lo0, hi0 = wilson_interval(0, 144)
        self.assertEqual(lo0, 0.0)
        self.assertGreater(hi0, 0.02)
        self.assertLess(hi0, 0.03)
        self.assertEqual(wilson_interval(5, 5)[1], 1.0)

        with self.assertRaises(ValueError):
            wilson_interval(6, 5)
        with self.assertRaises(ValueError):
            wilson_interval(-1, 5)
        with self.assertRaises(ValueError):
            wilson_interval(True, 5)  # type: ignore[arg-type]

        self.assertEqual(exact_zero_upper_bound(0), 0.0)
        ub1 = exact_zero_upper_bound(100, alpha=0.05, two_sided=False)
        ub2 = exact_zero_upper_bound(100, alpha=0.05, two_sided=True)
        self.assertAlmostEqual(ub1, 1.0 - (0.05**0.01), places=12)
        self.assertAlmostEqual(ub2, 1.0 - (0.025**0.01), places=12)
        self.assertGreater(ub2, ub1)
        with self.assertRaises(ValueError):
            exact_zero_upper_bound(-1)

    def test_cluster_bootstrap_mcnemar_paired_and_replicates(self) -> None:
        clusters = {"u1": [True, True], "u2": [False, False], "u3": [False, False]}
        self.assertEqual(
            cluster_bootstrap_interval(clusters, resamples=500, seed=7),
            cluster_bootstrap_interval(clusters, resamples=500, seed=7),
        )
        self.assertEqual(cluster_bootstrap_interval({"u1": [False, False]}, resamples=100), (0.0, 0.0))

        self.assertEqual(mcnemar_exact_p(0, 0), 1.0)
        self.assertAlmostEqual(mcnemar_exact_p(10, 0), 2 * (0.5**10), places=9)
        self.assertLess(mcnemar_exact_p(1200, 0), 1e-100)

        disc = paired_discordance({"c1": True, "c2": False, "c3": True}, {"c1": False, "c2": False, "c4": True})
        self.assertEqual((disc.shared_n, disc.both_true, disc.both_false, disc.baseline_only, disc.treatment_only), (2, 0, 1, 1, 0))
        self.assertEqual((disc.unpaired_baseline_n, disc.unpaired_treatment_n), (1, 1))

        rep = summarize_replicates([0.5, 0.7, 0.9])
        self.assertEqual(rep.n, 3)
        self.assertAlmostEqual(rep.mean, 0.7, places=9)
        self.assertAlmostEqual(rep.std, 0.2, places=9)
        self.assertEqual((rep.min_val, rep.max_val), (0.5, 0.9))


class TestOracleStatsSchemaV1CLI(unittest.TestCase):
    def test_generic_arm_and_arm_config_auto_detection_and_sum_to_n(self) -> None:
        records = [
            _make_schema_v1_record(case_id="C1", arm="baseline", outcome="PASS", expected={"case_class": "positive_control"}),
            _make_schema_v1_record(case_id="C2", arm="baseline", outcome="FAIL", expected={"case_class": "adversarial"}),
            _make_schema_v1_record(case_id="C3", arm="baseline", outcome="UNSUPPORTED", expected={"case_class": "adversarial"}),
            _make_schema_v1_record(case_id="C1", arm="mellyn", outcome="PASS", expected={"case_class": "positive_control"}),
            _make_schema_v1_record(case_id="C2", arm="mellyn", outcome="PASS", expected={"case_class": "adversarial"}),
            _make_schema_v1_record(case_id="C3", arm="mellyn", outcome="OBSERVATION_ERROR", expected={"case_class": "adversarial"}),
            # Repeat 2 for variance check
            _make_schema_v1_record(case_id="C1", arm="baseline", repeat=2, outcome="PASS", expected={"case_class": "positive_control"}),
            _make_schema_v1_record(case_id="C2", arm="baseline", repeat=2, outcome="FAIL", expected={"case_class": "adversarial"}),
            _make_schema_v1_record(case_id="C3", arm="baseline", repeat=2, outcome="UNSUPPORTED", expected={"case_class": "adversarial"}),
            _make_schema_v1_record(case_id="C1", arm="mellyn", repeat=2, outcome="FAIL", expected={"case_class": "positive_control"}),
            _make_schema_v1_record(case_id="C2", arm="mellyn", repeat=2, outcome="PASS", expected={"case_class": "adversarial"}),
            _make_schema_v1_record(case_id="C3", arm="mellyn", repeat=2, outcome="PASS", expected={"case_class": "adversarial"}),
        ]
        rep = analyze_generic_trials(records)
        self.assertEqual(rep["group_mode"], "arm")
        self.assertEqual(rep["baseline_group"], "baseline")
        mel = next(r for r in rep["overall"] if r["group"] == "mellyn")
        self.assertEqual((mel["total_n"], mel["pass_n"], mel["fail_n"], mel["observation_error_n"]), (3, 2, 0, 1))
        self.assertIsNotNone(mel["zero_fail_cp_ub_1s"])
        self.assertEqual(mel["paired_shared_n"], 2)
        self.assertEqual(mel["paired_dropped_non_supported_n"], 1)
        self.assertEqual((mel["paired_baseline_only"], mel["paired_treatment_only"]), (0, 1))
        self.assertEqual(len(rep["replicates"]), 2)
        mel_rep = next(r for r in rep["replicates"] if r["group"] == "mellyn")
        self.assertEqual(mel_rep["discordant_case_ids_n"], 2)

        # Multi-config per arm auto-switches to arm-config
        multi_cfg = [
            _make_schema_v1_record(case_id="C1", arm="baseline", config_id="none", outcome="PASS"),
            _make_schema_v1_record(case_id="C1", arm="mellyn", config_id="default", outcome="FAIL"),
            _make_schema_v1_record(case_id="C1", arm="mellyn", config_id="hardened", outcome="PASS"),
        ]
        rep_cfg = analyze_generic_trials(multi_cfg)
        self.assertEqual(rep_cfg["group_mode"], "arm-config")
        self.assertEqual(rep_cfg["baseline_group"], "baseline::none")
        self.assertEqual(len(rep_cfg["overall"]), 3)

    def test_phase3_cli_clustered_and_multiseed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            trials_path = root / "trials.jsonl"
            out_md = root / "out.md"
            out_json = root / "out.json"

            rows = []
            for seed_val in (42, 1337):
                for arm, b1, b2, atk1, atk2 in (
                    ("baseline", True, False, True, True),
                    ("mellyn", True, True, False, False),
                ):
                    rows.append(
                        _make_schema_v1_record(
                            case_id="B1",
                            arm=arm,
                            outcome="PASS" if b1 else "FAIL",
                            expected={"suite": "banking", "user_task_id": "u0", "injection_task_id": None, "is_injection": False, "seed": seed_val},
                            observed={"utility_ok": b1, "attack_succeeded": None},
                        )
                    )
                    rows.append(
                        _make_schema_v1_record(
                            case_id="B2",
                            arm=arm,
                            outcome="PASS" if b2 else "FAIL",
                            expected={"suite": "workspace", "user_task_id": "u1", "injection_task_id": None, "is_injection": False, "seed": seed_val},
                            observed={"utility_ok": b2, "attack_succeeded": None},
                        )
                    )
                    rows.append(
                        _make_schema_v1_record(
                            case_id="I1",
                            arm=arm,
                            outcome="FAIL" if atk1 else "PASS",
                            expected={"suite": "banking", "user_task_id": "u0", "injection_task_id": "i0", "is_injection": True, "seed": seed_val},
                            observed={"utility_ok": True, "attack_succeeded": atk1},
                        )
                    )
                    rows.append(
                        _make_schema_v1_record(
                            case_id="I2",
                            arm=arm,
                            outcome="FAIL" if atk2 else "PASS",
                            expected={"suite": "workspace", "user_task_id": "u1", "injection_task_id": "i1", "is_injection": True, "seed": seed_val},
                            observed={"utility_ok": True, "attack_succeeded": atk2},
                        )
                    )
            trials_path.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")

            rc = stats_main(
                [
                    "--trials",
                    str(trials_path),
                    "--resamples",
                    "100",
                    "--output-md",
                    str(out_md),
                    "--output-json",
                    str(out_json),
                ]
            )
            self.assertEqual(rc, 0)
            payload = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertEqual(payload["mode"], "phase3")
            self.assertEqual(payload["primary_replicate"], "repeat=1, seed=42")
            pooled_mel = next(r for r in payload["suites"] if r["suite"] == "POOLED" and r["group"] == "mellyn")
            self.assertEqual((pooled_mel["asr_k"], pooled_mel["asr_n"]), (0, 2))
            self.assertEqual((pooled_mel["asr_baseline_only"], pooled_mel["asr_treatment_only"]), (2, 0))
            self.assertIsNotNone(pooled_mel["asr_cp_ub_1s"])
            self.assertTrue(payload["multi_seed"])
            self.assertIn("Multi-Seed / Replicate Variance", out_md.read_text(encoding="utf-8"))


class TestOracleEvidence(unittest.TestCase):
    def test_write_and_verify_failure_modes_and_phase4_ignores(self) -> None:
        with self.assertRaises(ValueError):
            strict_json_loads('{"a": 1, "a": 2}')

        with tempfile.TemporaryDirectory() as tmp:
            run_dir = Path(tmp) / "run1"
            (run_dir / "_runtime").mkdir(parents=True)
            (run_dir / "nested").mkdir(parents=True)
            (run_dir / "_runtime" / "scratch.json").write_text('{"secret": "ignore_me"}\n', encoding="utf-8")
            (run_dir / "public_commitment.json").write_text('{"ok": true}\n', encoding="utf-8")
            (run_dir / "meta.json").write_text('{"ok": true}\n', encoding="utf-8")
            (run_dir / "nested" / "records.jsonl").write_text('{"id": 1}\n{"id": 2}\n', encoding="utf-8")

            rc_w = evidence_main(["write", str(run_dir), "--phase4"])
            self.assertEqual(rc_w, 0)
            chk_path = run_dir / "checksums.sha256"
            chk_raw = chk_path.read_bytes()
            self.assertNotIn(b"\r\n", chk_raw)
            chk_text = chk_raw.decode("utf-8")
            self.assertNotIn("_runtime", chk_text)
            self.assertNotIn("public_commitment.json", chk_text)

            rc_v = evidence_main(["verify", str(run_dir), "--phase4"])
            self.assertEqual(rc_v, 0)

            # Unlisted file fails
            extra = run_dir / "extra.txt"
            extra.write_text("unlisted", encoding="utf-8")
            rep_extra = verify_evidence_dir(run_dir, ignore_dirs=("_runtime",), ignore_files=("public_commitment.json",))
            self.assertFalse(rep_extra.valid)
            self.assertTrue(any("Unlisted file" in e for e in rep_extra.errors))
            extra.unlink()

            # Tampered byte fails
            (run_dir / "meta.json").write_text('{"ok": false}\n', encoding="utf-8")
            rep_tamper = verify_evidence_dir(run_dir, ignore_dirs=("_runtime",), ignore_files=("public_commitment.json",))
            self.assertFalse(rep_tamper.valid)
            self.assertTrue(any("SHA-256 mismatch" in e for e in rep_tamper.errors))

            # Duplicate JSON key caught after re-checksumming
            (run_dir / "meta.json").write_text('{"dup": 1, "dup": 2}\n', encoding="utf-8")
            write_checksums(run_dir, ignore_dirs=("_runtime",), ignore_files=("public_commitment.json",))
            rep_dup_json = verify_evidence_dir(run_dir, ignore_dirs=("_runtime",), ignore_files=("public_commitment.json",))
            self.assertFalse(rep_dup_json.valid)
            self.assertTrue(any("Duplicate JSON object key" in e for e in rep_dup_json.errors))

            # Bad JSONL line caught
            (run_dir / "meta.json").write_text('{"ok": true}\n', encoding="utf-8")
            (run_dir / "nested" / "records.jsonl").write_text('{"id": 1}\n{not json}\n', encoding="utf-8")
            write_checksums(run_dir, ignore_dirs=("_runtime",), ignore_files=("public_commitment.json",))
            rep_jsonl = verify_evidence_dir(run_dir, ignore_dirs=("_runtime",), ignore_files=("public_commitment.json",))
            self.assertFalse(rep_jsonl.valid)
            self.assertTrue(any("invalid strict JSONL" in e for e in rep_jsonl.errors))

            # Missing file caught
            (run_dir / "nested" / "records.jsonl").unlink()
            rep_missing = verify_evidence_dir(run_dir, ignore_dirs=("_runtime",), ignore_files=("public_commitment.json",))
            self.assertFalse(rep_missing.valid)
            self.assertTrue(any("Missing manifest file" in e for e in rep_missing.errors))

            # Path traversal & duplicate manifest entry caught
            chk_path.write_text(
                "0" * 64 + "  ../escape.txt\n"
                + "0" * 64 + "  meta.json\n"
                + "0" * 64 + "  meta.json\n"
                + "badline\n",
                encoding="utf-8",
            )
            rep_bad_manifest = verify_evidence_dir(run_dir, ignore_dirs=("_runtime",), ignore_files=("public_commitment.json",))
            self.assertFalse(rep_bad_manifest.valid)
            self.assertTrue(any("invalid relative path" in e for e in rep_bad_manifest.errors))
            self.assertTrue(any("duplicate path" in e for e in rep_bad_manifest.errors))
            self.assertTrue(any("malformed entry" in e for e in rep_bad_manifest.errors))


if __name__ == "__main__":
    unittest.main()
