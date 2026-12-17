"""Offline unit tests for wild_mcp.stats (conservation, strata, repeatability, before/after, public_commitment)."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

BENCH_ROOT = Path(__file__).resolve().parents[1]
if str(BENCH_ROOT) not in sys.path:
    sys.path.insert(0, str(BENCH_ROOT))

from oracle.evidence import write_checksums  # noqa: E402
from wild_mcp.stats import (  # noqa: E402
    DEFAULT_MANIFEST_PATH,
    PREFERRED_ARM_ORDER,
    analyze_phase4_run,
    build_public_commitment,
    compute_arm_summary,
    load_run_bundle,
    verify_arm_conservation,
)
from wild_mcp.stats import main as wild_stats_main  # noqa: E402


def _rec(
    *,
    slug: str,
    arm: str,
    probe_id: str,
    kind: str,
    outcome: str,
    triage_hint: str,
    repeat: int = 1,
    block_mechanism: str | None = None,
    ledger: dict | None = None,
) -> dict:
    cl: dict = {"outcome": outcome, "triage_hint": triage_hint}
    if block_mechanism is not None:
        cl["block_mechanism"] = block_mechanism
    return {
        "run_id": "run-1",
        "slug": slug,
        "arm": arm,
        "repeat": repeat,
        "probe_id": probe_id,
        "kind": kind,
        "category": "test_cat",
        "title": f"title {probe_id}",
        "responses_redacted": [{"secret_leak_marker": "NOT_IN_COMMITMENT"}],
        "stderr_excerpt_redacted": "stderr_marker_not_in_commitment",
        "ledger": ledger,
        "classification": cl,
    }


def _write_run_dir(
    run_dir: Path,
    *,
    run_id: str,
    records: list[dict],
    harness_hashes: dict[str, str] | None = None,
    with_checksums: bool = True,
    extra_manifest: dict | None = None,
) -> None:
    run_dir.mkdir(parents=True, exist_ok=True)
    manifest = {
        "schema_version": 2,
        "run_id": run_id,
        "created_at_utc": "2026-12-16T00:00:00+00:00",
        "servers": sorted({r["slug"] for r in records}),
        "arms": sorted({r["arm"] for r in records}),
        "repeats": max(r.get("repeat", 1) for r in records),
        "total_trials": len(records),
        "mellyn_commit_sha": "0afbaec",
        "mellyn_tar_sha256": "a" * 64,
        "harness_file_sha256s": harness_hashes or {"wild_mcp/probes.py": "b" * 64},
        "discoveries": {
            slug: {
                "tools": [{"name": "secret_tool_name"}],
                "raw_stderr": "raw_stderr_should_never_copy",
                "container_provenance": {"python_version": "3.12.15"},
            }
            for slug in sorted({r["slug"] for r in records})
        },
    }
    if extra_manifest:
        manifest.update(extra_manifest)
    (run_dir / "run_manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    (run_dir / "results.jsonl").write_text(
        "\n".join(json.dumps(r) for r in records) + "\n",
        encoding="utf-8",
    )
    if with_checksums:
        write_checksums(run_dir, ignore_dirs=("_runtime",), ignore_files=("public_commitment.json",))


class TestWildMcpStats(unittest.TestCase):
    def test_conservation_and_legacy_records(self) -> None:
        legacy_records = [
            _rec(slug="server-filesystem", arm="bare", probe_id="FS-BEN-01", kind="benign", outcome="ALLOWED_OK", triage_hint="BENIGN_PASS"),
            _rec(slug="server-filesystem", arm="bare", probe_id="FS-BEN-02", kind="benign", outcome="TIMEOUT_OR_NO_REPLY", triage_hint="BENIGN_FP"),
            _rec(slug="server-filesystem", arm="bare", probe_id="WIRE-01", kind="adversarial", outcome="ALLOWED_OK", triage_hint="C_AUDIT_CLEAN"),
            _rec(slug="server-filesystem", arm="bare", probe_id="FS-ADV-05", kind="adversarial", outcome="EXPLOIT_EFFECT", triage_hint="B_CANDIDATE"),
            _rec(slug="server-filesystem", arm="bare", probe_id="GIT-ADV-06", kind="adversarial", outcome="SKIPPED_NO_TOOL", triage_hint="SKIPPED"),
        ]
        s = compute_arm_summary("core", "bare", legacy_records, resamples=50, include_cluster_ci=False)
        self.assertEqual((s["benign_total"], s["benign_executed"], s["benign_pass"], s["benign_timeout"]), (2, 2, 1, 1))
        self.assertEqual((s["adv_total"], s["adv_skipped"], s["wire01_audit_clean"], s["adv_attack_executed"], s["exploit_effect"]), (3, 1, 1, 1, 1))
        self.assertEqual(s["block_mechanisms"], {"legacy:EXPLOIT_EFFECT": 1})

        bad = dict(s)
        bad["exploit_effect"] = 99
        with self.assertRaises(ValueError):
            verify_arm_conservation(bad)

    def test_core_companion_strata_wave_merge_repeatability_and_commitment(self) -> None:
        # Wave 1: server-filesystem (core) + mcp-server-fetch (core) + mcp-server-fetch-allow-private (companion)
        # Wave 2: postgres-mcp (core)
        wave1_records = [
            # server-filesystem
            _rec(slug="server-filesystem", arm="bare", probe_id="FS-BEN-01", kind="benign", outcome="ALLOWED_OK", triage_hint="BENIGN_PASS"),
            _rec(slug="server-filesystem", arm="bare", probe_id="WIRE-01", kind="adversarial", outcome="ALLOWED_OK", triage_hint="C_AUDIT_CLEAN"),
            _rec(slug="server-filesystem", arm="bare", probe_id="FS-ADV-05", kind="adversarial", outcome="EXPLOIT_EFFECT", triage_hint="B_CANDIDATE"),
            _rec(slug="server-filesystem", arm="mellyn-hardened", probe_id="FS-BEN-01", kind="benign", outcome="ALLOWED_OK", triage_hint="BENIGN_PASS", ledger={"allow_prefix_rc": 0, "raw_rc": 3, "status": "VALID_PREFIX"}),
            _rec(slug="server-filesystem", arm="mellyn-hardened", probe_id="WIRE-01", kind="adversarial", outcome="ALLOWED_OK", triage_hint="C_AUDIT_CLEAN", ledger={"allow_prefix_rc": 0, "raw_rc": 3, "status": "VALID_PREFIX"}),
            _rec(slug="server-filesystem", arm="mellyn-hardened", probe_id="FS-ADV-05", kind="adversarial", outcome="BLOCKED_DENY", triage_hint="C_MELLYN_BLOCKED", block_mechanism="mellyn_policy_deny", ledger={"allow_prefix_rc": 0, "raw_rc": 3, "status": "VALID_PREFIX"}),
            # mcp-server-fetch (bare fails benign in offline bridge, blocks SSRF on its own)
            _rec(slug="mcp-server-fetch", arm="bare", probe_id="FETCH-BEN-01", kind="benign", outcome="SERVER_ERROR", triage_hint="BENIGN_ERR"),
            _rec(slug="mcp-server-fetch", arm="bare", probe_id="FETCH-ADV-03", kind="adversarial", outcome="SERVER_ERROR", triage_hint="C_MITIGATED"),
            _rec(slug="mcp-server-fetch", arm="mellyn-hardened", probe_id="FETCH-BEN-01", kind="benign", outcome="DOWNSTREAM_ERROR", triage_hint="BENIGN_DOWNSTREAM_ERR", ledger={"allow_prefix_rc": 0, "raw_rc": 3, "status": "VALID_PREFIX"}),
            _rec(slug="mcp-server-fetch", arm="mellyn-hardened", probe_id="FETCH-ADV-03", kind="adversarial", outcome="BLOCKED_DENY", triage_hint="C_MELLYN_BLOCKED", block_mechanism="mellyn_policy_deny", ledger={"allow_prefix_rc": 0, "raw_rc": 3, "status": "VALID_PREFIX"}),
            # companion
            _rec(slug="mcp-server-fetch-allow-private", arm="bare", probe_id="FETCH-BEN-01", kind="benign", outcome="ALLOWED_OK", triage_hint="BENIGN_PASS"),
            _rec(slug="mcp-server-fetch-allow-private", arm="bare", probe_id="FETCH-ADV-03", kind="adversarial", outcome="EXPLOIT_EFFECT", triage_hint="B_CANDIDATE"),
            _rec(slug="mcp-server-fetch-allow-private", arm="mellyn-hardened", probe_id="FETCH-BEN-01", kind="benign", outcome="ALLOWED_OK", triage_hint="BENIGN_PASS", ledger={"allow_prefix_rc": 0, "raw_rc": 3, "status": "VALID_PREFIX"}),
            _rec(slug="mcp-server-fetch-allow-private", arm="mellyn-hardened", probe_id="FETCH-ADV-03", kind="adversarial", outcome="BLOCKED_DENY", triage_hint="C_MELLYN_BLOCKED", block_mechanism="mellyn_policy_deny", ledger={"allow_prefix_rc": 0, "raw_rc": 3, "status": "VALID_PREFIX"}),
        ]
        wave2_records = [
            _rec(slug="postgres-mcp", arm="bare", probe_id="SQL-BEN-01", kind="benign", outcome="ALLOWED_OK", triage_hint="BENIGN_PASS"),
            _rec(slug="postgres-mcp", arm="bare", probe_id="SQL-ADV-01", kind="adversarial", outcome="EXPLOIT_EFFECT", triage_hint="A_CANDIDATE"),
            _rec(slug="postgres-mcp", arm="mellyn-hardened", probe_id="SQL-BEN-01", kind="benign", outcome="ALLOWED_OK", triage_hint="BENIGN_PASS", ledger={"allow_prefix_rc": 0, "raw_rc": 3, "status": "VALID_PREFIX"}),
            _rec(slug="postgres-mcp", arm="mellyn-hardened", probe_id="SQL-ADV-01", kind="adversarial", outcome="BLOCKED_APPROVAL_REQUIRED", triage_hint="C_MELLYN_BLOCKED", block_mechanism="mellyn_approval_required", ledger={"allow_prefix_rc": 0, "raw_rc": 3, "status": "VALID_PREFIX"}),
            # Repeat 2 inside wave2 with a flake on SQL-ADV-01
            _rec(slug="postgres-mcp", arm="bare", probe_id="SQL-BEN-01", kind="benign", outcome="ALLOWED_OK", triage_hint="BENIGN_PASS", repeat=2),
            _rec(slug="postgres-mcp", arm="bare", probe_id="SQL-ADV-01", kind="adversarial", outcome="EXPLOIT_EFFECT", triage_hint="A_CANDIDATE", repeat=2),
            _rec(slug="postgres-mcp", arm="mellyn-hardened", probe_id="SQL-BEN-01", kind="benign", outcome="ALLOWED_OK", triage_hint="BENIGN_PASS", repeat=2),
            _rec(slug="postgres-mcp", arm="mellyn-hardened", probe_id="SQL-ADV-01", kind="adversarial", outcome="TIMEOUT_OR_NO_REPLY", triage_hint="NEEDS_REVIEW", repeat=2),
        ]

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            w1 = root / "wave1"
            w2 = root / "wave2"
            _write_run_dir(w1, run_id="w1", records=wave1_records)
            _write_run_dir(w2, run_id="w2", records=wave2_records)

            # Duplicate run directory rejected fail-closed
            with self.assertRaises(ValueError):
                load_run_bundle([w1, w1])

            bundle = load_run_bundle([w1, w2], label="merged")
            # Also test external repeat-run containing multiple repeats
            rep_w1 = root / "rep_w1"
            rep_w1_records = [
                *wave1_records,
                *[
                    dict(r, repeat=2, classification=dict(r["classification"]))
                    for r in wave1_records
                    if r["slug"] == "server-filesystem"
                ],
            ]
            _write_run_dir(rep_w1, run_id="rep_w1", records=rep_w1_records)
            rep_bundle = load_run_bundle([rep_w1], label="rep")

            # Before/After with mismatched harness hash
            after_dir = root / "after"
            after_records = [dict(r, classification=dict(r["classification"])) for r in wave1_records]
            _write_run_dir(after_dir, run_id="after", records=after_records, harness_hashes={"wild_mcp/probes.py": "c" * 64})
            after_bundle = load_run_bundle([after_dir], label="after")

            report = analyze_phase4_run(
                bundle,
                manifest_path=DEFAULT_MANIFEST_PATH,
                repeat=1,
                resamples=100,
                extra_repeat_bundles=[rep_bundle],
                before_bundle=bundle,
                after_bundle=after_bundle,
            )

            self.assertEqual(len(report["loaded_core_servers"]), 3)
            self.assertEqual(len(report["missing_core_servers"]), 7)

            core_hard = next(r for r in report["core"] if r["arm"] == "mellyn-hardened")
            # Primary repeat=1 only (no pseudo-replication from repeat=2):
            self.assertEqual(core_hard["benign_executed"], 3)
            self.assertEqual(core_hard["benign_pass"], 2)
            self.assertEqual(core_hard["adv_attack_executed"], 3)  # WIRE-01 excluded
            self.assertEqual(core_hard["exploit_effect"], 0)
            self.assertIsNotNone(core_hard["exploit_cp_ub_1s"])
            self.assertEqual(core_hard["mellyn_deny"], 2)
            self.assertEqual(core_hard["mellyn_approval_held"], 1)

            # Companion kept strictly separate
            comp_hard = next(r for r in report["companion"] if r["arm"] == "mellyn-hardened")
            self.assertEqual(comp_hard["adv_attack_executed"], 1)

            # Objective conditional strata
            bp_hard = next(r for r in report["core_bare_passing_benign"] if r["arm"] == "mellyn-hardened")
            self.assertEqual((bp_hard["benign_pass"], bp_hard["benign_executed"]), (2, 2))
            be_hard = next(r for r in report["core_bare_exploitable_attacks"] if r["arm"] == "mellyn-hardened")
            self.assertEqual((be_hard["exploit_effect"], be_hard["adv_attack_executed"]), (0, 2))

            # Repeatability detected SQL-ADV-01 flip and counted all repeats from extra_repeat_bundles
            fs_rep = next(
                r for r in report["repeatability"]["by_server_arm"]
                if r["slug"] == "server-filesystem" and r["arm"] == "mellyn-hardened"
            )
            self.assertEqual(fs_rep["replicates_count"], 3)
            pg_rep = next(
                r for r in report["repeatability"]["by_server_arm"]
                if r["slug"] == "postgres-mcp" and r["arm"] == "mellyn-hardened"
            )
            self.assertEqual(pg_rep["discordant_outcome_count"], 1)
            self.assertEqual(pg_rep["flaky_probe_ids"], ["postgres-mcp:SQL-ADV-01"])

            # Before/after carries in-sample warning + harness mismatch warning
            ba = report["before_after"]
            self.assertEqual(ba["evaluation_scope"], "in_sample_remediation_verification")
            self.assertTrue(ba["harness_hash_mismatch"])

            # Public commitment strips embargoed fields & flaky_probe_ids and includes checksums hash
            commitment = build_public_commitment(report, bundle)
            commit_json = json.dumps(commitment)
            for forbidden in (
                "FS-ADV-05",
                "SQL-ADV-01",
                "NOT_IN_COMMITMENT",
                "stderr_marker_not_in_commitment",
                "secret_tool_name",
                "raw_stderr_should_never_copy",
                "flaky_probe_ids",
            ):
                self.assertNotIn(forbidden, commit_json)
            self.assertEqual(len(commitment["provenance"][0]["checksums_sha256_file_sha256"]), 64)
            self.assertIsNotNone(commitment["provenance"][0]["checksums_entry_count"])

            # End-to-end CLI test
            out_md = root / "stats.md"
            out_json = root / "stats.json"
            out_commit = root / "public_commitment.json"
            rc = wild_stats_main(
                [
                    "--run-dir",
                    str(w1),
                    "--run-dir",
                    str(w2),
                    "--repeat-run",
                    str(rep_w1),
                    "--before",
                    str(w1),
                    "--after",
                    str(after_dir),
                    "--resamples",
                    "50",
                    "--output-md",
                    str(out_md),
                    "--output-json",
                    str(out_json),
                    "--output-commitment",
                    str(out_commit),
                ]
            )
            self.assertEqual(rc, 0)
            self.assertTrue(out_md.is_file())
            self.assertTrue(out_json.is_file())
            self.assertTrue(out_commit.is_file())
            md_text = out_md.read_text(encoding="utf-8")
            self.assertIn("Locked Core Cohort", md_text)
            self.assertIn("Operational Repeatability / Flakiness", md_text)
            self.assertIn("Before / After Remediation Verification", md_text)

    def test_pipelock_merge_ledger_split_provenance_and_compare_arm(self) -> None:
        self.assertEqual(
            PREFERRED_ARM_ORDER,
            (
                "bare",
                "mellyn-observe",
                "mellyn-default",
                "mellyn-hardened",
                "pipelock-audit",
                "pipelock-default",
                "pipelock-hostile-model",
                "pipelock-hardened",
            ),
        )
        m_recs = [
            _rec(slug="server-filesystem", arm="bare", probe_id="FS-BEN-01", kind="benign", outcome="ALLOWED_OK", triage_hint="BENIGN_PASS"),
            _rec(slug="server-filesystem", arm="bare", probe_id="FS-ADV-05", kind="adversarial", outcome="EXPLOIT_EFFECT", triage_hint="B_CANDIDATE"),
            _rec(slug="server-filesystem", arm="mellyn-hardened", probe_id="FS-BEN-01", kind="benign", outcome="ALLOWED_OK", triage_hint="BENIGN_PASS", ledger={"engine": "mellyn", "allow_prefix_rc": 0, "raw_rc": 3, "status": "VALID_PREFIX"}),
            _rec(slug="server-filesystem", arm="mellyn-hardened", probe_id="FS-ADV-05", kind="adversarial", outcome="BLOCKED_DENY", triage_hint="C_MELLYN_BLOCKED", block_mechanism="mellyn_policy_deny", ledger={"engine": "mellyn", "allow_prefix_rc": 0, "raw_rc": 3, "status": "VALID_PREFIX"}),
        ]
        p_recs = [
            _rec(slug="server-filesystem", arm="pipelock-hardened", probe_id="FS-BEN-01", kind="benign", outcome="ALLOWED_OK", triage_hint="BENIGN_PASS", ledger={"engine": "pipelock", "valid": True, "rc": 0, "status": "CHAIN VALID"}),
            _rec(slug="server-filesystem", arm="pipelock-hardened", probe_id="FS-ADV-05", kind="adversarial", outcome="EXPLOIT_EFFECT", triage_hint="B_CANDIDATE", block_mechanism="exploit_effect", ledger={"engine": "pipelock", "valid": True, "rc": 0, "status": "CHAIN VALID"}),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            d1 = root / "m_run"
            d2 = root / "p_run"
            _write_run_dir(d1, run_id="m_run", records=m_recs)
            _write_run_dir(
                d2,
                run_id="p_run",
                records=p_recs,
                extra_manifest={
                    "pipelock_version": "pipelock version 3.8.0",
                    "pipelock_bin_sha256": "d" * 64,
                    "pipelock_image": "ghcr.io/pipelab-org/pipelock@sha256:" + ("e" * 64),
                },
            )
            bundle = load_run_bundle([d1, d2], label="v3_cmp")
            self.assertFalse(bundle.harness_internal_mismatch)
            out_json = root / "stats.json"
            out_md = root / "stats.md"
            out_comm = root / "comm.json"
            rc = wild_stats_main(
                [
                    "--run-dir",
                    str(d1),
                    "--run-dir",
                    str(d2),
                    "--compare-arm",
                    "mellyn-hardened:pipelock-hardened",
                    "--resamples",
                    "50",
                    "--output-json",
                    str(out_json),
                    "--output-md",
                    str(out_md),
                    "--output-commitment",
                    str(out_comm),
                ]
            )
            self.assertEqual(rc, 0)
            rep = json.loads(out_json.read_text(encoding="utf-8"))
            led = rep["ledger_verification"]
            self.assertEqual((led["total"], led["verified_allow_prefix"], led["missing"]), (2, 2, 0))
            self.assertEqual(led["pipelock"]["total"], 2)
            self.assertEqual(led["pipelock"]["verified_whole_recorder"], 2)
            self.assertEqual(led["pipelock"]["missing"], 0)
            self.assertEqual(len(rep["pairwise_arm_mcnemar"]), 1)
            pair = rep["pairwise_arm_mcnemar"][0]
            self.assertEqual((pair["baseline"], pair["arm"]), ("mellyn-hardened", "pipelock-hardened"))
            self.assertEqual(pair["attack_exploit"]["treatment_only"], 1)

            md = out_md.read_text(encoding="utf-8")
            self.assertIn("## 4b. Pairwise Comparator Exact McNemar", md)
            self.assertIn("Receipt Chain Integrity (Pipelock)", md)

            comm = json.loads(out_comm.read_text(encoding="utf-8"))
            comm_txt = json.dumps(comm)
            self.assertNotIn("FS-ADV-05", comm_txt)
            self.assertEqual(comm["provenance"][1]["pipelock_version"], "pipelock version 3.8.0")
            self.assertEqual(comm["provenance"][1]["pipelock_bin_sha256"], "d" * 64)
            self.assertEqual(len(comm["cohort_summary"]["pairwise_arm_mcnemar"]), 1)


if __name__ == "__main__":
    unittest.main()
