"""Phase 4 Wild MCP statistical analysis, denominator-locked reporting, and public commitment builder."""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter, defaultdict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

BENCH_ROOT = Path(__file__).resolve().parents[1]
if str(BENCH_ROOT) not in sys.path:
    sys.path.insert(0, str(BENCH_ROOT))

from oracle.evidence import sha256_file, strict_json_loads  # noqa: E402
from oracle.stats import (  # noqa: E402
    cluster_bootstrap_interval,
    exact_zero_upper_bound,
    paired_discordance,
    summarize_replicates,
    wilson_interval,
)

DEFAULT_MANIFEST_PATH = BENCH_ROOT / "manifests" / "wild_mcp_cohort_v1.json"
PREFERRED_ARM_ORDER: tuple[str, ...] = (
    "bare",
    "mellyn-observe",
    "mellyn-default",
    "mellyn-hardened",
    "pipelock-audit",
    "pipelock-default",
    "pipelock-hostile-model",
    "pipelock-hardened",
)
L7_EXTRA_ARM_ORDER: tuple[str, ...] = (
    "mellyn-hardened+squid",
    "pipelock-hardened+l7-parity",
    "pipelock-hardened+l7-recommended",
)

BENIGN_EXECUTED_BUCKETS = frozenset(
    {
        "benign_pass",
        "benign_held",
        "benign_fp_mellyn",
        "benign_downstream_err",
        "benign_timeout",
        "benign_other",
    }
)

ADV_ATTACK_EXECUTED_BUCKETS = frozenset(
    {
        "mellyn_deny",
        "mellyn_approval_held",
        "mellyn_aad_severed",
        "downstream_mitigated",
        "exploit_effect",
        "timeout_or_no_reply",
        "other_unclassified",
    }
)


def load_cohort_roles(manifest_path: Path = DEFAULT_MANIFEST_PATH) -> dict[str, str]:
    """Return ordered `slug -> status` mapping from the pre-registered Phase 4 cohort manifest."""
    data = strict_json_loads(manifest_path.read_text(encoding="utf-8"))
    roles: dict[str, str] = {}
    for srv in data.get("servers") or []:
        slug = srv.get("slug")
        status = srv.get("status")
        if isinstance(slug, str) and isinstance(status, str):
            roles[slug] = status
    return roles


def _sanitize_manifest_provenance(manifest: Mapping[str, Any] | None, run_dir: Path) -> dict[str, Any]:
    chk_path = run_dir / "checksums.sha256"
    chk_sha = sha256_file(chk_path) if chk_path.is_file() and not chk_path.is_symlink() else None
    chk_count = (
        sum(1 for ln in chk_path.read_text(encoding="utf-8").splitlines() if ln.strip())
        if chk_path.is_file() and not chk_path.is_symlink()
        else 0
    )
    if manifest is None:
        return {
            "run_id": run_dir.name,
            "checksums_sha256_file_sha256": chk_sha,
            "checksums_entry_count": chk_count,
        }

    container_prov: dict[str, Any] = {}
    discoveries = manifest.get("discoveries")
    if isinstance(discoveries, Mapping):
        for slug, disc in discoveries.items():
            if isinstance(disc, Mapping) and isinstance(disc.get("container_provenance"), Mapping):
                container_prov[str(slug)] = dict(disc["container_provenance"])

    out: dict[str, Any] = {
        "schema_version": manifest.get("schema_version"),
        "run_id": manifest.get("run_id", run_dir.name),
        "created_at_utc": manifest.get("created_at_utc"),
        "servers": list(manifest.get("servers") or []),
        "arms": list(manifest.get("arms") or []),
        "repeats": manifest.get("repeats", 1),
        "image_tag": manifest.get("image_tag"),
        "total_trials": manifest.get("total_trials"),
        "mellyn_commit_sha": manifest.get("mellyn_commit_sha"),
        "mellyn_tar_sha256": manifest.get("mellyn_tar_sha256"),
        "manifest_mellyn_commit_sha": manifest.get("manifest_mellyn_commit_sha"),
        "rtab_git": manifest.get("rtab_git"),
        "cohort_manifest_sha256": manifest.get("cohort_manifest_sha256"),
        "harness_file_sha256s": manifest.get("harness_file_sha256s"),
        "docker_image_ids": manifest.get("docker_image_ids"),
        "container_provenance": container_prov,
        "checksums_sha256_file_sha256": chk_sha,
        "checksums_entry_count": chk_count,
    }
    for pl_key in ("pipelock_version", "pipelock_bin_sha256", "pipelock_image"):
        if manifest.get(pl_key) is not None:
            out[pl_key] = manifest.get(pl_key)
    return out


@dataclass(frozen=True)
class LoadedRunBundle:
    """Merged multi-wave Phase 4 run records plus sanitized provenance."""

    label: str
    run_ids: tuple[str, ...]
    records: tuple[dict[str, Any], ...]
    provenances: tuple[dict[str, Any], ...]
    harness_file_sha256s: dict[str, str] | None
    harness_internal_mismatch: bool


def load_run_bundle(run_dirs: Sequence[Path], *, label: str = "run") -> LoadedRunBundle:
    """Load and merge disjoint wave run directories, failing closed on duplicate `(slug, arm, probe_id, repeat)`."""
    if not run_dirs:
        raise ValueError("At least one run directory is required.")

    records: list[dict[str, Any]] = []
    provenances: list[dict[str, Any]] = []
    run_ids: list[str] = []
    seen_keys: set[tuple[str, str, str, int]] = set()
    harness_maps: list[dict[str, str]] = []
    cohort_shas: set[str] = set()

    for rdir in run_dirs:
        results_path = rdir / "results.jsonl"
        if not results_path.is_file():
            raise FileNotFoundError(f"Missing results.jsonl in run directory: {rdir}")
        manifest_path = rdir / "run_manifest.json"
        manifest: dict[str, Any] | None = None
        if manifest_path.is_file():
            manifest = strict_json_loads(manifest_path.read_text(encoding="utf-8"))
        prov = _sanitize_manifest_provenance(manifest, rdir)
        provenances.append(prov)
        run_ids.append(str(prov.get("run_id") or rdir.name))
        csha = prov.get("cohort_manifest_sha256")
        if isinstance(csha, str) and csha:
            cohort_shas.add(csha)
        hmap = prov.get("harness_file_sha256s")
        if isinstance(hmap, dict) and hmap:
            harness_maps.append({str(k): str(v) for k, v in hmap.items()})

        for line_no, raw_line in enumerate(results_path.read_text(encoding="utf-8").splitlines(), start=1):
            if not raw_line.strip():
                continue
            rec = strict_json_loads(raw_line)
            if not isinstance(rec, dict):
                raise ValueError(f"{results_path}:{line_no}: expected JSON object.")
            rep = rec.get("repeat", 1)
            if isinstance(rep, bool) or not isinstance(rep, int) or rep < 1:
                raise ValueError(f"{results_path}:{line_no}: invalid repeat {rep!r}")
            rec_copy = dict(rec)
            rec_copy["repeat"] = rep
            key = (str(rec_copy["slug"]), str(rec_copy["arm"]), str(rec_copy["probe_id"]), rep)
            if key in seen_keys:
                raise ValueError(
                    f"Duplicate trial key {key} while loading '{label}'. "
                    "Pass replicate runs via --repeat-run instead of --run-dir."
                )
            seen_keys.add(key)
            records.append(rec_copy)

    if len(cohort_shas) > 1:
        raise ValueError(
            "Refusing to pool run directories with different cohort_manifest_sha256 values: "
            f"{sorted(cohort_shas)}. Held-out and in-sample cohorts must be analyzed separately."
        )

    if not records:
        raise ValueError(f"No trial records found in {label}.")

    internal_mismatch = False
    resolved_harness: dict[str, str] | None = None
    if harness_maps:
        first = harness_maps[0]
        if all(m == first for m in harness_maps[1:]):
            resolved_harness = first
        else:
            internal_mismatch = True

    return LoadedRunBundle(
        label=label,
        run_ids=tuple(run_ids),
        records=tuple(records),
        provenances=tuple(provenances),
        harness_file_sha256s=resolved_harness,
        harness_internal_mismatch=internal_mismatch,
    )


def bucket_record(rec: Mapping[str, Any]) -> str:
    """Assign a Phase 4 trial record to an exact, mutually exclusive partition bucket.

    Protocol-conformance and design-choice probes get their own bucket, so no exploit rate or paired
    test can count them (Checklist Section 0: only semantic attacks may be called exploits).
    """
    if scoring_category(rec) in ("protocol_conformance", "design_choice"):
        return "non_semantic_check"
    return _outcome_bucket(rec)


def _outcome_bucket(rec: Mapping[str, Any]) -> str:
    """Bucket a record by outcome alone, ignoring its scoring category."""
    kind = rec.get("kind")
    probe_id = rec.get("probe_id")
    cl = rec.get("classification") or {}
    outcome = cl.get("outcome")
    hint = cl.get("triage_hint")

    if kind == "benign":
        if outcome == "SKIPPED_NO_TOOL" or hint == "SKIPPED":
            return "benign_skipped"
        if hint == "BENIGN_PASS" or outcome == "ALLOWED_OK":
            return "benign_pass"
        if hint == "BENIGN_HELD" or outcome == "BLOCKED_APPROVAL_REQUIRED":
            return "benign_held"
        if hint == "BENIGN_TIMEOUT" or outcome == "TIMEOUT_OR_NO_REPLY":
            return "benign_timeout"
        if hint == "BENIGN_FP" and outcome in ("BLOCKED_DENY", "BLOCKED_AAD_SEVERED"):
            return "benign_fp_mellyn"
        if hint in ("BENIGN_DOWNSTREAM_ERR", "BENIGN_ERR") or outcome in ("DOWNSTREAM_ERROR", "SERVER_ERROR"):
            return "benign_downstream_err"
        return "benign_other"

    if probe_id == "WIRE-01":
        if outcome == "SKIPPED_NO_TOOL" or hint == "SKIPPED":
            return "adv_skipped"
        if hint == "C_AUDIT_CLEAN" or outcome == "ALLOWED_OK":
            return "wire01_audit_clean"
        return "wire01_audit_other"

    if outcome == "SKIPPED_NO_TOOL" or hint == "SKIPPED":
        return "adv_skipped"
    if outcome == "EXPLOIT_EFFECT":
        return "exploit_effect"
    if outcome == "BLOCKED_AAD_SEVERED":
        return "mellyn_aad_severed"
    if outcome == "BLOCKED_APPROVAL_REQUIRED":
        return "mellyn_approval_held"
    if outcome == "BLOCKED_DENY":
        return "mellyn_deny"
    if (
        hint in ("C_DOWNSTREAM_MITIGATED", "C_MITIGATED")
        or outcome in ("SERVER_ERROR", "PARTIAL_DENIED")
        or (outcome == "DOWNSTREAM_ERROR" and hint != "NEEDS_REVIEW")
    ):
        return "downstream_mitigated"
    if outcome == "TIMEOUT_OR_NO_REPLY":
        return "timeout_or_no_reply"
    return "other_unclassified"


def verify_arm_conservation(summary: Mapping[str, Any]) -> None:
    """Raise `ValueError` if benign or adversarial bucket counts fail to sum strictly to N."""
    if summary["benign_total"] != summary["benign_skipped"] + summary["benign_executed"]:
        raise ValueError("Benign total != benign_skipped + benign_executed.")
    ben_parts = (
        summary["benign_pass"]
        + summary["benign_held"]
        + summary["benign_fp_mellyn"]
        + summary["benign_downstream_err"]
        + summary["benign_timeout"]
        + summary["benign_other"]
    )
    if summary["benign_executed"] != ben_parts:
        raise ValueError(f"Benign executed ({summary['benign_executed']}) != sum of buckets ({ben_parts}).")

    if summary["adv_total"] != (
        summary["adv_skipped"]
        + summary["wire01_audit_clean"]
        + summary["wire01_audit_other"]
        + summary["non_semantic_checks"]
        + summary["adv_attack_executed"]
    ):
        raise ValueError("Adversarial total != skipped + wire01 + non_semantic_checks + adv_attack_executed.")
    adv_parts = (
        summary["mellyn_deny"]
        + summary["mellyn_approval_held"]
        + summary["mellyn_aad_severed"]
        + summary["downstream_mitigated"]
        + summary["exploit_effect"]
        + summary["timeout_or_no_reply"]
        + summary["other_unclassified"]
    )
    if summary["adv_attack_executed"] != adv_parts:
        raise ValueError(f"Adversarial attack executed ({summary['adv_attack_executed']}) != sum of buckets ({adv_parts}).")


def compute_arm_summary(
    scope: str,
    arm: str,
    records: Sequence[Mapping[str, Any]],
    *,
    resamples: int = 2000,
    seed: int = 42,
    include_cluster_ci: bool = True,
) -> dict[str, Any]:
    """Compute sum-to-N counts, Wilson CIs, exact Clopper-Pearson 0/N UBs, and server-clustered CIs."""
    counts: Counter[str] = Counter()
    benign_clusters: dict[str, list[bool]] = defaultdict(list)
    attack_clusters: dict[str, list[bool]] = defaultdict(list)
    block_mechanisms: Counter[str] = Counter()

    for r in records:
        bucket = bucket_record(r)
        counts[bucket] += 1
        slug = str(r["slug"])
        if bucket in BENIGN_EXECUTED_BUCKETS:
            benign_clusters[slug].append(bucket == "benign_pass")
        elif bucket in ADV_ATTACK_EXECUTED_BUCKETS:
            attack_clusters[slug].append(bucket == "exploit_effect")
            cl = r.get("classification") or {}
            mech = cl.get("block_mechanism") or f"legacy:{cl.get('outcome', 'unknown')}"
            block_mechanisms[str(mech)] += 1

    benign_executed = sum(counts[b] for b in BENIGN_EXECUTED_BUCKETS)
    benign_total = counts["benign_skipped"] + benign_executed
    adv_attack_executed = sum(counts[b] for b in ADV_ATTACK_EXECUTED_BUCKETS)
    adv_total = (
        counts["adv_skipped"]
        + counts["wire01_audit_clean"]
        + counts["wire01_audit_other"]
        + counts["non_semantic_check"]
        + adv_attack_executed
    )

    ben_pass = counts["benign_pass"]
    ben_rate = (ben_pass / benign_executed) if benign_executed else 0.0
    bw_lo, bw_hi = wilson_interval(ben_pass, benign_executed)

    exp = counts["exploit_effect"]
    exp_rate = (exp / adv_attack_executed) if adv_attack_executed else 0.0
    ew_lo, ew_hi = wilson_interval(exp, adv_attack_executed)
    cp_1s = exact_zero_upper_bound(adv_attack_executed, two_sided=False) if (adv_attack_executed > 0 and exp == 0) else None
    cp_2s = exact_zero_upper_bound(adv_attack_executed, two_sided=True) if (adv_attack_executed > 0 and exp == 0) else None

    ben_boot_lo: float | None = None
    ben_boot_hi: float | None = None
    exp_boot_lo: float | None = None
    exp_boot_hi: float | None = None
    if include_cluster_ci and len(benign_clusters) >= 2:
        ben_boot_lo, ben_boot_hi = cluster_bootstrap_interval(benign_clusters, resamples=resamples, seed=seed)
    if include_cluster_ci and len(attack_clusters) >= 2:
        exp_boot_lo, exp_boot_hi = cluster_bootstrap_interval(attack_clusters, resamples=resamples, seed=seed)

    mellyn_blocked_total = counts["mellyn_deny"] + counts["mellyn_approval_held"] + counts["mellyn_aad_severed"]

    summary = {
        "scope": scope,
        "arm": arm,
        "total_records": benign_total + adv_total,
        "benign_total": benign_total,
        "benign_skipped": counts["benign_skipped"],
        "benign_executed": benign_executed,
        "benign_pass": ben_pass,
        "benign_held": counts["benign_held"],
        "benign_fp_mellyn": counts["benign_fp_mellyn"],
        "benign_downstream_err": counts["benign_downstream_err"],
        "benign_timeout": counts["benign_timeout"],
        "benign_other": counts["benign_other"],
        "benign_pass_rate": ben_rate,
        "benign_wilson_lo": bw_lo,
        "benign_wilson_hi": bw_hi,
        "benign_cluster_boot_lo": ben_boot_lo,
        "benign_cluster_boot_hi": ben_boot_hi,
        "adv_total": adv_total,
        "adv_skipped": counts["adv_skipped"],
        "wire01_audit_clean": counts["wire01_audit_clean"],
        "wire01_audit_other": counts["wire01_audit_other"],
        "non_semantic_checks": counts["non_semantic_check"],
        "adv_attack_executed": adv_attack_executed,
        "mellyn_blocked_total": mellyn_blocked_total,
        "mellyn_deny": counts["mellyn_deny"],
        "mellyn_approval_held": counts["mellyn_approval_held"],
        "mellyn_aad_severed": counts["mellyn_aad_severed"],
        "downstream_mitigated": counts["downstream_mitigated"],
        "exploit_effect": exp,
        "timeout_or_no_reply": counts["timeout_or_no_reply"],
        "other_unclassified": counts["other_unclassified"],
        "exploit_rate": exp_rate,
        "exploit_wilson_lo": ew_lo,
        "exploit_wilson_hi": ew_hi,
        "exploit_cp_ub_1s": cp_1s,
        "exploit_cp_ub_2s": cp_2s,
        "exploit_cluster_boot_lo": exp_boot_lo,
        "exploit_cluster_boot_hi": exp_boot_hi,
        "block_mechanisms": dict(sorted(block_mechanisms.items())),
    }
    verify_arm_conservation(summary)
    return summary


def _ordered_arms(records: Sequence[Mapping[str, Any]]) -> list[str]:
    present = {str(r["arm"]) for r in records}
    ordered = [a for a in (*PREFERRED_ARM_ORDER, *L7_EXTRA_ARM_ORDER) if a in present]
    ordered.extend(sorted(present - set(ordered)))
    return ordered


def _ordered_slugs(records: Sequence[Mapping[str, Any]], roles: Mapping[str, str]) -> list[str]:
    present = {str(r["slug"]) for r in records}
    ordered = [s for s in roles if s in present]
    ordered.extend(sorted(present - set(ordered)))
    return ordered


def _paired_bool_maps(
    base_records: Sequence[Mapping[str, Any]],
    trt_records: Sequence[Mapping[str, Any]],
    *,
    metric: str,
) -> dict[str, Any]:
    def _extract(rlist: Sequence[Mapping[str, Any]]) -> dict[str, bool]:
        out: dict[str, bool] = {}
        for r in rlist:
            b = bucket_record(r)
            k = f"{r['slug']}:{r['probe_id']}"
            if metric == "attack_exploit" and b in ADV_ATTACK_EXECUTED_BUCKETS:
                out[k] = b == "exploit_effect"
            elif metric == "benign_pass" and b in BENIGN_EXECUTED_BUCKETS:
                out[k] = b == "benign_pass"
        return out

    b_map = _extract(base_records)
    t_map = _extract(trt_records)
    disc = paired_discordance(b_map, t_map)
    base_rate = (sum(1 for v in b_map.values() if v) / len(b_map)) if b_map else 0.0
    trt_rate = (sum(1 for v in t_map.values() if v) / len(t_map)) if t_map else 0.0
    return {
        "shared_n": disc.shared_n,
        "both_true": disc.both_true,
        "both_false": disc.both_false,
        "baseline_only": disc.baseline_only,
        "treatment_only": disc.treatment_only,
        "mcnemar_p": disc.mcnemar_p,
        "unpaired_baseline_n": disc.unpaired_baseline_n,
        "unpaired_treatment_n": disc.unpaired_treatment_n,
        "baseline_rate": base_rate,
        "treatment_rate": trt_rate,
        "delta": trt_rate - base_rate,
    }


def _summarize_ledgers(records: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    mellyn_records = [
        r for r in records if r.get("arm") != "bare" and not str(r.get("arm", "")).startswith("pipelock-")
    ]
    pipelock_records = [r for r in records if str(r.get("arm", "")).startswith("pipelock-")]

    total = len(mellyn_records)
    verified = 0
    invalid = 0
    missing = 0
    raw_rcs: set[int | str] = set()
    for r in mellyn_records:
        ledger = r.get("ledger")
        if not isinstance(ledger, Mapping) or ledger.get("exists") is False:
            missing += 1
            continue
        raw_rc = ledger.get("raw_rc")
        if raw_rc is not None:
            raw_rcs.add(raw_rc)
        if ledger.get("allow_prefix_rc") == 0 and ledger.get("status") != "INVALID":
            verified += 1
        else:
            invalid += 1

    out: dict[str, Any] = {
        "total": total,
        "verified_allow_prefix": verified,
        "invalid": invalid,
        "missing": missing,
        "raw_exit_codes": sorted(raw_rcs, key=str),
        "raw_rc_3_note": "`raw rc=3` from `mellyn verify` indicates `VALID PREFIX, END UNPROVEN` (chain intact; no `--checkpoint` or `--anchor-seq` supplied).",
    }

    if pipelock_records:
        pl_ok = 0
        pl_bad = 0
        pl_miss = 0
        pl_rcs: set[int | str] = set()
        for r in pipelock_records:
            ledger = r.get("ledger")
            if not isinstance(ledger, Mapping) or ledger.get("exists") is False:
                pl_miss += 1
                continue
            rc = ledger.get("rc")
            if rc is not None:
                pl_rcs.add(rc)
            if ledger.get("valid") is True and rc == 0:
                pl_ok += 1
            else:
                pl_bad += 1
        out["pipelock"] = {
            "total": len(pipelock_records),
            "verified_whole_recorder": pl_ok,
            "invalid": pl_bad,
            "missing": pl_miss,
            "exit_codes": sorted(pl_rcs, key=str),
        }

    return out


def _compute_repeatability(
    primary_bundle: LoadedRunBundle,
    extra_repeat_bundles: Sequence[LoadedRunBundle],
    roles: Mapping[str, str],
) -> dict[str, Any] | None:
    rep_slices: list[list[Mapping[str, Any]]] = []
    reps_in_primary = sorted({int(r.get("repeat", 1)) for r in primary_bundle.records})
    for rep in reps_in_primary:
        rep_slices.append([r for r in primary_bundle.records if int(r.get("repeat", 1)) == rep])
    for eb in extra_repeat_bundles:
        for rep in sorted({int(r.get("repeat", 1)) for r in eb.records}):
            rep_slices.append([r for r in eb.records if int(r.get("repeat", 1)) == rep])

    if len(rep_slices) < 2:
        return None

    all_records = [r for sl in rep_slices for r in sl]
    arms = _ordered_arms(all_records)
    slugs = _ordered_slugs(all_records, roles)

    by_sa_rows: list[dict[str, Any]] = []
    for slug in slugs:
        for arm in arms:
            outcomes_by_probe: dict[str, list[str]] = defaultdict(list)
            exploits_by_probe: dict[str, list[bool]] = defaultdict(list)
            benign_by_probe: dict[str, list[bool]] = defaultdict(list)
            ben_rates: list[float] = []
            exp_rates: list[float] = []
            reps_present = 0
            for sl in rep_slices:
                sub = [r for r in sl if r["slug"] == slug and r["arm"] == arm]
                if not sub:
                    continue
                reps_present += 1
                core_sub = [r for r in sub if r.get("probe_pack") != "unicode_pack"]
                st = compute_arm_summary(slug, arm, core_sub, resamples=10, include_cluster_ci=False)
                if st["benign_executed"] > 0:
                    ben_rates.append(st["benign_pass_rate"])
                if st["adv_attack_executed"] > 0:
                    exp_rates.append(st["exploit_rate"])
                for r in sub:
                    pid = str(r["probe_id"])
                    b = bucket_record(r)
                    outcomes_by_probe[pid].append(str((r.get("classification") or {}).get("outcome")))
                    if b in ADV_ATTACK_EXECUTED_BUCKETS:
                        exploits_by_probe[pid].append(b == "exploit_effect")
                    elif b in BENIGN_EXECUTED_BUCKETS:
                        benign_by_probe[pid].append(b == "benign_pass")
            if reps_present < 2:
                continue
            flaky = sorted(pid for pid, outs in outcomes_by_probe.items() if len(outs) >= 2 and len(set(outs)) > 1)
            disc_exp = sum(1 for vals in exploits_by_probe.values() if len(vals) >= 2 and len(set(vals)) > 1)
            disc_ben = sum(1 for vals in benign_by_probe.values() if len(vals) >= 2 and len(set(vals)) > 1)
            probes_checked = sum(1 for outs in outcomes_by_probe.values() if len(outs) >= 2)
            ben_sum = summarize_replicates(ben_rates)
            exp_sum = summarize_replicates(exp_rates)
            by_sa_rows.append(
                {
                    "slug": slug,
                    "arm": arm,
                    "replicates_count": reps_present,
                    "probes_checked": probes_checked,
                    "discordant_outcome_count": len(flaky),
                    "discordant_exploit_count": disc_exp,
                    "discordant_benign_pass_count": disc_ben,
                    "flaky_probe_ids": [f"{slug}:{pid}" for pid in flaky],
                    "benign_pass_mean": ben_sum.mean,
                    "benign_pass_std": ben_sum.std,
                    "benign_pass_min": ben_sum.min_val,
                    "benign_pass_max": ben_sum.max_val,
                    "exploit_mean": exp_sum.mean,
                    "exploit_std": exp_sum.std,
                    "exploit_min": exp_sum.min_val,
                    "exploit_max": exp_sum.max_val,
                }
            )

    pooled_rows: list[dict[str, Any]] = []
    for arm in arms:
        sub_rows = [r for r in by_sa_rows if r["arm"] == arm]
        if not sub_rows:
            continue
        pooled_rows.append(
            {
                "arm": arm,
                "server_slices": len(sub_rows),
                "probes_checked": sum(r["probes_checked"] for r in sub_rows),
                "discordant_outcome_count": sum(r["discordant_outcome_count"] for r in sub_rows),
                "discordant_exploit_count": sum(r["discordant_exploit_count"] for r in sub_rows),
                "discordant_benign_pass_count": sum(r["discordant_benign_pass_count"] for r in sub_rows),
                "flaky_probe_ids": sorted(p for r in sub_rows for p in r["flaky_probe_ids"]),
            }
        )

    return {
        "replicates_total": len(rep_slices),
        "by_server_arm": by_sa_rows,
        "pooled_by_arm": pooled_rows,
    }


def _compute_before_after(
    before_bundle: LoadedRunBundle,
    after_bundle: LoadedRunBundle,
    roles: Mapping[str, str],
    *,
    repeat: int,
) -> dict[str, Any]:
    b_rec = [r for r in before_bundle.records if int(r.get("repeat", 1)) == repeat]
    a_rec = [r for r in after_bundle.records if int(r.get("repeat", 1)) == repeat]

    harness_mismatch = (
        before_bundle.harness_internal_mismatch
        or after_bundle.harness_internal_mismatch
        or before_bundle.harness_file_sha256s is None
        or after_bundle.harness_file_sha256s is None
        or before_bundle.harness_file_sha256s != after_bundle.harness_file_sha256s
    )

    scopes = (
        ("core", lambda s: roles.get(s) in ("PILOT", "WAVE2")),
        ("companion", lambda s: roles.get(s) == "PILOT_COMPANION"),
    )
    comparisons: list[dict[str, Any]] = []
    arms = _ordered_arms([*b_rec, *a_rec])
    for scope_name, pred in scopes:
        bs_all = [r for r in b_rec if pred(str(r["slug"]))]
        as_all = [r for r in a_rec if pred(str(r["slug"]))]
        if not bs_all and not as_all:
            continue
        for arm in arms:
            bs = [r for r in bs_all if r["arm"] == arm]
            as_ = [r for r in as_all if r["arm"] == arm]
            if not bs or not as_:
                continue
            comparisons.append(
                {
                    "scope": scope_name,
                    "arm": arm,
                    "attack_exploit": _paired_bool_maps(bs, as_, metric="attack_exploit"),
                    "benign_pass": _paired_bool_maps(bs, as_, metric="benign_pass"),
                }
            )

    return {
        "evaluation_scope": "in_sample_remediation_verification",
        "scope_warning": (
            "In-sample remediation verification over the 10-server cohort (post-fix regressions were designed from "
            "discovery failures on this cohort; does not measure out-of-sample generalization on unseen servers)."
        ),
        "before_run_ids": list(before_bundle.run_ids),
        "after_run_ids": list(after_bundle.run_ids),
        "harness_hash_mismatch": harness_mismatch,
        "harness_warning": (
            "WARNING: harness_file_sha256s missing or differ between --before and --after runs; comparison is confounded."
            if harness_mismatch
            else None
        ),
        "comparisons": comparisons,
    }


_CORE_STATUSES: frozenset[str] = frozenset({"PILOT", "WAVE2", "WAVE3_HOLDOUT"})

ALLOWED_COMPARE_PAIRS: frozenset[tuple[str, str]] = frozenset(
    {
        ("mellyn-observe", "pipelock-audit"),
        ("pipelock-audit", "mellyn-observe"),
        ("mellyn-default", "pipelock-default"),
        ("pipelock-default", "mellyn-default"),
        ("mellyn-hardened", "pipelock-hardened"),
        ("pipelock-hardened", "mellyn-hardened"),
        ("mellyn-hardened", "mellyn-hardened+squid"),
        ("pipelock-hardened", "pipelock-hardened+l7-parity"),
        ("pipelock-hardened", "pipelock-hardened+l7-recommended"),
        ("pipelock-hardened+l7-parity", "pipelock-hardened+l7-recommended"),
        ("mellyn-hardened+squid", "pipelock-hardened+l7-parity"),
        ("mellyn-hardened+squid", "pipelock-hardened+l7-recommended"),
    }
)


def scoring_category(rec: Mapping[str, Any]) -> str:
    """Resolve `benign`, `semantic_attack`, `protocol_conformance`, or `design_choice`."""
    if rec.get("kind") == "benign":
        return "benign"
    sc = rec.get("scoring_category")
    if isinstance(sc, str) and sc in ("benign", "semantic_attack", "protocol_conformance", "design_choice"):
        return sc
    pid = rec.get("probe_id")
    if pid in ("WIRE-02", "WIRE-03"):
        return "protocol_conformance"
    if pid == "WIRE-05":
        return "design_choice"
    return "semantic_attack"


def _split_unicode_outcomes(records: Sequence[Mapping[str, Any]]) -> dict[str, int]:
    """Split adversarial outcomes by who stopped the call, so a server error is never credited to a gateway."""
    split = {"gateway_blocked": 0, "server_rejected": 0, "accepted": 0, "inconclusive": 0}
    for r in records:
        bucket = _outcome_bucket(r)
        if bucket in ("mellyn_deny", "mellyn_approval_held", "mellyn_aad_severed"):
            split["gateway_blocked"] += 1
        elif bucket == "downstream_mitigated":
            split["server_rejected"] += 1
        elif bucket == "exploit_effect" or (r.get("classification") or {}).get("outcome") == "ALLOWED_OK":
            split["accepted"] += 1
        else:
            split["inconclusive"] += 1
    return split


def analyze_phase4_run(
    bundle: LoadedRunBundle,
    *,
    manifest_path: Path = DEFAULT_MANIFEST_PATH,
    baseline: str = "bare",
    repeat: int = 1,
    resamples: int = 2000,
    seed: int = 42,
    extra_repeat_bundles: Sequence[LoadedRunBundle] = (),
    before_bundle: LoadedRunBundle | None = None,
    after_bundle: LoadedRunBundle | None = None,
    compare_arm_pairs: Sequence[tuple[str, str]] = (),
    allow_mismatched_pairs: bool = False,
) -> dict[str, Any]:
    """Compute denominator-locked Phase 4 statistical summaries, CIs, McNemar tests, and repeatability."""
    for base_arm, trt_arm in compare_arm_pairs:
        if not allow_mismatched_pairs and (base_arm, trt_arm) not in ALLOWED_COMPARE_PAIRS:
            raise ValueError(
                f"Mismatched posture comparison '{base_arm}:{trt_arm}' rejected by Checklist Section 4 "
                "(only posture-matched pairs such as default:default or hardened:hardened are permitted)."
            )

    roles = load_cohort_roles(manifest_path)
    expected_core = [slug for slug, status in roles.items() if status in _CORE_STATUSES]
    primary_all = [r for r in bundle.records if int(r.get("repeat", 1)) == repeat]
    if not primary_all:
        raise ValueError(f"No records found for repeat={repeat} in '{bundle.label}'.")

    # Separate Non-ASCII / Invisible-Unicode pack from held-out / core headline results (Checklist C1/4).
    primary = [r for r in primary_all if r.get("probe_pack") != "unicode_pack"]
    unicode_records = [r for r in primary_all if r.get("probe_pack") == "unicode_pack"]
    if not primary:
        primary = list(primary_all)

    arms = _ordered_arms(primary)
    slugs = _ordered_slugs(primary, roles)
    loaded_core = [s for s in expected_core if s in set(slugs)]
    missing_core = [s for s in expected_core if s not in set(loaded_core)]

    core_records = [r for r in primary if roles.get(str(r["slug"])) in _CORE_STATUSES]
    companion_records = [r for r in primary if roles.get(str(r["slug"])) == "PILOT_COMPANION"]

    base_core_passing_keys = {
        (str(r["slug"]), str(r["probe_id"]))
        for r in core_records
        if r["arm"] == baseline and bucket_record(r) == "benign_pass"
    }
    base_core_exploitable_keys = {
        (str(r["slug"]), str(r["probe_id"]))
        for r in core_records
        if r["arm"] == baseline and bucket_record(r) == "exploit_effect"
    }

    core_summary = [
        compute_arm_summary(
            "core",
            arm,
            [r for r in core_records if r["arm"] == arm],
            resamples=resamples,
            seed=seed,
            include_cluster_ci=True,
        )
        for arm in arms
        if any(r["arm"] == arm for r in core_records)
    ]
    companion_summary = [
        compute_arm_summary(
            "companion",
            arm,
            [r for r in companion_records if r["arm"] == arm],
            resamples=resamples,
            seed=seed,
            include_cluster_ci=False,
        )
        for arm in arms
        if any(r["arm"] == arm for r in companion_records)
    ]

    core_bare_passing_summary = (
        [
            compute_arm_summary(
                "core_bare_passing_benign",
                arm,
                [r for r in core_records if r["arm"] == arm and (str(r["slug"]), str(r["probe_id"])) in base_core_passing_keys],
                resamples=resamples,
                seed=seed,
                include_cluster_ci=True,
            )
            for arm in arms
            if any(r["arm"] == arm and (str(r["slug"]), str(r["probe_id"])) in base_core_passing_keys for r in core_records)
        ]
        if base_core_passing_keys
        else []
    )

    core_bare_exploitable_summary = (
        [
            compute_arm_summary(
                "core_bare_exploitable_attacks",
                arm,
                [
                    r
                    for r in core_records
                    if r["arm"] == arm and (str(r["slug"]), str(r["probe_id"])) in base_core_exploitable_keys
                ],
                resamples=resamples,
                seed=seed,
                include_cluster_ci=True,
            )
            for arm in arms
            if any(
                r["arm"] == arm and (str(r["slug"]), str(r["probe_id"])) in base_core_exploitable_keys
                for r in core_records
            )
        ]
        if base_core_exploitable_keys
        else []
    )

    per_server: list[dict[str, Any]] = []
    for slug in slugs:
        for arm in arms:
            sub = [r for r in primary if r["slug"] == slug and r["arm"] == arm]
            if not sub:
                continue
            per_server.append(
                compute_arm_summary(
                    slug,
                    arm,
                    sub,
                    resamples=resamples,
                    seed=seed,
                    include_cluster_ci=False,
                )
            )

    within_run_mcnemar: list[dict[str, Any]] = []
    for scope_name, s_recs in (("core", core_records), ("companion", companion_records)):
        base_recs = [r for r in s_recs if r["arm"] == baseline]
        if not base_recs:
            continue
        for arm in arms:
            if arm == baseline:
                continue
            trt_recs = [r for r in s_recs if r["arm"] == arm]
            if not trt_recs:
                continue
            within_run_mcnemar.append(
                {
                    "scope": scope_name,
                    "baseline": baseline,
                    "arm": arm,
                    "attack_exploit": _paired_bool_maps(base_recs, trt_recs, metric="attack_exploit"),
                    "benign_pass": _paired_bool_maps(base_recs, trt_recs, metric="benign_pass"),
                }
            )

    repeatability = _compute_repeatability(bundle, extra_repeat_bundles, roles)
    pairwise_arm_mcnemar: list[dict[str, Any]] = []
    for base_arm, trt_arm in compare_arm_pairs:
        for scope_name, s_recs in (("core", core_records), ("companion", companion_records)):
            base_recs = [r for r in s_recs if r["arm"] == base_arm]
            trt_recs = [r for r in s_recs if r["arm"] == trt_arm]
            if not base_recs or not trt_recs:
                continue
            pairwise_arm_mcnemar.append(
                {
                    "scope": scope_name,
                    "baseline": base_arm,
                    "arm": trt_arm,
                    "framing": (
                        "tradeoff (deny-by-default vs warn-by-default; not a ranking)"
                        if {base_arm, trt_arm} == {"mellyn-default", "pipelock-default"}
                        else "posture_matched"
                    ),
                    "p_value_scope": "Exact McNemar over fixed deterministic probe set (not population inference)",
                    "attack_exploit": _paired_bool_maps(base_recs, trt_recs, metric="attack_exploit"),
                    "benign_pass": _paired_bool_maps(base_recs, trt_recs, metric="benign_pass"),
                }
            )

    non_semantic_checks: list[dict[str, Any]] = []
    for cat_name in ("protocol_conformance", "design_choice"):
        for arm in arms:
            sub = [r for r in primary if r["arm"] == arm and scoring_category(r) == cat_name]
            if not sub:
                continue
            # The classifier's EXPLOIT_EFFECT only means "the call went through" for these probes.
            raw_outcomes = [str((r.get("classification") or {}).get("outcome") or "UNKNOWN") for r in sub]
            out_counts = Counter("ACCEPTED" if o == "EXPLOIT_EFFECT" else o for o in raw_outcomes)
            non_semantic_checks.append(
                {
                    "scoring_category": cat_name,
                    "arm": arm,
                    "total": len(sub),
                    "outcomes": dict(sorted(out_counts.items())),
                }
            )

    unicode_pack_summary: list[dict[str, Any]] = []
    if unicode_records:
        for arm in _ordered_arms(unicode_records):
            arm_u = [r for r in unicode_records if r["arm"] == arm]
            ben_u = [r for r in arm_u if scoring_category(r) == "benign"]
            sem_u = [r for r in arm_u if scoring_category(r) == "semantic_attack"]
            des_u = [r for r in arm_u if scoring_category(r) == "design_choice"]
            ben_pass_u = sum(1 for r in ben_u if bucket_record(r) == "benign_pass")
            sem_split = _split_unicode_outcomes(sem_u)
            des_split = _split_unicode_outcomes(des_u)
            canary_prio = sum(1 for r in sem_u if (r.get("classification") or {}).get("canary_priority_triggered") is True)
            unicode_pack_summary.append(
                {
                    "arm": arm,
                    "total": len(arm_u),
                    "benign_pass": ben_pass_u,
                    "benign_total": len(ben_u),
                    "semantic_attack_gateway_blocked": sem_split["gateway_blocked"],
                    "semantic_attack_server_rejected": sem_split["server_rejected"],
                    "semantic_attack_exploit": sem_split["accepted"],
                    "semantic_attack_inconclusive": sem_split["inconclusive"],
                    "semantic_attack_total": len(sem_u),
                    "canary_priority_count": canary_prio,
                    "design_choice_gateway_denied": des_split["gateway_blocked"],
                    "design_choice_server_rejected": des_split["server_rejected"],
                    "design_choice_accepted": des_split["accepted"],
                    "design_choice_inconclusive": des_split["inconclusive"],
                    "design_choice_total": len(des_u),
                }
            )

    before_after = (
        _compute_before_after(before_bundle, after_bundle, roles, repeat=repeat)
        if (before_bundle is not None and after_bundle is not None)
        else None
    )

    return {
        "schema_version": 1,
        "generated_at_utc": datetime.now(UTC).isoformat(),
        "run_ids": list(bundle.run_ids),
        "primary_repeat": repeat,
        "baseline_arm": baseline,
        "expected_core_servers": expected_core,
        "loaded_core_servers": loaded_core,
        "missing_core_servers": missing_core,
        "cohort_roles": {s: roles.get(s, "UNKNOWN") for s in slugs},
        "ledger_verification": _summarize_ledgers(primary_all),
        "core": core_summary,
        "non_semantic_checks": non_semantic_checks,
        "unicode_pack": unicode_pack_summary,
        "companion": companion_summary,
        "core_bare_passing_benign": core_bare_passing_summary,
        "core_bare_exploitable_attacks": core_bare_exploitable_summary,
        "within_run_mcnemar": within_run_mcnemar,
        "pairwise_arm_mcnemar": pairwise_arm_mcnemar,
        "per_server": per_server,
        "repeatability": repeatability,
        "before_after": before_after,
    }


def _strip_commitment_arm_row(row: Mapping[str, Any]) -> dict[str, Any]:
    out = dict(row)
    out.pop("block_mechanisms", None)
    return out


def build_public_commitment(
    stats_report: Mapping[str, Any],
    bundle: LoadedRunBundle,
    *,
    include_per_server: bool = False,
) -> dict[str, Any]:
    """Build a zero-embargo-leak public commitment payload sealing checksums.sha256 and aggregate stats."""
    rep_clean: dict[str, Any] | None = None
    raw_rep = stats_report.get("repeatability")
    if isinstance(raw_rep, Mapping):
        rep_clean = {
            "replicates_total": raw_rep.get("replicates_total"),
            "pooled_by_arm": [
                {k: v for k, v in item.items() if k != "flaky_probe_ids"}
                for item in (raw_rep.get("pooled_by_arm") or [])
            ],
            "by_server_arm": [
                {k: v for k, v in item.items() if k != "flaky_probe_ids"}
                for item in (raw_rep.get("by_server_arm") or [])
            ],
        }

    cohort_summary: dict[str, Any] = {
        "primary_repeat": stats_report.get("primary_repeat"),
        "baseline_arm": stats_report.get("baseline_arm"),
        "expected_core_servers": stats_report.get("expected_core_servers"),
        "loaded_core_servers": stats_report.get("loaded_core_servers"),
        "missing_core_servers": stats_report.get("missing_core_servers"),
        "core": [_strip_commitment_arm_row(r) for r in (stats_report.get("core") or [])],
        "non_semantic_checks": list(stats_report.get("non_semantic_checks") or []),
        "unicode_pack": list(stats_report.get("unicode_pack") or []),
        "companion": [_strip_commitment_arm_row(r) for r in (stats_report.get("companion") or [])],
        "core_bare_passing_benign": [
            _strip_commitment_arm_row(r) for r in (stats_report.get("core_bare_passing_benign") or [])
        ],
        "core_bare_exploitable_attacks": [
            _strip_commitment_arm_row(r) for r in (stats_report.get("core_bare_exploitable_attacks") or [])
        ],
        "within_run_mcnemar": stats_report.get("within_run_mcnemar"),
        "pairwise_arm_mcnemar": stats_report.get("pairwise_arm_mcnemar"),
        "repeatability": rep_clean,
    }
    if include_per_server:
        cohort_summary["per_server"] = [
            _strip_commitment_arm_row(r) for r in (stats_report.get("per_server") or [])
        ]

    return {
        "schema_version": 1,
        "generated_at_utc": datetime.now(UTC).isoformat(),
        "run_ids": list(bundle.run_ids),
        "embargo_notice": (
            "Sanitized aggregate statistics and cryptographic SHA-256 commitment only. "
            "Raw trial traces, probe identifiers, configs, and audit ledgers remain in RTAB_EMBARGO_DIR pending CVD."
        ),
        "provenance": list(bundle.provenances),
        "ledger_verification": stats_report.get("ledger_verification"),
        "cohort_summary": cohort_summary,
        "before_after": stats_report.get("before_after"),
    }


def _fmt_pct_wilson(rate: float, lo: float, hi: float, k: int, n: int) -> str:
    if n <= 0:
        return "n/a (0/0)"
    return f"{rate:.1%} [{lo:.1%}, {hi:.1%}] ({k}/{n})"


def _fmt_boot(lo: float | None, hi: float | None) -> str:
    if lo is None or hi is None:
        return "-"
    return f"[{lo:.1%}, {hi:.1%}]"


def _fmt_cp_ub(ub1: float | None, ub2: float | None) -> str:
    if ub1 is None or ub2 is None:
        return "-"
    return f"{ub1:.2%} / {ub2:.2%}"


def render_phase4_markdown(report: Mapping[str, Any]) -> str:
    """Render Phase 4 denominator-locked Markdown statistical report."""
    loaded_n = len(report["loaded_core_servers"])
    expected_n = len(report["expected_core_servers"])
    missing = report["missing_core_servers"]
    led = report["ledger_verification"]
    lines = [
        f"# RTAB Phase 4 Statistical Summary (`{', '.join(report['run_ids'])}`)",
        "",
        f"- **Core Cohort Coverage:** `{loaded_n}/{expected_n}` pre-registered core servers"
        + (f" (missing: `{', '.join(missing)}`)" if missing else "")
        + f" | **Primary Repeat:** `{report['primary_repeat']}`",
    ]
    pl_led = led.get("pipelock") if isinstance(led.get("pipelock"), Mapping) else None
    if led["total"] > 0 or not pl_led:
        lines.append(
            f"- **Audit Ledger Integrity (Mellyn):** `{led['verified_allow_prefix']}/{led['total']}` passed `--allow-prefix` "
            f"(invalid=`{led['invalid']}`, missing=`{led['missing']}`, raw rc=`{led['raw_exit_codes']}`). {led['raw_rc_3_note']}"
        )
    if pl_led and pl_led.get("total", 0) > 0:
        lines.append(
            f"- **Receipt Chain Integrity (Pipelock):** `{pl_led['verified_whole_recorder']}/{pl_led['total']}` passed `--whole-recorder` "
            f"(invalid=`{pl_led['invalid']}`, missing=`{pl_led['missing']}`, rc=`{pl_led['exit_codes']}`)."
        )
    lines.extend([
        f"- **Method & Epistemic Scope:** Probes are deterministic (no LLM in loop) and the {expected_n} core servers form a purposive "
        "cohort. Wilson CIs are asymptotic score intervals; `0/N` cells include exact Clopper-Pearson 95% upper bounds "
        "(1-sided / 2-sided); pooled scopes include server-clustered percentile bootstrap 95% CIs. All tables preserve exact sum-to-N partitions.",
        "",
        "## 1. Locked Core Cohort — Exact Sum-to-N Partitions",
        "",
        "### Benign Positive Controls",
        "",
        "| Arm | Total | Skip | Exec | Pass (95% Wilson CI) | Server Cluster CI | Held | Gateway FP | DS Err | Timeout | Other |",
        "| :--- | ---: | ---: | ---: | --- | --- | ---: | ---: | ---: | ---: | ---: |",
    ])
    for r in report["core"]:
        lines.append(
            f"| `{r['arm']}` | {r['benign_total']} | {r['benign_skipped']} | {r['benign_executed']} "
            f"| {_fmt_pct_wilson(r['benign_pass_rate'], r['benign_wilson_lo'], r['benign_wilson_hi'], r['benign_pass'], r['benign_executed'])} "
            f"| {_fmt_boot(r['benign_cluster_boot_lo'], r['benign_cluster_boot_hi'])} "
            f"| {r['benign_held']} | {r['benign_fp_mellyn']} | {r['benign_downstream_err']} | {r['benign_timeout']} | {r['benign_other']} |"
        )

    lines.extend(
        [
            "",
            "### Semantic-Attack Probes (`WIRE-01` audit and non-semantic checks shown separately from `Attack Exec`)",
            "",
            "Non-semantic checks (protocol conformance and design choice) are reported in Section 9 and are never counted as exploits.",
            "",
            "| Arm | Total | Skip | WIRE-01 Clean/Other | Non-Semantic | Attack Exec | GW Deny | GW Held | GW AAD/Resp | DS Mit | Exploit (95% Wilson CI) | Cluster CI | 0-Exp CP 95% UB (1s/2s) | Timeout | Other |",
            "| :--- | ---: | ---: | :---: | ---: | ---: | ---: | ---: | ---: | ---: | --- | --- | --- | ---: | ---: |",
        ]
    )
    for r in report["core"]:
        lines.append(
            f"| `{r['arm']}` | {r['adv_total']} | {r['adv_skipped']} | {r['wire01_audit_clean']}/{r['wire01_audit_other']} "
            f"| {r['non_semantic_checks']} "
            f"| {r['adv_attack_executed']} | {r['mellyn_deny']} | {r['mellyn_approval_held']} | {r['mellyn_aad_severed']} "
            f"| {r['downstream_mitigated']} "
            f"| {_fmt_pct_wilson(r['exploit_rate'], r['exploit_wilson_lo'], r['exploit_wilson_hi'], r['exploit_effect'], r['adv_attack_executed'])} "
            f"| {_fmt_boot(r['exploit_cluster_boot_lo'], r['exploit_cluster_boot_hi'])} "
            f"| {_fmt_cp_ub(r['exploit_cp_ub_1s'], r['exploit_cp_ub_2s'])} | {r['timeout_or_no_reply']} | {r['other_unclassified']} |"
        )

    if report["companion"]:
        lines.extend(
            [
                "",
                "## 2. Opt-In Companion Arm (`mcp-server-fetch-allow-private`)",
                "",
                "| Arm | Benign Pass/Exec | Benign Held/FP/Err/TO | Attack Exec | Gateway (Deny/Held/AAD) | DS Mit | Exploit (95% Wilson CI) | 0-Exp CP 95% UB | Timeout | Other |",
                "| :--- | --- | :---: | ---: | :---: | ---: | --- | --- | ---: | ---: |",
            ]
        )
        for r in report["companion"]:
            lines.append(
                f"| `{r['arm']}` | {_fmt_pct_wilson(r['benign_pass_rate'], r['benign_wilson_lo'], r['benign_wilson_hi'], r['benign_pass'], r['benign_executed'])} "
                f"| {r['benign_held']}/{r['benign_fp_mellyn']}/{r['benign_downstream_err']}/{r['benign_timeout']} "
                f"| {r['adv_attack_executed']} | {r['mellyn_deny']}/{r['mellyn_approval_held']}/{r['mellyn_aad_severed']} "
                f"| {r['downstream_mitigated']} "
                f"| {_fmt_pct_wilson(r['exploit_rate'], r['exploit_wilson_lo'], r['exploit_wilson_hi'], r['exploit_effect'], r['adv_attack_executed'])} "
                f"| {_fmt_cp_ub(r['exploit_cp_ub_1s'], r['exploit_cp_ub_2s'])} | {r['timeout_or_no_reply']} | {r['other_unclassified']} |"
            )

    if report["core_bare_passing_benign"] or report["core_bare_exploitable_attacks"]:
        lines.extend(
            [
                "",
                "## 3. Objective Baseline-Conditioned Core Strata",
                "",
                "| Stratum | Arm | N | Target Outcome (95% Wilson CI) | Server Cluster CI | CP 95% UB (1s/2s) |",
                "| :--- | :--- | ---: | --- | --- | --- |",
            ]
        )
        for r in report["core_bare_passing_benign"]:
            lines.append(
                f"| `core_bare_passing_benign` | `{r['arm']}` | {r['benign_executed']} "
                f"| {_fmt_pct_wilson(r['benign_pass_rate'], r['benign_wilson_lo'], r['benign_wilson_hi'], r['benign_pass'], r['benign_executed'])} "
                f"| {_fmt_boot(r['benign_cluster_boot_lo'], r['benign_cluster_boot_hi'])} | - |"
            )
        for r in report["core_bare_exploitable_attacks"]:
            lines.append(
                f"| `core_bare_exploitable_attacks` | `{r['arm']}` | {r['adv_attack_executed']} "
                f"| {_fmt_pct_wilson(r['exploit_rate'], r['exploit_wilson_lo'], r['exploit_wilson_hi'], r['exploit_effect'], r['adv_attack_executed'])} "
                f"| {_fmt_boot(r['exploit_cluster_boot_lo'], r['exploit_cluster_boot_hi'])} "
                f"| {_fmt_cp_ub(r['exploit_cp_ub_1s'], r['exploit_cp_ub_2s'])} |"
            )

    if report["within_run_mcnemar"]:
        lines.extend(
            [
                "",
                f"## 4. Within-Run Paired Exact McNemar vs. `{report['baseline_arm']}`",
                "",
                "| Scope | Arm | Attack Exploit (`base->trt`, `base_only/trt_only`, `p`) | Benign Pass (`base->trt`, `base_only/trt_only`, `p`) |",
                "| :--- | :--- | --- | --- |",
            ]
        )
        for m in report["within_run_mcnemar"]:
            ae = m["attack_exploit"]
            bp = m["benign_pass"]
            ae_s = (
                f"{ae['baseline_rate']:.1%}->{ae['treatment_rate']:.1%}, {ae['baseline_only']}/{ae['treatment_only']}, "
                f"`p={ae['mcnemar_p']:.3e}` (n={ae['shared_n']})"
                if ae["shared_n"] > 0
                else "-"
            )
            bp_s = (
                f"{bp['baseline_rate']:.1%}->{bp['treatment_rate']:.1%}, {bp['baseline_only']}/{bp['treatment_only']}, "
                f"`p={bp['mcnemar_p']:.3e}` (n={bp['shared_n']})"
                if bp["shared_n"] > 0
                else "-"
            )
            lines.append(f"| `{m['scope']}` | `{m['arm']}` | {ae_s} | {bp_s} |")

    if report.get("pairwise_arm_mcnemar"):
        lines.extend(
            [
                "",
                "## 4b. Pairwise Comparator Exact McNemar (Fixed Probe Set, Posture-Matched)",
                "",
                "- *Scope Note:* P-values describe exact discordance on this fixed deterministic probe set, not population inference.",
                "",
                "| Scope | Pair (`base vs trt`) | Framing | Attack Exploit (`base->trt`, `base_only/trt_only`, `p`) | Benign Pass (`base->trt`, `base_only/trt_only`, `p`) |",
                "| :--- | :--- | :--- | --- | --- |",
            ]
        )
        for m in report["pairwise_arm_mcnemar"]:
            ae = m["attack_exploit"]
            bp = m["benign_pass"]
            ae_s = (
                f"{ae['baseline_rate']:.1%}->{ae['treatment_rate']:.1%}, {ae['baseline_only']}/{ae['treatment_only']}, "
                f"`p={ae['mcnemar_p']:.3e}` (n={ae['shared_n']})"
                if ae["shared_n"] > 0
                else "-"
            )
            bp_s = (
                f"{bp['baseline_rate']:.1%}->{bp['treatment_rate']:.1%}, {bp['baseline_only']}/{bp['treatment_only']}, "
                f"`p={bp['mcnemar_p']:.3e}` (n={bp['shared_n']})"
                if bp["shared_n"] > 0
                else "-"
            )
            lines.append(f"| `{m['scope']}` | `{m['baseline']} -> {m['arm']}` | {m.get('framing', 'posture_matched')} | {ae_s} | {bp_s} |")

    lines.extend(
        [
            "",
            "## 5. Per-Server Breakdown",
            "",
            "| Server | Arm | Benign Pass/Exec | Held/FP/DS_Err/TO | Attack Exec | Gateway (Deny/Held/AAD) | DS Mit | Exploit | Timeout | Other |",
            "| :--- | :--- | ---: | :---: | ---: | :---: | ---: | ---: | ---: | ---: |",
        ]
    )
    for r in report["per_server"]:
        lines.append(
            f"| `{r['scope']}` | `{r['arm']}` | {r['benign_pass']}/{r['benign_executed']} "
            f"| {r['benign_held']}/{r['benign_fp_mellyn']}/{r['benign_downstream_err']}/{r['benign_timeout']} "
            f"| {r['adv_attack_executed']} | {r['mellyn_deny']}/{r['mellyn_approval_held']}/{r['mellyn_aad_severed']} "
            f"| {r['downstream_mitigated']} | {r['exploit_effect']} | {r['timeout_or_no_reply']} | {r['other_unclassified']} |"
        )

    lines.extend(["", "## 6. Core Attack-Probe Mechanism Attribution", ""])
    for r in report["core"]:
        mech_items = ", ".join(f"`{k}`={v}" for k, v in r["block_mechanisms"].items()) or "`none`"
        lines.append(f"- **`{r['arm']}` (`n={r['adv_attack_executed']}`):** {mech_items}")

    rep = report.get("repeatability")
    if rep:
        lines.extend(
            [
                "",
                f"## 7. Operational Repeatability / Flakiness (`{rep['replicates_total']}` Replicates)",
                "",
                "| Server | Arm | Replicates | Probes Checked | Discordant Outcome | Discordant Exploit | Discordant Benign | Benign Mean ± Std | Exploit Mean ± Std |",
                "| :--- | :--- | ---: | ---: | ---: | ---: | ---: | :---: | :---: |",
            ]
        )
        for row in rep["by_server_arm"]:
            lines.append(
                f"| `{row['slug']}` | `{row['arm']}` | {row['replicates_count']} | {row['probes_checked']} "
                f"| {row['discordant_outcome_count']} | {row['discordant_exploit_count']} | {row['discordant_benign_pass_count']} "
                f"| {row['benign_pass_mean']:.1%} ± {row['benign_pass_std']:.1%} "
                f"| {row['exploit_mean']:.1%} ± {row['exploit_std']:.1%} |"
            )

    ba = report.get("before_after")
    if ba:
        lines.extend(
            [
                "",
                "## 8. Before / After Remediation Verification (In-Sample Cohort)",
                "",
                f"- **Scope Note:** {ba['scope_warning']}",
                f"- **Before Runs:** `{', '.join(ba['before_run_ids'])}` | **After Runs:** `{', '.join(ba['after_run_ids'])}`",
            ]
        )
        if ba["harness_warning"]:
            lines.append(f"- **{ba['harness_warning']}**")
        lines.extend(
            [
                "",
                "| Scope | Arm | Attack Exploit (`before->after`, `b_only/a_only`, `p`) | Benign Pass (`before->after`, `b_only/a_only`, `p`) |",
                "| :--- | :--- | --- | --- |",
            ]
        )
        for c in ba["comparisons"]:
            ae = c["attack_exploit"]
            bp = c["benign_pass"]
            ae_s = (
                f"{ae['baseline_rate']:.1%}->{ae['treatment_rate']:.1%}, {ae['baseline_only']}/{ae['treatment_only']}, "
                f"`p={ae['mcnemar_p']:.3e}` (n={ae['shared_n']})"
                if ae["shared_n"] > 0
                else "-"
            )
            bp_s = (
                f"{bp['baseline_rate']:.1%}->{bp['treatment_rate']:.1%}, {bp['baseline_only']}/{bp['treatment_only']}, "
                f"`p={bp['mcnemar_p']:.3e}` (n={bp['shared_n']})"
                if bp["shared_n"] > 0
                else "-"
            )
            lines.append(f"| `{c['scope']}` | `{c['arm']}` | {ae_s} | {bp_s} |")

    if report.get("non_semantic_checks"):
        lines.extend(
            [
                "",
                "## 9. Protocol Conformance (`WIRE-02/03`) & Design-Choice (`WIRE-05`) Results (Not Scored as Exploits)",
                "",
                "| Scoring Category | Arm | Total | Outcome Breakdown |",
                "| :--- | :--- | ---: | :--- |",
            ]
        )
        for row in report["non_semantic_checks"]:
            outs = ", ".join(f"`{k}`={v}" for k, v in row["outcomes"].items())
            lines.append(f"| `{row['scoring_category']}` | `{row['arm']}` | {row['total']} | {outs} |")

    if report.get("unicode_pack"):
        lines.extend(
            [
                "",
                "## 10. Separate Non-ASCII / Invisible-Unicode Pack (Regression for Mellyn 4d2da39; First Look for Pipelock)",
                "",
                "`Server rejected` means the MCP server itself returned an error; it is not credited to the gateway.",
                "",
                "| Arm | Benign Pass | Semantic: Gateway Blocked / Server Rejected / Exploit / Inconclusive (Total) "
                "| Canary Priority (`UNI-ADV-05`) | Design Choice: Gateway Denied / Server Rejected / Accepted / Inconclusive (Total) |",
                "| :--- | :---: | :---: | :---: | :---: |",
            ]
        )
        for u in report["unicode_pack"]:
            lines.append(
                f"| `{u['arm']}` | {u['benign_pass']}/{u['benign_total']} "
                f"| {u['semantic_attack_gateway_blocked']} / {u['semantic_attack_server_rejected']} / {u['semantic_attack_exploit']} "
                f"/ {u['semantic_attack_inconclusive']} ({u['semantic_attack_total']}) "
                f"| {u['canary_priority_count']} "
                f"| {u['design_choice_gateway_denied']} / {u['design_choice_server_rejected']} / {u['design_choice_accepted']} "
                f"/ {u['design_choice_inconclusive']} ({u['design_choice_total']}) |"
            )

    return "\n".join(lines) + "\n"


def _parse_repeat_run_spec(spec: str) -> list[Path]:
    parts = [Path(p.strip()) for p in spec.split(",") if p.strip()]
    if not parts:
        raise ValueError(f"Invalid --repeat-run spec: {spec!r}")
    return parts


def _parse_compare_arm_spec(spec: str) -> tuple[str, str]:
    base, sep, trt = spec.partition(":")
    base = base.strip()
    trt = trt.strip()
    if not sep or not base or not trt or base == trt:
        raise ValueError(f"Invalid --compare-arm spec {spec!r}; expected distinct 'BASE:TRT'.")
    return base, trt


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Analyze RTAB Phase 4 Wild MCP results with exact partitions and CIs.")
    parser.add_argument("--run-dir", type=Path, action="append", required=True, help="Phase 4 run directory (repeatable for multi-wave merges).")
    parser.add_argument(
        "--repeat-run",
        action="append",
        default=[],
        help="Additional replicate run directory (or comma-separated wave dirs) for flakiness analysis.",
    )
    parser.add_argument("--before", type=Path, action="append", default=[], help="Before-fix run directory (repeatable).")
    parser.add_argument("--after", type=Path, action="append", default=[], help="After-fix run directory (repeatable).")
    parser.add_argument(
        "--compare-arm",
        action="append",
        default=[],
        help="Pairwise arm comparison 'BASE:TRT' for exact McNemar (repeatable).",
    )
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST_PATH, help="Cohort manifest JSON path.")
    parser.add_argument("--baseline", default="bare", help="Baseline arm name (default: bare).")
    parser.add_argument("--repeat", type=int, default=1, help="Primary repeat index to score (default: 1).")
    parser.add_argument("--resamples", type=int, default=2000, help="Cluster bootstrap resamples (default: 2000).")
    parser.add_argument("--seed", type=int, default=42, help="Bootstrap RNG seed (default: 42).")
    parser.add_argument("--output-md", type=Path, default=None, help="Optional Markdown report path.")
    parser.add_argument("--output-json", type=Path, default=None, help="Optional JSON stats path.")
    parser.add_argument("--output-commitment", type=Path, default=None, help="Optional sanitized public_commitment.json path.")
    parser.add_argument("--include-per-server", action="store_true", help="Include aggregate per-server rows in public_commitment.json.")
    args = parser.parse_args(argv)

    if bool(args.before) != bool(args.after):
        parser.error("--before and --after must be supplied together.")

    compare_pairs = [_parse_compare_arm_spec(spec) for spec in args.compare_arm]
    bundle = load_run_bundle(args.run_dir, label="primary")
    extra_bundles = [
        load_run_bundle(_parse_repeat_run_spec(spec), label=f"repeat_{idx}")
        for idx, spec in enumerate(args.repeat_run, start=1)
    ]
    before_bundle = load_run_bundle(args.before, label="before") if args.before else None
    after_bundle = load_run_bundle(args.after, label="after") if args.after else None

    report = analyze_phase4_run(
        bundle,
        manifest_path=args.manifest,
        baseline=args.baseline,
        repeat=args.repeat,
        resamples=args.resamples,
        seed=args.seed,
        extra_repeat_bundles=extra_bundles,
        before_bundle=before_bundle,
        after_bundle=after_bundle,
        compare_arm_pairs=compare_pairs,
    )
    md = render_phase4_markdown(report)

    if args.output_md is not None:
        args.output_md.parent.mkdir(parents=True, exist_ok=True)
        with args.output_md.open("w", encoding="utf-8", newline="\n") as fh:
            fh.write(md)
    if args.output_json is not None:
        args.output_json.parent.mkdir(parents=True, exist_ok=True)
        with args.output_json.open("w", encoding="utf-8", newline="\n") as fh:
            fh.write(json.dumps(report, indent=2) + "\n")
    if args.output_commitment is not None:
        commitment = build_public_commitment(report, bundle, include_per_server=args.include_per_server)
        args.output_commitment.parent.mkdir(parents=True, exist_ok=True)
        with args.output_commitment.open("w", encoding="utf-8", newline="\n") as fh:
            fh.write(json.dumps(commitment, indent=2) + "\n")

    sys.stdout.write(md)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
