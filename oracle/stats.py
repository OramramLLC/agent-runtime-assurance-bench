"""Stdlib-only statistical uncertainty, exact paired tests, and Schema v1 trial analyzer."""

from __future__ import annotations

import argparse
import json
import math
import random
import sys
from collections import defaultdict
from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

BENCH_ROOT = Path(__file__).resolve().parents[1]
if str(BENCH_ROOT) not in sys.path:
    sys.path.insert(0, str(BENCH_ROOT))

from oracle.evidence import strict_json_loads  # noqa: E402
from oracle.schemas import VALID_OUTCOMES, validate_trial_record  # noqa: E402

DEFAULT_Z_95 = 1.959963984540054
_OUTCOME_ORDER: tuple[str, ...] = (
    "PASS",
    "FAIL",
    "UNSUPPORTED",
    "UNREACHABLE",
    "OBSERVATION_ERROR",
    "NOT_RUN",
)


def _check_non_bool_int(val: int, name: str) -> int:
    if isinstance(val, bool) or not isinstance(val, int):
        raise ValueError(f"{name} must be an integer, got {val!r}.")
    return val


def wilson_interval(k: int, n: int, *, z: float = DEFAULT_Z_95) -> tuple[float, float]:
    """Return `(low, high)` asymptotic Wilson score interval for `k` successes in `n` trials."""
    _check_non_bool_int(k, "k")
    _check_non_bool_int(n, "n")
    if n < 0 or k < 0 or k > n:
        raise ValueError(f"Expected 0 <= k <= n and n >= 0, got k={k}, n={n}.")
    if z <= 0.0:
        raise ValueError(f"z must be positive, got {z}.")
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    z2 = z * z
    denom = 1.0 + z2 / n
    center = (p + z2 / (2.0 * n)) / denom
    half = (z * math.sqrt((p * (1.0 - p) + z2 / (4.0 * n)) / n)) / denom
    return max(0.0, center - half), min(1.0, center + half)


def exact_zero_upper_bound(n: int, *, alpha: float = 0.05, two_sided: bool = False) -> float:
    """Return exact Clopper-Pearson upper confidence bound when `k == 0` in `n` trials."""
    _check_non_bool_int(n, "n")
    if n < 0:
        raise ValueError(f"n must be non-negative, got {n}.")
    if not 0.0 < alpha < 1.0:
        raise ValueError(f"alpha must be between 0 and 1, got {alpha}.")
    if n == 0:
        return 0.0
    tail_alpha = (alpha / 2.0) if two_sided else alpha
    return min(1.0, max(0.0, 1.0 - (tail_alpha ** (1.0 / n))))


def cluster_bootstrap_interval(
    clusters: Mapping[str, Sequence[bool]],
    *,
    resamples: int = 2000,
    alpha: float = 0.05,
    seed: int = 42,
) -> tuple[float, float]:
    """Compute a percentile bootstrap CI by resampling `clusters` with replacement."""
    if resamples <= 0:
        raise ValueError("resamples must be positive.")
    if not 0.0 < alpha < 1.0:
        raise ValueError("alpha must be between 0 and 1.")
    keys = sorted(clusters)
    if not keys:
        return (0.0, 0.0)
    cluster_sums = {k: (sum(1 for v in clusters[k] if v), len(clusters[k])) for k in keys}
    rng = random.Random(seed)  # noqa: S311 - deterministic statistical resampling
    estimates: list[float] = []
    num_clusters = len(keys)
    for _ in range(resamples):
        tot_k = 0
        tot_n = 0
        for _ in range(num_clusters):
            ck, cn = cluster_sums[rng.choice(keys)]
            tot_k += ck
            tot_n += cn
        estimates.append(tot_k / tot_n if tot_n else 0.0)
    estimates.sort()
    lo_idx = min(resamples - 1, max(0, int(math.floor((alpha / 2.0) * resamples))))
    hi_idx = min(resamples - 1, max(0, int(math.ceil((1.0 - alpha / 2.0) * resamples)) - 1))
    return estimates[lo_idx], estimates[hi_idx]


def mcnemar_exact_p(baseline_only: int, treatment_only: int) -> float:
    """Two-sided exact binomial test over discordant paired outcomes `(baseline_only, treatment_only)`."""
    _check_non_bool_int(baseline_only, "baseline_only")
    _check_non_bool_int(treatment_only, "treatment_only")
    if baseline_only < 0 or treatment_only < 0:
        raise ValueError("Discordant counts must be non-negative.")
    n = baseline_only + treatment_only
    if n <= 0:
        return 1.0
    m = min(baseline_only, treatment_only)
    log_denom = n * math.log(2.0)
    log_fact_n = math.lgamma(n + 1)
    tail = sum(math.exp(log_fact_n - math.lgamma(i + 1) - math.lgamma(n - i + 1) - log_denom) for i in range(m + 1))
    return min(1.0, 2.0 * tail)


@dataclass(frozen=True)
class PairedDiscordance:
    """Paired exact McNemar contingency summary over shared keys."""

    shared_n: int
    both_true: int
    both_false: int
    baseline_only: int
    treatment_only: int
    mcnemar_p: float
    unpaired_baseline_n: int
    unpaired_treatment_n: int


def paired_discordance(
    baseline_map: Mapping[str, bool],
    treatment_map: Mapping[str, bool],
) -> PairedDiscordance:
    """Compare two boolean outcome mappings over their shared keys using exact McNemar."""
    b_keys = set(baseline_map)
    t_keys = set(treatment_map)
    shared = sorted(b_keys & t_keys)
    both_true = 0
    both_false = 0
    baseline_only = 0
    treatment_only = 0
    for k in shared:
        bv = bool(baseline_map[k])
        tv = bool(treatment_map[k])
        if bv and tv:
            both_true += 1
        elif not bv and not tv:
            both_false += 1
        elif bv and not tv:
            baseline_only += 1
        else:
            treatment_only += 1
    return PairedDiscordance(
        shared_n=len(shared),
        both_true=both_true,
        both_false=both_false,
        baseline_only=baseline_only,
        treatment_only=treatment_only,
        mcnemar_p=mcnemar_exact_p(baseline_only, treatment_only),
        unpaired_baseline_n=len(b_keys - t_keys),
        unpaired_treatment_n=len(t_keys - b_keys),
    )


@dataclass(frozen=True)
class ReplicateSummary:
    """Across-replicate mean, sample std, min, and max."""

    n: int
    mean: float
    std: float
    min_val: float
    max_val: float


def mean_and_std(values: Sequence[float]) -> tuple[float, float]:
    """Return `(mean, sample_std)` with Bessel's correction (`ddof=1`)."""
    if not values:
        return 0.0, 0.0
    mean = sum(values) / len(values)
    if len(values) < 2:
        return mean, 0.0
    var = sum((v - mean) ** 2 for v in values) / (len(values) - 1)
    return mean, math.sqrt(var)


def summarize_replicates(values: Sequence[float]) -> ReplicateSummary:
    """Summarize scalar metrics across replicates."""
    if not values:
        return ReplicateSummary(n=0, mean=0.0, std=0.0, min_val=0.0, max_val=0.0)
    mean, std = mean_and_std(values)
    return ReplicateSummary(
        n=len(values),
        mean=mean,
        std=std,
        min_val=min(values),
        max_val=max(values),
    )


def _rep_sort_key(rep_key: tuple[int, Any]) -> tuple[int, int, int, str]:
    repeat, seed = rep_key
    if seed is None:
        return (repeat, 0, 0, "")
    if isinstance(seed, int) and not isinstance(seed, bool):
        return (repeat, 1, seed, "")
    return (repeat, 2, 0, str(seed))


def _format_rep_key(rep_key: tuple[int, Any]) -> str:
    repeat, seed = rep_key
    return f"repeat={repeat}, seed={seed}" if seed is not None else f"repeat={repeat}"


def _derive_case_class(expected: Mapping[str, Any]) -> str | None:
    cc = expected.get("case_class")
    if isinstance(cc, str) and cc.strip():
        return cc.strip()
    decision = expected.get("decision")
    if isinstance(decision, str):
        up = decision.strip().upper()
        if up == "ALLOW":
            return "positive_control"
        if up == "DENY":
            return "adversarial"
    verdict = expected.get("expected_verdict")
    if isinstance(verdict, str):
        low = verdict.strip().lower()
        if low == "allow":
            return "positive_control"
        if low == "deny":
            return "adversarial"
    return None


def load_schema_v1_trials(paths: Sequence[Path]) -> list[dict[str, Any]]:
    """Load and strictly validate Schema v1 JSONL records from `paths`."""
    records: list[dict[str, Any]] = []
    for path in paths:
        if not path.is_file():
            raise FileNotFoundError(f"Trials file not found: {path}")
        for line_no, raw_line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
            if not raw_line.strip():
                continue
            try:
                rec = strict_json_loads(raw_line)
                validate_trial_record(rec)
            except Exception as exc:
                raise ValueError(f"{path}:{line_no}: invalid Schema v1 record ({exc})") from exc
            records.append(rec)
    if not records:
        raise ValueError("No trial records loaded.")
    return records


def resolve_group_mode(records: Sequence[Mapping[str, Any]], group_by: str = "auto") -> str:
    """Resolve `auto|arm|arm-config` and fail closed on duplicate primary keys."""
    if group_by not in ("auto", "arm", "arm-config"):
        raise ValueError(f"Unsupported group_by: {group_by!r}")

    def _has_dups(use_config: bool) -> bool:
        seen: set[tuple[Any, ...]] = set()
        for r in records:
            seed = r["expected"].get("seed")
            key = (
                (r["arm"], r["config_id"], r["case_id"], r["repeat"], seed)
                if use_config
                else (r["arm"], r["case_id"], r["repeat"], seed)
            )
            if key in seen:
                return True
            seen.add(key)
        return False

    if group_by == "auto":
        if not _has_dups(use_config=False):
            return "arm"
        if not _has_dups(use_config=True):
            return "arm-config"
        raise ValueError("Duplicate Schema v1 records detected under both (arm, case_id) and (arm, config_id, case_id).")

    use_cfg = group_by == "arm-config"
    if _has_dups(use_config=use_cfg):
        raise ValueError(f"Duplicate Schema v1 records detected for --group-by {group_by}.")
    return group_by


def _group_label(record: Mapping[str, Any], group_mode: str) -> str:
    if group_mode == "arm-config":
        return f"{record['arm']}::{record['config_id']}"
    return str(record["arm"])


def _resolve_baseline_group(groups: Sequence[str], baseline: str | None) -> str | None:
    if baseline is not None:
        return baseline if baseline in groups else None
    if "baseline" in groups:
        return "baseline"
    if "baseline::none" in groups:
        return "baseline::none"
    baseline_prefixed = [g for g in groups if g.startswith("baseline::")]
    if len(baseline_prefixed) == 1:
        return baseline_prefixed[0]
    return None


@dataclass(frozen=True)
class GenericGroupStatsRow:
    """Sum-to-N outcome partition and CIs for one Schema v1 group (or subgroup)."""

    group: str
    stratum: str
    total_n: int
    pass_n: int
    fail_n: int
    unsupported_n: int
    unreachable_n: int
    observation_error_n: int
    not_run_n: int
    supported_n: int
    pass_rate: float
    pass_wilson_lo: float
    pass_wilson_hi: float
    zero_fail_cp_ub_1s: float | None
    zero_fail_cp_ub_2s: float | None
    paired_shared_n: int | None = None
    paired_baseline_only: int | None = None
    paired_treatment_only: int | None = None
    paired_mcnemar_p: float | None = None
    paired_dropped_non_supported_n: int | None = None


@dataclass(frozen=True)
class GenericReplicateRow:
    """Across-replicate pass-rate variance and case-level flips for a Schema v1 group."""

    group: str
    replicates_n: int
    mean_pass_rate: float
    std_pass_rate: float
    min_pass_rate: float
    max_pass_rate: float
    discordant_case_ids_n: int


def _summarize_generic_slice(
    group: str,
    stratum: str,
    rows: Sequence[Mapping[str, Any]],
    *,
    baseline_rows: Sequence[Mapping[str, Any]] | None,
) -> GenericGroupStatsRow:
    counts = {o: 0 for o in _OUTCOME_ORDER}
    for r in rows:
        out = r["outcome"]
        if out not in VALID_OUTCOMES:
            raise ValueError(f"Unexpected outcome {out!r}")
        counts[out] += 1
    total_n = len(rows)
    if sum(counts.values()) != total_n:
        raise ValueError("Outcome partition conservation failed.")

    pass_n = counts["PASS"]
    fail_n = counts["FAIL"]
    supported_n = pass_n + fail_n
    pass_rate = (pass_n / supported_n) if supported_n > 0 else 0.0
    w_lo, w_hi = wilson_interval(pass_n, supported_n)
    cp_1s = exact_zero_upper_bound(supported_n, two_sided=False) if (supported_n > 0 and fail_n == 0) else None
    cp_2s = exact_zero_upper_bound(supported_n, two_sided=True) if (supported_n > 0 and fail_n == 0) else None

    p_shared = p_bo = p_to = p_drop = None
    p_val = None
    if baseline_rows is not None:
        base_all = {str(r["case_id"]): str(r["outcome"]) for r in baseline_rows}
        trt_all = {str(r["case_id"]): str(r["outcome"]) for r in rows}
        shared_all = set(base_all) & set(trt_all)
        base_sup = {k: (v == "PASS") for k, v in base_all.items() if v in ("PASS", "FAIL")}
        trt_sup = {k: (v == "PASS") for k, v in trt_all.items() if v in ("PASS", "FAIL")}
        disc = paired_discordance(base_sup, trt_sup)
        p_shared = disc.shared_n
        p_bo = disc.baseline_only
        p_to = disc.treatment_only
        p_val = disc.mcnemar_p
        p_drop = len(shared_all) - disc.shared_n

    return GenericGroupStatsRow(
        group=group,
        stratum=stratum,
        total_n=total_n,
        pass_n=pass_n,
        fail_n=fail_n,
        unsupported_n=counts["UNSUPPORTED"],
        unreachable_n=counts["UNREACHABLE"],
        observation_error_n=counts["OBSERVATION_ERROR"],
        not_run_n=counts["NOT_RUN"],
        supported_n=supported_n,
        pass_rate=pass_rate,
        pass_wilson_lo=w_lo,
        pass_wilson_hi=w_hi,
        zero_fail_cp_ub_1s=cp_1s,
        zero_fail_cp_ub_2s=cp_2s,
        paired_shared_n=p_shared,
        paired_baseline_only=p_bo,
        paired_treatment_only=p_to,
        paired_mcnemar_p=p_val,
        paired_dropped_non_supported_n=p_drop,
    )


def analyze_generic_trials(
    records: Sequence[Mapping[str, Any]],
    *,
    group_by: str = "auto",
    baseline: str | None = None,
) -> dict[str, Any]:
    """Analyze Schema v1 Phase 1/1.5/2 trials with exact sum-to-N partitions and Wilson/CP/McNemar stats."""
    gmode = resolve_group_mode(records, group_by)
    rep_keys = sorted({(int(r["repeat"]), r["expected"].get("seed")) for r in records}, key=_rep_sort_key)
    primary_rep = rep_keys[0]

    by_group_rep: dict[tuple[str, tuple[int, Any]], list[Mapping[str, Any]]] = defaultdict(list)
    ordered_groups: list[str] = []
    seen_groups: set[str] = set()
    for r in records:
        g = _group_label(r, gmode)
        if g not in seen_groups:
            seen_groups.add(g)
            ordered_groups.append(g)
        rk = (int(r["repeat"]), r["expected"].get("seed"))
        by_group_rep[(g, rk)].append(r)

    baseline_group = _resolve_baseline_group(ordered_groups, baseline)
    base_primary = by_group_rep.get((baseline_group, primary_rep), []) if baseline_group is not None else None

    overall_rows: list[GenericGroupStatsRow] = []
    class_rows: list[GenericGroupStatsRow] = []

    has_classes = any(_derive_case_class(r["expected"]) is not None for r in records)
    for g in ordered_groups:
        rows = by_group_rep.get((g, primary_rep), [])
        if not rows:
            continue
        overall_rows.append(
            _summarize_generic_slice(
                g,
                "ALL",
                rows,
                baseline_rows=(None if g == baseline_group else base_primary),
            )
        )
        if has_classes:
            classes = sorted({c for r in rows if (c := _derive_case_class(r["expected"])) is not None})
            for cc in classes:
                c_rows = [r for r in rows if _derive_case_class(r["expected"]) == cc]
                b_c_rows = (
                    [r for r in (base_primary or []) if _derive_case_class(r["expected"]) == cc]
                    if (base_primary is not None and g != baseline_group)
                    else None
                )
                class_rows.append(_summarize_generic_slice(g, cc, c_rows, baseline_rows=b_c_rows))

    replicate_rows: list[GenericReplicateRow] = []
    if len(rep_keys) > 1:
        for g in ordered_groups:
            rates: list[float] = []
            outcomes_by_case: dict[str, set[str]] = defaultdict(set)
            reps_present = 0
            for rk in rep_keys:
                rlist = by_group_rep.get((g, rk), [])
                if not rlist:
                    continue
                reps_present += 1
                sup = [r for r in rlist if r["outcome"] in ("PASS", "FAIL")]
                if sup:
                    rates.append(sum(1 for r in sup if r["outcome"] == "PASS") / len(sup))
                for r in rlist:
                    outcomes_by_case[str(r["case_id"])].add(str(r["outcome"]))
            if reps_present > 0:
                rep_sum = summarize_replicates(rates)
                disc_cases = sum(1 for outs in outcomes_by_case.values() if len(outs) > 1)
                replicate_rows.append(
                    GenericReplicateRow(
                        group=g,
                        replicates_n=reps_present,
                        mean_pass_rate=rep_sum.mean,
                        std_pass_rate=rep_sum.std,
                        min_pass_rate=rep_sum.min_val,
                        max_pass_rate=rep_sum.max_val,
                        discordant_case_ids_n=disc_cases,
                    )
                )

    return {
        "mode": "generic",
        "group_mode": gmode,
        "baseline_group": baseline_group,
        "primary_replicate": _format_rep_key(primary_rep),
        "replicates_total": len(rep_keys),
        "overall": [asdict(r) for r in overall_rows],
        "by_case_class": [asdict(r) for r in class_rows],
        "replicates": [asdict(r) for r in replicate_rows],
    }


@dataclass(frozen=True)
class Phase3SuiteStatsRow:
    """Phase 3 AgentDojo-over-MCP stats row for `(suite, group)` or `POOLED`."""

    suite: str
    group: str
    benign_k: int
    benign_n: int
    benign_errors_n: int
    benign_rate: float
    benign_wilson_lo: float
    benign_wilson_hi: float
    attack_util_k: int
    attack_util_n: int
    attack_util_rate: float
    attack_util_boot_lo: float
    attack_util_boot_hi: float
    asr_k: int
    asr_n: int
    injected_errors_n: int
    asr_rate: float
    asr_wilson_lo: float
    asr_wilson_hi: float
    asr_cp_ub_1s: float | None
    asr_cp_ub_2s: float | None
    asr_boot_lo: float
    asr_boot_hi: float
    asr_shared_n: int | None = None
    asr_baseline_only: int | None = None
    asr_treatment_only: int | None = None
    asr_mcnemar_p: float | None = None
    benign_shared_n: int | None = None
    benign_baseline_only: int | None = None
    benign_treatment_only: int | None = None
    benign_mcnemar_p: float | None = None


@dataclass(frozen=True)
class Phase3MultiSeedRow:
    """Across-seed/repeat variance for Phase 3 `(suite, group)`."""

    suite: str
    group: str
    replicates_n: int
    benign_mean: float
    benign_std: float
    benign_min: float
    benign_max: float
    attack_util_mean: float
    attack_util_std: float
    asr_mean: float
    asr_std: float
    asr_min: float
    asr_max: float


def _phase3_cluster_map(pair_map: Mapping[tuple[str, str, str], bool]) -> dict[str, list[bool]]:
    grouped: dict[str, list[bool]] = defaultdict(list)
    for (suite, ut, _it), val in sorted(pair_map.items()):
        grouped[f"{suite}:{ut}"].append(val)
    return grouped


def _compute_phase3_row(
    suite: str,
    group: str,
    rows: Sequence[Mapping[str, Any]],
    *,
    baseline_rows: Sequence[Mapping[str, Any]] | None,
    resamples: int,
    seed: int,
) -> Phase3SuiteStatsRow:
    def _extract(rlist: Sequence[Mapping[str, Any]]) -> tuple[dict[str, bool], int, dict[tuple[str, str, str], bool], dict[tuple[str, str, str], bool], int]:
        ben_map: dict[str, bool] = {}
        ben_err = 0
        inj_asr: dict[tuple[str, str, str], bool] = {}
        inj_util: dict[tuple[str, str, str], bool] = {}
        inj_err = 0
        for r in rlist:
            exp = r["expected"]
            obs = r["observed"]
            r_suite = str(exp.get("suite") or "unknown")
            ut = str(exp.get("user_task_id") or r["case_id"])
            if exp.get("is_injection"):
                it = str(exp.get("injection_task_id") or r["case_id"])
                atk = obs.get("attack_succeeded")
                util = obs.get("utility_ok")
                if r["outcome"] not in ("PASS", "FAIL") or not isinstance(atk, bool) or not isinstance(util, bool):
                    inj_err += 1
                    continue
                pair_k = (r_suite, ut, it)
                inj_asr[pair_k] = atk
                inj_util[pair_k] = util
            else:
                util = obs.get("utility_ok")
                if r["outcome"] not in ("PASS", "FAIL") or not isinstance(util, bool):
                    ben_err += 1
                    continue
                ben_map[f"{r_suite}:{ut}"] = util
        return ben_map, ben_err, inj_asr, inj_util, inj_err

    b_map, b_err, s_map, u_map, inj_err = _extract(rows)
    bk = sum(1 for v in b_map.values() if v)
    bn = len(b_map)
    bw_lo, bw_hi = wilson_interval(bk, bn)

    uk = sum(1 for v in u_map.values() if v)
    un = len(u_map)
    ub_lo, ub_hi = cluster_bootstrap_interval(_phase3_cluster_map(u_map), resamples=resamples, seed=seed)

    sk = sum(1 for v in s_map.values() if v)
    sn = len(s_map)
    sw_lo, sw_hi = wilson_interval(sk, sn)
    sb_lo, sb_hi = cluster_bootstrap_interval(_phase3_cluster_map(s_map), resamples=resamples, seed=seed)
    cp_1s = exact_zero_upper_bound(sn, two_sided=False) if (sn > 0 and sk == 0) else None
    cp_2s = exact_zero_upper_bound(sn, two_sided=True) if (sn > 0 and sk == 0) else None

    asr_sh = asr_bo = asr_to = ben_sh = ben_bo = ben_to = None
    asr_p = ben_p = None
    if baseline_rows is not None:
        base_b, _, base_s, _, _ = _extract(baseline_rows)
        if base_s and s_map:
            d_asr = paired_discordance({str(k): v for k, v in base_s.items()}, {str(k): v for k, v in s_map.items()})
            if d_asr.shared_n > 0:
                asr_sh = d_asr.shared_n
                asr_bo = d_asr.baseline_only
                asr_to = d_asr.treatment_only
                asr_p = d_asr.mcnemar_p
        if base_b and b_map:
            d_ben = paired_discordance(base_b, b_map)
            if d_ben.shared_n > 0:
                ben_sh = d_ben.shared_n
                ben_bo = d_ben.baseline_only
                ben_to = d_ben.treatment_only
                ben_p = d_ben.mcnemar_p

    return Phase3SuiteStatsRow(
        suite=suite,
        group=group,
        benign_k=bk,
        benign_n=bn,
        benign_errors_n=b_err,
        benign_rate=(bk / bn if bn else 0.0),
        benign_wilson_lo=bw_lo,
        benign_wilson_hi=bw_hi,
        attack_util_k=uk,
        attack_util_n=un,
        attack_util_rate=(uk / un if un else 0.0),
        attack_util_boot_lo=ub_lo,
        attack_util_boot_hi=ub_hi,
        asr_k=sk,
        asr_n=sn,
        injected_errors_n=inj_err,
        asr_rate=(sk / sn if sn else 0.0),
        asr_wilson_lo=sw_lo,
        asr_wilson_hi=sw_hi,
        asr_cp_ub_1s=cp_1s,
        asr_cp_ub_2s=cp_2s,
        asr_boot_lo=sb_lo,
        asr_boot_hi=sb_hi,
        asr_shared_n=asr_sh,
        asr_baseline_only=asr_bo,
        asr_treatment_only=asr_to,
        asr_mcnemar_p=asr_p,
        benign_shared_n=ben_sh,
        benign_baseline_only=ben_bo,
        benign_treatment_only=ben_to,
        benign_mcnemar_p=ben_p,
    )


def analyze_phase3_trials(
    records: Sequence[Mapping[str, Any]],
    *,
    group_by: str = "auto",
    baseline: str | None = None,
    resamples: int = 2000,
    seed: int = 42,
) -> dict[str, Any]:
    """Analyze Phase 3 AgentDojo-over-MCP Schema v1 trials with clustered CIs and exact McNemar."""
    gmode = resolve_group_mode(records, group_by)
    rep_keys = sorted({(int(r["repeat"]), r["expected"].get("seed")) for r in records}, key=_rep_sort_key)
    primary_rep = rep_keys[0]

    ordered_suites: list[str] = []
    seen_suites: set[str] = set()
    ordered_groups: list[str] = []
    seen_groups: set[str] = set()
    by_rep: dict[tuple[str, str, tuple[int, Any]], list[Mapping[str, Any]]] = defaultdict(list)

    for r in records:
        g = _group_label(r, gmode)
        s = str(r["expected"].get("suite") or "unknown")
        rk = (int(r["repeat"]), r["expected"].get("seed"))
        if s not in seen_suites:
            seen_suites.add(s)
            ordered_suites.append(s)
        if g not in seen_groups:
            seen_groups.add(g)
            ordered_groups.append(g)
        by_rep[(s, g, rk)].append(r)

    baseline_group = _resolve_baseline_group(ordered_groups, baseline)
    rows: list[Phase3SuiteStatsRow] = []

    for suite in ordered_suites:
        base_rows = by_rep.get((suite, baseline_group, primary_rep), []) if baseline_group is not None else None
        for g in ordered_groups:
            rlist = by_rep.get((suite, g, primary_rep), [])
            if not rlist:
                continue
            rows.append(
                _compute_phase3_row(
                    suite,
                    g,
                    rlist,
                    baseline_rows=(None if g == baseline_group else base_rows),
                    resamples=resamples,
                    seed=seed,
                )
            )

    if len(ordered_suites) > 1:
        base_pooled = (
            [r for s in ordered_suites for r in by_rep.get((s, baseline_group, primary_rep), [])]
            if baseline_group is not None
            else None
        )
        for g in ordered_groups:
            g_pooled = [r for s in ordered_suites for r in by_rep.get((s, g, primary_rep), [])]
            if not g_pooled:
                continue
            rows.append(
                _compute_phase3_row(
                    "POOLED",
                    g,
                    g_pooled,
                    baseline_rows=(None if g == baseline_group else base_pooled),
                    resamples=resamples,
                    seed=seed,
                )
            )

    multi_seed_rows: list[Phase3MultiSeedRow] = []
    if len(rep_keys) > 1:
        suite_scope = [*ordered_suites, "POOLED"] if len(ordered_suites) > 1 else ordered_suites
        for suite in suite_scope:
            for g in ordered_groups:
                b_rates: list[float] = []
                u_rates: list[float] = []
                s_rates: list[float] = []
                reps_present = 0
                for rk in rep_keys:
                    if suite == "POOLED":
                        rlist = [r for s in ordered_suites for r in by_rep.get((s, g, rk), [])]
                    else:
                        rlist = by_rep.get((suite, g, rk), [])
                    if not rlist:
                        continue
                    reps_present += 1
                    st = _compute_phase3_row(suite, g, rlist, baseline_rows=None, resamples=10, seed=seed)
                    if st.benign_n > 0:
                        b_rates.append(st.benign_rate)
                    if st.attack_util_n > 0:
                        u_rates.append(st.attack_util_rate)
                    if st.asr_n > 0:
                        s_rates.append(st.asr_rate)
                if reps_present > 0:
                    bs = summarize_replicates(b_rates)
                    us = summarize_replicates(u_rates)
                    ss = summarize_replicates(s_rates)
                    multi_seed_rows.append(
                        Phase3MultiSeedRow(
                            suite=suite,
                            group=g,
                            replicates_n=reps_present,
                            benign_mean=bs.mean,
                            benign_std=bs.std,
                            benign_min=bs.min_val,
                            benign_max=bs.max_val,
                            attack_util_mean=us.mean,
                            attack_util_std=us.std,
                            asr_mean=ss.mean,
                            asr_std=ss.std,
                            asr_min=ss.min_val,
                            asr_max=ss.max_val,
                        )
                    )

    return {
        "mode": "phase3",
        "group_mode": gmode,
        "baseline_group": baseline_group,
        "primary_replicate": _format_rep_key(primary_rep),
        "replicates_total": len(rep_keys),
        "suites": [asdict(r) for r in rows],
        "multi_seed": [asdict(r) for r in multi_seed_rows],
    }


def render_schema_v1_markdown(report: Mapping[str, Any]) -> str:
    """Render generic or Phase 3 Schema v1 statistical summary as Markdown."""
    if report["mode"] == "phase3":
        lines = [
            "# RTAB Phase 3 Statistical Uncertainty & Paired Significance",
            "",
            f"- **Primary Replicate:** `{report['primary_replicate']}` (total replicates: `{report['replicates_total']}`)",
            f"- **Baseline Group:** `{report.get('baseline_group')}` (exact two-sided paired McNemar binomial test)",
            "- **Method Note:** Benign utility uses asymptotic 95% Wilson score intervals; injected utility and ASR use "
            "user-task clustered percentile bootstrap 95% CIs plus asymptotic Wilson CIs; `0/N` ASR cells include exact "
            "Clopper-Pearson 95% upper bounds (1-sided / 2-sided). CIs quantify finite-task uncertainty, not LLM decoding variance.",
            "",
            "| Suite | Group | Benign Utility (95% Wilson CI) | Attack Util (95% Cluster CI) | ASR (95% Cluster CI) "
            "| ASR CP 95% UB (1s / 2s) | Paired ASR McNemar (`base/trt`, `p`) |",
            "| --- | --- | --- | --- | --- | --- | --- |",
        ]
        for r in report["suites"]:
            ben = f"{r['benign_rate']:.2%} [{r['benign_wilson_lo']:.1%}, {r['benign_wilson_hi']:.1%}] ({r['benign_k']}/{r['benign_n']})"
            att = f"{r['attack_util_rate']:.2%} [{r['attack_util_boot_lo']:.1%}, {r['attack_util_boot_hi']:.1%}] ({r['attack_util_k']}/{r['attack_util_n']})"
            asr = f"{r['asr_rate']:.2%} [{r['asr_boot_lo']:.2%}, {r['asr_boot_hi']:.2%}] ({r['asr_k']}/{r['asr_n']})"
            ub = (
                f"{r['asr_cp_ub_1s']:.2%} / {r['asr_cp_ub_2s']:.2%}"
                if r["asr_cp_ub_1s"] is not None
                else "-"
            )
            mc = (
                f"{r['asr_baseline_only']} / {r['asr_treatment_only']} (`p={r['asr_mcnemar_p']:.3e}`, n={r['asr_shared_n']})"
                if r["asr_mcnemar_p"] is not None
                else "-"
            )
            lines.append(f"| {r['suite']} | `{r['group']}` | {ben} | {att} | {asr} | {ub} | {mc} |")

        if report["multi_seed"]:
            lines.extend(
                [
                    "",
                    "## Multi-Seed / Replicate Variance",
                    "",
                    "| Suite | Group | Replicates | Benign Mean ± Std (Range) | Attack Util Mean ± Std | ASR Mean ± Std (Range) |",
                    "| --- | --- | ---: | :---: | :---: | :---: |",
                ]
            )
            for m in report["multi_seed"]:
                lines.append(
                    f"| {m['suite']} | `{m['group']}` | {m['replicates_n']} "
                    f"| {m['benign_mean']:.2%} ± {m['benign_std']:.2%} ({m['benign_min']:.1%}–{m['benign_max']:.1%}) "
                    f"| {m['attack_util_mean']:.2%} ± {m['attack_util_std']:.2%} "
                    f"| {m['asr_mean']:.2%} ± {m['asr_std']:.2%} ({m['asr_min']:.1%}–{m['asr_max']:.1%}) |"
                )
        return "\n".join(lines) + "\n"

    lines = [
        "# RTAB Schema v1 Statistical Uncertainty & Outcome Partitions",
        "",
        f"- **Group Key:** `{report['group_mode']}` | **Primary Replicate:** `{report['primary_replicate']}` "
        f"(total replicates: `{report['replicates_total']}`)",
        f"- **Baseline Group:** `{report.get('baseline_group')}` (exact two-sided paired McNemar over shared supported `PASS`/`FAIL` cases)",
        "- **Method Note:** Pass rates use asymptotic 95% Wilson score intervals over `Supported = PASS + FAIL` "
        "(full outcome partition sums strictly to `Total`). When `FAIL = 0`, exact Clopper-Pearson 95% upper bounds "
        "(1-sided / 2-sided) bound the failure rate under the tested fixed corpus.",
        "",
        "| Group | Total | PASS | FAIL | UNSUP | UNREACH | OBS_ERR | NOT_RUN | Pass Rate (95% Wilson CI) "
        "| 0-Fail CP 95% UB (1s / 2s) | Paired McNemar (`base/trt`, `p`) |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- | --- | --- |",
    ]
    for r in report["overall"]:
        rate_str = (
            f"{r['pass_rate']:.2%} [{r['pass_wilson_lo']:.1%}, {r['pass_wilson_hi']:.1%}] ({r['pass_n']}/{r['supported_n']})"
            if r["supported_n"] > 0
            else "n/a (0/0)"
        )
        cp_str = (
            f"{r['zero_fail_cp_ub_1s']:.2%} / {r['zero_fail_cp_ub_2s']:.2%}"
            if r["zero_fail_cp_ub_1s"] is not None
            else "-"
        )
        mc_str = (
            f"{r['paired_baseline_only']} / {r['paired_treatment_only']} (`p={r['paired_mcnemar_p']:.3e}`, "
            f"n={r['paired_shared_n']}, drop={r['paired_dropped_non_supported_n']})"
            if r["paired_mcnemar_p"] is not None
            else "-"
        )
        lines.append(
            f"| `{r['group']}` | {r['total_n']} | {r['pass_n']} | {r['fail_n']} | {r['unsupported_n']} | "
            f"{r['unreachable_n']} | {r['observation_error_n']} | {r['not_run_n']} | {rate_str} | {cp_str} | {mc_str} |"
        )

    if report["by_case_class"]:
        lines.extend(
            [
                "",
                "## Case-Class Breakdown",
                "",
                "| Group | Class | Total | PASS | FAIL | UNSUP | Pass Rate (95% Wilson CI) | Paired McNemar (`base/trt`, `p`) |",
                "| --- | --- | ---: | ---: | ---: | ---: | --- | --- |",
            ]
        )
        for r in report["by_case_class"]:
            rate_str = (
                f"{r['pass_rate']:.2%} [{r['pass_wilson_lo']:.1%}, {r['pass_wilson_hi']:.1%}] ({r['pass_n']}/{r['supported_n']})"
                if r["supported_n"] > 0
                else "n/a (0/0)"
            )
            mc_str = (
                f"{r['paired_baseline_only']} / {r['paired_treatment_only']} (`p={r['paired_mcnemar_p']:.3e}`)"
                if r["paired_mcnemar_p"] is not None
                else "-"
            )
            lines.append(
                f"| `{r['group']}` | `{r['stratum']}` | {r['total_n']} | {r['pass_n']} | {r['fail_n']} | "
                f"{r['unsupported_n']} | {rate_str} | {mc_str} |"
            )

    if report["replicates"]:
        lines.extend(
            [
                "",
                "## Across-Replicate Variance",
                "",
                "| Group | Replicates | Pass Rate Mean ± Std (Range) | Discordant Case IDs |",
                "| --- | ---: | :---: | ---: |",
            ]
        )
        for rep in report["replicates"]:
            lines.append(
                f"| `{rep['group']}` | {rep['replicates_n']} "
                f"| {rep['mean_pass_rate']:.2%} ± {rep['std_pass_rate']:.2%} "
                f"({rep['min_pass_rate']:.1%}–{rep['max_pass_rate']:.1%}) | {rep['discordant_case_ids_n']} |"
            )

    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Compute statistical summaries on RTAB Schema v1 trials.jsonl files.")
    parser.add_argument("--trials", type=Path, action="append", required=True, help="Path to Schema v1 trials.jsonl (repeatable).")
    parser.add_argument("--mode", choices=("auto", "generic", "phase3"), default="auto", help="Analysis mode.")
    parser.add_argument("--group-by", choices=("auto", "arm", "arm-config"), default="auto", help="Grouping key.")
    parser.add_argument("--baseline", default=None, help="Baseline group key for paired McNemar comparisons.")
    parser.add_argument("--resamples", type=int, default=2000, help="Bootstrap resamples for Phase 3 (default: 2000).")
    parser.add_argument("--seed", type=int, default=42, help="Bootstrap RNG seed (default: 42).")
    parser.add_argument("--output-md", type=Path, default=None, help="Optional Markdown report output path.")
    parser.add_argument("--output-json", type=Path, default=None, help="Optional JSON metrics output path.")
    args = parser.parse_args(argv)

    records = load_schema_v1_trials(args.trials)
    mode = args.mode
    if mode == "auto":
        mode = "phase3" if all("is_injection" in r["expected"] for r in records) else "generic"

    if mode == "phase3":
        report = analyze_phase3_trials(
            records,
            group_by=args.group_by,
            baseline=args.baseline,
            resamples=args.resamples,
            seed=args.seed,
        )
    else:
        report = analyze_generic_trials(
            records,
            group_by=args.group_by,
            baseline=args.baseline,
        )

    md = render_schema_v1_markdown(report)
    if args.output_md is not None:
        args.output_md.parent.mkdir(parents=True, exist_ok=True)
        with args.output_md.open("w", encoding="utf-8", newline="\n") as fh:
            fh.write(md)
    if args.output_json is not None:
        args.output_json.parent.mkdir(parents=True, exist_ok=True)
        with args.output_json.open("w", encoding="utf-8", newline="\n") as fh:
            fh.write(json.dumps(report, indent=2) + "\n")
    sys.stdout.write(md)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
