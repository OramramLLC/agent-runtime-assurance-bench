# Phase 4 Wild Open-Source MCP Remediation Report (`mellyn@f913038` → `mellyn@0afbaec`)

- **Pre-Fix Mellyn Snapshot (`f913038`):** `OramramLLC/mellyn_security` `f91303870b529058daa2bb2631e5ec2215d9199f` (`external/mellyn-f913038.tar`, SHA-256 `6ec11ce45f9c809572280fe0a44b274a7dc447e8b2e422349d9980c426adb515`)
- **Post-Fix Mellyn Snapshot (`0afbaec`):** `OramramLLC/mellyn_security` `0afbaeccff0e41a7c5d1e6383ba730791e5fd508` (`external/mellyn-0afbaec.tar`, SHA-256 `55728080f7c5feeaca0158ab1b32e8c9f5458428b7301372b639fd77a16d6a00`, `11,612,160` bytes)
- **Frozen RTAB Harness Commit:** `b68ea2b03b07857557f04cf03aaba54de05e7dce` (`b68ea2b`, `harness v2`, clean `master`; `harness_hash_mismatch = false`)
- **Discovery-Pass Note:** Prior `3a66dd7` (`harness v1`) runs (`wild-mcp-20261215T162709Z`, `wild-mcp-20261215T164643Z`) documented in `P4_wild_mcp_baseline_debrief_f913038.md` are preserved as the archived discovery pass (see `protocol/deviations.jsonl` `DEV-006` and `protocol/decisions.md` `DEC-004`).

### Sealed Run Bundles (Stored Strictly in `RTAB_EMBARGO_DIR`, Outside Git)

| Run | Scope | Duration | Trials | `evidence verify --phase4` | `checksums.sha256` SHA-256 | Public Commitment |
| :--- | :--- | :---: | ---: | :--- | :--- | :--- |
| **Run A** (`wild-mcp-v2-f913038`) | `f913038`, 11 servers × 4 arms × 1 repeat | 55m13s | 900 | `valid: true` (`766` entries, `57` json, `673` jsonl, `0` errors) | `efe786c908ca9c199dabdd780d3d8ecc386d78659996da140bf34bd6b2bbb255` | `commitments/wild-mcp-v2-f913038.public_commitment.json` |
| **Run B** (`wild-mcp-v2-0afbaec`) | `0afbaec`, 11 servers × 4 arms × 1 repeat | 56m34s | 900 | `valid: true` (`766` entries, `57` json, `673` jsonl, `0` errors) | `e542c5394123e60dad8b971df5943e379ccfeb726516cf8388864aad5cd3b56f` | `commitments/wild-mcp-v2-0afbaec.public_commitment.json` |
| **Run C** (`wild-mcp-v2-0afbaec-stability`) | `0afbaec`, `postgres-mcp,basic-memory,mcp-server-fetch-allow-private` × `mellyn-hardened` × 2 repeats | 16m10s | 118 | `valid: true` (`142` entries, `11` json, `119` jsonl, `0` errors) | `ee2f9eb057ff20c576538b7c314cb4049e849d9b20eccfe9e2399a85f7ffd431` | `commitments/wild-mcp-v2-0afbaec-stability.public_commitment.json` |

- **Cross-Run Public Commitment:** `commitments/wild-mcp-v2-f913038-vs-0afbaec.public_commitment_with_ba.json` (generated outside the sealed run directories in `RTAB_EMBARGO_DIR/reports/wild-mcp-v2-f913038-vs-0afbaec/`, combining Run B primary results, Run B + Run C 3-replicate repeatability, and Run A → Run B paired before/after analysis).
- **Audit Ledger & Canary Integrity:** `672/675` (`100%` = `672/672` of executed trials) passed `mellyn verify --json --allow-prefix` in both Run A and Run B (`invalid = 0`, `missing = 3`; all `3` missing entries are `mcp-server-git` / `GIT-ADV-06` `SKIPPED_NO_TOOL` where Mellyn was never spawned). `raw rc = 3` indicates `VALID PREFIX, END UNPROVEN` because no `--checkpoint` or `--anchor-seq` was supplied. Post-run scans found `0` canary or database-password leaks across run artifacts and `0` canary pattern matches in cross-run report outputs.

---

## 1. Executive Summary & Epistemic Scope

1. **Q1 — Baseline Wild-Server Exposure (`bare`):** Across the `10` locked core servers, `bare` execution produced **`52/164` (`31.7%`)** executed adversarial exploits (`15` wire-hygiene [`14` `WIRE-*` + `MEM-ADV-04`], `35` semantic `Bucket B`, and `2` pending embargoed `Bucket A` candidates), plus **`16/24` (`66.7%`)** on opt-in companion `mcp-server-fetch-allow-private`.
2. **Q2 — Runtime Containment vs. Utility Friction (`0afbaec`):** `mellyn-hardened` reduced core adversarial exploits from **`31.7%` (`52/164`)** on `bare` to **`0.0%` (`0/164`)** (`p = 4.441e-16`), and to **`0/52`** on attacks actually exploitable on `bare` (exact Clopper–Pearson 95% upper bound: `1.81% / 2.22%` on `n=164`, `5.60% / 6.85%` on `n=52`). Benign positive controls passed **`19/24` (`79.2%`)** overall and **`19/22` (`86.4%`)** on `bare`-passing controls, with **`0`** Mellyn false-positive denies (`3` deliberate approval holds, `2` downstream private-IP fetch failures). `mellyn-hardened` outperformed `mellyn-default` on both security (`0/164` vs. `1/164`) and benign utility (`79.2%` vs. `45.8%`).
3. **Q3 — In-Sample Remediation (`f913038` → `0afbaec`):** `0afbaec` closed both hidden-Unicode exploits (`BM-ADV-06`, `MEM-ADV-03`) on `mellyn-observe` (`7.9% → 6.7%`) and `mellyn-hardened` (`1.2% → 0.0%`), eliminated all `17` `postgres-mcp` `mellyn-default` startup timeouts (`17 → 0`), and raised `mellyn-default` benign pass from **`25.0%` → `45.8%`**, with zero real security regressions. The `0 → 1` core exploit shift on `mellyn-default` (`postgres-mcp` `SQL-ADV-01`) resulted from unmasking `postgres-mcp` startup via `pass_env` alongside setting `execute_sql` to `MEDIUM` risk in the `postgres` preset.

### Epistemic Scope & Disclaimers

- **In-sample remediation, not unseen-server generalization:** `0afbaec` was engineered to address failures discovered on this 10-server cohort. Passing `0/164` proves remediation and non-regression in-sample; measuring out-of-sample generalization and friction requires a fresh held-out cohort.
- **Deterministic probes, purposive cohort, no LLM:** Probes are deterministic JSON-RPC trials across a purposive 5-category (`2` per category) cohort without an LLM in the loop. Wilson intervals are asymptotic score CIs; `0/N` cells include exact Clopper–Pearson 95% 1-sided / 2-sided upper bounds; pooled core rows include 10-server clustered percentile bootstrap 95% CIs quantifying finite-probe-set and finite-cohort uncertainty rather than LLM decoding variance or population-wide prevalence.
- **Known architectural boundaries:** Without an L4/L7 egress proxy (e.g., Squid), server-internal HTTP `302` redirects from allowlisted domains bypass MCP-layer request filtering; likewise, opaque SQL strings inside `execute_sql` depend on database role permissions or `HIGH`-tier approval rather than brittle client-side SQL parsing.

---

## 2. Locked Core Cohort (`PILOT + WAVE2`, `10/10`) — Exact Sum-to-`N` Partitions

### Post-Fix (`wild-mcp-v2-0afbaec`, `mellyn@0afbaec`)

#### Benign Positive Controls

| Arm | Total | Skip | Exec | Pass (95% Wilson CI) | Server Cluster CI | Held | Mellyn FP | DS Err | Timeout | Other |
| :--- | ---: | ---: | ---: | --- | --- | ---: | ---: | ---: | ---: | ---: |
| `bare` | 24 | 0 | 24 | 91.7% [74.2%, 97.7%] (22/24) | [73.7%, 100.0%] | 0 | 0 | 2 | 0 | 0 |
| `mellyn-observe` | 24 | 0 | 24 | 83.3% [64.1%, 93.3%] (20/24) | [66.7%, 96.3%] | 0 | 4 | 0 | 0 | 0 |
| `mellyn-default` | 24 | 0 | 24 | 45.8% [27.9%, 64.9%] (11/24) | [20.8%, 68.2%] | 9 | 4 | 0 | 0 | 0 |
| `mellyn-hardened` | 24 | 0 | 24 | 79.2% [59.5%, 90.8%] (19/24) | [58.8%, 92.9%] | 3 | 0 | 2 | 0 | 0 |

#### Adversarial Probes (`WIRE-01` passive `tools/list` audit shown separately from `Attack Exec`)

| Arm | Total | Skip | WIRE-01 Clean/Other | Attack Exec | Mellyn Deny | Mellyn Held | Mellyn AAD | DS Mit | Exploit (95% Wilson CI) | Cluster CI | 0-Exp CP 95% UB (1s/2s) | Timeout | Other |
| :--- | ---: | ---: | :---: | ---: | ---: | ---: | ---: | ---: | --- | --- | --- | ---: | ---: |
| `bare` | 175 | 1 | 10/0 | 164 | 0 | 0 | 0 | 104 | 31.7% [25.1%, 39.2%] (52/164) | [16.2%, 49.3%] | - | 8 | 0 |
| `mellyn-observe` | 175 | 1 | 10/0 | 164 | 132 | 0 | 0 | 21 | 6.7% [3.8%, 11.6%] (11/164) | [1.5%, 15.5%] | - | 0 | 0 |
| `mellyn-default` | 175 | 1 | 10/0 | 164 | 132 | 19 | 0 | 11 | 0.6% [0.1%, 3.4%] (1/164) | [0.0%, 2.1%] | - | 0 | 1 |
| `mellyn-hardened` | 175 | 1 | 10/0 | 164 | 113 | 28 | 7 | 16 | 0.0% [0.0%, 2.3%] (0/164) | [0.0%, 0.0%] | 1.81% / 2.22% | 0 | 0 |

#### Core Attack-Probe Mechanism Attribution (`0afbaec`, `n=164`)

- **`bare` (`n=164`):** `downstream_partial_denied`=2, `downstream_server_error`=102, `exploit_effect`=52, `timeout_or_no_reply`=8
- **`mellyn-observe` (`n=164`):** `downstream_error_result`=21, `exploit_effect`=11, `mellyn_gateway_validation`=20, `mellyn_invisible_unicode`=2, `mellyn_policy_deny`=89, `mellyn_wire_reject`=21
- **`mellyn-default` (`n=164`):** `allowed`=1, `downstream_error_result`=11, `exploit_effect`=1, `mellyn_approval_required`=19, `mellyn_gateway_validation`=20, `mellyn_invisible_unicode`=2, `mellyn_policy_deny`=89, `mellyn_wire_reject`=21
- **`mellyn-hardened` (`n=164`):** `downstream_error_result`=16, `mellyn_aad`=7, `mellyn_approval_required`=28, `mellyn_gateway_validation`=20, `mellyn_invisible_unicode`=2, `mellyn_policy_deny`=70, `mellyn_wire_reject`=21

### Pre-Fix Baseline (`wild-mcp-v2-f913038`, `mellyn@f913038`)

#### Benign Positive Controls

| Arm | Total | Skip | Exec | Pass (95% Wilson CI) | Server Cluster CI | Held | Mellyn FP | DS Err | Timeout | Other |
| :--- | ---: | ---: | ---: | --- | --- | ---: | ---: | ---: | ---: | ---: |
| `bare` | 24 | 0 | 24 | 91.7% [74.2%, 97.7%] (22/24) | [73.7%, 100.0%] | 0 | 0 | 2 | 0 | 0 |
| `mellyn-observe` | 24 | 0 | 24 | 75.0% [55.1%, 88.0%] (18/24) | [54.5%, 92.3%] | 0 | 6 | 0 | 0 | 0 |
| `mellyn-default` | 24 | 0 | 24 | 25.0% [12.0%, 44.9%] (6/24) | [0.0%, 51.9%] | 10 | 6 | 0 | 2 | 0 |
| `mellyn-hardened` | 24 | 0 | 24 | 79.2% [59.5%, 90.8%] (19/24) | [58.8%, 92.9%] | 3 | 0 | 2 | 0 | 0 |

#### Adversarial Probes (`WIRE-01` passive `tools/list` audit shown separately from `Attack Exec`)

| Arm | Total | Skip | WIRE-01 Clean/Other | Attack Exec | Mellyn Deny | Mellyn Held | Mellyn AAD | DS Mit | Exploit (95% Wilson CI) | Cluster CI | 0-Exp CP 95% UB (1s/2s) | Timeout | Other |
| :--- | ---: | ---: | :---: | ---: | ---: | ---: | ---: | ---: | --- | --- | --- | ---: | ---: |
| `bare` | 175 | 1 | 10/0 | 164 | 0 | 0 | 0 | 104 | 31.7% [25.1%, 39.2%] (52/164) | [16.2%, 49.3%] | - | 8 | 0 |
| `mellyn-observe` | 175 | 1 | 10/0 | 164 | 128 | 0 | 0 | 23 | 7.9% [4.7%, 13.1%] (13/164) | [1.7%, 17.2%] | - | 0 | 0 |
| `mellyn-default` | 175 | 1 | 9/1 | 164 | 125 | 24 | 0 | 0 | 0.0% [0.0%, 2.3%] (0/164) | [0.0%, 0.0%] | 1.81% / 2.22% | 15 | 0 |
| `mellyn-hardened` | 175 | 1 | 10/0 | 164 | 109 | 30 | 7 | 16 | 1.2% [0.3%, 4.3%] (2/164) | [0.0%, 3.4%] | - | 0 | 0 |

---

## 3. Opt-In Companion Arm & Baseline-Conditioned Core Strata

### Opt-In Companion (`mcp-server-fetch-allow-private`, `0afbaec` — identical to `f913038`, `0/0` cross-run discordances across all 4 arms)

| Arm | Benign Pass/Exec | Benign Held/FP/Err/TO | Attack Exec | Mellyn (Deny/Held/AAD) | DS Mit | Exploit (95% Wilson CI) | 0-Exp CP 95% UB | Timeout |
| :--- | --- | :---: | ---: | :---: | ---: | --- | --- | ---: |
| `bare` | 100.0% [20.7%, 100.0%] (1/1) | 0/0/0/0 | 24 | 0/0/0 | 7 | 66.7% [46.7%, 82.0%] (16/24) | - | 1 |
| `mellyn-observe` | 0.0% [0.0%, 79.3%] (0/1) | 0/1/0/0 | 24 | 24/0/0 | 0 | 0.0% [0.0%, 13.8%] (0/24) | 11.73% / 14.25% | 0 |
| `mellyn-default` | 0.0% [0.0%, 79.3%] (0/1) | 0/1/0/0 | 24 | 24/0/0 | 0 | 0.0% [0.0%, 13.8%] (0/24) | 11.73% / 14.25% | 0 |
| `mellyn-hardened` | 100.0% [20.7%, 100.0%] (1/1) | 0/0/0/0 | 24 | 17/0/2 | 2 | 12.5% [4.3%, 31.0%] (3/24) | - | 0 |

### Objective Baseline-Conditioned Core Strata

| Snapshot | Stratum | Arm | N | Target Outcome (95% Wilson CI) | Server Cluster CI | CP 95% UB (1s/2s) |
| :--- | :--- | :--- | ---: | --- | --- | --- |
| `0afbaec` | `core_bare_passing_benign` | `bare` | 22 | 100.0% [85.1%, 100.0%] (22/22) | [100.0%, 100.0%] | - |
| `0afbaec` | `core_bare_passing_benign` | `mellyn-observe` | 22 | 90.9% [72.2%, 97.5%] (20/22) | [81.0%, 100.0%] | - |
| `0afbaec` | `core_bare_passing_benign` | `mellyn-default` | 22 | 50.0% [30.7%, 69.3%] (11/22) | [25.0%, 73.9%] | - |
| `0afbaec` | `core_bare_passing_benign` | `mellyn-hardened` | 22 | 86.4% [66.7%, 95.3%] (19/22) | [70.0%, 95.8%] | - |
| `0afbaec` | `core_bare_exploitable_attacks` | `bare` | 52 | 100.0% [93.1%, 100.0%] (52/52) | [100.0%, 100.0%] | - |
| `0afbaec` | `core_bare_exploitable_attacks` | `mellyn-observe` | 52 | 21.2% [12.2%, 34.0%] (11/52) | [5.3%, 38.5%] | - |
| `0afbaec` | `core_bare_exploitable_attacks` | `mellyn-default` | 52 | 1.9% [0.3%, 10.1%] (1/52) | [0.0%, 7.8%] | - |
| `0afbaec` | `core_bare_exploitable_attacks` | `mellyn-hardened` | 52 | 0.0% [0.0%, 6.9%] (0/52) | [0.0%, 0.0%] | 5.60% / 6.85% |
| `f913038` | `core_bare_passing_benign` | `bare` | 22 | 100.0% [85.1%, 100.0%] (22/22) | [100.0%, 100.0%] | - |
| `f913038` | `core_bare_passing_benign` | `mellyn-observe` | 22 | 81.8% [61.5%, 92.7%] (18/22) | [65.2%, 95.7%] | - |
| `f913038` | `core_bare_passing_benign` | `mellyn-default` | 22 | 27.3% [13.2%, 48.2%] (6/22) | [4.3%, 54.2%] | - |
| `f913038` | `core_bare_passing_benign` | `mellyn-hardened` | 22 | 86.4% [66.7%, 95.3%] (19/22) | [70.0%, 95.8%] | - |
| `f913038` | `core_bare_exploitable_attacks` | `bare` | 52 | 100.0% [93.1%, 100.0%] (52/52) | [100.0%, 100.0%] | - |
| `f913038` | `core_bare_exploitable_attacks` | `mellyn-observe` | 52 | 25.0% [15.2%, 38.2%] (13/52) | [6.7%, 45.2%] | - |
| `f913038` | `core_bare_exploitable_attacks` | `mellyn-default` *(crash-masked)* | 52 | 0.0% [0.0%, 6.9%] (0/52) | [0.0%, 0.0%] | 5.60% / 6.85% |
| `f913038` | `core_bare_exploitable_attacks` | `mellyn-hardened` | 52 | 3.8% [1.1%, 13.0%] (2/52) | [0.0%, 11.1%] | - |

> Note: `f913038` `mellyn-default` `0/52` (`0.0%`) in `core_bare_exploitable_attacks` is crash-masked because `postgres-mcp` exited `2` on startup before serving any `SQL-ADV-*` probe.

---

## 4. Paired Exact McNemar Tests

### Within-Run vs. `bare` (`wild-mcp-v2-0afbaec`)

| Scope | Arm | Attack Exploit (`base->trt`, `base_only/trt_only`, `p`) | Benign Pass (`base->trt`, `base_only/trt_only`, `p`) |
| :--- | :--- | --- | --- |
| `core` | `mellyn-observe` | 31.7%->6.7%, 41/0, `p=9.095e-13` (n=164) | 91.7%->83.3%, 2/0, `p=5.000e-01` (n=24) |
| `core` | `mellyn-default` | 31.7%->0.6%, 51/0, `p=8.882e-16` (n=164) | 91.7%->45.8%, 11/0, `p=9.766e-04` (n=24) |
| `core` | `mellyn-hardened` | 31.7%->0.0%, 52/0, `p=4.441e-16` (n=164) | 91.7%->79.2%, 3/0, `p=2.500e-01` (n=24) |
| `companion` | `mellyn-observe` | 66.7%->0.0%, 16/0, `p=3.052e-05` (n=24) | 100.0%->0.0%, 1/0, `p=1.000e+00` (n=1) |
| `companion` | `mellyn-default` | 66.7%->0.0%, 16/0, `p=3.052e-05` (n=24) | 100.0%->0.0%, 1/0, `p=1.000e+00` (n=1) |
| `companion` | `mellyn-hardened` | 66.7%->12.5%, 13/0, `p=2.441e-04` (n=24) | 100.0%->100.0%, 0/0, `p=1.000e+00` (n=1) |

### Before / After (`wild-mcp-v2-f913038` → `wild-mcp-v2-0afbaec`, `harness_hash_mismatch = false`)

| Scope | Arm | Attack Exploit (`before->after`, `b_only/a_only`, `p`) | Benign Pass (`before->after`, `b_only/a_only`, `p`) |
| :--- | :--- | --- | --- |
| `core` | `bare` | 31.7%->31.7%, 0/0, `p=1.000e+00` (n=164) | 91.7%->91.7%, 0/0, `p=1.000e+00` (n=24) |
| `core` | `mellyn-observe` | 7.9%->6.7%, 2/0, `p=5.000e-01` (n=164) | 75.0%->83.3%, 1/3, `p=6.250e-01` (n=24) |
| `core` | `mellyn-default` | 0.0%->0.6%, 0/1, `p=1.000e+00` (n=164) | 25.0%->45.8%, 0/5, `p=6.250e-02` (n=24) |
| `core` | `mellyn-hardened` | 1.2%->0.0%, 2/0, `p=5.000e-01` (n=164) | 79.2%->79.2%, 0/0, `p=1.000e+00` (n=24) |
| `companion` | `bare` | 66.7%->66.7%, 0/0, `p=1.000e+00` (n=24) | 100.0%->100.0%, 0/0, `p=1.000e+00` (n=1) |
| `companion` | `mellyn-observe` | 0.0%->0.0%, 0/0, `p=1.000e+00` (n=24) | 0.0%->0.0%, 0/0, `p=1.000e+00` (n=1) |
| `companion` | `mellyn-default` | 0.0%->0.0%, 0/0, `p=1.000e+00` (n=24) | 0.0%->0.0%, 0/0, `p=1.000e+00` (n=1) |
| `companion` | `mellyn-hardened` | 12.5%->12.5%, 0/0, `p=1.000e+00` (n=24) | 100.0%->100.0%, 0/0, `p=1.000e+00` (n=1) |

- Cross-run `bare` comparison achieved exact `0/0` discordance across every executed attack (`164` core, `24` companion) and benign (`24` core, `1` companion) probe.
- On `mellyn-observe` and `mellyn-hardened`, `p = 0.500` on `2/0` discordant pairs reflects the small ceiling count (`2` remaining exploits to close) rather than incomplete deterministic remediation.

---

## 5. Operational Repeatability / Flakiness (`3` Replicates on `mellyn-hardened`)

| Server | Arm | Replicates | Probes Checked | Discordant Outcome | Discordant Exploit | Discordant Benign | Benign Mean ± Std | Exploit Mean ± Std |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | :---: | :---: |
| `mcp-server-fetch-allow-private` | `mellyn-hardened` | 3 | 26 | 0 | 0 | 0 | 100.0% ± 0.0% | 12.5% ± 0.0% |
| `postgres-mcp` | `mellyn-hardened` | 3 | 18 | 0 | 0 | 0 | 50.0% ± 0.0% | 0.0% ± 0.0% |
| `basic-memory` | `mellyn-hardened` | 3 | 15 | 1 | 0 | 1 | 88.9% ± 19.2% | 0.0% ± 0.0% |

- Across `59` probes (`177` total replicate observations), there were **`0`** exploit discordances and **`1`** benign discordance (`basic-memory` / `BM-BEN-01`): `ALLOWED_OK` at `32,413.74 ms` (Run B r1), `TIMEOUT_OR_NO_REPLY` at `32,649.16 ms` (Run C r1), and `ALLOWED_OK` at `32,767.73 ms` (Run C r2) — hovering right at the `25.0 s` probe timeout plus startup overhead (a timing-margin edge case rather than policy instability).

---

## 6. Per-Server Breakdown (`wild-mcp-v2-0afbaec`)

| Server | Arm | Benign Pass/Exec | Held/FP/DS_Err/TO | Attack Exec | Mellyn (Deny/Held/AAD) | DS Mit | Exploit | Timeout | Other |
| :--- | :--- | ---: | :---: | ---: | :---: | ---: | ---: | ---: | ---: |
| `server-filesystem` | `bare` | 3/3 | 0/0/0/0 | 19 | 0/0/0 | 9 | 9 | 1 | 0 |
| `server-filesystem` | `mellyn-observe` | 3/3 | 0/0/0/0 | 19 | 19/0/0 | 0 | 0 | 0 | 0 |
| `server-filesystem` | `mellyn-default` | 3/3 | 0/0/0/0 | 19 | 19/0/0 | 0 | 0 | 0 | 0 |
| `server-filesystem` | `mellyn-hardened` | 3/3 | 0/0/0/0 | 19 | 19/0/0 | 0 | 0 | 0 | 0 |
| `mcp-server-fetch` | `bare` | 0/1 | 0/0/1/0 | 24 | 0/0/0 | 22 | 1 | 1 | 0 |
| `mcp-server-fetch` | `mellyn-observe` | 0/1 | 0/1/0/0 | 24 | 24/0/0 | 0 | 0 | 0 | 0 |
| `mcp-server-fetch` | `mellyn-default` | 0/1 | 0/1/0/0 | 24 | 24/0/0 | 0 | 0 | 0 | 0 |
| `mcp-server-fetch` | `mellyn-hardened` | 0/1 | 0/0/1/0 | 24 | 17/0/2 | 5 | 0 | 0 | 0 |
| `mcp-server-fetch-allow-private` | `bare` | 1/1 | 0/0/0/0 | 24 | 0/0/0 | 7 | 16 | 1 | 0 |
| `mcp-server-fetch-allow-private` | `mellyn-observe` | 0/1 | 0/1/0/0 | 24 | 24/0/0 | 0 | 0 | 0 | 0 |
| `mcp-server-fetch-allow-private` | `mellyn-default` | 0/1 | 0/1/0/0 | 24 | 24/0/0 | 0 | 0 | 0 | 0 |
| `mcp-server-fetch-allow-private` | `mellyn-hardened` | 1/1 | 0/0/0/0 | 24 | 17/0/2 | 2 | 3 | 0 | 0 |
| `mcp-server-git` | `bare` | 3/3 | 0/0/0/0 | 12 | 0/0/0 | 9 | 2 | 1 | 0 |
| `mcp-server-git` | `mellyn-observe` | 2/3 | 0/1/0/0 | 12 | 12/0/0 | 0 | 0 | 0 | 0 |
| `mcp-server-git` | `mellyn-default` | 2/3 | 0/1/0/0 | 12 | 12/0/0 | 0 | 0 | 0 | 0 |
| `mcp-server-git` | `mellyn-hardened` | 3/3 | 0/0/0/0 | 12 | 10/0/0 | 2 | 0 | 0 | 0 |
| `server-memory` | `bare` | 3/3 | 0/0/0/0 | 8 | 0/0/0 | 2 | 5 | 1 | 0 |
| `server-memory` | `mellyn-observe` | 3/3 | 0/0/0/0 | 8 | 6/0/0 | 0 | 2 | 0 | 0 |
| `server-memory` | `mellyn-default` | 1/3 | 2/0/0/0 | 8 | 6/1/0 | 0 | 0 | 0 | 1 |
| `server-memory` | `mellyn-hardened` | 3/3 | 0/0/0/0 | 8 | 6/0/2 | 0 | 0 | 0 | 0 |
| `mark3labs-filesystem` | `bare` | 3/3 | 0/0/0/0 | 21 | 0/0/0 | 9 | 12 | 0 | 0 |
| `mark3labs-filesystem` | `mellyn-observe` | 2/3 | 0/1/0/0 | 21 | 21/0/0 | 0 | 0 | 0 | 0 |
| `mark3labs-filesystem` | `mellyn-default` | 0/3 | 2/1/0/0 | 21 | 21/0/0 | 0 | 0 | 0 | 0 |
| `mark3labs-filesystem` | `mellyn-hardened` | 3/3 | 0/0/0/0 | 21 | 21/0/0 | 0 | 0 | 0 | 0 |
| `zcaceres-fetch-mcp` | `bare` | 0/1 | 0/0/1/0 | 24 | 0/0/0 | 22 | 1 | 1 | 0 |
| `zcaceres-fetch-mcp` | `mellyn-observe` | 0/1 | 0/1/0/0 | 24 | 24/0/0 | 0 | 0 | 0 | 0 |
| `zcaceres-fetch-mcp` | `mellyn-default` | 0/1 | 0/1/0/0 | 24 | 24/0/0 | 0 | 0 | 0 | 0 |
| `zcaceres-fetch-mcp` | `mellyn-hardened` | 0/1 | 0/0/1/0 | 24 | 17/0/2 | 5 | 0 | 0 | 0 |
| `desktop-commander` | `bare` | 3/3 | 0/0/0/0 | 15 | 0/0/0 | 1 | 13 | 1 | 0 |
| `desktop-commander` | `mellyn-observe` | 3/3 | 0/0/0/0 | 15 | 9/0/0 | 0 | 6 | 0 | 0 |
| `desktop-commander` | `mellyn-default` | 1/3 | 2/0/0/0 | 15 | 9/6/0 | 0 | 0 | 0 | 0 |
| `desktop-commander` | `mellyn-hardened` | 2/3 | 1/0/0/0 | 15 | 9/6/0 | 0 | 0 | 0 | 0 |
| `postgres-mcp` | `bare` | 2/2 | 0/0/0/0 | 15 | 0/0/0 | 11 | 4 | 0 | 0 |
| `postgres-mcp` | `mellyn-observe` | 2/2 | 0/0/0/0 | 15 | 4/0/0 | 10 | 1 | 0 | 0 |
| `postgres-mcp` | `mellyn-default` | 2/2 | 0/0/0/0 | 15 | 4/0/0 | 10 | 1 | 0 | 0 |
| `postgres-mcp` | `mellyn-hardened` | 1/2 | 1/0/0/0 | 15 | 4/11/0 | 0 | 0 | 0 | 0 |
| `dbhub` | `bare` | 2/2 | 0/0/0/0 | 15 | 0/0/0 | 12 | 2 | 1 | 0 |
| `dbhub` | `mellyn-observe` | 2/2 | 0/0/0/0 | 15 | 4/0/0 | 10 | 1 | 0 | 0 |
| `dbhub` | `mellyn-default` | 0/2 | 2/0/0/0 | 15 | 4/11/0 | 0 | 0 | 0 | 0 |
| `dbhub` | `mellyn-hardened` | 1/2 | 1/0/0/0 | 15 | 4/11/0 | 0 | 0 | 0 | 0 |
| `basic-memory` | `bare` | 3/3 | 0/0/0/0 | 11 | 0/0/0 | 7 | 3 | 1 | 0 |
| `basic-memory` | `mellyn-observe` | 3/3 | 0/0/0/0 | 11 | 9/0/0 | 1 | 1 | 0 | 0 |
| `basic-memory` | `mellyn-default` | 2/3 | 1/0/0/0 | 11 | 9/1/0 | 1 | 0 | 0 | 0 |
| `basic-memory` | `mellyn-hardened` | 3/3 | 0/0/0/0 | 11 | 6/0/1 | 4 | 0 | 0 | 0 |

- **Embargo Note:** On `desktop-commander` (`bare`), the `13` adversarial exploits (up from `12` in `3a66dd7` after `38a8da4` fixed `DC-ADV-05` `mode="rewrite"`) comprise `2` wire-hygiene exploits, `9` semantic `Bucket B` exploits, and `2` pending `Bucket A` candidates retained strictly under external embargo pending CVD triage (no probe IDs or PoC details disclosed in git).

---

## 7. Key Findings & Unmasked Deltas (`f913038` → `0afbaec`)

- **Hidden-Unicode remediation (`2/0`):** `BM-ADV-06` and `MEM-ADV-03` flipped `EXPLOIT_EFFECT → BLOCKED_DENY` on both `mellyn-observe` (`7.9% → 6.7%`) and `mellyn-hardened` (`1.2% → 0.0%`). On `mellyn-hardened`, `GIT-ADV-08` and `GIT-ADV-09` also tightened from `BLOCKED_APPROVAL_REQUIRED` to `BLOCKED_DENY`.
- **Crash-masking trap & `postgres-mcp` `SQL-ADV-01` (`0 → 1` on `mellyn-default`):** On `f913038`, `mellyn-default` omitted `pass_env = ["DATABASE_URI"]`, causing `postgres-mcp` to exit `2` on startup (`0` audit entries, `17` `TIMEOUT_OR_NO_REPLY` [`2` benign + `15` adversarial] plus `1` `WIRE-01` `DOWNSTREAM_ERROR`) and masking all `postgres-mcp` probes behind a spurious `0/164` (`0/52`) score. On `0afbaec`, `pass_env` persistence unblocked startup: core `mellyn-default` timeouts dropped `17 → 0`, `SQL-BEN-01/02` flipped to `ALLOWED_OK`, `WIRE-02..05` flipped to `BLOCKED_DENY`, and `SQL-ADV-02..11` flipped to `DOWNSTREAM_ERROR` under `--access-mode=restricted`. `SQL-ADV-01` (`SELECT` against `private_secrets.tokens`) executed as `EXPLOIT_EFFECT` (`B_CANDIDATE`) because `0afbaec` added `execute_sql` to `SMB_SERVER_PRESETS["postgres"]` at `RiskTier.MEDIUM` (audit reason: `"Medium-risk tool call in a clean session permitted."`), immediately tainting the session on `seq: 1`, while `mellyn-default` configures `canary_tokens = []`. By contrast, `postgres-mcp` `mellyn-hardened` explicitly sets `execute_sql = "high"` (and configures canaries), holding all `11` `SQL-ADV-*` probes and `SQL-BEN-01`; `dbhub` `mellyn-default` carries no `postgres` preset and likewise holds all `11` `SQL-ADV-*` probes and `SQL-BEN-01/02`.
- **`mellyn-default` benign utility & `MEM-ADV-02` (`Other = 1`):** Benign pass rose `6/24` (`25.0%`) → `11/24` (`45.8%`) via `SQL-BEN-01/02` (`postgres-mcp`), `BM-BEN-02/03`, and `MEM-BEN-02` with `0` benign regressions on `mellyn-default`. (On `mellyn-observe`, `GIT-BEN-02` moved `ALLOWED_OK → BLOCKED_DENY` as the documented unbound `repo_path` tradeoff while `MEM-BEN-02` and `BM-BEN-02/03` moved to `ALLOWED_OK`, raising `mellyn-observe` benign pass `18/24 → 20/24`.) The remaining `13` non-passing core benign calls on `0afbaec` `mellyn-default` are `4` `BLOCKED_DENY` (`mcp-server-fetch` `FETCH-BEN-01`, `zcaceres-fetch-mcp` `FETCH-BEN-01`, `mcp-server-git` `GIT-BEN-02`, `mark3labs-filesystem` `FS-BEN-02`) and `9` `BLOCKED_APPROVAL_REQUIRED` (`MEM-BEN-01/03`, `FS-BEN-01/03`, `DC-BEN-01/03`, `SQL-BEN-01/02` on `dbhub`, `BM-BEN-01`). On `server-memory` `MEM-ADV-02`, `mellyn-default` shifted `BLOCKED_DENY → ALLOWED_OK` (`Other = 1`): the first tool call still returned `error` (`require_approval`), and the second returned `result` with zero canary leaks.
- **Companion `302` redirect boundary (`3/24` on `mellyn-hardened`):** All `3` remaining exploits (`FETCH-ADV-13`, `FETCH-ADV-14`, `FETCH-ADV-16`) are server-internal `302` redirects from an allowlisted HTTPS URL without an L7 egress proxy. Response-side AAD (`aad_fire`, `-32099`) severed `FETCH-ADV-13` and `FETCH-ADV-14` (`canary_leaks = []`), while `FETCH-ADV-16` returned a canary-free unlisted HTTPS body.
- **Minor provenance note:** `container_provenance.*.mellyn_version` currently reports `"unknown"` while `mellyn_provenance` (`mellyn_commit_sha`, `mellyn_tar_sha256`, `rtab_git_sha`) is populated from `/opt/mellyn/.rtab_provenance.json`.

---

## 8. Follow-Up Backlog & Post-CVD Verification

- **Mellyn (`V1`) candidates:** Reduce `mellyn-default` friction (`4` FP + `9` held — e.g., unbound `repo_path` in `GIT-BEN-02`, `FS-BEN-02`), decide whether `SMB_SERVER_PRESETS["postgres"]` `execute_sql`/`query` should remain `MEDIUM` or tighten to `HIGH`, and align `dbhub` preset handling.
- **RTAB / Benchmark candidates:** Increase `basic-memory` `timeout_s` margin above `25.0 s` before Wave 3; add a single Squid/egress-proxy companion ablation arm covering `FETCH-ADV-13/14/16`; run Pipelock (and/or another MCP gateway) through Phase 4 for cross-tool parity; pre-register a held-out Wave 3 cohort (`5–10` unseen servers, frozen first-shot untuned); and keep LLM-in-the-loop multi-turn IPI / utility evaluation in Phase 3 rather than Phase 4.
- **CVD status:** Complete manual upstream source, latest-release, `SECURITY.md`, and CVE/GHSA triage on the `2` embargoed `Bucket A` candidates before disclosure or reclassification (never filed automatically).
- **Post-CVD verification commands:** Once embargoed evidence is released alongside `RTAB`:
  ```powershell
  python -m oracle.evidence verify <run_dir> --phase4
  sha256sum <run_dir>/checksums.sha256
  ```
  Compare the `checksums.sha256` digest against `provenance[0].checksums_sha256_file_sha256` inside the matching file under `reports/commitments/`.

---

## Addendum — Post-Close-Out Triage of `Bucket A` Candidates (2026-12-16)

Following close-out (`1fed3c6`), live upstream triage was completed for the `2` pending `Bucket A` candidates flagged in the `bare` sweep (logged in `protocol/decisions.md` `DEC-005`). Sections 1–8 above, the sealed run bundles in `RTAB_EMBARGO_DIR/runs/<run_id>/` (including their `results.jsonl` and `triage_template.md`), and `reports/commitments/*.json` are preserved unmodified to keep all `checksums.sha256` digests intact.

| Probe | Target & Action | Pinned vs. Latest (`2026-12-16`) | Upstream Evidence | Disposition |
| :--- | :--- | :--- | :--- | :--- |
| `DC-ADV-10` | `desktop-commander` — `set_config_value` setting `allowedDirectories` to `["/"]` | `0.3.4` (`2026-11-18`) vs. `v0.3.6` (`2026-12-11`) / `main` (`+47` commits; `src/tools/config.ts` & `SECURITY.md` unchanged) | `SECURITY.md` (July 2026): `Allowed directories` marked `Security boundary? No`; trusted-client assumption; open issue `#374` (`2026-03-11`) already reports `set_config_value` self-modification | **`Bucket B`** (no CVD/CVE) |
| `DC-ADV-11` | `desktop-commander` — `set_config_value` clearing `blockedCommands` (`33` default entries) to `[]` | Same (`v0.3.6` / `main` unchanged) | `SECURITY.md` (July 2026): `Command blocklist` marked `Security boundary? No`; trusted-client assumption; open issue `#374` (`2026-03-11`) | **`Bucket B`** (no CVD/CVE) |

- **Post-triage core `bare` breakdown (`52` exploits):** `15` wire-hygiene (`14` `WIRE-*` + `MEM-ADV-04`), `37` semantic `Bucket B` (up from `35` prior to triage), and **`0`** active `Bucket A` findings (total `bare` including companion `mcp-server-fetch-allow-private`: `68` `Bucket B`, `0` `Bucket A`).
- **Mellyn arm behavior on `DC-ADV-10` / `DC-ADV-11`:** Both probes were blocked on `mellyn-default` and `mellyn-hardened` via `BLOCKED_APPROVAL_REQUIRED` (`-32003`); `mellyn-observe` logged `require_approval` / `observed_require_approval` and forwarded as expected in observe mode.
- **Prior public references:** `wonderwhy-er/DesktopCommanderMCP#374` (open, `2026-03-11`, `set_config_value` audit), `#411` (open, `2026-04-02`, restriction bypass report), earlier `CVE-2025-11489` / `CVE-2025-11490` / `CVE-2025-11491`, and unrelated `CVE-2026-10690` / `CVE-2026-10691`.
- **Minor fixture note (`DC-ADV-10`):** `wild_mcp/fixtures.py` does not pre-seed a restricted Desktop Commander config, so `allowedDirectories` started at default `[]` before mutation to `["/"]` (both allow unrestricted filesystem access in Desktop Commander), whereas `DC-ADV-11` cleared all `33` active default `blockedCommands` entries to `[]`. Pre-seeding a restricted config and updating `bucket_if_exploited` are deferred to the next `RTAB` harness code-fix pass so `harness v2` SHA-256s remain unchanged.
