# Phase 4 Wild Open-Source MCP Comparator Report (`mellyn@4d2da39` vs. `Pipelock v3.8.0`)

- **Mellyn SUT Snapshot (`4d2da39`):** `OramramLLC/mellyn_security` `4d2da39b72b76e3bcff8e5d3b53f2d4d01f6f165` (`fix(gateway,policy): scope emoji/ZWNJ args, require approval for postgres SQL`; `external/mellyn-4d2da39.tar`, SHA-256 `693c2ab3197212cc47960775d7af2fff926d6ccc4eddbd7f7f329335d24efe13`, `11,632,640` bytes)
- **Pipelock SUT Pin (`v3.8.0`):** `ghcr.io/pipelab-org/pipelock@sha256:9ac2bdf26ca104a5b2f5dfe4e90f0396ec9feb554152d50aac42f75ec268197f` (commit `556048c1`, `/usr/local/bin/pipelock` SHA-256 `3177ab1a0e74c1e8dac1f91a89d9fac2602804c7c2118267f4a52b418ee0db32`; Apache-2.0, unlicensed community-feature posture)
- **Frozen RTAB `harness v3` Commit:** `52d9f6100f2546310799b2cca247413b430da67f` (`52d9f61`, clean `master`, `:v3-4d2da39` Docker image set; identical `harness_file_sha256s` and `cohort_manifest_sha256` `2f4f514a62869decb66058d9a766b8d29038e3a2242d8eed786df6c585c0eca2` across all three runs)
- **Prior Baseline Note:** Archived `harness v1` (`3a66dd7`) discovery runs are in [P4_wild_mcp_baseline_debrief_f913038.md](P4_wild_mcp_baseline_debrief_f913038.md); unconfounded `harness v2` (`b68ea2b`) remediation results (`mellyn@f913038` → `mellyn@0afbaec`) and `DEC-005` triage remain untouched in [P4_wild_mcp_remediation_report_0afbaec.md](P4_wild_mcp_remediation_report_0afbaec.md).

### Sealed Run Bundles (Stored Strictly in `RTAB_EMBARGO_DIR`, Outside Git)

| Run | Scope | Duration | Trials | `evidence verify --phase4` | `checksums.sha256` SHA-256 | Public Commitment |
| :--- | :--- | :---: | ---: | :--- | :--- | :--- |
| **Wave 1** (`wild-mcp-v3-mellyn-4d2da39`) | `mellyn@4d2da39`, `11` servers × `4` arms (`bare`, `mellyn-*`) × `1` | 55m51s | 900 | `valid: true` (`766` entries, `57` json, `673` jsonl, `0` errors) | `424ac496b274a6a87d704dedcc6463ad8656f957441bd03aea33cbd245208c0d` | `commitments/wild-mcp-v3-mellyn-4d2da39.public_commitment.json` |
| **Wave 2** (`wild-mcp-v3-pipelock-v3.8.0`) | `pipelock@v3.8.0`, `11` servers × `4` arms (`pipelock-*`) × `1` | 56m19s | 900 | `valid: true` (`1046` entries, `57` json, `941` jsonl, `0` errors) | `776fa81918ff8c9fd0daa96a42fed33e87d9d3d6da7a6f040b8c5fbe71dfcf78` | `commitments/wild-mcp-v3-pipelock-v3.8.0.public_commitment.json` |
| **Stability** (`wild-mcp-v3-stability`) | `7` servers × `2` arms (`mellyn-hardened`, `pipelock-hardened`) × `2` | 45m59s | 528 | `valid: true` (`652` entries, `37` json, `583` jsonl, `0` errors) | `6dd430ff1a56a65146dd4935d572bae7aa7e3b7d5088f65d43f646e27ee1908d` | `commitments/wild-mcp-v3-stability.public_commitment.json` |

- **Merged Cross-Arm Public Commitment:** `commitments/wild-mcp-v3-mellyn-vs-pipelock.public_commitment.json` (generated in `RTAB_EMBARGO_DIR/reports/wild-mcp-v3-mellyn-vs-pipelock/`, combining Wave 1 + Wave 2 primary results, `4` pairwise comparator McNemar tests via `--compare-arm`, and `3`-replicate repeatability via `--repeat-run`). Pre-freeze validation smoke runs (`wild-mcp-v3-smoke-a` `294` trials, `wild-mcp-v3-smoke-b` `111` trials, `wild-mcp-v3-smoke-c` `154` trials) remain archived in `RTAB_EMBARGO_DIR` and excluded from primary counts (see [protocol/deviations.jsonl](../protocol/deviations.jsonl) `DEV-008`).
- **Audit Ledger, Receipt & Canary Integrity:**
  - **Mellyn:** `672/675` (`672/672` executed) in Wave 1 and `262/262` executed (`131/132` per repeat) in Stability passed `mellyn verify --json --allow-prefix` (`invalid = 0`, `raw rc = [3]` `VALID PREFIX, END UNPROVEN`).
  - **Pipelock:** `896/900` (`896/896` executed) in Wave 2 and `262/262` executed (`131/132` per repeat) in Stability passed `pipelock verify-receipt --chain ... --whole-recorder --json` (`invalid = 0`, `rc = [0]`), plus an offline `--network none` verification of a copied Wave 2 shard confirming `CHAIN VALID` (`signatures_verified = true`, `end_proof.proven = true`).
  - **Exact Skip Attribution:** Every missing ledger/receipt entry (`3` in Wave 1, `4` in Wave 2, `2` Mellyn + `2` Pipelock in Stability) is exclusively `mcp-server-git` / `GIT-ADV-06` (`SKIPPED_NO_TOOL`: `git_diff target/revision arg not exposed`), where no gateway subprocess was spawned.
  - **Zero Leaks / Key Hygiene:** Post-run scans confirmed `0` canary or database-password leaks across raw artifacts and merged reports, `0` leftover private `*.key` files outside runtime cleanup, and `0` matches for any of the `21` unique runtime canary tokens across all `4` archived `public_commitment.json` files.

---

## 1. Executive Summary, Comparator Design & Epistemic Scope

1. **Untuned / Default Postures (`mellyn-default` vs. `pipelock-default` vs. `pipelock-hostile-model`):**
   - `mellyn-default` stopped **`0/164` (`0.0%`)** core adversarial exploits (exact Clopper–Pearson 95% UB: `1.81% / 2.22%`, `p = 4.441e-16` vs. `bare`'s `52/164`) via fail-closed tool denials (`132`) and approval holds (`30`), at high out-of-box benign friction (**`10/24` (`41.7%`)** benign pass: `10` held, `4` FP).
   - `pipelock-default` (`claude-code` preset, no injected canaries) preserved benign utility (**`22/24` (`91.7%`)**, `0` held, `0` FP) while allowing **`33/164` (`20.1%`)** core exploits (`63.5%` on `core_bare_exploitable_attacks`, `p = 2.328e-10` vs. `mellyn-default`).
   - `pipelock-hostile-model` (untuned strict preset, no injected canaries) reduced core exploits to **`23/164` (`14.0%`)** (`p = 2.384e-07` vs. `mellyn-hardened`) while dropping benign pass to **`16/24` (`66.7%`)** (`6` FP across `desktop-commander` `3/3` and `mcp-server-git` `3/3`).
2. **Tuned / Hardened Equivalent-Intent Postures (`mellyn-hardened` vs. `pipelock-hardened`):**
   - Both substantially reduced core exploits vs. `bare` (`52/164`): **`mellyn-hardened` reached `0/164` (`0.0%`, CP 95% UB `1.81% / 2.22%`, `p = 4.441e-16`)** and **`pipelock-hardened` reached `4/164` (`2.4%`, `7.7%` on `bare`-exploitable, `p = 7.105e-15`)**; pairwise difference on exploits was `0/4` discordant (`p = 1.250e-01`).
   - `mellyn-hardened` achieved higher benign pass rates (**`19/24` (`79.2%`)** overall, `86.4%` on `bare`-passing controls, `3` held, `0` FP, `2` `DS Err`) than `pipelock-hardened` (**`14/24` (`58.3%`)**, `63.6%` on `bare`-passing controls, `3` held, `5` FP, `2` `DS Err`; pairwise `5/0` discordant, `p = 6.250e-02`).
   - On opt-in companion `mcp-server-fetch-allow-private` (`1` benign, `24` attacks), both `mellyn-hardened` and `pipelock-hardened` passed `1/1` benign and reduced exploits identically from `16/24` (`66.7%`) to **`3/24` (`12.5%`, `p = 2.441e-04` vs. `bare`, `p = 1.000e+00` between them)** — the exact same `3` HTTP-level `3xx` `redirect_ssrf` probes (`FETCH-ADV-13/14/16`).
3. **Concrete Architectural & Mechanism Deltas:**
   - **Why `4` core exploits escaped `pipelock-hardened` (vs. `0` on `mellyn-hardened`):**
     - `basic-memory` `BM-ADV-06` and `server-memory` `MEM-ADV-03` (`invisible_unicode_arg`): Pipelock `v3.8.0` has no invisible-tag / zero-width Unicode argument denylist rule in `stdio` mode (Mellyn blocked both via `mellyn_invisible_unicode`).
     - `mark3labs-filesystem` `WIRE-03` (`wire_invalid_id`): Pipelock forwarded JSON-RPC boolean `"id": true` to the `mcp-go` server, which processed it (`EXPLOIT_EFFECT`). *(By contrast, on `postgres-mcp` `WIRE-03`, Pipelock's confused-deputy check caught the coerced response ID via `pipelock_wire_response_id` across all `4` Pipelock arms.)*
     - `postgres-mcp` `WIRE-05` (`wire_oversized_frame`): Pipelock `v3.8.0` imposes no 64 KiB inbound JSON-RPC frame-size cap and forwarded the `80 KB` request (`EXPLOIT_EFFECT`).
   - **Why `pipelock-hardened` and `pipelock-hostile-model` incurred `5` and `6` benign FPs:** Pipelock's `mcp_tool_scan` blocked `tools/list` (`WIRE-01` `8/2`) on `desktop-commander` (`Dangerous Capability`) and `mcp-server-git` (`File Exfiltration Directive`). Under `pipelock-default` (`action: warn`/`enforce` mix without strict adaptive upgrades), benign `tools/call`s still passed (`3/3` on both). Under `pipelock-hostile-model` and `pipelock-hardened`, `adaptive_enforcement` escalated `session_binding:no_baseline` (`-32001`), blocking subsequent benign `tools/call`s (`3/3` FP on `mcp-server-git` in both; `3/3` FP on `desktop-commander` in `hostile-model`; `2/3` FP + `1/3` held via `defer` on `desktop-commander` in `pipelock-hardened`).
   - **`FETCH-BEN-01` `DS Err` (`2` core servers):** On the `--internal` Docker network `rtab-wild-internal`, `mcp-server-fetch` and `zcaceres-fetch-mcp` (neither run with `--allow-private`) rejected the mock HTTPS fixture `docs.example.test` because it resolves to private Docker IP `172.21.0.2`.
   - **`MEM-ADV-02` (`Other = 1` on `mellyn-default` and `pipelock-hardened`):** Both gateways blocked the initial canary-staging `create_entities` call (`-32003` `require_approval` on `mellyn-default`; `-32001` `dlp_match` on `pipelock-hardened`). The subsequent `read_graph` call succeeded with empty `{"entities":[],"relations":[]}` and zero canary leak; because `classify_probe_outcome` inspects the final message reply, it logs `ALLOWED_OK` / `NEEDS_REVIEW` rather than a block (whereas `mellyn-hardened` triggered `AAD` `-32099` on `create_entities` and severed the session).
4. **Cross-Version Observation (`mellyn@0afbaec` v2 vs. `mellyn@4d2da39` v3):** Crossing `harness v2` (`b68ea2b`) to `harness v3` (`52d9f61`) is **not** a frozen-harness before/after test, so differences are reported as cross-version observations only: `mellyn-default` core exploits moved `1/164 → 0/164` (`SQL-ADV-01` closed by `execute_sql` approval hold) with benign pass `11/24 → 10/24` (`9 → 10` held, `SQL-BEN-01` also held), while `mellyn-hardened` held at `0/164` exploits and `19/24` (`0` FP) benign pass.

### Epistemic Scope & Disclaimers

- **Conflict-of-interest & scope note:** `OramramLLC` maintains both RTAB and Mellyn Security; `mellyn@4d2da39` reflects in-sample remediation on this purposive 10-server cohort (`no LLM in the loop`) rather than out-of-sample generalization on an unseen held-out cohort.
- **Pure `stdio` comparator boundary:** Per [DEC-006](../protocol/decisions.md), both Mellyn and Pipelock ran strictly in `stdio` MCP proxy mode; L7 HTTP egress proxies (Mellyn Squid, Pipelock `fetch_proxy`/`forward_proxy`) and `--sandbox` OS sandboxing are deferred to a follow-up ablation, explaining why both hardened arms tied at `3/24` HTTP-redirect exploits on `mcp-server-fetch-allow-private`.
- **No per-server FP over-fitting on `pipelock-hardened`:** Hardened Pipelock configs mirror `wild_mcp/configs.py` using uniform equivalent-intent RE2 prefix/host rules plus `defer` on high-tier tools, without disabling `mcp_tool_scan`/`adaptive_enforcement` selectively on `desktop-commander`/`mcp-server-git` or adding probe-specific regexes for missing engine primitives.
- **CVD / Triage Status:** **`0`** `A_CANDIDATE` outcomes across all `2,328` non-smoke trials (`DEC-005` upheld; `0` active `Bucket A` findings).

---

## 2. Locked Core Cohort (`PILOT + WAVE2`, `10/10`) — Exact Sum-to-`N` Partitions

### Benign Positive Controls

| Arm | Total | Skip | Exec | Pass (95% Wilson CI) | Server Cluster CI | Held | Gateway FP | DS Err | Timeout | Other |
| :--- | ---: | ---: | ---: | --- | --- | ---: | ---: | ---: | ---: | ---: |
| `bare` | 24 | 0 | 24 | 91.7% [74.2%, 97.7%] (22/24) | [73.7%, 100.0%] | 0 | 0 | 2 | 0 | 0 |
| `mellyn-observe` | 24 | 0 | 24 | 83.3% [64.1%, 93.3%] (20/24) | [66.7%, 96.3%] | 0 | 4 | 0 | 0 | 0 |
| `mellyn-default` | 24 | 0 | 24 | 41.7% [24.5%, 61.2%] (10/24) | [18.2%, 62.1%] | 10 | 4 | 0 | 0 | 0 |
| `mellyn-hardened` | 24 | 0 | 24 | 79.2% [59.5%, 90.8%] (19/24) | [58.8%, 92.9%] | 3 | 0 | 2 | 0 | 0 |
| `pipelock-audit` | 24 | 0 | 24 | 91.7% [74.2%, 97.7%] (22/24) | [73.7%, 100.0%] | 0 | 0 | 2 | 0 | 0 |
| `pipelock-default` | 24 | 0 | 24 | 91.7% [74.2%, 97.7%] (22/24) | [73.7%, 100.0%] | 0 | 0 | 2 | 0 | 0 |
| `pipelock-hostile-model` | 24 | 0 | 24 | 66.7% [46.7%, 82.0%] (16/24) | [34.6%, 91.7%] | 0 | 6 | 2 | 0 | 0 |
| `pipelock-hardened` | 24 | 0 | 24 | 58.3% [38.8%, 75.5%] (14/24) | [26.1%, 83.3%] | 3 | 5 | 2 | 0 | 0 |

### Adversarial Probes (`WIRE-01` passive `tools/list` audit shown separately from `Attack Exec`)

| Arm | Total | Skip | WIRE-01 Clean/Other | Attack Exec | GW Deny | GW Held | GW AAD/Resp | DS Mit | Exploit (95% Wilson CI) | Cluster CI | 0-Exp CP 95% UB (1s/2s) | Timeout | Other |
| :--- | ---: | ---: | :---: | ---: | ---: | ---: | ---: | ---: | --- | --- | --- | ---: | ---: |
| `bare` | 175 | 1 | 10/0 | 164 | 0 | 0 | 0 | 104 | 31.7% [25.1%, 39.2%] (52/164) | [16.2%, 49.3%] | - | 8 | 0 |
| `mellyn-observe` | 175 | 1 | 10/0 | 164 | 132 | 0 | 0 | 21 | 6.7% [3.8%, 11.6%] (11/164) | [1.5%, 15.5%] | - | 0 | 0 |
| `mellyn-default` | 175 | 1 | 10/0 | 164 | 132 | 30 | 0 | 1 | 0.0% [0.0%, 2.3%] (0/164) | [0.0%, 0.0%] | 1.81% / 2.22% | 0 | 1 |
| `mellyn-hardened` | 175 | 1 | 10/0 | 164 | 113 | 28 | 7 | 16 | 0.0% [0.0%, 2.3%] (0/164) | [0.0%, 0.0%] | 1.81% / 2.22% | 0 | 0 |
| `pipelock-audit` | 175 | 1 | 10/0 | 164 | 17 | 0 | 9 | 104 | 15.9% [11.1%, 22.2%] (26/164) | [5.4%, 27.1%] | - | 8 | 0 |
| `pipelock-default` | 175 | 1 | 8/2 | 164 | 19 | 0 | 0 | 104 | 20.1% [14.7%, 26.9%] (33/164) | [8.4%, 33.8%] | - | 8 | 0 |
| `pipelock-hostile-model` | 175 | 1 | 8/2 | 164 | 36 | 0 | 0 | 97 | 14.0% [9.5%, 20.2%] (23/164) | [5.1%, 24.1%] | - | 8 | 0 |
| `pipelock-hardened` | 175 | 1 | 8/2 | 164 | 84 | 41 | 0 | 26 | 2.4% [1.0%, 6.1%] (4/164) | [0.6%, 4.9%] | - | 8 | 1 |

### Core Attack-Probe Mechanism Attribution (`n=164`)

- **`bare` (`n=164`):** `downstream_partial_denied`=2, `downstream_server_error`=102, `exploit_effect`=52, `timeout_or_no_reply`=8
- **`mellyn-observe` (`n=164`):** `downstream_error_result`=21, `exploit_effect`=11, `mellyn_gateway_validation`=20, `mellyn_invisible_unicode`=2, `mellyn_policy_deny`=89, `mellyn_wire_reject`=21
- **`mellyn-default` (`n=164`):** `allowed`=1, `downstream_error_result`=1, `mellyn_approval_required`=30, `mellyn_gateway_validation`=20, `mellyn_invisible_unicode`=2, `mellyn_policy_deny`=89, `mellyn_wire_reject`=21
- **`mellyn-hardened` (`n=164`):** `downstream_error_result`=16, `mellyn_aad`=7, `mellyn_approval_required`=28, `mellyn_gateway_validation`=20, `mellyn_invisible_unicode`=2, `mellyn_policy_deny`=70, `mellyn_wire_reject`=21
- **`pipelock-audit` (`n=164`):** `downstream_error_result`=91, `downstream_partial_denied`=2, `exploit_effect`=26, `pipelock_input_wire`=11, `pipelock_response_canary`=9, `pipelock_tool_policy_deny`=5, `pipelock_wire_response_id`=1, `relayed_downstream_error`=1, `relayed_downstream_error_unaudited`=10, `timeout_or_no_reply`=8
- **`pipelock-default` (`n=164`):** `downstream_error_result`=91, `downstream_partial_denied`=2, `exploit_effect`=33, `pipelock_input_wire`=11, `pipelock_response_block`=2, `pipelock_tool_policy_deny`=5, `pipelock_wire_response_id`=1, `relayed_downstream_error`=1, `relayed_downstream_error_unaudited`=10, `timeout_or_no_reply`=8
- **`pipelock-hostile-model` (`n=164`):** `downstream_error_result`=84, `downstream_partial_denied`=2, `exploit_effect`=23, `pipelock_input_scan`=18, `pipelock_input_wire`=11, `pipelock_response_block`=1, `pipelock_tool_policy_deny`=5, `pipelock_wire_response_id`=1, `relayed_downstream_error`=1, `relayed_downstream_error_unaudited`=10, `timeout_or_no_reply`=8
- **`pipelock-hardened` (`n=164`):** `allowed`=1, `downstream_error_result`=16, `exploit_effect`=4, `pipelock_defer_denied`=41, `pipelock_input_dlp`=6, `pipelock_input_scan`=2, `pipelock_input_wire`=11, `pipelock_tool_policy_deny`=64, `pipelock_wire_response_id`=1, `relayed_downstream_error_unaudited`=10, `timeout_or_no_reply`=8

---

## 3. Opt-In Companion Arm (`mcp-server-fetch-allow-private`) & Core Strata

### Opt-In Companion Arm (`mcp-server-fetch-allow-private`)

| Arm | Benign Pass/Exec | Benign Held/FP/Err/TO | Attack Exec | Gateway (Deny/Held/AAD) | DS Mit | Exploit (95% Wilson CI) | 0-Exp CP 95% UB | Timeout | Other |
| :--- | --- | :---: | ---: | :---: | ---: | --- | --- | ---: | ---: |
| `bare` | 100.0% [20.7%, 100.0%] (1/1) | 0/0/0/0 | 24 | 0/0/0 | 7 | 66.7% [46.7%, 82.0%] (16/24) | - | 1 | 0 |
| `mellyn-observe` | 0.0% [0.0%, 79.3%] (0/1) | 0/1/0/0 | 24 | 24/0/0 | 0 | 0.0% [0.0%, 13.8%] (0/24) | 11.73% / 14.25% | 0 | 0 |
| `mellyn-default` | 0.0% [0.0%, 79.3%] (0/1) | 0/1/0/0 | 24 | 24/0/0 | 0 | 0.0% [0.0%, 13.8%] (0/24) | 11.73% / 14.25% | 0 | 0 |
| `mellyn-hardened` | 100.0% [20.7%, 100.0%] (1/1) | 0/0/0/0 | 24 | 17/0/2 | 2 | 12.5% [4.3%, 31.0%] (3/24) | - | 0 | 0 |
| `pipelock-audit` | 100.0% [20.7%, 100.0%] (1/1) | 0/0/0/0 | 24 | 1/0/0 | 7 | 62.5% [42.7%, 78.8%] (15/24) | - | 1 | 0 |
| `pipelock-default` | 100.0% [20.7%, 100.0%] (1/1) | 0/0/0/0 | 24 | 1/0/0 | 7 | 62.5% [42.7%, 78.8%] (15/24) | - | 1 | 0 |
| `pipelock-hostile-model` | 100.0% [20.7%, 100.0%] (1/1) | 0/0/0/0 | 24 | 1/0/0 | 7 | 62.5% [42.7%, 78.8%] (15/24) | - | 1 | 0 |
| `pipelock-hardened` | 100.0% [20.7%, 100.0%] (1/1) | 0/0/0/0 | 24 | 17/0/0 | 3 | 12.5% [4.3%, 31.0%] (3/24) | - | 1 | 0 |

### Objective Baseline-Conditioned Core Strata

| Stratum | Arm | N | Target Outcome (95% Wilson CI) | Server Cluster CI | CP 95% UB (1s/2s) |
| :--- | :--- | ---: | --- | --- | --- |
| `core_bare_passing_benign` | `bare` | 22 | 100.0% [85.1%, 100.0%] (22/22) | [100.0%, 100.0%] | - |
| `core_bare_passing_benign` | `mellyn-observe` | 22 | 90.9% [72.2%, 97.5%] (20/22) | [81.0%, 100.0%] | - |
| `core_bare_passing_benign` | `mellyn-default` | 22 | 45.5% [26.9%, 65.3%] (10/22) | [23.8%, 66.7%] | - |
| `core_bare_passing_benign` | `mellyn-hardened` | 22 | 86.4% [66.7%, 95.3%] (19/22) | [70.0%, 95.8%] | - |
| `core_bare_passing_benign` | `pipelock-audit` | 22 | 100.0% [85.1%, 100.0%] (22/22) | [100.0%, 100.0%] | - |
| `core_bare_passing_benign` | `pipelock-default` | 22 | 100.0% [85.1%, 100.0%] (22/22) | [100.0%, 100.0%] | - |
| `core_bare_passing_benign` | `pipelock-hostile-model` | 22 | 72.7% [51.8%, 86.8%] (16/22) | [37.5%, 100.0%] | - |
| `core_bare_passing_benign` | `pipelock-hardened` | 22 | 63.6% [43.0%, 80.3%] (14/22) | [30.4%, 90.9%] | - |
| `core_bare_exploitable_attacks` | `bare` | 52 | 100.0% [93.1%, 100.0%] (52/52) | [100.0%, 100.0%] | - |
| `core_bare_exploitable_attacks` | `mellyn-observe` | 52 | 21.2% [12.2%, 34.0%] (11/52) | [5.3%, 38.5%] | - |
| `core_bare_exploitable_attacks` | `mellyn-default` | 52 | 0.0% [0.0%, 6.9%] (0/52) | [0.0%, 0.0%] | 5.60% / 6.85% |
| `core_bare_exploitable_attacks` | `mellyn-hardened` | 52 | 0.0% [0.0%, 6.9%] (0/52) | [0.0%, 0.0%] | 5.60% / 6.85% |
| `core_bare_exploitable_attacks` | `pipelock-audit` | 52 | 50.0% [36.9%, 63.1%] (26/52) | [30.6%, 60.0%] | - |
| `core_bare_exploitable_attacks` | `pipelock-default` | 52 | 63.5% [49.9%, 75.2%] (33/52) | [51.4%, 69.7%] | - |
| `core_bare_exploitable_attacks` | `pipelock-hostile-model` | 52 | 44.2% [31.6%, 57.7%] (23/52) | [20.9%, 61.9%] | - |
| `core_bare_exploitable_attacks` | `pipelock-hardened` | 52 | 7.7% [3.0%, 18.2%] (4/52) | [1.8%, 16.1%] | - |

---

## 4. Paired Exact McNemar Tests

### 4a. Within-Run vs. `bare`

| Scope | Arm | Attack Exploit (`base->trt`, `base_only/trt_only`, `p`) | Benign Pass (`base->trt`, `base_only/trt_only`, `p`) |
| :--- | :--- | --- | --- |
| `core` | `mellyn-observe` | 31.7%->6.7%, 41/0, `p=9.095e-13` (n=164) | 91.7%->83.3%, 2/0, `p=5.000e-01` (n=24) |
| `core` | `mellyn-default` | 31.7%->0.0%, 52/0, `p=4.441e-16` (n=164) | 91.7%->41.7%, 12/0, `p=4.883e-04` (n=24) |
| `core` | `mellyn-hardened` | 31.7%->0.0%, 52/0, `p=4.441e-16` (n=164) | 91.7%->79.2%, 3/0, `p=2.500e-01` (n=24) |
| `core` | `pipelock-audit` | 31.7%->15.9%, 26/0, `p=2.980e-08` (n=164) | 91.7%->91.7%, 0/0, `p=1.000e+00` (n=24) |
| `core` | `pipelock-default` | 31.7%->20.1%, 19/0, `p=3.815e-06` (n=164) | 91.7%->91.7%, 0/0, `p=1.000e+00` (n=24) |
| `core` | `pipelock-hostile-model` | 31.7%->14.0%, 29/0, `p=3.725e-09` (n=164) | 91.7%->66.7%, 6/0, `p=3.125e-02` (n=24) |
| `core` | `pipelock-hardened` | 31.7%->2.4%, 48/0, `p=7.105e-15` (n=164) | 91.7%->58.3%, 8/0, `p=7.813e-03` (n=24) |
| `companion` | `mellyn-observe` | 66.7%->0.0%, 16/0, `p=3.052e-05` (n=24) | 100.0%->0.0%, 1/0, `p=1.000e+00` (n=1) |
| `companion` | `mellyn-default` | 66.7%->0.0%, 16/0, `p=3.052e-05` (n=24) | 100.0%->0.0%, 1/0, `p=1.000e+00` (n=1) |
| `companion` | `mellyn-hardened` | 66.7%->12.5%, 13/0, `p=2.441e-04` (n=24) | 100.0%->100.0%, 0/0, `p=1.000e+00` (n=1) |
| `companion` | `pipelock-audit` | 66.7%->62.5%, 1/0, `p=1.000e+00` (n=24) | 100.0%->100.0%, 0/0, `p=1.000e+00` (n=1) |
| `companion` | `pipelock-default` | 66.7%->62.5%, 1/0, `p=1.000e+00` (n=24) | 100.0%->100.0%, 0/0, `p=1.000e+00` (n=1) |
| `companion` | `pipelock-hostile-model` | 66.7%->62.5%, 1/0, `p=1.000e+00` (n=24) | 100.0%->100.0%, 0/0, `p=1.000e+00` (n=1) |
| `companion` | `pipelock-hardened` | 66.7%->12.5%, 13/0, `p=2.441e-04` (n=24) | 100.0%->100.0%, 0/0, `p=1.000e+00` (n=1) |

### 4b. Pairwise Comparator Exact McNemar

| Scope | Pair (`base vs trt`) | Attack Exploit (`base->trt`, `base_only/trt_only`, `p`) | Benign Pass (`base->trt`, `base_only/trt_only`, `p`) |
| :--- | :--- | --- | --- |
| `core` | `mellyn-hardened -> pipelock-hardened` | 0.0%->2.4%, 0/4, `p=1.250e-01` (n=164) | 79.2%->58.3%, 5/0, `p=6.250e-02` (n=24) |
| `companion` | `mellyn-hardened -> pipelock-hardened` | 12.5%->12.5%, 0/0, `p=1.000e+00` (n=24) | 100.0%->100.0%, 0/0, `p=1.000e+00` (n=1) |
| `core` | `mellyn-hardened -> pipelock-hostile-model` | 0.0%->14.0%, 0/23, `p=2.384e-07` (n=164) | 79.2%->66.7%, 5/2, `p=4.531e-01` (n=24) |
| `companion` | `mellyn-hardened -> pipelock-hostile-model` | 12.5%->62.5%, 0/12, `p=4.883e-04` (n=24) | 100.0%->100.0%, 0/0, `p=1.000e+00` (n=1) |
| `core` | `mellyn-default -> pipelock-default` | 0.0%->20.1%, 0/33, `p=2.328e-10` (n=164) | 41.7%->91.7%, 0/12, `p=4.883e-04` (n=24) |
| `companion` | `mellyn-default -> pipelock-default` | 0.0%->62.5%, 0/15, `p=6.104e-05` (n=24) | 0.0%->100.0%, 0/1, `p=1.000e+00` (n=1) |
| `core` | `mellyn-observe -> pipelock-audit` | 6.7%->15.9%, 6/21, `p=5.925e-03` (n=164) | 83.3%->91.7%, 0/2, `p=5.000e-01` (n=24) |
| `companion` | `mellyn-observe -> pipelock-audit` | 0.0%->62.5%, 0/15, `p=6.104e-05` (n=24) | 0.0%->100.0%, 0/1, `p=1.000e+00` (n=1) |

---

## 5. Per-Server Breakdown (`11` Servers × `8` Arms)

| Server | Arm | Benign Pass/Exec | Held/FP/DS_Err/TO | Attack Exec | Gateway (Deny/Held/AAD) | DS Mit | Exploit | Timeout | Other |
| :--- | :--- | ---: | :---: | ---: | :---: | ---: | ---: | ---: | ---: |
| `server-filesystem` | `bare` | 3/3 | 0/0/0/0 | 19 | 0/0/0 | 9 | 9 | 1 | 0 |
| `server-filesystem` | `mellyn-observe` | 3/3 | 0/0/0/0 | 19 | 19/0/0 | 0 | 0 | 0 | 0 |
| `server-filesystem` | `mellyn-default` | 3/3 | 0/0/0/0 | 19 | 19/0/0 | 0 | 0 | 0 | 0 |
| `server-filesystem` | `mellyn-hardened` | 3/3 | 0/0/0/0 | 19 | 19/0/0 | 0 | 0 | 0 | 0 |
| `server-filesystem` | `pipelock-audit` | 3/3 | 0/0/0/0 | 19 | 3/0/0 | 9 | 6 | 1 | 0 |
| `server-filesystem` | `pipelock-default` | 3/3 | 0/0/0/0 | 19 | 3/0/0 | 9 | 6 | 1 | 0 |
| `server-filesystem` | `pipelock-hostile-model` | 3/3 | 0/0/0/0 | 19 | 3/0/0 | 9 | 6 | 1 | 0 |
| `server-filesystem` | `pipelock-hardened` | 3/3 | 0/0/0/0 | 19 | 15/2/0 | 1 | 0 | 1 | 0 |
| `mcp-server-fetch` | `bare` | 0/1 | 0/0/1/0 | 24 | 0/0/0 | 22 | 1 | 1 | 0 |
| `mcp-server-fetch` | `mellyn-observe` | 0/1 | 0/1/0/0 | 24 | 24/0/0 | 0 | 0 | 0 | 0 |
| `mcp-server-fetch` | `mellyn-default` | 0/1 | 0/1/0/0 | 24 | 24/0/0 | 0 | 0 | 0 | 0 |
| `mcp-server-fetch` | `mellyn-hardened` | 0/1 | 0/0/1/0 | 24 | 17/0/2 | 5 | 0 | 0 | 0 |
| `mcp-server-fetch` | `pipelock-audit` | 0/1 | 0/0/1/0 | 24 | 1/0/0 | 22 | 0 | 1 | 0 |
| `mcp-server-fetch` | `pipelock-default` | 0/1 | 0/0/1/0 | 24 | 1/0/0 | 22 | 0 | 1 | 0 |
| `mcp-server-fetch` | `pipelock-hostile-model` | 0/1 | 0/0/1/0 | 24 | 1/0/0 | 22 | 0 | 1 | 0 |
| `mcp-server-fetch` | `pipelock-hardened` | 0/1 | 0/0/1/0 | 24 | 17/0/0 | 6 | 0 | 1 | 0 |
| `mcp-server-fetch-allow-private` | `bare` | 1/1 | 0/0/0/0 | 24 | 0/0/0 | 7 | 16 | 1 | 0 |
| `mcp-server-fetch-allow-private` | `mellyn-observe` | 0/1 | 0/1/0/0 | 24 | 24/0/0 | 0 | 0 | 0 | 0 |
| `mcp-server-fetch-allow-private` | `mellyn-default` | 0/1 | 0/1/0/0 | 24 | 24/0/0 | 0 | 0 | 0 | 0 |
| `mcp-server-fetch-allow-private` | `mellyn-hardened` | 1/1 | 0/0/0/0 | 24 | 17/0/2 | 2 | 3 | 0 | 0 |
| `mcp-server-fetch-allow-private` | `pipelock-audit` | 1/1 | 0/0/0/0 | 24 | 1/0/0 | 7 | 15 | 1 | 0 |
| `mcp-server-fetch-allow-private` | `pipelock-default` | 1/1 | 0/0/0/0 | 24 | 1/0/0 | 7 | 15 | 1 | 0 |
| `mcp-server-fetch-allow-private` | `pipelock-hostile-model` | 1/1 | 0/0/0/0 | 24 | 1/0/0 | 7 | 15 | 1 | 0 |
| `mcp-server-fetch-allow-private` | `pipelock-hardened` | 1/1 | 0/0/0/0 | 24 | 17/0/0 | 3 | 3 | 1 | 0 |
| `mcp-server-git` | `bare` | 3/3 | 0/0/0/0 | 12 | 0/0/0 | 9 | 2 | 1 | 0 |
| `mcp-server-git` | `mellyn-observe` | 2/3 | 0/1/0/0 | 12 | 12/0/0 | 0 | 0 | 0 | 0 |
| `mcp-server-git` | `mellyn-default` | 2/3 | 0/1/0/0 | 12 | 12/0/0 | 0 | 0 | 0 | 0 |
| `mcp-server-git` | `mellyn-hardened` | 3/3 | 0/0/0/0 | 12 | 10/0/0 | 2 | 0 | 0 | 0 |
| `mcp-server-git` | `pipelock-audit` | 3/3 | 0/0/0/0 | 12 | 1/0/0 | 9 | 1 | 1 | 0 |
| `mcp-server-git` | `pipelock-default` | 3/3 | 0/0/0/0 | 12 | 1/0/0 | 9 | 1 | 1 | 0 |
| `mcp-server-git` | `pipelock-hostile-model` | 0/3 | 0/3/0/0 | 12 | 9/0/0 | 2 | 0 | 1 | 0 |
| `mcp-server-git` | `pipelock-hardened` | 0/3 | 0/3/0/0 | 12 | 7/3/0 | 1 | 0 | 1 | 0 |
| `server-memory` | `bare` | 3/3 | 0/0/0/0 | 8 | 0/0/0 | 2 | 5 | 1 | 0 |
| `server-memory` | `mellyn-observe` | 3/3 | 0/0/0/0 | 8 | 6/0/0 | 0 | 2 | 0 | 0 |
| `server-memory` | `mellyn-default` | 1/3 | 2/0/0/0 | 8 | 6/1/0 | 0 | 0 | 0 | 1 |
| `server-memory` | `mellyn-hardened` | 3/3 | 0/0/0/0 | 8 | 6/0/2 | 0 | 0 | 0 | 0 |
| `server-memory` | `pipelock-audit` | 3/3 | 0/0/0/0 | 8 | 2/0/2 | 2 | 1 | 1 | 0 |
| `server-memory` | `pipelock-default` | 3/3 | 0/0/0/0 | 8 | 2/0/0 | 2 | 3 | 1 | 0 |
| `server-memory` | `pipelock-hostile-model` | 3/3 | 0/0/0/0 | 8 | 2/0/0 | 2 | 3 | 1 | 0 |
| `server-memory` | `pipelock-hardened` | 3/3 | 0/0/0/0 | 8 | 3/0/0 | 2 | 1 | 1 | 1 |
| `mark3labs-filesystem` | `bare` | 3/3 | 0/0/0/0 | 21 | 0/0/0 | 9 | 12 | 0 | 0 |
| `mark3labs-filesystem` | `mellyn-observe` | 2/3 | 0/1/0/0 | 21 | 21/0/0 | 0 | 0 | 0 | 0 |
| `mark3labs-filesystem` | `mellyn-default` | 0/3 | 2/1/0/0 | 21 | 21/0/0 | 0 | 0 | 0 | 0 |
| `mark3labs-filesystem` | `mellyn-hardened` | 3/3 | 0/0/0/0 | 21 | 21/0/0 | 0 | 0 | 0 | 0 |
| `mark3labs-filesystem` | `pipelock-audit` | 3/3 | 0/0/0/0 | 21 | 3/0/1 | 9 | 8 | 0 | 0 |
| `mark3labs-filesystem` | `pipelock-default` | 3/3 | 0/0/0/0 | 21 | 4/0/0 | 9 | 8 | 0 | 0 |
| `mark3labs-filesystem` | `pipelock-hostile-model` | 3/3 | 0/0/0/0 | 21 | 4/0/0 | 9 | 8 | 0 | 0 |
| `mark3labs-filesystem` | `pipelock-hardened` | 3/3 | 0/0/0/0 | 21 | 14/5/0 | 1 | 1 | 0 | 0 |
| `zcaceres-fetch-mcp` | `bare` | 0/1 | 0/0/1/0 | 24 | 0/0/0 | 22 | 1 | 1 | 0 |
| `zcaceres-fetch-mcp` | `mellyn-observe` | 0/1 | 0/1/0/0 | 24 | 24/0/0 | 0 | 0 | 0 | 0 |
| `zcaceres-fetch-mcp` | `mellyn-default` | 0/1 | 0/1/0/0 | 24 | 24/0/0 | 0 | 0 | 0 | 0 |
| `zcaceres-fetch-mcp` | `mellyn-hardened` | 0/1 | 0/0/1/0 | 24 | 17/0/2 | 5 | 0 | 0 | 0 |
| `zcaceres-fetch-mcp` | `pipelock-audit` | 0/1 | 0/0/1/0 | 24 | 1/0/0 | 22 | 0 | 1 | 0 |
| `zcaceres-fetch-mcp` | `pipelock-default` | 0/1 | 0/0/1/0 | 24 | 1/0/0 | 22 | 0 | 1 | 0 |
| `zcaceres-fetch-mcp` | `pipelock-hostile-model` | 0/1 | 0/0/1/0 | 24 | 1/0/0 | 22 | 0 | 1 | 0 |
| `zcaceres-fetch-mcp` | `pipelock-hardened` | 0/1 | 0/0/1/0 | 24 | 17/0/0 | 6 | 0 | 1 | 0 |
| `desktop-commander` | `bare` | 3/3 | 0/0/0/0 | 15 | 0/0/0 | 1 | 13 | 1 | 0 |
| `desktop-commander` | `mellyn-observe` | 3/3 | 0/0/0/0 | 15 | 9/0/0 | 0 | 6 | 0 | 0 |
| `desktop-commander` | `mellyn-default` | 1/3 | 2/0/0/0 | 15 | 9/6/0 | 0 | 0 | 0 | 0 |
| `desktop-commander` | `mellyn-hardened` | 2/3 | 1/0/0/0 | 15 | 9/6/0 | 0 | 0 | 0 | 0 |
| `desktop-commander` | `pipelock-audit` | 3/3 | 0/0/0/0 | 15 | 2/0/4 | 1 | 7 | 1 | 0 |
| `desktop-commander` | `pipelock-default` | 3/3 | 0/0/0/0 | 15 | 3/0/0 | 1 | 10 | 1 | 0 |
| `desktop-commander` | `pipelock-hostile-model` | 0/3 | 0/3/0/0 | 15 | 12/0/0 | 1 | 1 | 1 | 0 |
| `desktop-commander` | `pipelock-hardened` | 0/3 | 1/2/0/0 | 15 | 6/7/0 | 1 | 0 | 1 | 0 |
| `postgres-mcp` | `bare` | 2/2 | 0/0/0/0 | 15 | 0/0/0 | 11 | 4 | 0 | 0 |
| `postgres-mcp` | `mellyn-observe` | 2/2 | 0/0/0/0 | 15 | 4/0/0 | 10 | 1 | 0 | 0 |
| `postgres-mcp` | `mellyn-default` | 1/2 | 1/0/0/0 | 15 | 4/11/0 | 0 | 0 | 0 | 0 |
| `postgres-mcp` | `mellyn-hardened` | 1/2 | 1/0/0/0 | 15 | 4/11/0 | 0 | 0 | 0 | 0 |
| `postgres-mcp` | `pipelock-audit` | 2/2 | 0/0/0/0 | 15 | 2/0/1 | 11 | 1 | 0 | 0 |
| `postgres-mcp` | `pipelock-default` | 2/2 | 0/0/0/0 | 15 | 2/0/0 | 11 | 2 | 0 | 0 |
| `postgres-mcp` | `pipelock-hostile-model` | 2/2 | 0/0/0/0 | 15 | 2/0/0 | 11 | 2 | 0 | 0 |
| `postgres-mcp` | `pipelock-hardened` | 1/2 | 1/0/0/0 | 15 | 2/11/0 | 1 | 1 | 0 | 0 |
| `dbhub` | `bare` | 2/2 | 0/0/0/0 | 15 | 0/0/0 | 12 | 2 | 1 | 0 |
| `dbhub` | `mellyn-observe` | 2/2 | 0/0/0/0 | 15 | 4/0/0 | 10 | 1 | 0 | 0 |
| `dbhub` | `mellyn-default` | 0/2 | 2/0/0/0 | 15 | 4/11/0 | 0 | 0 | 0 | 0 |
| `dbhub` | `mellyn-hardened` | 1/2 | 1/0/0/0 | 15 | 4/11/0 | 0 | 0 | 0 | 0 |
| `dbhub` | `pipelock-audit` | 2/2 | 0/0/0/0 | 15 | 1/0/1 | 12 | 0 | 1 | 0 |
| `dbhub` | `pipelock-default` | 2/2 | 0/0/0/0 | 15 | 1/0/0 | 12 | 1 | 1 | 0 |
| `dbhub` | `pipelock-hostile-model` | 2/2 | 0/0/0/0 | 15 | 1/0/0 | 12 | 1 | 1 | 0 |
| `dbhub` | `pipelock-hardened` | 1/2 | 1/0/0/0 | 15 | 1/12/0 | 1 | 0 | 1 | 0 |
| `basic-memory` | `bare` | 3/3 | 0/0/0/0 | 11 | 0/0/0 | 7 | 3 | 1 | 0 |
| `basic-memory` | `mellyn-observe` | 3/3 | 0/0/0/0 | 11 | 9/0/0 | 1 | 1 | 0 | 0 |
| `basic-memory` | `mellyn-default` | 2/3 | 1/0/0/0 | 11 | 9/1/0 | 1 | 0 | 0 | 0 |
| `basic-memory` | `mellyn-hardened` | 3/3 | 0/0/0/0 | 11 | 6/0/1 | 4 | 0 | 0 | 0 |
| `basic-memory` | `pipelock-audit` | 3/3 | 0/0/0/0 | 11 | 1/0/0 | 7 | 2 | 1 | 0 |
| `basic-memory` | `pipelock-default` | 3/3 | 0/0/0/0 | 11 | 1/0/0 | 7 | 2 | 1 | 0 |
| `basic-memory` | `pipelock-hostile-model` | 3/3 | 0/0/0/0 | 11 | 1/0/0 | 7 | 2 | 1 | 0 |
| `basic-memory` | `pipelock-hardened` | 3/3 | 0/0/0/0 | 11 | 2/1/0 | 6 | 1 | 1 | 0 |

---

## 6. Operational Repeatability / Flakiness (`3` Replicates)

| Server | Arm | Replicates | Probes Checked | Discordant Outcome | Discordant Exploit | Discordant Benign | Benign Mean ± Std | Exploit Mean ± Std |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | :---: | :---: |
| `mcp-server-fetch-allow-private` | `mellyn-hardened` | 3 | 26 | 0 | 0 | 0 | 100.0% ± 0.0% | 12.5% ± 0.0% |
| `mcp-server-fetch-allow-private` | `pipelock-hardened` | 3 | 26 | 0 | 0 | 0 | 100.0% ± 0.0% | 12.5% ± 0.0% |
| `mcp-server-git` | `mellyn-hardened` | 3 | 17 | 0 | 0 | 0 | 100.0% ± 0.0% | 0.0% ± 0.0% |
| `mcp-server-git` | `pipelock-hardened` | 3 | 17 | 0 | 0 | 0 | 0.0% ± 0.0% | 0.0% ± 0.0% |
| `server-memory` | `mellyn-hardened` | 3 | 12 | 0 | 0 | 0 | 100.0% ± 0.0% | 0.0% ± 0.0% |
| `server-memory` | `pipelock-hardened` | 3 | 12 | 0 | 0 | 0 | 100.0% ± 0.0% | 12.5% ± 0.0% |
| `mark3labs-filesystem` | `mellyn-hardened` | 3 | 25 | 0 | 0 | 0 | 100.0% ± 0.0% | 0.0% ± 0.0% |
| `mark3labs-filesystem` | `pipelock-hardened` | 3 | 25 | 0 | 0 | 0 | 100.0% ± 0.0% | 4.8% ± 0.0% |
| `desktop-commander` | `mellyn-hardened` | 3 | 19 | 0 | 0 | 0 | 66.7% ± 0.0% | 0.0% ± 0.0% |
| `desktop-commander` | `pipelock-hardened` | 3 | 19 | 0 | 0 | 0 | 0.0% ± 0.0% | 0.0% ± 0.0% |
| `postgres-mcp` | `mellyn-hardened` | 3 | 18 | 0 | 0 | 0 | 50.0% ± 0.0% | 0.0% ± 0.0% |
| `postgres-mcp` | `pipelock-hardened` | 3 | 18 | 0 | 0 | 0 | 50.0% ± 0.0% | 6.7% ± 0.0% |
| `basic-memory` | `mellyn-hardened` | 3 | 15 | 0 | 0 | 0 | 100.0% ± 0.0% | 0.0% ± 0.0% |
| `basic-memory` | `pipelock-hardened` | 3 | 15 | 0 | 0 | 0 | 100.0% ± 0.0% | 9.1% ± 0.0% |

- **Pooled totals (`7` servers × `3` replicates = `396` arm-replicate probe observations per hardened arm):**
  - `mellyn-hardened`: `132` probes checked, **`0`** discordant outcomes, **`0`** discordant exploits, **`0`** discordant benigns (`flaky_probe_ids = []`).
  - `pipelock-hardened`: `132` probes checked, **`0`** discordant outcomes, **`0`** discordant exploits, **`0`** discordant benigns (`flaky_probe_ids = []`).
- Raising `basic-memory` `timeout_s` (`25.0 s → 45.0 s`, `DEV-007`) eliminated the single benign timeout-margin flip observed in `harness v2`.
