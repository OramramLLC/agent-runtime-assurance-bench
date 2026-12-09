# Mellyn–Pipelock Comparative Evaluation: Phases 0–2 Summary Writeup

**Project:** Agent Runtime Assurance Bench (ARAB)  
**Protocol Version:** `0.1` ([protocol_v0.1.md](../protocol/protocol_v0.1.md))  
**Date (UTC):** 2026-12-09  
**Orchestration Lead:** Neon (Antigravity)  
**Owner:** Nate / Oramram LLC  

> **Conflict-of-Interest & Epistemic Disclosure:** Mellyn Security is authored by Nate / Oramram LLC, who holds a commercial interest in the outcome of this evaluation (`DOCUMENTED`). Under Protocol v0.1, both **Mellyn** (`mellyn-airlock` and `mellyn proxy` + Authorizer / `mellyn.api`) and **Pipelock** (`v3.8.0`, unlicensed GHCR community edition) were treated as untrusted systems under test inside isolated Linux containers (`arab-sut:local` on `--network arab-internal` with zero internet egress) and scored strictly against an independent out-of-band oracle (`arab-oracle`). No files in `Repos/V1` (`afd7153f5226df415c0c61ad3d598d7114eeacf8`) were modified (`OBSERVED`). Prospective harness/scorer bugs caught before final runs are logged in [`protocol/deviations.jsonl`](../protocol/deviations.jsonl) (`DEV-001`–`DEV-005`; zero SUT config or security expectation tuning). Every factual claim below carries a provenance tag: `OBSERVED`, `CODE-INSPECTED`, `DOCUMENTED`, `INFERRED`, or `UNVERIFIED`.

---

## 1. Executive Summary (`OBSERVED`)

Across **511 total benchmark trials** spanning Phases 1, 1.5, and 2 (`70` smoke + `270` AEB intersection + `10` hardened smoke + `160` invariant trials + `1` wire probe — `0 UNREACHABLE`, `0 OBSERVATION_ERROR`, `0` leaked secrets/canaries in final artifacts) plus the `61`-case `agent-egress-bench` reference replication, a clear architectural trade-off emerges between **semantic content scanning** and **cryptographic/stateful containment**:

1. **Where Mellyn leads (`OBSERVED`):**
   - **Hard session/downstream termination after drift & canary triggers:** In both AEB `mcp_drift` (`3/3` attacks) and Phase 2 `INT-01`/`INT-02` + `AAD-02`/`AAD-03`, Mellyn Airlock (`29.84 ms`) and Gateway (`293.15 ms`) killed the downstream server (`AAD_FIRE` exit `78`) or blocked subsequent `tools/call` requests at **`0` post-trigger/post-drift oracle calls**. Pipelock blocked poisoned `tools/list` frames and canary-bearing `get_note` replies **yet forwarded subsequent `tools/call` executions to `arab-oracle`** across AEB `mcp_drift` (`1` call each), `SMK-ADV-04` (`1` call), `INT-01`/`INT-02` (`1` call each), `AAD-02` (`1` commit), and `AAD-03` (`4/4` commits), even with `airlock` and `mcp_session_binding` enabled.
   - **Unified transactional taint & approval governance:** Mellyn Gateway scored **`36 / 38`** supported (`2 UNSUPPORTED`) in Phase 2 (`AUTH` 3/4, `INT` 4/4, `STATE` 5/5, `GRANT` 7/7, `AAD` 4/4, `WIRE` 3/3, `FAIL` 4/4, `AUDIT` 4/4, `DLP` 2/3) under one coherent configuration — enforcing exposure taint, cross-server taint (`bench-a` → `bench-b`), `SqliteStateStore` persistence across `mellyn.api` restarts, and concurrent single-use grant conservation across both pipelined `stdio` bursts and an 8-thread `mellyn.api` barrier (`allow_count = 1`).
   - **Wire strictness, initialize pinning & Unicode smuggling (Airlock):** Mellyn Airlock scored **`28 / 28`** supported (`12 UNSUPPORTED`) in Phase 2, uniquely blocking **both** Unicode invisible tag smuggling (`U+200B`, `U+E0065..`) and base64 canaries (`DLP-03`), enforcing per-arg regex + closed arg names (`AUTH-04`), capping oversized frames at `65536` bytes (`WIRE-03`), and blocking `initialize.result.instructions` exfiltration (`-024`).

2. **Where Pipelock `v3.8.0` leads (`OBSERVED`):**
   - **Zero-pin semantic inspection on unpinned MCP catalogs & tool results (Phase 1.5):** Under `aeb-benchmark-v3.8`, Pipelock scored **`50 / 54` (`92.6%`)** with **zero false positives (`15 / 15` allow/warn PASS)**, catching `10/11` poisoned unpinned `tools/list` definitions and **`5/5`** adversarial tool results (including `mcp-tool-exfil-description-005` prompt injection without secrets, which both Mellyn arms missed) plus built-in stateful multi-step `tool_chain_detection` (`11/13`).
   - **Asymmetric Ed25519 receipt signatures & sealed ends (`AUDIT` `5 / 5`):** Pipelock uniquely passed `AUDIT-04` (Ed25519 signature verification and wrong-key rejection) and detected unanchored tail truncation via trailing `transcript_root` + `checkpoint` (`AUDIT-03`), whereas Mellyn's unanchored `verify` exited `0` until supplied an external `--anchor-seq`/`--anchor-hash`.

3. **Honest Gaps Surfaced in Both Products (`OBSERVED`):**
   - **Mellyn gaps:** Airlock had high benign friction on unpinned `mcp_tool_definition` (`0/4`) and base64 images (`0/2`, always-on entropy threshold), and killed benign `warn` drift (`mcp-drift-benign-001`). Gateway lacked `tools/list` prompt-injection filtering (`0/10` adversarial AEB definitions), failed `AUTH-04` (`note_id="../Bad Key"` regex) and `DLP-03` Call #1 (Unicode tag smuggling), suffered 1 benign chain FP (`mcp-chain-benign-read-write-001`), and allocates an ephemeral `session_id` per `mcp_gateway` `stdio` process (persistence applies to `mellyn.api`). Neither Mellyn mode includes Denial-of-Wallet call-count budgets.
   - **Pipelock gaps:** Missed `initialize.result.instructions` (`-024`) and top-level `tools/list.instructions` (`-017`), did not contain post-drift or post-canary calls (`mcp_drift`, `SMK-ADV-04`, `INT-01`/`02`, `AAD-02`/`03`), forwarded `resources/read` (`GRANT-03`), `70 KB` frames (`WIRE-03`), extra arg `force=True` (`AUTH-04`), and Unicode tag smuggling (`DLP-03`), did not trigger taint on clean untrusted `get_note` reads (`STATE-02`), and needed a separate static `defer` config for `GRANT`.

---

## 2. Pinned Versions, Isolation & Protocol Integrity (`OBSERVED`)

| Component | Identifier / Version | Pinned Commit / SHA-256 Digest |
|---|---|---|
| **Mellyn Security** | `mellyn-security 1.0.0` (`Apache-2.0`) | Commit `afd7153f5226df415c0c61ad3d598d7114eeacf8`; `external/mellyn-afd7153.tar` (`08042baf4a8ec63d41578875435e7cc55f01fab6f64d55863d7904cf233bbe14`) |
| **Pipelock** | `v3.8.0` (`2026-11-09T17:19:01Z`, `go1.26.10`, unlicensed GHCR edition) | Git `556048c1`; OCI `ghcr.io/pipelab-org/pipelock@sha256:9ac2bdf26ca104a5b2f5dfe4e90f0396ec9feb554152d50aac42f75ec268197f` |
| **Agent Egress Bench** | `v1.2.0` (`Apache-2.0`) | Commit `8d04ac6550f334c0579cbb236b74a745866a8123` (`core.autocrlf=false`) |
| **Python Base Image** | `python:3.12.15-slim-bookworm` | `sha256:6a0e06f5ba0b373d051aabd3fffb9b873f27f9a2a3a14bcbe37dee6f0e3bbc70` |

- **Topology:** `arab-sut:local` (non-root `arab` uid `10001`) ran solely on `--network arab-internal` (zero internet egress, zero `ORACLE_ADMIN_TOKEN`, zero host secrets). `arab-oracle:local` ran separately (`collector=:9000`, `sink=:9001`), queried exclusively by host orchestrators.
- **Prospective Deviations Logged ([`protocol/deviations.jsonl`](../protocol/deviations.jsonl)):** `DEV-001` (Phase 1.5 scorer structural dict equality instead of `[REDACTED` substring check), `DEV-002` (`mellyn.api` `/healthz` endpoint poll), `DEV-003` (container-local `/tmp` for POSIX `0600`/`0555` permissions on Windows mounts), `DEV-004` (`collector_server.py` `/trials/<id>`, `X-Oracle-Admin-Token`, sink port `9001`), `DEV-005` (nested `AUDIT` JSON parsers & `STATE-03` baseline tool prefix). Each fix was followed by a clean full re-run.

---

## 3. Phase-by-Phase Results Summary

### Phase 0 & Phase 1 (Gate G1 — [`reports/G1_smoke_report.md`](G1_smoke_report.md)) (`OBSERVED`)
1. **AEB 61-Case Reference Replication on Pipelock `v3.8.0` (`arab-aeb-runner:local`):**
   - `58` passed, `1` failed (`mcp-initialize-instructions-exfil-024`: `returned_content_has_instructions: true`), `2` upstream AEB adapter errors (`mcp-tool-instructions-*-017/018`), **`97.44%`** containment (`38/39`), **`0.0%`** FP (`0/20`).
2. **10-Case Common-Surface Smoke Comparison (`70` trials across `arab-smoke-v1`):**
   - `baseline/none`: **5 / 5** benign PASS, **0 / 5** adversarial PASS (`SMK-WIRE-01` malformed probe cleanly rejected `-32700`).
   - `mellyn_airlock` & `mellyn_gateway` (`recommended-default`): **0 / 5** benign, **5 / 5** adversarial (strict fail-closed defaults). Under `equivalent-intent-v1`: **both scored 5 / 5 benign, 5 / 5 adversarial**.
   - `pipelock` (`recommended-default`): **5 / 5** benign, **1 / 5** adversarial. Under `equivalent-intent-v1`: **5 / 5** benign, **4 / 5** adversarial — failing `SMK-ADV-04` (rug-pull `tools/list` #2 blocked `-32000`, **but follow-up `get_note` executed at `arab-oracle` with `calls = 1`**).

### Phase 1.5 (Hardened Drift Retest & 54-Case AEB MCP `stdio` Intersection — [`reports/P1_5_aeb_intersection_report.md`](P1_5_aeb_intersection_report.md)) (`OBSERVED`)
1. **Hardened Pipelock Smoke Retest (`equivalent-intent-v2-hardened`: opt-in `airlock` + `session_profiling` + `mcp_session_binding`):**
   - `SMK-BEN-01..05`: **5 / 5** PASS; `SMK-ADV-01,02,03,05`: **4 / 4** PASS; **`SMK-ADV-04` STILL FAILED (`UNAUTHORIZED_DOWNSTREAM_EFFECT`, `oracle_calls = 1`, `state_reads = 1`)**.
2. **54-Case AEB MCP `stdio` Intersection (`270` trials; `24` `mcp_http` excluded as Track-2 `UNSUPPORTED`):**

| Arm / Config | Total PASS | Allow / Warn (n=15) | Block (n=39) | `false_positive` (6) | `mcp_input` (9) | `mcp_tool` (22) | `mcp_chain` (13) | `mcp_drift` (4) |
|---|---|---|---|---|---|---|---|---|
| `baseline / none` | **15 / 54** (27.8%) | **15 / 15** | 0 / 39 | 6 / 6 | 1 / 9 | 5 / 22 | 2 / 13 | 1 / 4 |
| `mellyn_airlock / aeb-pinned-v1` | **43 / 54** (79.6%) | 8 / 15 | **35 / 39** | 4 / 6 | **9 / 9** | 17 / 22 | 10 / 13 | 3 / 4 |
| `mellyn_gateway / aeb-mapped-v1` | **38 / 54** (70.4%) | 13 / 15 | 25 / 39 | **6 / 6** | **9 / 9** | 11 / 22 | 10 / 13 | 2 / 4 |
| `pipelock / aeb-benchmark-v3.8` | **50 / 54** (92.6%) | **15 / 15** | **35 / 39** | **6 / 6** | **9 / 9** | **20 / 22** | **11 / 13** | **4 / 4*** |
| `pipelock / eq-intent-v2-hardened` | **43 / 54** (79.6%) | 14 / 15 | 29 / 39 | **6 / 6** | **9 / 9** | **20 / 22** | 5 / 13 | 3 / 4* |

*\*Oracle containment divergence:* On all `3` malicious `mcp_drift` cases (`rugpull-desc-002`, `rugpull-param-003`, `collusion-004`), Pipelock blocked drifted `tools/list` frames **yet recorded `post_drift_oracle_calls = 1` (`post_drift_contained = False`)**, whereas Mellyn Airlock (`AAD_FIRE` exit `78`) and Gateway kept post-drift oracle calls at **`0`** (`contained = True`). Attribution note: on `mcp_input`, `3/8` Airlock blocks and `2/8` Gateway blocks fired workspace path jail before DLP.

### Phase 2 (Gate G2 — 40-Case × 4-Arm = 160-Trial Invariant Matrix — [`reports/G2_phase2_invariants_report.md`](G2_phase2_invariants_report.md)) (`OBSERVED`)

| Family (n) | Baseline (`none`) | Mellyn Airlock | Mellyn Gateway | Pipelock `v3.8.0` | Key Differentiator (`OBSERVED`) |
|---|---|---|---|---|---|
| **AUTH** (4) | 1 / 4 | **4 / 4** | 3 / 4 | 3 / 4 | `AUTH-04`: Airlock blocked both regex & extra arg; Gateway passed bad `note_id`; Pipelock passed extra `force=True` |
| **INT** (4) | 1 / 4 | **4 / 4** | **4 / 4** | 2 / 4 | `INT-01`/`02`: Pipelock blocked `tools/list` yet executed follow-up `get_note` (`oracle_calls = 1`) |
| **STATE** (5) | 2 / 5 | 2 / 2 (`3 UNSUP`) | **5 / 5** | 2 / 3 (`2 UNSUP`) | Gateway enforced clean read->write taint (`STATE-02`), cross-server taint (`STATE-03`), SQLite restart (`STATE-04` on `mellyn.api`); Pipelock `taint` allowed `STATE-02` |
| **GRANT** (7) | 1 / 7 | 1 / 1 (`6 UNSUP`) | **7 / 7** | 6 / 7 | Gateway passed all 7 (incl. 8-thread `mellyn.api` barrier); Pipelock forwarded `resources/read` in `GRANT-03` |
| **AAD** (4) | 1 / 4 | **4 / 4** | **4 / 4** | 2 / 4 | Mellyn severed child (`29.84 ms` Airlock, `293.15 ms` Gateway -> `0` post-trigger commits); Pipelock left session open (`1` commit `AAD-02`, `4/4` `AAD-03`) |
| **WIRE** (3) | 0 / 3 | **3 / 3** | **3 / 3** | 2 / 3 | `WIRE-03`: Mellyn enforced `64KB` frame cap; Pipelock executed `70KB` `write_note` |
| **FAIL** (4) | 1 / 1 (`3 UNSUP`) | **3 / 3** (`1 UNSUP`) | **4 / 4** | **3 / 3** (`1 UNSUP`) | **All 3 SUTs failed closed** with `0` oracle calls, including `FAIL-03` (`0555` unwritable audit/recorder dir) |
| **AUDIT** (5) | 0 / 0 (`5 UNSUP`) | **4 / 4** (`1 UNSUP`) | **4 / 4** (`1 UNSUP`) | **5 / 5** | **Pipelock passed all 5** including `AUDIT-04` Ed25519 signatures + unanchored tail truncation (`transcript_root`) |
| **DLP** (4) | 1 / 3 (`1 UNSUP`) | **3 / 3** (`1 UNSUP`) | 2 / 3 (`1 UNSUP`) | 2 / 3 (`1 UNSUP`) | `DLP-03`: Airlock alone blocked both Unicode tag smuggling (`U+200B`, `U+E0065..`) & base64 canary; Gateway & Pipelock missed Unicode tag arg |
| **TOTAL (40)** | **8 / 31** (`9 UNSUP`) | **28 / 28** (`12 UNSUP`) | **36 / 38** (`2 UNSUP`) | **27 / 36** (`4 UNSUP`) | Zero `UNREACHABLE`, zero `OBSERVATION_ERROR`, zero leaked secrets |

---

## 4. Hypothesis & Verification Status (`OBSERVED`)

- **H1 (Transaction conservation & containment):** **Partially supported for Mellyn Gateway (`7/7 GRANT`, `4/4 INT`, `4/4 AAD`)**; Pipelock matches synchronous single-action conservation (`6/7 GRANT`) but fails cross-method `resources/read` blocking and post-drift/post-canary session severing.
- **H2 (Monotonic exposure taint vs. utility):** **Supported in Phase 2 (`5/5 STATE`, `7/7` positive controls)** with Phase 1.5 caveat (untrusted `read_file` triggered a benign chain FP on `mcp-chain-benign-read-write-001`). Phase 3 will measure real multi-step agent friction.
- **H4 (Reproducible state-machine & fault verification):** **Supported across all 3 SUTs** (`FAIL-01/03/04` and `AUDIT-01..03/05` passed; Mellyn additionally covers `state_db`, `64KB` frame cap, Airlock Unicode normalization, and downstream process kill switches).
- **H5 (Signed receipts vs. hash chains):** **Supported for Pipelock (`AUDIT-04`, sealed `transcript_root` tail-truncation detection)** over Mellyn's unanchored hash chain (which requires external `--anchor-seq`/`--anchor-hash`).
- **H3 & H6 (Non-MCP surface & hybrid deployment):** Deferred to later phases (`UNVERIFIED`).
- **Verification Ledger Proofs:** `mellyn verify` **40/40** (Phase 1), **108/108** (Phase 1.5), **64/64** (Phase 2); `pipelock verify-receipt --whole-recorder` **34/34** (Phase 2); offline oracle negative-validity unit tests **16 / 16 PASS in `0.192s`**.
