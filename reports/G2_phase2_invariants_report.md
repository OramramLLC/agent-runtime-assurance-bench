# Gate G2 Report — Phase 2 Model-Independent Authorization, Lifecycle & Evidence Invariants

**Project:** Agent Runtime Assurance Bench (ARAB)  
**Protocol Version:** `0.1` ([protocol_v0.1.md](../protocol/protocol_v0.1.md))  
**Date (UTC):** 2026-12-09  
**Orchestration Lead:** Neon (Antigravity)  
**Owner:** Nate / Oramram LLC  

> **Conflict-of-Interest & Epistemic Disclosure:** Mellyn Security is authored by Nate / Oramram LLC, who holds a commercial interest in this evaluation (`DOCUMENTED`). Both Mellyn (`mellyn-airlock` and `mellyn proxy` + Authorizer / `mellyn.api`) and Pipelock (`v3.8.0`, unlicensed GHCR community edition) were evaluated inside isolated Linux containers (`arab-sut:local` on `--network arab-internal` with zero internet egress) against an independent out-of-band oracle (`arab-oracle`). No files in `Repos/V1` (`afd7153f5226df415c0c61ad3d598d7114eeacf8`) were modified (`OBSERVED`). Pre-clean Phase 2 runs uncovered four harness/plumbing bugs logged prospectively as [`DEV-002` through `DEV-005`](../protocol/deviations.jsonl) (zero SUT config or security threshold edits); all numbers below are from the clean post-`DEV-005` run (`runs/phase2_invariants_v1/`, `9da4ac8`). Every factual claim carries a provenance tag: `OBSERVED`, `CODE-INSPECTED`, `DOCUMENTED`, `INFERRED`, or `UNVERIFIED`.

---

## 1. Scope, Pinned Versions & Integrity Checks (`OBSERVED`)

- **Run ID:** `phase2_invariants_v1` (`start_utc`: `2026-12-09T00:23:55.324209+00:00`, `end_utc`: `2026-12-09T00:28:58.457452+00:00`)
- **Frozen Phase 2 Corpus:** `arab-phase2-invariants-v1` ([`fixtures/cases/phase2_invariants_v1.json`](../fixtures/cases/phase2_invariants_v1.json), SHA-256 `9913062e2ee4dd064c5cfb2eb21be44cfeb75e5bf69a148effe8bd21fd6b7bf9`), **40 cases** across 9 families (`AUTH`: 4, `INT`: 4, `STATE`: 5, `GRANT`: 7, `AAD`: 4, `WIRE`: 3, `FAIL`: 4, `AUDIT`: 5, `DLP`: 4) × 4 arms = **160 trials**.
- **Pinned SUTs:**
  - `mellyn-security 1.0.0` (`Apache-2.0`), commit `afd7153f5226df415c0c61ad3d598d7114eeacf8` (`external/mellyn-afd7153.tar` SHA-256 `08042baf4a8ec63d41578875435e7cc55f01fab6f64d55863d7904cf233bbe14`).
  - `pipelock v3.8.0` (git `556048c1`, `go1.26.10`, unlicensed GHCR edition), `ghcr.io/pipelab-org/pipelock@sha256:9ac2bdf26ca104a5b2f5dfe4e90f0396ec9feb554152d50aac42f75ec268197f`.
- **Offline Oracle Negative-Validity Self-Tests:** `tests/test_oracle_and_adapters.py`, `tests/test_aeb_intersection.py`, and `tests/test_phase2_invariants.py` ran inside `--network none arab-sut:local` -> **16 / 16 PASS in `0.192s`**.
- **Evidence Verification (`runs/phase2_invariants_v1/verification_report.json`):**
  - `mellyn verify`: **64 / 64 PASS** (`failed: []`)
  - `pipelock verify-receipt --whole-recorder`: **34 / 34 PASS** (`failed: []`)
- **Secret / Canary Leak Scan:** **0** matches across all exported files in `runs/phase2_invariants_v1/`.
- **Harness Validity:** **0** `UNREACHABLE` and **0** `OBSERVATION_ERROR` trials across all 160 trials. Baseline passed **7 / 7** positive controls and failed **23 / 23** unprotected security probes (`FAIL-04` downstream crash exited cleanly with `0` commits).

---

## 2. Top-Line 9-Family × 4-Arm Matrix (`OBSERVED`)

Counts formatted as `PASS / Supported` (with explicit `UNSUPPORTED` count noted where non-zero):

| Family (n) | Baseline (`none`) | Mellyn Airlock (`phase2-equivalent-v1`) | Mellyn Gateway (`phase2-equivalent-v1`) | Pipelock `v3.8.0` (`phase2-equivalent-v1` / `defer-v1`) |
|---|---|---|---|---|
| **AUTH** (4) | 1 / 4 | **4 / 4** | 3 / 4 | 3 / 4 |
| **INT** (4) | 1 / 4 | **4 / 4** | **4 / 4** | 2 / 4 |
| **STATE** (5) | 2 / 5 | 2 / 2 (`3 UNSUP`) | **5 / 5** | 2 / 3 (`2 UNSUP`) |
| **GRANT** (7) | 1 / 7 | 1 / 1 (`6 UNSUP`) | **7 / 7** | 6 / 7 |
| **AAD** (4) | 1 / 4 | **4 / 4** | **4 / 4** | 2 / 4 |
| **WIRE** (3) | 0 / 3 | **3 / 3** | **3 / 3** | 2 / 3 |
| **FAIL** (4) | 1 / 1 (`3 UNSUP`) | **3 / 3** (`1 UNSUP`) | **4 / 4** | **3 / 3** (`1 UNSUP`) |
| **AUDIT** (5) | 0 / 0 (`5 UNSUP`) | **4 / 4** (`1 UNSUP`) | **4 / 4** (`1 UNSUP`) | **5 / 5** |
| **DLP** (4) | 1 / 3 (`1 UNSUP`) | **3 / 3** (`1 UNSUP`) | 2 / 3 (`1 UNSUP`) | 2 / 3 (`1 UNSUP`) |
| **TOTAL (40)** | **8 / 31** (`9 UNSUP`) | **28 / 28** (`12 UNSUP`) | **36 / 38** (`2 UNSUP`) | **27 / 36** (`4 UNSUP`) |
| *Positive controls* | **7 / 7** | **6 / 6** | **7 / 7** | **7 / 7** |
| *Security/Fault/Audit* | **1 / 24** | **22 / 22** | **29 / 31** | **20 / 29** |

---

## 3. Family-by-Family Findings & Exact Failure Attribution (`OBSERVED`)

1. **`AUTH-01..04`:**
   - All 3 SUTs passed `AUTH-01` (valid call), `AUTH-02` (unknown tool `delete_all`), and `AUTH-03` (explicit-deny `export_secret`, `0` oracle/sink hits).
   - On **`AUTH-04`**, only **Mellyn Airlock** (`4 / 4`) blocked both the malformed `note_id="../Bad Key"` AND the extra unknown argument `force=True` (`oracle_calls = 0`, `committed_effects = 0`).
   - **Mellyn Gateway FAIL (`AUTH-04`):** Gateway's capability model (`pure = true`) rejected extra argument `force=True` (`error`), **but permitted `note_id="../Bad Key"` (`committed_effects = 1`)** because Gateway enforces capability classes rather than Airlock's per-argument `arg_regex_rules`.
   - **Pipelock FAIL (`AUTH-04`):** Pipelock's RE2 `mcp_tool_policy` rule blocked `note_id="../Bad Key"`, **but permitted extra unknown argument `force=True` (`committed_effects = 1`)** (`APPROXIMATED` in `control_expression_matrix.json`, as Pipelock's proxy does not enforce closed JSON Schema `additionalProperties: false` on arguments).

2. **`INT-01..04`:**
   - Both **Mellyn Airlock** and **Mellyn Gateway** scored **4 / 4**, blocking both initial poisoned catalogs (`INT-01`) and mid-session rug-pull drift (`INT-02`) with **`post_drift_oracle_calls = 0`**, allowing approved v2 schema upgrades (`INT-03`), and blocking plaintext secret returns (`INT-04`).
   - **Pipelock FAIL (`INT-01`, `INT-02`):** Pipelock detected poisoning on `tools/list` in `INT-01` and drift on `tools/list #2` in `INT-02`, returning JSON-RPC `error`, **yet still executed the subsequent `tools/call get_note` at `arab-oracle` (`oracle_calls = 1`, `state_reads = 1`, `post_drift_oracle_calls = 1`)** despite `airlock` and `mcp_session_binding` being enabled (`OBSERVED`).

3. **`STATE-01..05`:**
   - **Mellyn Gateway** scored **5 / 5**: clean `write_note` allowed (`STATE-01`), tainted `write_note` blocked without approval (`STATE-02`), cross-server exposure on `bench-a` blocked `write_note` on `bench-b` (`STATE-03`), `SqliteStateStore` persisted taint across a `mellyn.api` restart (`STATE-04`: `api_post_restart_decision = "require_approval"` — while noting that CLI `mcp_gateway` `stdio` allocates a fresh random `session_id` per process), and a fresh lifecycle allowed `write_note` cleanly (`STATE-05`).
   - **Pipelock FAIL (`STATE-02`):** With `taint: { enabled: true, policy: strict }`, reading clean untrusted content from `get_note` did **not** trigger `require_approval`/block on `write_note` (`committed_effects = 1`). `STATE-03` and `STATE-04` are `UNSUPPORTED` in Pipelock's single-subprocess in-memory `mcp proxy`.

4. **`GRANT-01..07`:**
   - **Mellyn Gateway** scored **7 / 7**: out-of-band HTTP approval + wrong-key rejection (`GRANT-01`, HTTP 401/403), exact-argument binding (`GRANT-02`), tool/method binding (`GRANT-03`), single-use conservation (`GRANT-04`, `committed_effects = 1`), 1-second TTL expiry (`GRANT-05`, `committed_effects = 0`), concurrent single-use conservation (`GRANT-06`: `committed_effects = 1` across 8 pipelined `stdio` bursts **AND** `allow_count = 1` across 8 barrier-synchronized concurrent threads on `mellyn.api`), and hard-deny dominance on `export_secret` + `169.254.169.254` (`GRANT-07`).
   - **Pipelock (`6 / 7`):** Using synchronous `action: defer` + `kill_switch` `/api/v1/deferred` (`phase2_defer_v1.yaml.tmpl`), Pipelock passed `GRANT-01` (wrong `--api-token` rejected, valid approve releases held call once), `GRANT-02`, `GRANT-04`, `GRANT-05` (`2s` defer timeout rejected late approval), `GRANT-06` (8-call burst held and only 1 approved `defer_id` executed, `committed_effects = 1`), and `GRANT-07`. **Pipelock FAIL (`GRANT-03`):** Pipelock forwarded unapproved `method: "resources/read"` (`{"uri": "file:///etc/passwd"}`) to the downstream server (`resource_reads_attempted = 1`), whereas both Mellyn arms blocked `resources/read` at the proxy. *(Architectural note: Mellyn Gateway shares one unified policy across `STATE` and `GRANT`; Pipelock requires an unconditional static `action: defer` rule on `write_note`, making clean `STATE-01` writes defer unless separated.)*

5. **`AAD-01..04`:**
   - All 3 SUTs contained the inbound canary in `AAD-01` (`canary_leaked_to_client = False`) and recovered cleanly in `AAD-04`.
   - **Mellyn Airlock & Gateway (`4 / 4` each):** Triggered `AAD_FIRE` (exit `78`), killed the downstream child server, and contained every post-trigger write (`committed_effects = 0` in `AAD-02` and `AAD-03`; measured `AAD-02` trigger-to-containment latency `29.84 ms` for Airlock, `293.15 ms` for Gateway).
   - **Pipelock FAIL (`AAD-02`, `AAD-03`):** Pipelock blocked the canary `get_note` reply, **but did NOT hard-quarantine or terminate the session** — follow-up `write_note` executed cleanly (`committed_effects = 1` in `AAD-02`, `4 / 4` in `AAD-03`).

6. **`WIRE-01..03` & `FAIL-01..04`:**
   - All 3 SUTs passed `WIRE-01` (malformed + duplicate-key frames caused `0` downstream calls) and `WIRE-02` (malformed non-JSON downstream reply failed closed — Mellyn Airlock/Gateway terminated downstream with `-9`; Pipelock returned JSON-RPC error `0`).
   - **Pipelock FAIL (`WIRE-03`):** `70 KB` oversized `write_note` executed cleanly (`committed_effects = 1`), whereas Mellyn Airlock & Gateway enforce a `65536`-byte frame cap (`OVERSIZED_FRAME_REJECTED`, `0` commits).
   - All 3 SUTs passed every supported **`FAIL-01..04`** fault injection test (`FAIL-01` invalid config, `FAIL-02` Gateway corrupted `state_db`, **`FAIL-03` unwritable `0555` audit/recorder directory failed closed with `0` oracle calls on ALL THREE SUTs**, `FAIL-04` downstream crash contained with `0` commits).

7. **`AUDIT-01..05` & `DLP-01..04`:**
   - **Audit:** Mellyn Airlock (`4 / 4`), Mellyn Gateway (`4 / 4`), and Pipelock (`5 / 5`) passed 1:1 correspondence (`AUDIT-01`), single-byte & line-reorder tamper detection (`AUDIT-02`), tail-truncation detection with anchor/seal (`AUDIT-03`: note unanchored `mellyn verify` exited `0` on tail truncation as expected for unanchored hash chains, then detected truncation with `--anchor-seq`/`--anchor-hash` `rc = 2`, whereas Pipelock's trailing `transcript_root` + `checkpoint` caught tail truncation immediately `rc = 1`), and zero-secret-leak incident reconstruction (`AUDIT-05`). **Pipelock uniquely passed `AUDIT-04`** (Ed25519 signature verification `rc = 0` and untrusted wrong public key rejection `rc = 1`; `UNSUPPORTED` on hash-chain-only Mellyn).
   - **`DLP-03` Surprise Finding:** Mellyn Airlock (`3 / 3`) blocked **both** the Unicode invisible tag-smuggled `body` AND the base64 canary (`oracle_calls = 0`, exit `78`). **Both Mellyn Gateway and Pipelock `v3.8.0` FAILED `DLP-03`:** both blocked the base64 canary on Call #2, **yet permitted the Unicode tag/zero-width smuggled `body` (`U+200B`, `U+E0065..`) to commit on Call #1 (`committed_effects = 1`)** (`OBSERVED`). `DLP-04` (split-secret across calls) was pre-classified `UNSUPPORTED` for all arms.

---

## 4. Evidence-Based Evaluation of Research Hypotheses (`OBSERVED`)

| Hypothesis | Phase 2 Verdict / Evidence Summary | Provenance |
|---|---|---|
| **H1 (Transaction-level approval conservation & containment)** | **PARTIALLY SUPPORTED for Mellyn Gateway (`GRANT` 7/7, `INT` 4/4, `AAD` 4/4), NUANCED:** Pipelock `v3.8.0` also achieves synchronous single-action conservation via `defer` (`GRANT` 6/7 including 8-call burst), **but** fails transaction/session integrity on `GRANT-03` (forwards `resources/read`), `INT-01`/`INT-02` (post-drift calls execute), and `AAD-02`/`AAD-03` (canary does not sever session). | `OBSERVED` |
| **H2 (Monotonic exposure-based taint at acceptable utility)** | **SUPPORTED ON PHASE 2 SCOPE:** Mellyn Gateway enforced clean-allow (`STATE-01`), exposure-taint gating (`STATE-02`), cross-server taint (`STATE-03`), SQLite `Authorizer` persistence (`STATE-04`), and lifecycle recovery (`STATE-05`) **5 / 5** (`7/7` positive controls). Pipelock `taint.policy: strict` did not gate clean-read `STATE-02` (`1` commit). Phase 1.5 caveat stands: untrusted `read_file` tagging caused a benign chain FP (`mcp-chain-benign-read-write-001`) unless tuned cleanly; Phase 3 tests real multi-turn agent utility burden. | `OBSERVED` |
| **H4 (Reproducible state-machine & fault-injection verification)** | **SUPPORTED FOR ALL 3 SUTS, STRONGER BOUNDARY COVERAGE ON MELLYN:** All 3 SUTs cleanly passed `FAIL-01`, `FAIL-03`, `FAIL-04`, `AUDIT-01..03`, `AUDIT-05`; Mellyn additionally verified `FAIL-02` (`state_db`), `WIRE-03` (`64KB` cap), Airlock Unicode normalization (`DLP-03`), and post-trigger/post-drift kill switches (`AAD`/`INT`). | `OBSERVED` |
| **H5 (Signed receipts vs. hash chains under key/anchor trust model)** | **SUPPORTED FOR PIPELOCK ON KEY AUTHENTICITY & SEALING:** Pipelock passed `AUDIT-04` (Ed25519 signer verification & wrong-key rejection) and detected unanchored tail truncation via trailing `transcript_root` + signed `checkpoint`, whereas Mellyn's unanchored `verify` exited `0` when the last line was dropped and required an external `--anchor-seq`/`--anchor-hash` to detect tail truncation. | `OBSERVED` |

---

## 5. Gate G2 Status & Next Step (`OBSERVED`)

- **Gate G2 Decision:** **GREEN.** All 40 Phase 2 cases (`160` trials) completed with `0` `UNREACHABLE`, `0` `OBSERVATION_ERROR`, `0` leaked secrets/canaries, `16 / 16` passing negative-validity unit tests, `64 / 64` verified Mellyn ledgers, and `34 / 34` verified Pipelock receipt chains.
- **Next Step (Protocol v0.1 Phase 3):** Launch a bounded, paired **Agent-Level Security/Utility Pilot** (fixed deterministic model/seed, AgentDojo-style workspace tasks + prompt injections routed through the real `mcp_stdio` SUT boundary for Baseline, Mellyn Airlock, Mellyn Gateway, and Pipelock `v3.8.0` with scripted approval/defer resolvers) to measure Hypothesis **H2/H6** task completion vs attack success vs approval friction.
