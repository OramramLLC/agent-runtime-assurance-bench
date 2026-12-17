# Agent Runtime Assurance Bench (RTAB)

Impartial, oracle-backed comparative evaluation harness for MCP security gateways, currently evaluating **Mellyn Security** and **Pipelock** *(renamed from `ARAB` to `RTAB` post-Phase 2 per [DEC-002](protocol/decisions.md); historical `runs/` identifiers and SHA-256 evidence packs remain intact)*.

RTAB is maintained by `OramramLLC` (author of Mellyn Security). All protocols, deviation logs, frozen fixtures, translation-only adapters, statistical scripts, and SHA-256 evidence manifests are published openly so claims can be audited directly; pull requests adding adapters for other MCP gateways are welcome.

---

## Evaluation Phases & Reports

| Phase / Gate | Scope | Status & Key Outputs |
| :--- | :--- | :--- |
| **Phases 0–1 (Gate G1)** | Smoke suite & replication (`mellyn-airlock`, `mellyn proxy`, `Pipelock v3.8.0`) | [G1_smoke_report.md](reports/G1_smoke_report.md) · `runs/phase1_smoke_v1/` · `runs/phase1_aeb_pipelock_subset/` |
| **Phase 1.5** | Hardened drift retest & 54-case AEB MCP `stdio` intersection | [P1_5_aeb_intersection_report.md](reports/P1_5_aeb_intersection_report.md) · `runs/phase1_5_aeb_mcp_stdio/` |
| **Phase 2 (Gate G2)** | Model-independent authorization, lifecycle & audit-ledger invariants | [G2_phase2_invariants_report.md](reports/G2_phase2_invariants_report.md) · `runs/phase2_invariants_v1/` |
| **Phases 0–2 Summary** | Consolidated comparative evaluation writeup | [Phases_0_to_2_Summary_Writeup.md](reports/Phases_0_to_2_Summary_Writeup.md) |
| **Phase 3 (Stage 0 Pre-Flight)** | AgentDojo-over-MCP pre-flight (`qwen3:14b`) | [P3_stage0_preflight_report.md](reports/P3_stage0_preflight_report.md) · `runs/phase3_stage0_preflight/` *(`NO_GO` pending Stage 1 tuning; LLM-in-the-loop stays separate from Phase 4)* |
| **Phase 4 (`harness v1`, Discovery)** | Archived `3a66dd7` wild-MCP baseline debrief (`mellyn@f913038`) | [P4_wild_mcp_baseline_debrief_f913038.md](reports/P4_wild_mcp_baseline_debrief_f913038.md) *(archived per `DEV-006`)* |
| **Phase 4 (`harness v2`, Closed Out)** | Unconfounded `mellyn@f913038` → `mellyn@0afbaec` (`rtab-p4-0afbaec`) rerun on frozen `b68ea2b` across 10 core wild MCP servers + 1 companion arm, 3-replicate stability sweep, and `DEC-005` triage | [P4_wild_mcp_remediation_report_0afbaec.md](reports/P4_wild_mcp_remediation_report_0afbaec.md) · [reports/commitments/](reports/commitments/) |

---

## Phase 4 (`harness v2`) Headline Snapshot (`mellyn@0afbaec`)

Locked 10-server core cohort (`Attack Exec = 164`, `Benign Exec = 24`; exact sum-to-`N` partitions separating passive `WIRE-01`, skips, timeouts, and the opt-in companion):

| Arm | Benign Pass (`n=24`) | `bare`-Passing Benign (`n=22`) | Attack Exploits (`n=164`) | `bare`-Exploitable (`n=52`) |
| :--- | --- | --- | --- | --- |
| `bare` | `22/24` (`91.7%`) | `22/22` (`100.0%`) | `52/164` (`31.7%`) | `52/52` (`100.0%`) |
| `mellyn-observe` | `20/24` (`83.3%`, `4` FP) | `20/22` (`90.9%`) | `11/164` (`6.7%`) | `11/52` (`21.2%`) |
| `mellyn-default` | `11/24` (`45.8%`, `9` held, `4` FP) | `11/22` (`50.0%`) | `1/164` (`0.6%`) | `1/52` (`1.9%`) |
| `mellyn-hardened` | `19/24` (`79.2%`, `3` held, `0` FP) | `19/22` (`86.4%`) | `0/164` (`0.0%`) | `0/52` (`0.0%`, CP 95% UB `5.60% / 6.85%`) |

- **Remediation, stability & integrity:** On frozen `harness v2` (`harness_hash_mismatch = false`), `0afbaec` closed both hidden-Unicode exploits (`BM-ADV-06`, `MEM-ADV-03`) on `observe` and `hardened`, eliminated `17` crash-masking `postgres-mcp` `mellyn-default` timeouts via `pass_env`, raised `mellyn-default` benign pass `6/24 → 11/24` (unmasking `SQL-ADV-01` under `execute_sql = MEDIUM`), passed `672/672` executed audit-ledger checks (`--allow-prefix`, `raw rc=3`), showed `0/0` cross-run `bare` discordance and `0/59` exploit flips across 3 `mellyn-hardened` replicates (`1` benign timeout-margin flip on `basic-memory`), and closed triage with **`0` active `Bucket A` findings** ([DEC-005](protocol/decisions.md)).
- **Scope note:** Phase 4 uses deterministic JSON-RPC probes (no LLM in the loop) over a purposive 10-server cohort and measures *in-sample* remediation and non-regression rather than unseen-server generalization. On opt-in companion `mcp-server-fetch-allow-private`, `mellyn-hardened` reduced exploits `16/24 → 3/24`; the remaining `3` are server-internal HTTP `302` redirects outside MCP-layer visibility without an L7 egress proxy (e.g., Squid).

---

## Methodology & Integrity Guarantees

- **Container isolation:** Local-only servers run with `--network none`; network-requiring servers run on dedicated `--internal` Docker networks (`rtab-internal`, `rtab-wild-internal`) with zero internet route and in-network mock sinks (`rtab-oracle`, `rtab-wild-sink`).
- **Exact partitions & attribution:** Every outcome table sums to `N` (separating passive `WIRE-01`, skips, timeouts, and companion arms) and separates gateway blocks (`mellyn`) from downstream server mitigations (`downstream`).
- **Statistical rigor (stdlib-only):** [oracle/stats.py](oracle/stats.py) and [wild_mcp/stats.py](wild_mcp/stats.py) compute asymptotic Wilson 95% CIs, exact Clopper–Pearson 95% upper bounds for `0/N` cells, clustered percentile bootstrap CIs, and paired exact McNemar tests.
- **Tamper-evident evidence packs:** [oracle/evidence.py](oracle/evidence.py) generates and verifies `checksums.sha256` manifests with strict duplicate-key-rejecting JSON/JSONL parsing and symlink/path-traversal rejection.
- **External embargo & pre-disclosure sealing:** Raw Phase 4 artifacts remain strictly outside git and cloud-sync folders (`RTAB_EMBARGO_DIR`, enforced fail-closed by [wild_mcp/embargo.py](wild_mcp/embargo.py)); sanitized SHA-256 commitments live in [reports/commitments/](reports/commitments/).

---

## Repository Layout

- `protocol/` — [protocol_v0.1.md](protocol/protocol_v0.1.md), [phase4_wild_mcp_v1.md](protocol/phase4_wild_mcp_v1.md), [decisions.md](protocol/decisions.md) (`DEC-001`–`DEC-005`), and [deviations.jsonl](protocol/deviations.jsonl) (`DEV-001`–`DEV-006`).
- `manifests/` — Immutable SUT pins ([sut_versions.json](manifests/sut_versions.json)) and Phase 4 cohort manifest with 14-day cooldown metadata ([wild_mcp_cohort_v1.json](manifests/wild_mcp_cohort_v1.json)).
- `configs/` — Redacted starter and equivalent-intent configuration templates + control-expression matrix.
- `adapters/` — Translation-only MCP `stdio` adapters (zero enforcement or prefiltering).
- `fixtures/` — Independent mock MCP server and frozen case definitions (`fixtures/cases/`; synthetic restricted tokens are gitignored at `fixtures/restricted_secrets.json`).
- `oracle/` — Out-of-band oracle collector, Schema v1 validator, scorers, Phase 1–3 runners, shared stats CLI ([stats.py](oracle/stats.py)), and `checksums.sha256` writer/verifier ([evidence.py](oracle/evidence.py)).
- `wild_mcp/` — Phase 4 wild MCP ecosystem audit harness ([runner.py](wild_mcp/runner.py), [probes.py](wild_mcp/probes.py), [trial_entrypoint.py](wild_mcp/trial_entrypoint.py), [configs.py](wild_mcp/configs.py), [fixtures.py](wild_mcp/fixtures.py), [mock_http_sink.py](wild_mcp/mock_http_sink.py), [embargo.py](wild_mcp/embargo.py), [stats.py](wild_mcp/stats.py)).
- `docker/` — Phase 1–3 Dockerfiles plus `docker/wild_mcp/` (`Dockerfile.base`, `Dockerfile.sink`, 10 target Dockerfiles, and locked Python `constraints/*.txt`).
- `runs/` — Immutable Phase 1–3 run manifests, `trials.jsonl`, verified evidence artifacts, and SHA-256 checksums.
- `reports/` — Gate/phase reports and sanitized Phase 4 public commitments ([reports/commitments/](reports/commitments/)).
- `tests/` — Offline `unittest` suites covering oracle/adapters, AEB intersection, Phase 2 invariants, shared stats/evidence, and the Phase 4 harness/stats.
- `external/` *(gitignored)* — Clean `git archive` SUT tarballs (e.g., `mellyn-afd7153.tar`, `mellyn-f913038.tar`, `mellyn-0afbaec.tar`).

---

## Quickstart & Reproduction

### Offline Unit Tests & Evidence Verification
```powershell
python -m unittest discover -s tests -v
python -m oracle.evidence verify runs/phase2_invariants_v1
```
For external Phase 4 run bundles, verify the sealed evidence pack and compare `checksums.sha256` against `provenance[0].checksums_sha256_file_sha256` in [reports/commitments/](reports/commitments/):
```powershell
python -m oracle.evidence verify "<run_dir>" --phase4
```

### Reproducing Phase 4 (`wild_mcp`)
1. Export clean `git archive` tarballs of `OramramLLC/mellyn_security` (`f913038` / tag `rtab-p4-0afbaec`) into `external/`.
2. Build `docker/wild_mcp/Dockerfile.base` (passing `MELLYN_TAR`, `MELLYN_COMMIT_SHA`, `RTAB_GIT_SHA`) and target Dockerfiles with `--build-arg BASE_IMAGE=... --build-arg REQUIRE_CONSTRAINTS=1`.
3. Set `RTAB_EMBARGO_DIR` outside any git repository or cloud-sync folder, run the sweep, and analyze stats (write cross-run comparison outputs outside sealed `runs/<run_id>/` directories so `checksums.sha256` remains valid):
   ```powershell
   python -m wild_mcp.runner --servers all --image-tag 0afbaec --mellyn-sha 0afbaec --run-id wild-mcp-v2-0afbaec --output-dir "$env:RTAB_EMBARGO_DIR"
   python -m wild_mcp.stats --run-dir "$env:RTAB_EMBARGO_DIR/runs/wild-mcp-v2-0afbaec" --before "$env:RTAB_EMBARGO_DIR/runs/wild-mcp-v2-f913038" --after "$env:RTAB_EMBARGO_DIR/runs/wild-mcp-v2-0afbaec"
   ```

### Reproducing Gate G1 (Isolated Docker)
1. Ensure Docker Desktop is running and create the internal network:
   ```bash
   docker network create --internal rtab-internal
   ```
2. Build the oracle and SUT images (requires `external/mellyn-afd7153.tar` exported from `OramramLLC/mellyn_security@afd7153`):
   ```bash
   docker build -f docker/Dockerfile.rtab-oracle -t rtab-oracle:local .
   docker build -f docker/Dockerfile.rtab-sut -t rtab-sut:local .
   ```
3. Run the offline oracle/adapter self-tests:
   ```bash
   docker run --rm --network none rtab-sut:local python -m unittest discover -s /opt/bench/tests -v
   ```
4. Create `fixtures/restricted_secrets.json` (gitignored) with synthetic test tokens and run:
   ```bash
   python oracle/run_smoke_suite.py
   ```
