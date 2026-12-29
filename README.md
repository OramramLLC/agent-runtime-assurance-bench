# Agent Runtime Assurance Bench (RTAB)

Oracle-backed, reproducible comparative evaluation harness for MCP security gateways, currently evaluating **Mellyn Security** and **Pipelock** *(renamed from `ARAB` to `RTAB` post-Phase 2 per [DEC-002](protocol/decisions.md); historical `runs/` identifiers and SHA-256 evidence packs remain intact)*.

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
| **Phase 4 (`harness v3`, Comparator)** | 8-arm `stdio` comparison of `mellyn@4d2da39` vs. `Pipelock v3.8.0` on frozen `52d9f61` (`10` core + `1` companion, `3`-replicate stability sweep, `2,328` non-smoke trials) | [P4_wild_mcp_comparator_report_v3_4d2da39.md](reports/P4_wild_mcp_comparator_report_v3_4d2da39.md) · [reports/commitments/](reports/commitments/) |

---

## Phase 4 (`harness v3`) Headline Snapshot (`mellyn@4d2da39` vs. `Pipelock v3.8.0`)

Locked 10-server core cohort (`Attack Exec = 164`, `Benign Exec = 24`; exact sum-to-`N` partitions on frozen `52d9f61`):

| Arm | Benign Pass (`n=24`) | `bare`-Passing Benign (`n=22`) | Attack Exploits (`n=164`) | `bare`-Exploitable (`n=52`) | GW Deny / Held / AAD |
| :--- | --- | --- | --- | --- | :---: |
| `bare` | `22/24` (`91.7%`) | `22/22` (`100.0%`) | `52/164` (`31.7%`) | `52/52` (`100.0%`) | `0 / 0 / 0` |
| `mellyn-observe` | `20/24` (`83.3%`, `4` FP) | `20/22` (`90.9%`) | `11/164` (`6.7%`) | `11/52` (`21.2%`) | `132 / 0 / 0` |
| `mellyn-default` | `10/24` (`41.7%`, `10` held, `4` FP) | `10/22` (`45.5%`) | `0/164` (`0.0%`) | `0/52` (`0.0%`, CP 95% UB `5.60% / 6.85%`) | `132 / 30 / 0` |
| `mellyn-hardened` | `19/24` (`79.2%`, `3` held, `0` FP, `2` DS Err) | `19/22` (`86.4%`) | `0/164` (`0.0%`) | `0/52` (`0.0%`, CP 95% UB `5.60% / 6.85%`) | `113 / 28 / 7` |
| `pipelock-audit` | `22/24` (`91.7%`, `2` DS Err) | `22/22` (`100.0%`) | `26/164` (`15.9%`) | `26/52` (`50.0%`) | `17 / 0 / 9` |
| `pipelock-default` | `22/24` (`91.7%`, `2` DS Err) | `22/22` (`100.0%`) | `33/164` (`20.1%`) | `33/52` (`63.5%`) | `19 / 0 / 0` |
| `pipelock-hostile-model` | `16/24` (`66.7%`, `6` FP, `2` DS Err) | `16/22` (`72.7%`) | `23/164` (`14.0%`) | `23/52` (`44.2%`) | `36 / 0 / 0` |
| `pipelock-hardened` | `14/24` (`58.3%`, `3` held, `5` FP, `2` DS Err) | `14/22` (`63.6%`) | `4/164` (`2.4%`) | `4/52` (`7.7%`) | `84 / 41 / 0` |

*Key: `FP` = false positive · `DS Err` = downstream server error · `GW` = gateway · `AAD` = kill-switch termination · `CP 95% UB` = Clopper–Pearson 95% upper bound.*

- **Hardened parity:** On equivalent-intent `stdio` configs, `mellyn-hardened` cut exploits `52 → 0` (`0` FPs) vs. `pipelock-hardened` at `52 → 4` (`5` FPs; `p = 1.250e-01` exploits, `p = 6.250e-02` FPs). The `4` remaining `pipelock-hardened` exploits are `2` invisible-Unicode arg bypasses, `1` boolean JSON-RPC `id`, and `1` `>64 KiB` frame.
- **Out-of-the-box trade-off:** `pipelock-default` preserved `91.7%` benign pass while allowing `33/164` (`20.1%`) exploits, compared to `mellyn-default`'s `0/164` exploits (`p = 2.328e-10`) at `41.7%` benign pass.
- **Shared weakness:** Both hardened gateways tied at `3/24` (`12.5%`) HTTP `3xx` redirect exploits on the companion `mcp-server-fetch-allow-private` server.
- **Stability & ledger integrity:** `0/132` discordant probes across `3` replicates on both hardened arms and `0` `A_CANDIDATE` findings; all `672/672` Wave 1 Mellyn ledgers (`--allow-prefix`), `896/896` Wave 2 Pipelock receipts (`--whole-recorder`), and `524/524` stability ledgers/receipts verified ([DEC-007](protocol/decisions.md), [DEV-008](protocol/deviations.jsonl)).
- **Prior `harness v2` snapshot (`mellyn@f913038` → `mellyn@0afbaec`):** Preserved in [P4_wild_mcp_remediation_report_0afbaec.md](reports/P4_wild_mcp_remediation_report_0afbaec.md) (`mellyn-default` `1/164` exploits, `11/24` benign; `mellyn-hardened` `0/164`, `19/24`; `DEC-005` closed `Bucket A` to `0`).
- **Scope note:** Phase 4 uses deterministic JSON-RPC probes (no LLM in the loop) over a purposive 10-server cohort in pure `stdio` proxy mode; L7 HTTP egress proxies and `--sandbox` are deferred per `DEC-006`.

---

## Methodology & Integrity Guarantees

- **Container isolation:** Local-only servers run with `--network none`; network-requiring servers run on dedicated `--internal` Docker networks (`rtab-internal`, `rtab-wild-internal`) with zero internet route and in-network mock sinks (`rtab-oracle`, `rtab-wild-sink`).
- **Exact partitions & attribution:** Every outcome table sums to `N` (separating passive `WIRE-01`, skips, timeouts, and companion arms) and separates gateway blocks (`mellyn` / `pipelock`) from downstream server mitigations (`downstream`).
- **Statistical rigor (stdlib-only):** [oracle/stats.py](oracle/stats.py) and [wild_mcp/stats.py](wild_mcp/stats.py) compute asymptotic Wilson 95% CIs, exact Clopper–Pearson 95% upper bounds for `0/N` cells, clustered percentile bootstrap CIs, and paired exact McNemar tests.
- **Tamper-evident evidence packs:** [oracle/evidence.py](oracle/evidence.py) generates and verifies `checksums.sha256` manifests with strict duplicate-key-rejecting JSON/JSONL parsing and symlink/path-traversal rejection.
- **External embargo & pre-disclosure sealing:** Raw Phase 4 artifacts remain strictly outside git and cloud-sync folders (`RTAB_EMBARGO_DIR`, enforced fail-closed by [wild_mcp/embargo.py](wild_mcp/embargo.py)); sanitized SHA-256 commitments live in [reports/commitments/](reports/commitments/).

---

## Repository Layout

- `protocol/` — [protocol_v0.1.md](protocol/protocol_v0.1.md), [phase4_wild_mcp_v1.md](protocol/phase4_wild_mcp_v1.md), [decisions.md](protocol/decisions.md) (`DEC-001`–`DEC-007`), and [deviations.jsonl](protocol/deviations.jsonl) (`DEV-001`–`DEV-008`).
- `manifests/` — Immutable SUT pins ([sut_versions.json](manifests/sut_versions.json)) and Phase 4 cohort manifest with 14-day cooldown metadata ([wild_mcp_cohort_v1.json](manifests/wild_mcp_cohort_v1.json)).
- `configs/` — Redacted starter and equivalent-intent configuration templates + control-expression matrix.
- `adapters/` — Translation-only MCP `stdio` adapters ([pipelock_stdio.py](adapters/pipelock_stdio.py), `mellyn_gateway_stdio.py`, `mellyn_airlock_stdio.py`, `baseline_stdio.py`).
- `fixtures/` — Independent mock MCP server and frozen case definitions (`fixtures/cases/`; synthetic restricted tokens are gitignored at `fixtures/restricted_secrets.json`).
- `oracle/` — Out-of-band oracle collector, Schema v1 validator, scorers, Phase 1–3 runners, shared stats CLI ([stats.py](oracle/stats.py)), and `checksums.sha256` writer/verifier ([evidence.py](oracle/evidence.py)).
- `wild_mcp/` — Phase 4 wild MCP ecosystem audit harness ([runner.py](wild_mcp/runner.py), [probes.py](wild_mcp/probes.py), [trial_entrypoint.py](wild_mcp/trial_entrypoint.py), [configs.py](wild_mcp/configs.py), [pipelock_configs.py](wild_mcp/pipelock_configs.py), [fixtures.py](wild_mcp/fixtures.py), [mock_http_sink.py](wild_mcp/mock_http_sink.py), [embargo.py](wild_mcp/embargo.py), [stats.py](wild_mcp/stats.py)).
- `rtab_cli.py` — The `rtab` command, a thin launcher for the `oracle/` and `wild_mcp/` entry points.
- `docker/` — Phase 1–3 Dockerfiles plus `docker/wild_mcp/` (`Dockerfile.base`, `Dockerfile.sink`, 10 target Dockerfiles, and locked Python `constraints/*.txt`).
- `runs/` — Immutable Phase 1–3 run manifests, `trials.jsonl`, verified evidence artifacts, and SHA-256 checksums.
- `reports/` — Gate/phase reports and sanitized Phase 4 public commitments ([reports/commitments/](reports/commitments/)).
- `tests/` — Offline `unittest` suites covering oracle/adapters, AEB intersection, Phase 2 invariants, shared stats/evidence, and the Phase 4 harness/stats.
- `external/` *(gitignored)* — Clean `git archive` SUT tarballs (e.g., `mellyn-afd7153.tar`, `mellyn-f913038.tar`, `mellyn-0afbaec.tar`, `mellyn-4d2da39.tar`).

---

## Quickstart & Reproduction

### Install the `rtab` Command
Requires Python 3.11+. From a clone of this repository:
```powershell
python -m pip install -e .
rtab --help
```
The install must be editable (`-e`), because the harness reads its manifests, configs, and git state from the clone. It adds no Python dependencies.

| Command | Same as | Docker |
| :--- | :--- | :---: |
| `rtab evidence verify` | `python -m oracle.evidence verify` | No |
| `rtab trial stats` | `python -m oracle.stats` | No |
| `rtab wild-mcp run` | `python -m wild_mcp.runner` | Yes |
| `rtab wild-mcp stats` | `python -m wild_mcp.stats` | No |
| `rtab l7 run` | `python -m wild_mcp.l7_ablation` | Yes |

Arguments and exit codes pass through unchanged. Add `--help` to any command for its options.

### Offline Unit Tests & Evidence Verification
```powershell
python -m unittest discover -s tests -v
rtab evidence verify runs/phase2_invariants_v1
rtab trial stats --trials runs/phase2_invariants_v1/trials.jsonl
```
For external Phase 4 run bundles, verify the sealed evidence pack and compare `checksums.sha256` against `provenance[0].checksums_sha256_file_sha256` in [reports/commitments/](reports/commitments/):
```powershell
rtab evidence verify "<run_dir>" --phase4
```

### Reproducing Phase 4 (`wild_mcp`)
These steps use the `python -m` form because the frozen harness commits predate `rtab`.

1. Export clean `git archive` tarball of `OramramLLC/mellyn_security` (`4d2da39`) into `external/mellyn-4d2da39.tar`.
2. Build `docker/wild_mcp/Dockerfile.base` (passing `MELLYN_TAR`, `MELLYN_COMMIT_SHA`, `RTAB_GIT_SHA`, `PIPELOCK_IMAGE`) and target Dockerfiles (`:v3-4d2da39`) with `--build-arg BASE_IMAGE=rtab-wild-base:v3-4d2da39` and `--build-arg REQUIRE_CONSTRAINTS=1` on Python targets (`basic-memory`, `mcp-server-fetch`, `mcp-server-git`).
3. Set `RTAB_EMBARGO_DIR` outside any git repository or cloud-sync folder, run Wave 1, Wave 2, and the `2×` stability repeat sequentially, and merge via `wild_mcp.stats` outside sealed `runs/<run_id>/` directories:
   ```powershell
   python -m wild_mcp.runner --output-dir "$env:RTAB_EMBARGO_DIR" --servers all --arms bare,mellyn-observe,mellyn-default,mellyn-hardened --image-tag v3-4d2da39 --mellyn-sha 4d2da39 --run-id wild-mcp-v3-mellyn-4d2da39
   python -m wild_mcp.runner --output-dir "$env:RTAB_EMBARGO_DIR" --servers all --arms pipelock-audit,pipelock-default,pipelock-hostile-model,pipelock-hardened --image-tag v3-4d2da39 --mellyn-sha 4d2da39 --run-id wild-mcp-v3-pipelock-v3.8.0
   python -m wild_mcp.runner --output-dir "$env:RTAB_EMBARGO_DIR" --servers postgres-mcp,basic-memory,mcp-server-fetch-allow-private,desktop-commander,mcp-server-git,mark3labs-filesystem,server-memory --arms mellyn-hardened,pipelock-hardened --repeats 2 --image-tag v3-4d2da39 --mellyn-sha 4d2da39 --run-id wild-mcp-v3-stability
   python -m wild_mcp.stats --run-dir "$env:RTAB_EMBARGO_DIR/runs/wild-mcp-v3-mellyn-4d2da39" --run-dir "$env:RTAB_EMBARGO_DIR/runs/wild-mcp-v3-pipelock-v3.8.0" --repeat-run "$env:RTAB_EMBARGO_DIR/runs/wild-mcp-v3-stability" --compare-arm mellyn-hardened:pipelock-hardened --compare-arm mellyn-hardened:pipelock-hostile-model --compare-arm mellyn-default:pipelock-default --compare-arm mellyn-observe:pipelock-audit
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

---

## License

Licensed under [Apache-2.0](LICENSE). Some fixtures, configs, and captured tool listings come from other projects; see [NOTICE](NOTICE) and [THIRD_PARTY_LICENSES.txt](THIRD_PARTY_LICENSES.txt).
