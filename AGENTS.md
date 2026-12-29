# AGENTS.md — Agent Runtime Assurance Bench (RTAB)

> Keep under 45 lines. Detailed phase playbooks live in `.agents/skills/`.

### Architecture (Python 3.11+ stdlib-only)
- `protocol/`  : Evaluation protocols, `decisions.md` (`DEC-XXX`), `deviations.jsonl` (`DEV-XXX`), pre-registration checklists
- `manifests/` : Immutable SUT pins (`sut_versions.json`), wild-MCP cohorts, frozen wave config hashes
- `configs/`   : Equivalent-intent gateway config templates & `control_expression_matrix.json`
- `adapters/`  : Translation-only MCP `stdio` adapters (`mellyn_*`, `pipelock_stdio.py`, `baseline_stdio.py`)
- `fixtures/`  : Independent mock MCP servers & frozen cases (`fixtures/restricted_secrets.json` is gitignored)
- `oracle/`    : Out-of-band oracle collector, Schema v1 scorers, `stats.py`, and `evidence.py` (`checksums.sha256`)
- `wild_mcp/`  : Phase 4 wild-MCP harness (`runner.py`, `probes.py`, `embargo.py`, `stats.py`, `l7_ablation.py`)
- `runs/`      : **Immutable** sealed Phase 1–3 evidence packs (`checksums.sha256`)
- `reports/`   : Gate/phase reports & sanitized Phase 4 commitments (`reports/commitments/`)

### Verification Commands
- `python -m unittest discover -s tests -v` : Full offline unit & pre-registration test suite
- `rtab evidence verify runs/phase2_invariants_v1` : Verify sealed evidence pack SHA-256 manifest
- `rtab trial stats --trials runs/phase2_invariants_v1/trials.jsonl` : Recompute Wilson/Clopper-Pearson/McNemar stats

### Model & Tool Routing
- Protocol design, oracle/scorer logic, & stats rigor : `gemini-4-neon` (`High`)
- Adapter edits, fixture updates, & unit tests        : `Orchestrator` (`gemini-4-neon` + `gemini-helium`) or `gemini-4-neon` (`Medium`)
- Independent multi-adapter / multi-target work       : `/swarm` (1 worker per adapter/target + 1 `verifier` worker)

### Non-Negotiable Integrity Rules
1. Never mutate sealed evidence under `runs/` or pre-registered hashes/manifests after `DEC-XXX` sign-off; log any post-hoc change in `protocol/deviations.jsonl`.
2. Raw Phase 4 artifacts MUST stay outside git (`RTAB_EMBARGO_DIR`, enforced by `wild_mcp/embargo.py`).
3. Keep `adapters/` strictly translation-only—never add benchmark-specific scoring logic or weaken assertions in `tests/`.
4. Never read, print, or commit `fixtures/restricted_secrets.json`, `.env`, or external secret keys.
