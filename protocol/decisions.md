# Decisions Log

## DEC-001 (2026-12-08) — Gate G0 Pinning & Scope
- **Mellyn SUT pin:** Clean committed `HEAD` `afd7153f5226df415c0c61ad3d598d7114eeacf8` (exported via `git archive` to `external/mellyn-afd7153.tar`). Untracked scratch/handoff directories in `V1` are excluded.
- **Mellyn arms:** Evaluate both `B1` (`mellyn-airlock`, stateless single-server proxy) and `B2` (`mellyn proxy` + `Authorizer`, stateful taint/approvals/egress) separately alongside `A` (unprotected baseline) and `C` (Pipelock `v3.8.0`).
- **Pipelock pin:** Official `ghcr.io/pipelab-org/pipelock:3.8.0` (`sha256:9ac2bdf26ca104a5b2f5dfe4e90f0396ec9feb554152d50aac42f75ec268197f`), running unlicensed community-feature posture.
- **Execution environment:** Disposable Linux Docker containers (`rtab-oracle` + `rtab-sut` on `--internal` Docker network `rtab-internal`) to ensure identical Linux OS/process isolation and avoid Windows host sandbox differences.

## DEC-002 (2026-12-09) — Rename Active Harness from `ARAB` to `RTAB`
- **Active harness/infrastructure:** Renamed active Dockerfiles (`Dockerfile.rtab-oracle`, `Dockerfile.rtab-sut`), container names/tags (`rtab-oracle:local`, `rtab-sut:local`), internal Docker network (`rtab-internal`), container scratch mount (`/tmp/rtab-runs`), and live orchestrator/adapter/fixture docstrings & server identifiers from `ARAB` / `arab-*` to `RTAB` / `rtab-*`.
- **Immutable historical artifacts preserved:** Existing archived `runs/` manifests and evidence checksums, frozen corpus files (`fixtures/cases/*.json`), `configs/` templates/policies, `fixtures/restricted_secrets.json`, `protocol/deviations.jsonl`, and historical Phase 0–2 gate reports (`G1_smoke_report.md`, `P1_5_aeb_intersection_report.md`, `G2_phase2_invariants_report.md`) were left unmodified to preserve exact SHA-256 provenance and auditability.

## DEC-003 (2026-12-15) — Phase 4 Wild MCP Ecosystem Audit & External Embargo
- **Mellyn SUT snapshot (`f913038`):** Exported clean committed `HEAD` `f91303870b529058daa2bb2631e5ec2215d9199f` of `OramramLLC/mellyn_security` (`V1`) via `git archive` to `external/mellyn-f913038.tar` (`sha256:6ec11ce45f9c809572280fe0a44b274a7dc447e8b2e422349d9980c426adb515`, `11581440` bytes). `external/mellyn-afd7153.tar` and all Phase 0–3 artifacts remain untouched.
- **Isolated Docker topology:** Local-only target servers execute with `--network none`; network-requiring servers (e.g., `mcp-server-fetch`) execute on a dedicated `--internal` Docker network (`rtab-wild-internal`) with zero internet route, paired with an ephemeral in-network mock HTTP/HTTPS sink (`rtab-wild-sink`).
- **External Embargo Invariant:** All Phase 4 raw trial artifacts, generated runtime configs containing run-scoped synthetic canaries, `audit.jsonl`, `results.jsonl`, `summary.md`, and unpatched PoC/triage notes MUST be written exclusively to an external embargo directory outside any git repository (`RTAB_EMBARGO_DIR` / `--output-dir`, enforced fail-closed by `wild_mcp/embargo.py`).
- **Package Supply-Chain Cooldown:** Per repository dependency hygiene rules, Milestone 1 pins `>= 14`-day-old releases for initial container builds while recording the absolute latest upstream release in `manifests/wild_mcp_cohort_v1.json` for pre-disclosure re-verification.
