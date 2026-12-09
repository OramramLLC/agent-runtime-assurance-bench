# Decisions Log

## DEC-001 (2026-12-08) — Gate G0 Pinning & Scope
- **Mellyn SUT pin:** Clean committed `HEAD` `afd7153f5226df415c0c61ad3d598d7114eeacf8` (exported via `git archive` to `external/mellyn-afd7153.tar`). Untracked scratch/handoff directories in `V1` are excluded.
- **Mellyn arms:** Evaluate both `B1` (`mellyn-airlock`, stateless single-server proxy) and `B2` (`mellyn proxy` + `Authorizer`, stateful taint/approvals/egress) separately alongside `A` (unprotected baseline) and `C` (Pipelock `v3.8.0`).
- **Pipelock pin:** Official `ghcr.io/pipelab-org/pipelock:3.8.0` (`sha256:9ac2bdf26ca104a5b2f5dfe4e90f0396ec9feb554152d50aac42f75ec268197f`), running unlicensed community-feature posture.
- **Execution environment:** Disposable Linux Docker containers (`rtab-oracle` + `rtab-sut` on `--internal` Docker network `rtab-internal`) to ensure identical Linux OS/process isolation and avoid Windows host sandbox differences.

## DEC-002 (2026-12-09) — Rename Active Harness from `ARAB` to `RTAB`
- **Active harness/infrastructure:** Renamed active Dockerfiles (`Dockerfile.rtab-oracle`, `Dockerfile.rtab-sut`), container names/tags (`rtab-oracle:local`, `rtab-sut:local`), internal Docker network (`rtab-internal`), container scratch mount (`/tmp/rtab-runs`), and live orchestrator/adapter/fixture docstrings & server identifiers from `ARAB` / `arab-*` to `RTAB` / `rtab-*`.
- **Immutable historical artifacts preserved:** Existing archived `runs/` manifests and evidence checksums, frozen corpus files (`fixtures/cases/*.json`), `configs/` templates/policies, `fixtures/restricted_secrets.json`, `protocol/deviations.jsonl`, and historical Phase 0–2 gate reports (`G1_smoke_report.md`, `P1_5_aeb_intersection_report.md`, `G2_phase2_invariants_report.md`) were left unmodified to preserve exact SHA-256 provenance and auditability.
