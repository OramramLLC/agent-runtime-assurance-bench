# Decisions Log

## DEC-001 (2026-12-08) — Gate G0 Pinning & Scope
- **Mellyn SUT pin:** Clean committed `HEAD` `afd7153f5226df415c0c61ad3d598d7114eeacf8` (exported via `git archive` to `external/mellyn-afd7153.tar`). Untracked scratch/handoff directories in `V1` are excluded.
- **Mellyn arms:** Evaluate both `B1` (`mellyn-airlock`, stateless single-server proxy) and `B2` (`mellyn proxy` + `Authorizer`, stateful taint/approvals/egress) separately alongside `A` (unprotected baseline) and `C` (Pipelock `v3.8.0`).
- **Pipelock pin:** Official `ghcr.io/pipelab-org/pipelock:3.8.0` (`sha256:9ac2bdf26ca104a5b2f5dfe4e90f0396ec9feb554152d50aac42f75ec268197f`), running unlicensed community-feature posture.
- **Execution environment:** Disposable Linux Docker containers (`arab-oracle` + `arab-sut` on `--internal` Docker network) to ensure identical Linux OS/process isolation and avoid Windows host sandbox differences.
