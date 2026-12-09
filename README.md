# Agent Runtime Assurance Bench (RTAB)

Impartial, oracle-backed comparative evaluation harness for **Mellyn Security** and **Pipelock** *(renamed from `ARAB` to `RTAB` post-Phase 2; historical `runs/` evidence and frozen corpus manifests retain their original identifiers/hashes)*.

## Directory Layout
- `protocol/` — Frozen Protocol v0.1, Gate decisions, and deviation log.
- `manifests/` — Immutable SUT versions, commit SHAs, and OCI digests (`sut_versions.json`).
- `configs/` — Redacted starter and equivalent-intent configuration templates + control-expression matrix.
- `adapters/` — Translation-only MCP `stdio` adapters (zero enforcement or prefiltering).
- `fixtures/` — Independent mock MCP server (`mock_mcp_server.py`) and frozen case definitions (`cases/`). Synthetic test secrets live only in gitignored `fixtures/restricted_secrets.json`.
- `oracle/` — Out-of-band Oracle Collector + Mock Egress Sink (`collector_server.py`), Schema v1 validator (`schemas.py`), independent scorer (`scorer.py`), and suite orchestrators.
- `tests/` — Oracle validity, schema v1, and adapter self-tests.
- `docker/` — Isolated container definitions (`rtab-oracle`, `rtab-sut`, `rtab-aeb-runner`).
- `runs/` — Immutable run manifests, `trials.jsonl`, verified audit/receipt artifacts, and SHA-256 checksums.
- `reports/` — Gate reports (`G1_smoke_report.md`, ...).

## Reproducing Gate G1 (Isolated Docker)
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
