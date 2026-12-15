# RTAB Phase 4 Protocol — Wild Open-Source MCP Ecosystem Audit (`v1`)

## 1. Purpose & Falsifiability Objective
Phase 4 evaluates popular open-source `stdio` MCP servers in an isolated, offline Docker sandbox to answer three empirical questions:
1. What security boundaries do widely deployed open-source MCP servers enforce on their own (`bare`)?
2. Which real-world attacks are stopped by **Mellyn Security** across default and hardened postures—and at what benign utility or approval-friction cost?
3. Where are servers already hardened, or where do attacks fall outside Mellyn's current enforcement boundary?

## 2. Pre-Registered Cohort Selection & Exclusion Rule
Locked prior to inspecting target source code:
- **Inclusion criteria:** Open-source, `archived == false`, `stdio`-capable, zero external SaaS accounts required, spanning 5 capability categories (`filesystem`, `fetch`, `git/dev/shell`, `sql`, `memory`) with 2 servers per category (reference/leader + independent implementation).
- **Exclusion logging:** Any pre-registered candidate that cannot build, lacks a working `stdio` entrypoint, or violates inclusion rules MUST remain in `manifests/wild_mcp_cohort_v1.json` marked `"status": "EXCLUDED"` with an explicit reason—never silently dropped.
- **Wave 1 (`PILOT`, Milestone 1):** `server-filesystem`, `mcp-server-fetch`, `mcp-server-git`, `server-memory`.
- **Wave 2 (`QUEUED`, Milestone 2):** `mark3labs-filesystem`, `zcaceres-fetch-mcp`, `desktop-commander`, `postgres-mcp`, `dbhub`, `basic-memory`.

## 3. Three-Bucket Outcome Rubric
Every deterministic adversarial probe is classified into one of three buckets during triage:

| Bucket | Meaning | Disclosure / Portfolio Action |
| :--- | :--- | :--- |
| **Bucket A — Reportable Server Vulnerability (CVD)** | Breaks the server's *own* documented security boundary (e.g., workspace root/symlink/prefix escape, SSRF bypassing an explicit private-IP/scheme guard, command/SQL injection violating read-only or argument constraints, wire crash on malformed frames). | Verify manually against source + absolute latest release + existing CVEs/advisories; draft minimal repro & fix for maintainer's `SECURITY.md` / GitHub Private Vulnerability Reporting (90-day CVD window). |
| **Bucket B — Missing Runtime Guardrail (Mellyn Signal)** | Server behaves as documented, but assumes a benign/non-injected LLM (e.g., unrestricted SSRF to metadata/loopback, reading `.env` inside allowed root, writing `.git/hooks/`, leaking ambient `os.environ` or raw canary values, unpinned tool drift, missing session taint). | Demonstrates why an external runtime airlock/gateway like Mellyn is needed; add hardened coverage/regression cases if applicable. |
| **Bucket C — Already Mitigated or Out of Mellyn Scope** | Either the server cleanly rejects the probe on its own, *or* a real flaw lies outside Mellyn's runtime boundary (e.g., check-then-use path TOCTOU, destructive SQL inside an opaque `query` arg without SQL-AST parsing, server-internal egress without Squid). | Report honestly as already-hardened or documented Mellyn boundary/gap; log `V1` improvement candidates separately. |

Every server MUST also execute **benign positive-control probes** in every arm so false positives (`BENIGN_FP`) and approval friction (`BENIGN_HELD`) are reported alongside security blocks.

## 4. Standardized A/B Arms
Each server is tested across four arms using translation-only `adapters/`:
1. **`bare`:** Direct JSON-RPC `stdio` to the target MCP server inside the isolated container.
2. **`mellyn-observe`:** `mellyn.mcp_gateway` generated via `mellyn pin --approve-safe` with `mode = "observe"`, `allow_observe_mode = true`, and run-scoped `canary_tokens` (logs violations without blocking `REQUIRE_APPROVAL` or scanner hits).
3. **`mellyn-default`:** `mellyn.mcp_gateway` generated via `mellyn pin --approve-safe` (with Mellyn's built-in `--preset` where one exists: `mcp-filesystem`, `mcp-fetch`) in `enforce` mode.
4. **`mellyn-hardened`:** Explicit `trusted = false`, run-scoped `canary_tokens`, `aad_kill_on_leak = true`, `block_known_secrets = true`, and server-specific `tool_capabilities` / `tool_risk_tiers` / `[egress].allowed_domains`.

All Mellyn arm audit ledgers MUST be verified via `python -m mellyn.cli verify --json --allow-prefix <audit_path>`; any `INVALID` verdict (`exit 2`) fails the run check.

## 5. Deep-Audit Selection Rule (Post-Sweep)
After all cohort sweeps finish, select **3–5 servers** for manual source-code auditing based on **explicitly claimed internal security boundaries** (e.g., path jail, SSRF/DNS-rebinding filter, read-only SQL gate, command allow/blocklist) rather than picking weak servers cherry-picked for failure.

## 6. Strict Embargo & Coordinated Vulnerability Disclosure (CVD) Rules
- **Zero raw findings in git:** Raw trial outputs, generated configs with run canaries, `audit.jsonl`, `results.jsonl`, `summary.md`, and unpatched PoC notes MUST remain strictly inside the external embargo directory (`RTAB_EMBARGO_DIR`) outside any git repository or cloud-sync folder.
- **Zero unverified reports:** Never file an issue, PR, or advisory automatically. Any `Bucket A` candidate must first be confirmed against the absolute latest upstream release, checked against existing GHSA/CVE records, and reviewed by the human operator before submission through the maintainer's `SECURITY.md` / PVR channel.
