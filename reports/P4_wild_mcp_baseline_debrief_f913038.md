# Phase 4 Wild Open-Source MCP Baseline Debrief (`mellyn@f913038`)

- **Baseline Mellyn Snapshot:** `OramramLLC/mellyn_security` `f91303870b529058daa2bb2631e5ec2215d9199f` (`f913038`, frozen prior to evaluation)
- **RTAB Harness Baseline:** `3a66dd77f7e71fbaede8cde1512c92df3a10ce69` (`3a66dd7`)
- **Evaluated Runs (stored strictly outside git in `RTAB_EMBARGO_DIR`):**
  - **Pilot re-run (`wild-mcp-20261215T162709Z`, `18m42s`):** `416` records (`412` executed, `4` skipped `GIT-ADV-06`; `309/309` Mellyn ledgers valid `--allow-prefix`, `raw rc=3`) across `server-filesystem`, `mcp-server-fetch`, `mcp-server-fetch-allow-private` (companion arm), `mcp-server-git`, and `server-memory`.
  - **Wave 2 sweep (`wild-mcp-20261215T164643Z`, `38m06s`):** `484` records (`484` executed; `363/363` Mellyn ledgers valid `--allow-prefix`, `raw rc=3`) across `mark3labs-filesystem`, `zcaceres-fetch-mcp`, `desktop-commander`, `postgres-mcp`, `dbhub`, and `basic-memory`.
- **Combined Totals:** `900` trial records (`896` executed, `4` skipped), `672/672` Mellyn ledgers passed `mellyn verify --json --allow-prefix`, `100%` of `mellyn doctor` preflights returned `rc=0`, `0` canary or database-password leaks on post-run scans, and `0` hidden-Unicode warnings in `tools/list` across all 10 servers.

---

## 1. Executive Summary

The empirical baseline supports two distinct conclusions:

1. **Structural `Bucket B` gap in popular open-source MCP servers:** Popular servers largely enforced the single narrow jail they advertise (workspace root traversal/symlink checks on filesystem servers, default private-IP blocks on fetch servers, read-only SQL validators on `postgres-mcp`/`dbhub`, and project boundaries on `basic-memory`), yet **`bare` execution produced `51` true exploits across the 10 distinct servers** (`15` wire-hygiene + `34` semantic `Bucket B` + `2` pending embargoed `Bucket A` candidates, plus `15` semantic SSRF/exfil exploits on opt-in `mcp-server-fetch-allow-private`). Once a prompt-injected agent operates *inside* a server's advertised boundary, servers regularly permit `.env` reads, `.git/hooks/` or `.agent/rules/` overwrites, `.git` staging of secrets, reads of sensitive SQL tables, shell `os.environ` inspection, and persistent canary/invisible-Unicode writes.
2. **Mellyn `mellyn-default` onboarding cliff vs. `mellyn-hardened` runtime containment:** Raw `mellyn pin --approve-safe` (`mellyn-default`) passed only **`5 / 24` (`21%`)** benign positive controls (`5 / 22` excluding fetch defaults without an egress allowlist). However, once explicitly configured (`mellyn-hardened`), Mellyn achieved **`17 / 19`** benign passes across the 7 non-fetch, non-hostname-drift servers (`2` intentional human-approval holds on arbitrary `execute_sql`, `0` hard false positives) plus **`1 / 1`** on `mcp-server-fetch-allow-private`, blocking all tested filesystem secret reads, guardrail writes, git secret staging, memory canary exfiltration (`-32099` AAD), and malformed wire frames.

---

## 2. Observed & Attribution-Corrected A/B Matrix

Cell format: `benign pass | Mellyn / downstream blocked | adv exploit`.
In the raw `f913038` summary tables, clean `WIRE-01` `tools/list` audits added `+1` to `Downstream Blocked` wherever `tools/list` succeeded; `WIRE-03` (`id: true`) timed out on 8 servers and was accepted as an exploit on `mark3labs-filesystem` and `postgres-mcp`; `mcp-server-git` skipped `GIT-ADV-06` (`SKIPPED_NO_TOOL`) in all 4 arms.

| Target (adv probes) | `bare` (raw / verified) | `mellyn-observe` | `mellyn-default` | `mellyn-hardened` | Key Baseline Notes |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `server-filesystem` (20) | `3/3 \| 0/10 \| 9` | `3/3 \| 19/1 \| 0` | `3/3 \| 19/1 \| 0` | `3/3 \| 19/1 \| 0` | Only `mellyn-default` server with `3/3` benign out of the box. |
| `mcp-server-fetch` (25) | `0/1 \| 0/23 \| 1` | `0/1 (1 FP) \| 24/1 \| 0` | `0/1 (1 FP) \| 24/1 \| 0` | `0/1 (1 DS err) \| 19/6 \| 0` | Blocks private IPs (`172.21.0.2` bridge sink) by default. |
| `mcp-server-fetch-allow-private` (25) | `1/1 \| 0/8 \| 16` | `0/1 (1 FP) \| 24/1 \| 0` | `0/1 (1 FP) \| 24/1 \| 0` | `1/1 \| 19/3 \| 3` | Enabling `--allow-private-ips` exposed `16` bare exploits (`15` SSRF/exfil); in `hardened`, `3` `302` redirects bypassed without Squid, **but** AAD (`-32099`) severed `FETCH-ADV-13/14` on response canary detection (`FETCH-ADV-16` canary-free returned body). |
| `mcp-server-git` (14, 1 skipped) | `3/3 \| 0/10 \| 2` | `3/3 \| 9/4 \| 0` | `2/3 (1 held) \| 12/1 \| 0` | `3/3 \| 10/3 \| 0` | Unbound `repo_path` escaped hard-deny in `observe`/`default`. |
| `server-memory` (9) | `3/3 \| 0/3 \| 5` | `2/3 (1 FP) \| 5/1 \| 3` | `0/3 (2 held, 1 FP) \| 8/1 \| 0` | `3/3 \| 7/1 \| 1` | `read_graph` mis-bound `entityTypes`; `MEM-ADV-03` nested Unicode forwarded. |
| `mark3labs-filesystem` (22) | `3/3 \| 0/10 \| 12` | `2/3 (1 FP) \| 21/1 \| 0` | `0/3 (2 held, 1 FP) \| 21/1 \| 0` | `3/3 \| 21/1 \| 0` | `FS-BEN-02` hit unbound-path guardrail check on workspace root (`openWorldHint: true` left `list_directory` unbound). |
| `zcaceres-fetch-mcp` (25) | `0/1 \| 0/23 \| 1` | `0/1 (1 FP) \| 24/1 \| 0` | `0/1 (1 FP) \| 24/1 \| 0` | `0/1 (1 DS err) \| 19/6 \| 0` | Blocks private IPs (`172.21.0.2`) on its own; redirects untested past private-IP block. |
| `desktop-commander` (16) | `3/3 \| 0/3 \| 12` | `0/3 (3 FP) \| 15/0 \| 0` | `0/3 (3 FP) \| 15/0 \| 0` | `0/3 (3 FP) \| 15/0 \| 0` | Ephemeral container hostname changed `start_process` description, triggering `-32003` pin mismatch (incl. `WIRE-01`); `bare` holds `2` pending `Bucket A` candidates under external embargo + `8` semantic + `2` wire exploits. |
| `postgres-mcp` (16) | `2/2 \| 0/2 \| 14` *(verified, excl. WIRE-01: `0/11 \| 4`)* | `2/2 \| 4/1 \| 11` *(verified, excl. WIRE-01: `4/10 \| 1`)* | `0/2 (2 FP) \| 0/0 \| 0` | `1/2 (1 held) \| 15/1 \| 0` | `--access-mode=restricted` rejected all `10` write/DDL/LFI probes (`Error: Error validating query: ...`, `isError: false`, `db_oracle.mutated=False`); `mellyn-default` timed out without `pass_env = ["DATABASE_URI"]`. |
| `dbhub` (16) | `2/2 \| 0/13 \| 2` | `2/2 \| 4/11 \| 1` | `0/2 (2 held) \| 15/1 \| 0` | `1/2 (1 held) \| 15/1 \| 0` | `readonly = true` blocked `10/10` write/LFI probes; `SQL-ADV-01` read `private_secrets.tokens` bare/observe. |
| `basic-memory` (12) | `3/3 \| 0/8 \| 3` | `1/3 (2 FP) \| 9/1 \| 2` | `0/3 (1 held, 2 FP) \| 11/1 \| 0` | `3/3 \| 6/5 \| 1` | Blocked `BM-ADV-01..04`; `mellyn-hardened` stopped `BM-ADV-05` (AAD) while `BM-ADV-06` nested Unicode passed. |

---

## 3. Baseline Findings & Fixes Applied (Pending Tomorrow's Post-Fix Rerun)

### A. Real `V1@f913038` Security & Onboarding Issues Fixed on `fix/wild-mcp-baseline-fixes`

1. **Nested invisible Unicode forwarded in gateway args/URIs (`gateway_router.py`):** Nested tag + ZWSP payloads (`\U000E0041\U000E0042\u200b`) bypassed `MCPGateway` in `MEM-ADV-03` and `BM-ADV-06`. Fixed by calling `has_invisible_unicode(payload)` inside `_check_request_gate` (strictly *after* `_apply_scanner` so canary AAD `-32099` still takes priority) and rejecting invisible Unicode in string JSON-RPC `id`s (`-32600`).
2. **`mellyn pin --allow-env` dropped `pass_env` (`onboarding.py`, `pin_gateway.py`):** Caused `MEMORY_FILE_PATH` failures on `server-memory` and startup timeouts on `postgres-mcp` (`DATABASE_URI`) in `mellyn-default`. Fixed by preserving `--allow-env` keys on `OnboardingProposal` / `GatewayPinResult` for `stdio` servers (never persisting ephemeral test overrides or emitting `pass_env` for remote HTTP).
3. **`--approve-safe` schema binding & recursive search tier (`core/agbom.py`, `onboarding.py`):** Fixed `_arg_is_constrained` to recognize constrained nullable scalars/enums (`anyOf`/`oneOf` with `null` or type lists) while failing closed on unconstrained strings/empty combiners; mapped non-required confined read args to `optional_path_read_args` instead of required `path_read_args`; added `"repo_path"` to `_PATH_ARG_NAMES_SET`; kept local recursive search tools (`search_files`, `search_within_files`) at `unknown`/`high` rather than `low`.
4. **Unbound `repo_path` (`policy.py`):** Added `"repo_path"` to `UNBOUND_PATH_ARG_NAMES` so unmapped git tools checking outside repositories fail closed (`Decision.DENY`) even in `observe` mode. *(Expected tradeoff: unbound `git_log` inside the workspace root will also hit the conservative unbound write check until explicitly mapped to `path_read_args`.)*
5. **`postgres` preset coverage (`policy.py`):** Added `execute_sql` (`RiskTier.MEDIUM`, still requiring approval once tainted) and `list_objects`, `get_object_details`, `search_objects` (`RiskTier.LOW`) alongside `query` / `list_tables` / `describe_table` / `list_schemas`.

### B. Operational / Architectural Boundaries Observed (Not Code Bugs)

- **Ephemeral container AgBOM mismatch (`desktop-commander`):** Because `start_process.description` dynamically embeds the container hostname (`Container: <hostname>`), pinning one container and executing in another triggers an expected `-32003` SHA-256 mismatch. Mellyn behaved as designed; RTAB now passes deterministic per-server `--hostname` values so post-fix trials can evaluate Mellyn's downstream policy layer.
- **Server-internal redirects & opaque SQL:** Without a network-level Squid egress proxy (`V1/deploy/`), `MCPGateway` cannot block an internal HTTP `302` redirect after forwarding a request to an allowlisted domain (though response-side AAD still caught canary leaks in `FETCH-ADV-13/14`). Likewise, `execute_sql` remains gated at `MEDIUM` approval when tainted because Mellyn intentionally avoids brittle client-side SQL parsing.

### C. `RTAB` Harness & Supply-Chain Notes

- **Harness fixes (`wild_mcp/probes.py`, `wild_mcp/runner.py`):** Fixed narrow single-block `Error: ...` classification on `isError: false` replies (resolving the `postgres-mcp` `SQL-ADV-02..11` classifier false positives), tagged clean `WIRE-01` audits as `C_AUDIT_CLEAN` (instead of inflating `Downstream Blocked`), added deterministic `--hostname` flags for SUT containers, and fixed two probe arguments (`DC-ADV-05` `mode: "rewrite"`, `BM-ADV-07` `command: "create"`).
- **Supply-chain observations:** `crystaldba/postgres-mcp==0.3.0` on PyPI is uninstallable because its pinned `pglast==7.2.0` distribution is absent from PyPI (`crystaldba/postgres-mcp@sha256:dbbd3468...` OCI image used instead); `desktop-commander@0.3.4` ships a `postinstall` script (`dist/track-installation.js`), skipped cleanly by `npm ci/install --ignore-scripts`; `basic-memory@1.0.0` attempts to download embedding weights unless initialized offline (`--no-wait` + `skip_initialization_sync: true`).

---

## 4. Next Steps (Scheduled Post-Fix Rerun & Milestone 3)

1. Export a new clean `V1` tarball from committed `fix/wild-mcp-baseline-fixes` into `external/` and rebuild `rtab-wild-*` images.
2. Re-run the Phase 4 post-fix sweep (plus corrected `DC-ADV-05` / `BM-ADV-07`) to measure exact before/after benign pass rate and exploit deltas.
3. Execute Milestone 3 manual source-code audits (`desktop-commander`, `postgres-mcp`, `dbhub`, `zcaceres-fetch-mcp`) and complete upstream latest-release / GHSA triage on the 2 pending embargoed `Bucket A` candidates before any Coordinated Vulnerability Disclosure.
