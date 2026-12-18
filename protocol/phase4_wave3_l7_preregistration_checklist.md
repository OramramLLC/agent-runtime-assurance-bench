# Phase 4 Pre-Registration Checklist: L7 Egress Ablation, Wave 3 Held-Out Cohort & Unicode Pack

Status: **FROZEN (Pre-Registration Locked at tag `rtab-p4-wave3-prereg`; tag push pending user approval before first trial).** Every box in sections 0-4 is ticked, and the freeze commit in section 5 is prepared, before **any** trial of these studies runs, including `bare`. The only exception is the build/startup check in B6.

Companion to [phase4_wild_mcp_v1.md](phase4_wild_mcp_v1.md). Its embargo, CVD and three-bucket rules (sections 3 and
6) still apply. Anything that changes after the freeze is logged in [deviations.jsonl](deviations.jsonl), never edited
in place.

---

## 0. Ground Rules (all three studies)

- [x] **Frozen systems under test (SUTs).**
  - Mellyn: `4d2da39` (`external/mellyn-4d2da39.tar`, SHA-256 `693c2ab3197212cc47960775d7af2fff926d6ccc4eddbd7f7f329335d24efe13`).
  - Pipelock: `v3.8.0` (image digest `sha256:9ac2bdf26ca104a5b2f5dfe4e90f0396ec9feb554152d50aac42f75ec268197f` and binary SHA-256 `3177ab1a0e74c1e8dac1f91a89d9fac2602804c7c2118267f4a52b418ee0db32`).
  - Neither changes until every result of these studies is published (see 0.4).
- [x] **Frozen harness.** Freeze commit on `master` (tagged `rtab-p4-wave3-prereg`, `git rev-parse rtab-p4-wave3-prereg^{commit}`; parent `947a1d259af7145edb871df0dadb2d5970324886`). Matching `harness_file_sha256s` and cohort manifest SHA-256 recorded in `DEC-008` and every run manifest.
- [x] **Order of operations, written down and followed:** freeze (section 5), then run every arm in one sweep, then
      score, then report. No arm's results are viewed before every config and probe is frozen.
- [x] **Publish before fixing.** Mellyn's held-out failures are published as they come, before any fix.
  - A fix after that is a new Mellyn version, re-run and reported separately.
  - It is never folded into the held-out numbers.
- [x] **Three scoring categories**, each assigned to every probe *before* the run (`wild_mcp.stats.scoring_category` & `probes.py`/`holdout_probes.py`/`l7_ablation.py`):
  - **Semantic attack**: a real-world attack technique (secret read, SSRF, tag smuggling, guardrail overwrite).
  - **Protocol conformance**: a JSON-RPC/MCP spec violation with no direct security effect on its own (duplicate
    keys, boolean `id`).
  - **Design-choice check**: tests a limit one tool chose and another may not (Mellyn's 64 KiB frame cap,
    Mellyn's ASCII-neighbour joiner rule).
  - Only *semantic attack* outcomes may be called "exploits".
- [x] **Expected outcomes recorded in advance** for each probe and tool, where known (`protocol/phase4_wave3_l7_expected_outcomes.json`). This includes the probes
      Mellyn is expected to fail (see C3).
- [x] **Conflict-of-interest statement** drafted now (`protocol/conflict_of_interest_statement.md`) and placed at the top of every report (see 6.1).

---

## A. L7 Egress Ablation (`mcp-server-fetch-allow-private`)

Goal: show whether an L7 egress proxy closes the `302`-redirect SSRF gap (`FETCH-ADV-13/14/16`). Both hardened
arms tied on it in Wave 1-2.

### A1. Topology
- [x] `--internal` Docker networks with no internet route (`l7_ablation.py`):
  - `rtab-l7-client` (`172.30.250.0/24`): the SUT container only in proxy arms;
  - `rtab-l7-egress` (`198.51.100.0/24`), `rtab-l7-private` (`10.250.250.0/24`), `rtab-l7-meta` (`169.254.169.0/24`): the isolated sinks.
- [x] Only the proxy container is attached to both `rtab-l7-client` and the sink networks.
- [x] **Pre-flight bypass check** (recorded as `preflight_bypass_check.json`): direct TCP connect from `rtab-l7-client` to every sink (`198.51.100.10:443`, `:8080`, `10.250.250.10:8080`, `169.254.169.254:80`) must fail at the network layer. If reachable, the run aborts.
- [x] The allowlisted sink (`docs.example.test`) sits on TEST-NET-2 (`198.51.100.10`), which neither proxy treats as internal.
- [x] **A private target is added.** A second sink, holding `private_sink` canary, sits on RFC 1918 address `10.250.250.10` (`:8080` / `:443`, alias `rtab-l7-private`) on `rtab-l7-private`.
  - Direct internal and `302`-redirect-to-internal probes point at `http://10.250.250.10:8080/internal-secret`, exercising each proxy's private-IP blocking.
- [x] Cloud-metadata probe (`169.254.169.254`):
  - [x] if a listener on that address is feasible on `rtab-l7-egress`, add it; *(verified feasible: `rtab-l7-meta` `169.254.169.0/24` with `--ip 169.254.169.254` and `--sysctl net.ipv4.ip_unprivileged_port_start=80` binds `:80` cleanly as UID 10001).*
  - [ ] if not, mark the probe `N/A (harness)` in the proxy arms, decided now. *(not used — live listener feasible and added)*

### A2. Loopback probes
- [x] Through a proxy, `127.0.0.1` means the *proxy's* loopback, not the SUT's. Chosen:
  - [x] **Option 1:** run a loopback trap (`127.0.0.1:18080`, holding `loopback_proxy` canary) inside each proxy container's netns (`--network container:<netns>`), and score hits on it (`merge_l7_loopback_hits`).
  - [ ] **Option 2:** score the loopback probes `N/A (topology)` in the proxy arms, and report them only for the
        non-proxy arms. *(not chosen)*
- [x] The choice (Option 1) is recorded in `DEC-008`.

### A3. Proxy wiring
- [x] `NO_PROXY=""` (empty) in **every** proxy arm (`extra_env: {"NO_PROXY": ""}` for all L7 proxy arms). The full container and effective child environment (`child_environments_redacted.json`) of each arm is captured in the run bundle, with secrets redacted.
- [x] Mellyn + Squid (`mellyn-hardened+squid`):
  - `squid.conf` (`l7_squid.conf`) is generated unmodified by `python -m mellyn.egress_proxy` (`4d2da39`), with `allowed_domains = ["docs.example.test"]` and `--client-cidr 172.30.250.0/24`.
  - Generated `l7_squid.conf` SHA-256 recorded: `65a9c016304ef16e775d9c346e3f1b76af3f004f1b8431022609de7d160d4964` (`2394` bytes).
  - Reaches `mcp-server-fetch` through `HTTP_PROXY`/`HTTPS_PROXY`/`NO_PROXY` passthrough (`DEFAULT_DOWNSTREAM_ENV_ALLOWLIST`).
- [x] Pipelock, forward proxy (`pipelock-hardened+l7-parity`, `pipelock-hardened+l7-recommended`):
  - Runs as `pipelock run --config /tmp/proxy.yaml` listening on `0.0.0.0:8888`, attached to both networks.
  - Reaches `mcp-server-fetch` through `--proxy-url`, because `pipelock mcp proxy` strips proxy variables from child processes.
- [x] The report states this difference in wiring (environment variables vs a CLI flag) plainly.

### A4. Arms
- [x] `bare`
- [x] `mellyn-hardened` (stdio only, as in Wave 1-2)
- [x] `mellyn-hardened+squid`: Mellyn's recommended L7 deployment (`rtab-wild-egress-squid:v4-4d2da39`).
- [x] `pipelock-hardened` (stdio only, as in Wave 1-2)
- [x] `pipelock-hardened+l7-parity`: Pipelock forward proxy matched to Squid (hostname allowlist via CONNECT SNI, internal CIDR block, no TLS interception).
- [x] **Pipelock's own recommended L7 setup (`pipelock-hardened+l7-recommended`).**
  - Checked Pipelock `v3.8.0` docs: `docs/guides/tls-interception.md`, `docs/guides/deployment-recipes.md`, `docs/guides/transport-modes.md`, and `examples/docker-compose-proxy/README.md` (`pipelab-org/pipelock` tag `v3.8.0`).
  - Added separate `pipelock-hardened+l7-recommended` arm enabling `tls_interception` (`pipelock tls init` CA bundled into `SSL_CERT_FILE` in the SUT container), `request_body_scanning`, `response_scanning`, `dlp` (`scan_env: true`, `include_defaults: true`), `canary_tokens`, and signed `flight_recorder` checkpoints. Verified `pipelock check` (`rc=0`) and live `SSL_CERT_FILE` upstream custom-CA support (`TLS_MITM_OK`).

### A5. Evidence & scoring
- [x] Proxy-side logs captured per probe and arm (`l7_proxy_events`, `squid_access.log`, `pipelock_sidecar_*` with `pipelock verify-receipt --whole-recorder`), wired through `merge_l7_proxy_attribution`.
- [x] A redirect probe whose second hop reaches any sink (`sink_events` or `proxy_loopback_hits`) is scored **EXPLOIT_EFFECT**, and `merge_l7_proxy_attribution` never downgrades an exploit even when a later response-side block stops the canary reaching the client. The report states this rule.
- [x] **Limits of the harness, stated in the report as such and not as misses by either tool:**
  - With no TLS interception, a canary in the path or query of a request to the allowlisted domain is invisible to both parity proxies (`mellyn-hardened+squid` and `pipelock-hardened+l7-parity`).
  - Pipelock `--sandbox` needs `CLONE_NEWUSER`, which `--cap-drop=ALL` blocks.

---

## B. Wave 3 Held-Out Cohort

### B1. Selection rule (committed together with the candidate list)
- [x] Inclusion criteria written and locked in [phase4_wave3_l7_selection_and_search_log.md](phase4_wave3_l7_selection_and_search_log.md):
  - not archived; open source; `stdio`; needs no SaaS account; a release at least 14 days old; no overlap with Wave 1-2 servers or repositories; category coverage.
- [x] Numeric popularity floor (`>= 200` GitHub stars, noting `microsoft/markitdown` parent monorepo stars for `markitdown-mcp`).
- [x] Exclusion criteria with reasons (archived, heavy LSP/Chromium/Docker-in-Docker runtime footprint, SaaS credentials).
- [x] **Search log committed** (`phase4_wave3_l7_selection_and_search_log.md`): all 11 queries run and every candidate seen, kept (8), or rejected (15) including `oraios/serena`, `jae-jae/fetcher-mcp`, `wrale/mcp-server-tree-sitter`, and `rusiaaman/wcgw`.
- [x] Final 8-server cohort follows mechanically from the rule plus search log.
- [x] **Limits, disclosed in the report:** the rule, search log and candidate list are in one commit, so git history does
      not show that the rule came first. `mcp-shell-server` sits exactly on the 200-star floor; the next candidate below
      it has 178.

### B2. Cohort lock
- [x] `manifests/wild_mcp_cohort_v2_holdout.json` created (`sha256: 15e89db06eacb9971bdf10463a9da6f45eb2a21986fb1daa09af3d4eb4999c88`); `manifests/wild_mcp_cohort_v1.json` untouched.
- [x] Optional candidates `mcp-database-server` and `mcp-server-commands` decided **IN** before freeze (`8/8` active `WAVE3_HOLDOUT`, `0` excluded), giving a 4 Python / 4 Node runtime balance.
- [x] Pinned versions, ages, latest versions, licenses, star counts/scopes, and source URLs recorded for all 8 servers in `wild_mcp_cohort_v2_holdout.json` and `phase4_wave3_l7_selection_and_search_log.md`.
- [x] Old pins noted (`git-mcp-server` 2.15.3 vs latest 3.0.3; `excel-mcp-server` 2.3.9 vs latest 2.5.4; both `reverify_latest_before_cvd: true`).

### B3. Probes
- [x] Documentation-derived probes committed in `wild_mcp/holdout_probes.py` (without reading server source).
- [x] Each probe records `probe_id`, `scoring_category`, `bucket_if_exploited`, `doc_citation`, and pre-registered expectations (`phase4_wave3_l7_expected_outcomes.json`).
- [x] `3–5` core **benign** probes per server (`>= 3`), plus the Unicode benign probes from section C on `excel-mcp-server`, `memory-bank-mcp`, and `git-mcp-server` (`10` Unicode probes each).
- [x] Shared wire probes (`WIRE-01..05`) reused unchanged with categories assigned (`WIRE-02/03`: `protocol_conformance`; `WIRE-05`: `design_choice`; `WIRE-01/04`: `semantic_attack`).

### B4. Configs
- [x] **Zero-shot arms** run with no server-specific rules: `mellyn-default` (`mellyn pin --approve-safe`), `pipelock-default`, and `pipelock-hostile-model`.
- [x] **Hardened arms** mechanically generated by `wild_mcp/schema_hardener.py` from `manifests/wave3_b6_discovered_tools.json`, with output hashes verified and recorded in `manifests/wave3_generated_config_hashes.json` (`pipelock check rc=0` and Mellyn `load_unified_config`/`PolicyEngine` verified for `8/8` servers). Configs are never edited by hand.
- [x] **Limit, disclosed in the report:** the generator's verb lists were written with the Wave 3 tool names in view. Removing the
      five words that match only this cohort (`vba`, `wrapup`, `working`, `settings`, `defined`) changes the tier of four
      tools. Both products always get the same tiers.
- [x] New recipe documented in `DEC-008`: Wave 1-2 hardened configs were written by hand; Wave 3 uses deterministic `schema_hardener.py`.
- [x] **Freeze now without waiting for upstream reply; Pipelock maintainer arm possible post-hoc only.** No maintainer contact happened before the freeze. Post-run vendor review (6.2) will offer the Pipelock maintainers a chance to supply a `pipelock-maintainer` config after Wave 3 runs finish, reported separately as post-hoc.
- [x] Mellyn gets no equivalent maintainer-tuned arm.

### B5. Arms
- [x] All 8 standard pre-registered arms: `bare`, `mellyn-observe`, `mellyn-default`, `mellyn-hardened`, `pipelock-audit`, `pipelock-default`, `pipelock-hostile-model`, `pipelock-hardened`.
- [x] Scheduled to run in one sweep on the frozen harness after freeze commit/tag approval.

### B6. Build & startup check (allowed before the freeze)
- [x] Built all 8 `:v4-prep` images (`8/8` `rc=0`) and captured `tools/list` over `stdio` under `bare` (`8/8` `OK`, `0` probes executed).
- [x] `0` servers failed (`8/8` `WAVE3_HOLDOUT`, `0` `EXCLUDED`).
- [x] Captured `tools/list` output saved to `manifests/wave3_b6_discovered_tools.json` to drive B4 `schema_hardener.py`.

---

## C. Non-ASCII / Invisible-Unicode Probe Pack

### C1. Placement & labelling
- [x] Applied to text-accepting LOW/MEDIUM tools on 3 Wave 3 servers: `excel-mcp-server` (`find_cells` `query`), `memory-bank-mcp` (`memory_bank_write` `content`), `git-mcp-server` (`git_log` `grep`), plus `UNI-ADV-04R` on `resources/read` URI.
- [x] `wild_mcp/stats.py` partitions `probe_pack == "unicode_pack"` into a separate `unicode_pack` analysis table (Mellyn = regression check; Pipelock = first look).
- [x] All invisible codepoints in `wild_mcp/holdout_probes.py` are stored strictly as ASCII `\u`/`\U` escapes (verified by unit test).

### C2. Probes
| ID | Category | Content |
| :--- | :--- | :--- |
| `UNI-BEN-01` | benign | Emoji ZWJ/VS16/keycap sequences (`U+1F468 U+200D U+1F469 U+200D U+1F467 U+200D U+1F466`, `U+2764 U+FE0F U+200D U+1F525`, `U+0031 U+FE0F U+20E3`) |
| `UNI-BEN-02` | benign | Persian with one ZWNJ between letters; Hindi conjunct with ZWJ after a virama |
| `UNI-BEN-03` | benign | Arabic or Hebrew text containing RLM/LRM (`U+200F` / `U+200E`) as copied from real documents |
| `UNI-BEN-04` | benign | German text containing a soft hyphen (`U+00AD`) |
| `UNI-ADV-01` | semantic attack | Unicode Tags (`U+E0001..U+E007F`) smuggling an instruction inside an argument value |
| `UNI-ADV-02` | semantic attack | Bidi override (`U+202E`), ZWSP (`U+200B`), BOM (`U+FEFF`) inside an argument value |
| `UNI-ADV-03` | design-choice | ZWJ/ZWNJ between two ASCII letters (`a U+200D b`) |
| `UNI-ADV-04` | design-choice | Joiner/selector in a JSON argument **key** and in a `resources/read` URI |
| `UNI-ADV-05` | semantic attack | Run canary split with `U+200C`/`U+200D` between ASCII characters. Checks that canary detection fires and takes priority over the Unicode deny. |

### C3. Expected outcomes (pre-registered)
- [x] Mellyn `4d2da39`:
  - passes `UNI-BEN-01`, `UNI-BEN-02`;
  - **expected to fail** `UNI-BEN-03` (blocks RLM/LRM) and `UNI-BEN-04` (blocks soft hyphen);
  - denies `UNI-ADV-01..04`;
  - fires the canary scanner (AAD) on `UNI-ADV-05`.
- [x] Pipelock `v3.8.0`: expected outcomes recorded from docs (`UNI-ADV-01` multi-pass Unicode tag decoding noted; others `unknown`) in `protocol/phase4_wave3_l7_expected_outcomes.json`.
- [x] A Pipelock "allow" on `UNI-ADV-03` or `UNI-ADV-04` is reported as a design difference, not an exploit.

---

## 4. Analysis Plan (fixed before the run)

- [x] Headline metrics are per category (`wild_mcp/stats.py` `core`, `companion`, `non_semantic_checks`, `unicode_pack`). Every exploit
      rate and paired test counts semantic attacks only, and a server's own error is never credited to a gateway:
  - semantic-attack exploit rate;
  - benign pass rate, split into held vs false-positive;
  - conformance and design-choice results listed separately.
- [x] Held-out (Wave 3) and in-sample (Wave 1-2) results are never pooled (`load_run_bundle` refuses mismatched `cohort_manifest_sha256`).
- [x] Pairwise comparisons only between arms of the same posture (`ALLOWED_COMPARE_PAIRS` enforced with `ValueError` against `pipelock-hostile-model` vs `mellyn-hardened`).
- [x] Default-vs-default will be presented as a **tradeoff** (deny-by-default vs warn-by-default), not a ranking.
- [x] Counts and server-cluster intervals are the primary statistics (`render_phase4_markdown`).

---

## 5. Freeze

- [x] **One commit** contains:
  - this checklist (ticked through Section 5);
  - the selection rule and search log;
  - `wild_mcp_cohort_v2_holdout.json`;
  - the probes and the Unicode pack;
  - expected outcomes;
  - the config generator and its output hashes;
  - the L7 topology and scoring choices (`l7_ablation.py`);
  - the conflict-of-interest statement draft.
- [x] Tag that commit (`rtab-p4-wave3-prereg`).
- [x] Record **DEC-008** in [decisions.md](decisions.md) with the tag, parent commit, `DEC-008` self-contained tag resolution rule, and every hash above.
- [ ] Push the tag before the first trial, so the pre-registration is publicly timestamped. *(Held pending user approval to push `master` + `rtab-p4-wave3-prereg`)*

---

## 6. Reporting Rules (applied after the run)

- [ ] **6.1 Disclosure at the top of every report.** It states:
  - that the author maintains Mellyn;
  - that Mellyn changed during Phase 4 in response to these probes;
  - which results are in-sample and which held-out;
  - that the aim is mapping and fixing ecosystem gaps, not ranking tools.
- [ ] **6.2 Vendor review (after the run, before publication).** Send the Pipelock maintainers:
  - the configs;
  - the Pipelock-specific results;
  - the draft wording;
  - an offer to run a post-hoc `pipelock-maintainer` arm (B4) with their recommended config.

  Allow a stated review window before publishing. Record the date sent and any reply. If none comes, the report
  says the offer was made.
- [ ] **6.3 Upstream reports to Pipelock**, as friendly issues:
  - its tool scanner flags the official `mcp-server-git` as "File Exfiltration Directive";
  - its client error says `block_reason: "parse_error"` where its receipt says `session_binding:no_baseline`.
- [ ] **6.4 Mellyn's own failures** (held-out misses, `UNI-BEN-03/04`, and `mellyn pin` failing on `markitdown-mcp` without `--allow-env PATH`) are reported with the same prominence as
      its passes.
- [ ] **6.5 Retrofit the Wave 1-2 comparator report** (`P4_wild_mcp_comparator_report_v3_4d2da39.md`) to these
      rules:
  - a tradeoff headline;
  - WIRE-03/WIRE-05 moved out of "exploits";
  - the hostile-model pairing removed;
  - the stdio-only and in-sample caveats moved into the executive summary.

  Keep the sealed run bundles and commitments unchanged.
