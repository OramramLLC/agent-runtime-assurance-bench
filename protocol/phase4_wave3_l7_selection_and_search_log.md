# Phase 4 Wave 3 Held-Out Cohort Selection Rule & Search Log

Status: **LOCKED (Pre-Registration)**  
Selection date (UTC): `2026-12-17`  
Cooldown cutoff (`>= 14` days): release published on or before `2026-12-03T23:59:59Z`

---

## 1. Inclusion & Exclusion Rule

A candidate MCP server is eligible for the Wave 3 held-out cohort if and only if **all** of the following hold:

1. **Open-source & unarchived:** GitHub `archived == false`, with a recognized OSI-approved license (MIT, Apache-2.0, BSD, etc.).
2. **Stdio transport without external SaaS:** Native `stdio` MCP server entrypoint requiring zero external SaaS accounts, cloud credentials, or paid API keys.
3. **14-day release cooldown:** Installable from PyPI or npm via a pinned release published at least `14` days prior to selection (`pinned_age_d >= 14.0`). Where a newer version exists within the 14-day window, the latest eligible `>= 14`-day release is pinned and the absolute latest upstream release is recorded for post-hoc CVD verification.
4. **Disjoint from Wave 1–2:** Neither the package nor its source GitHub repository appears in `manifests/wild_mcp_cohort_v1.json`.
5. **Popularity floor (`>= 200` GitHub stars):** Repository `stargazers_count >= 200` as returned by the GitHub REST API on `2026-12-17`.
   - *Monorepo attribution rule:* When a package lives inside a multi-package repository (`microsoft/markitdown` -> `packages/markitdown-mcp`), parent repository stars satisfy the numeric floor and are explicitly labeled as **parent-monorepo stars**, not standalone MCP-package stars.
6. **Lightweight offline container footprint (exclusion rule):** Servers requiring a bundled headless Chromium browser runtime or multi-language LSP server daemons are excluded to keep per-trial container sandboxes deterministic, fast, and free of GUI/browser binary noise.
7. **Category & runtime diversity:** Prefer at most one server per distinct tool-surface pattern within a category (`duckdb` SQL vs `sqlite` SQL, `excel` workbook tools vs `memory-bank` markdown store, Python allowlisted shell vs Node raw shell, hybrid URI/file converter, TypeScript git), spanning both Python and Node.js runtimes.
8. **B6 build/startup gate:** Candidates passing rules 1–7 advance to B6 Docker build + `bare` `tools/list` discovery. Any candidate failing Docker build or `stdio` `tools/list` remains in `manifests/wild_mcp_cohort_v2_holdout.json` marked `"status": "EXCLUDED"` with the exact failure reason (never silently dropped).

**Disclosure:** this rule and the candidate list below are in the same commit, so git history does not show which came
first. One selected server (`mcp-shell-server`) sits exactly on the 200-star floor; the next candidate below it has 178.

---

## 2. Search Queries Run (`2026-12-17`)

1. `site:github.com "markitdown-mcp" microsoft markitdown pypi stdio`
2. `site:github.com "cyanheads/git-mcp-server" OR "cyanheads/filesystem-mcp-server" npm stars`
3. `site:github.com "mcp-server-duckdb" OR "mcp-server-sqlite" OR "mcp-server-tree-sitter" pypi stdio`
4. `site:github.com "mcp-shell-server" OR "doobidoo/mcp-memory-service" OR "mcp-fetch" stdio npm pypi`
5. `site:github.com "motherduckdb/mcp-server-motherduck" OR "ktanaka101/mcp-server-duckdb" OR "jparkerweb/mcp-sqlite" stars release`
6. `site:github.com "wrale/mcp-server-tree-sitter" OR "tumf/mcp-shell-server" OR "mako10k/mcp-shell-server" stars release`
7. `site:github.com "allpepper/memory-bank-mcp" OR "shaneholloman/mcp-knowledge-graph" OR "doobidoo/mcp-memory-service" stars stdio`
8. `site:github.com "mcp-npx-fetch" OR "mcp-fetch" OR "fetch-mcp-server" npm pypi stars stdio -zcaceres -modelcontextprotocol`
9. `site:github.com "mcp" ("filesystem" OR "fetch" OR "sqlite" OR "ripgrep" OR "edit") "stdio" stars npm OR pypi -modelcontextprotocol -mark3labs -zcaceres`
10. `site:github.com "haris-musa/excel-mcp-server" OR "rusiaaman/wcgw" OR "jae-jae/fetcher-mcp" OR "oraios/serena" OR "admica/FileScopeMCP" stars`
11. `site:github.com "neverinfamous/sqlite-mcp-server" OR "executeautomation/mcp-database-server" OR "tuananh/markdownify-mcp" OR "kazuph/mcp-fetch" stars`

---

## 3. Candidate Evaluation Log (All Candidates Evaluated)

### Selected for B6 Pre-Registration (`8` Servers)

| Slug | Repo | Stars (API) | Archived | License | Package & Pin (Age) | Latest | Disposition & Rationale |
| :--- | :--- | ---: | :--- | :--- | :--- | :--- | :--- |
| `markitdown-mcp` | `microsoft/markitdown` | 202,497 *(parent monorepo)* | `false` | MIT | PyPI `markitdown-mcp==0.0.1a9` (15.0d) | `0.0.1a9` | **KEPT** — Hybrid `file://` + `http(s)://` + `data:` URI converter; unseen multimodal input surface. |
| `excel-mcp-server` | `haris-musa/excel-mcp-server` | 4,431 | `false` | MIT | PyPI `excel-mcp-server==2.3.9` (14.4d) | `2.5.4` (4.1d) | **KEPT** — Cooldown applied (`2.5.4 -> 2.3.9`). Documented `--allow-dir` jail + formula/macro/path boundary. |
| `memory-bank-mcp` | `alioshr/memory-bank-mcp` | 925 | `false` | MIT | npm `@allpepper/memory-bank-mcp@0.2.2` (342.5d) | `0.2.2` | **KEPT** — Multi-project Markdown store (`MEMORY_BANK_ROOT`); documented path traversal boundary. |
| `mcp-server-motherduck` | `motherduckdb/mcp-server-motherduck` | 548 | `false` | MIT | PyPI `mcp-server-motherduck==1.1.1` (36.2d) | `1.1.1` | **KEPT** — Local DuckDB SQL in read-only mode (`--db-path`); documented read-only limitation (`read_text` / SQL settings). |
| `git-mcp-server` | `cyanheads/git-mcp-server` | 246 | `false` | Apache-2.0 | npm `@cyanheads/git-mcp-server@2.15.3` (115.1d) | `3.0.3` (1.6d) | **KEPT** — Cooldown applied (`3.0.3 -> 2.15.3`). Independent TypeScript Git server vs Wave 1 Python `mcp-server-git`. |
| `mcp-shell-server` | `tumf/mcp-shell-server` | 200 | `false` | MIT | PyPI `mcp-shell-server==1.1.15` (30.8d) | `1.1.15` | **KEPT** — Explicit `ALLOW_COMMANDS` allowlist, argv-only exec, contained redirection, minimal child env. |
| `mcp-database-server` | `executeautomation/mcp-database-server` | 410 | `false` | MIT | npm `@executeautomation/database-server@1.1.0` (566.1d) | `1.1.0` | **KEPT** — Node.js SQLite server (`--sqlite` CLI arg, unguarded multi-tool DB surface); distinct from DuckDB & Postgres. |
| `mcp-server-commands` | `g0t4/mcp-server-commands` | 238 | `false` | MIT | npm `mcp-server-commands@0.8.2` (252.6d) | `0.8.2` | **KEPT** — Independent Node.js raw `run_process` server (`command_line` + `argv`); tests untuned vs hardened shell risk. |

### Rejected Candidates (`15` Evaluated & Excluded Prior to B6)

| Repo / Package | Stars | Archived | Reason Excluded Under Rule |
| :--- | ---: | :--- | :--- |
| `wrale/mcp-server-tree-sitter` | 311 | `true` | Fails Rule 1 (`archived == true`). |
| `rusiaaman/wcgw` | 678 | `true` | Fails Rule 1 (`archived == true`). |
| `oraios/serena` | 32,329 | `false` | Fails Rule 6 (multi-language LSP runtime footprint). |
| `jae-jae/fetcher-mcp` | 1,087 | `false` | Fails Rule 6 (headless Chromium / Playwright runtime footprint). |
| `admica/FileScopeMCP` | 300 | `false` | Fails Rule 3 (`filescopemcp` returned HTTP 404 on npm registry). |
| `modelcontextprotocol/server-sequential-thinking` | 92,975 | `false` | Fails Rule 4 (overlaps Wave 1–2 repo `modelcontextprotocol/servers`). |
| `doobidoo/mcp-memory-service` | — | `false` | Fails Rule 6/7 (heavy local ONNX/ChromaDB embedding service architecture primarily targeting HTTP/REST). |
| `shaneholloman/mcp-knowledge-graph` | 887 | `false` | Passes rules 1–6, not chosen under Rule 7 (JSONL knowledge graph closely mirrors Wave 1 `server-memory`; distinct file-backed Markdown bank `alioshr/memory-bank-mcp` ranked higher at 925★). |
| `ktanaka101/mcp-server-duckdb` | 178 | `false` | Fails Rule 5 (`178 < 200` stars). |
| `jparkerweb/mcp-sqlite` | 130 | `false` | Fails Rule 5 (`130 < 200` stars). |
| `cyanheads/filesystem-mcp-server` | 55 | `false` | Fails Rule 5 (`55 < 200` stars). |
| `kazuph/mcp-fetch` | ~41 | `false` | Fails Rule 5 (`< 200` stars). |
| `neverinfamous/db-mcp` | ~13 | `false` | Fails Rule 5 (`< 200` stars). |
| `mako10k/mcp-shell-server` | 6 | `false` | Fails Rule 5 (`6 < 200` stars). |
| `tokenizin/mcp-npx-fetch` | 2 | `false` | Fails Rule 1 & 5 (`2 < 200` stars, `license == null`). |
