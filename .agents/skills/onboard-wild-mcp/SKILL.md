---
name: onboard-wild-mcp
description: Onboard a new wild MCP server into RTAB Phase 4 with pinned Docker constraints, isolated networking, cohort cooldown metadata, and offline harness verification. Use when adding servers to a wild-MCP cohort or holdout set.
---
# Onboard Wild MCP Server Skill

## Objective
Add a wild MCP target server reproducibly without breaking container isolation, dependency pinning, or comparator impartiality.

## Procedure
1. **Pin Dependencies (`docker/wild_mcp/constraints/`):** Create a pinned constraints file (`<server>.txt`) with exact versions and no floating ranges.
2. **Container Isolation (`docker/wild_mcp/`):**
   - Use `--network none` for local-only servers.
   - Use `--internal` (`rtab-wild-internal`) with zero internet route and in-network mock sink (`rtab-wild-sink`) for network-capable servers.
3. **Cohort Manifest (`manifests/wild_mcp_cohort_*.json`):** Record exact repo/package pin, transport (`stdio`), capability category, and 14-day cooldown metadata.
4. **Equivalent-Intent Configs (`wild_mcp/configs.py` & `wild_mcp/pipelock_configs.py`):** Verify parity across Mellyn and Pipelock arms; never add SUT-favoring shortcuts in `adapters/`.
5. **Test & Verify:** Run `python -m unittest tests/test_wild_mcp_harness.py tests/test_wild_mcp_stats.py -v` and confirm zero embargo leaks.
