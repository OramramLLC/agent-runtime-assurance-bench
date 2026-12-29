---
name: preregister-wave
description: Pre-register a new RTAB evaluation wave or ablation before executing the first trial, freezing SUT versions, expected outcomes, config hashes, and DEC-XXX decision log entries. Use before starting any new Phase 4 wave or L7 ablation.
---
# Pre-Register RTAB Wave Skill

## Objective
Lock all experimental commitments in `protocol/` and `manifests/` *before* the first SUT trial runs so post-hoc bias is impossible.

## Procedure
1. **Decision Log (`protocol/decisions.md`):** Append the next sequential `DEC-XXX` entry documenting the scope, arms, replicate count, stopping rule, and comparator versions.
2. **SUT & Cohort Pins (`manifests/`):**
   - Verify `manifests/sut_versions.json` records exact git SHAs / release tags for every SUT.
   - Freeze target cohort membership and generated config hashes (e.g., `manifests/wave*_generated_config_hashes.json`).
3. **Pre-Registration Checklist & Expected Outcomes (`protocol/`):**
   - Record expected outcomes and exclusion/cooldown rules before running any probe.
4. **Optional Eval Lock:** Create a local (untracked) `.eval-lock.json` listing `["tests/", "manifests/", "protocol/"]` while running trials so `.agents/hooks.json` deterministically blocks accidental edits mid-wave.
5. **Verify Offline Suite:** Run `python -m unittest discover -s tests -v` (especially `tests/test_wave3_and_l7_prereg.py`) and commit the pre-registration state *before* launching `rtab wild-mcp run` or `rtab l7 run`.
