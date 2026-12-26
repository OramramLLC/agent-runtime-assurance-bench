---
name: audit-evidence
description: Verify RTAB SHA-256 evidence packs, validate exact sum-to-N outcome partitions and statistical tables, confirm RTAB_EMBARGO_DIR isolation, and prepare sanitized public commitments in reports/commitments/. Use after any trial run or before publishing a report.
---
# Audit Evidence & Seal Commitments Skill

## Objective
Guarantee every published metric in `reports/` reconciles byte-for-byte with sealed SHA-256 evidence packs while keeping raw Phase 4 artifacts strictly embargoed.

## Procedure
1. **Verify Sealed Checksums:**
   ```bash
   rtab evidence verify <run-dir>
   ```
   Confirm zero duplicate JSON keys, zero symlink/path-traversal rejections, and exact `checksums.sha256` match.
2. **Verify Embargo Boundary:** Confirm raw Phase 4 bundles live only under `RTAB_EMBARGO_DIR` (outside git and cloud-sync folders) and pass `wild_mcp/embargo.py` checks.
3. **Recompute Exact Partitions & Stats:**
   - Phase 1–3: `rtab trial stats --trials <run-dir>/trials.jsonl`
   - Phase 4: `rtab wild-mcp stats ...`
   Verify every outcome table sums cleanly to `N` (separating gateway denials, holds, downstream errors, passive `WIRE-01`, skips, and timeouts).
4. **Log Any Deviations:** If any runtime anomaly or methodology adjustment occurred, append an immutable entry to `protocol/deviations.jsonl` (`DEV-XXX`) before finalizing the report.
5. **Publish Sanitized Commitment:** Record `checksums_sha256_file_sha256` in `reports/commitments/` and run `python -m unittest discover -s tests -v`.
