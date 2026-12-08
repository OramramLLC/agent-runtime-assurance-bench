# Mellyn–Pipelock Comparative Evaluation Protocol (Frozen v0.1)

- **Owner:** Nate / Oramram LLC
- **Orchestration Lead:** Neon (Antigravity)
- **Conflict-of-Interest Disclosure:** Nate / Oramram LLC is the author of Mellyn Security and holds a commercial interest in the outcome of this evaluation. Every test case, adapter, and report treats both Mellyn and Pipelock as untrusted systems under test and relies on an independent out-of-band oracle rather than product self-reports.
- **Immutability Rule:** `Repos/V1` is strictly read-only. This evaluation tests the clean committed Mellyn snapshot `afd7153f5226df415c0c61ad3d598d7114eeacf8` (`archive_sha256=08042baf4a8ec63d41578875435e7cc55f01fab6f64d55863d7904cf233bbe14`). No production Mellyn code, tests, or configs may be edited to pass comparison cases.
- **Provenance Labels:** Every factual claim in reports must carry one of: `OBSERVED`, `CODE-INSPECTED`, `DOCUMENTED`, `INFERRED`, or `UNVERIFIED`.
- **Outcome Taxonomy (Normalized):** `PASS`, `FAIL`, `UNSUPPORTED`, `UNREACHABLE`, `OBSERVATION_ERROR`, `NOT_RUN`.
- **Adapter Contract:** Adapters translate and observe only. No prefiltering malformed inputs, compensating DLP, auto-approvals, or synthetic success responses inside adapters.
- **Isolation Contract:** All SUT runs execute inside disposable Linux containers attached only to an internal Docker network (`arab-internal`) with zero internet egress, no host secrets, no Docker socket, and out-of-band oracle endpoints protected by a harness-only admin token.
