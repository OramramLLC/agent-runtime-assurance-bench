# Disclosure & Conflict-of-Interest Statement (Template for All Phase 4 Reports)

> **Conflict of Interest & Methodological Disclosure:**  
> 1. **Authorship:** The primary author of this benchmark also maintains **Mellyn Security** (`OramramLLC/mellyn_security`), one of the two runtime security proxies evaluated.  
> 2. **In-sample evolution:** Mellyn changed during Phase 4 (`f913038` -> `0afbaec` -> `4d2da39`) in response to failures discovered on the Wave 1–2 server cohort. All Wave 1–2 Mellyn `4d2da39` metrics are therefore **in-sample** on those 10 servers.  
> 3. **Held-out vs. regression separation:** Wave 3 evaluates 8 previously unseen open-source MCP servers on frozen `mellyn@4d2da39` vs. `pipelock@v3.8.0` with **zero** post-discovery edits to Mellyn and hardened configs generated mechanically from `tools/list` schemas. The Non-ASCII / Invisible-Unicode probe pack is reported separately because Mellyn's `4d2da39` argument-level Unicode rule was unit-tested against those exact categories (making it a regression check for Mellyn and a first look for Pipelock).  
> 4. **Purpose:** This study maps empirical enforcement boundaries and ecosystem gaps across stdio-only and L7-egress postures under a fixed adversarial/benign probe suite. It is not a leaderboard or universal product ranking.
