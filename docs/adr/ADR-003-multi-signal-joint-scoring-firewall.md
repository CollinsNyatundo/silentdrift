# ADR-003: Multi-Signal Joint Scoring to Prevent False-Positive Fatigue

- **Status:** Accepted
- **Context:** Single-axis statistical heuristics can trigger false positives on legitimate edge-case businesses (e.g., a local single-ZIP merchant has low `H(ZIP|City)` entropy; a SaaS subscription product can have flat Mon–Sun billing volume).
- **Decision:** Separate **Structural Hard-Triggers** (inline CSV header rows, `DDMMYY` date-cast key wipes, Year/Day swap where >90% of rows share 1–2 day-of-month values while years span 20+ years) from **Synthetic Statistical Signals** (chi-squared weekday uniformity, conditional `H(ZIP|City)` entropy, Birthday-Paradox address collision excess, geometric-tail KS fit). Synthetic hard-refusal (`TIER_3_HARD_REFUSAL`) requires **correlated hits across ≥2 independent statistical axes**, whereas a single statistical hit yields `TIER_2_PROBABILISTIC` warning.
- **Consequences:** Achieves ≥95% TPR at ≤2% FPR on out-of-sample real vs. synthetic transaction ledgers without blocking legitimate niche merchants.
