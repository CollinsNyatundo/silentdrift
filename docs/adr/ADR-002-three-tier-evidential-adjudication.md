# ADR-002: Three-Tier Evidential Adjudication Contract

- **Status:** Accepted
- **Context:** Traditional data quality tools output a binary `pass/fail` or silently coerce/clean bad records in place, erasing audit provenance for fintech and ML governance teams.
- **Decision:** Every batch evaluated by `SilentDriftFirewall` is adjudicated into one of three strict tiers bound to an immutable SHA-256 receipt:
  1. **`TIER_1_DETERMINISTIC`:** Clean batch (or 100% lossless, mathematically invertible deterministic repair available with zero ambiguity).
  2. **`TIER_2_PROBABILISTIC`:** Single-axis warning or bounded drift (e.g., float32 precision noise or moderate collision anomaly) requiring human/downstream review.
  3. **`TIER_3_HARD_REFUSAL`:** High-confidence structural corruption (inline CSV headers, `DDMMYY` key wipe, Year/Day swap partition bomb) or multi-signal synthetic-data signature. Hard-blocks warehouse load and MLflow training.
- **Consequences:** Eliminates silent data acceptance while giving risk officers and engineers an unambiguous, auditable contract.
