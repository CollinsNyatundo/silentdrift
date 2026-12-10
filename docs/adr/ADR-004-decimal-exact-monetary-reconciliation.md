# ADR-004: Decimal-Exact Monetary Reconciliation Over IEEE-754 Float

- **Status:** Accepted
- **Context:** Forensic inspection of `Sale_2019.bak` revealed that `Price_Each` was stored as IEEE-754 `float` with 32-bit `real` quantization noise (e.g., `999.989990234375` instead of `999.99`), causing sub-cent drift across `$34,492,035.97` in revenue.
- **Decision:** All golden-ledger monetary totals and chaos-benchmark ground truths are computed using Python `decimal.Decimal` (2-decimal quantization, `ROUND_HALF_UP`). Engine drift is reported both in exact USD cents and in basis points (`bps`).
- **Consequences:** Guarantees deterministic, order-independent financial reconciliation across DuckDB, Polars, and Pandas.
