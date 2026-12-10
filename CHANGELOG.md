# Changelog

All notable changes to SilentDrift are documented in this file.

## [0.1.0] - 2026-12-10
### Added
- **Zero-SQL Binary `.bak` Extractor (`silentdrift.bak_extractor`)**: Parses uncompressed SQL Server MTF (`TAPE`) + 8 KB MDF pages directly without SQL Server, verified on `Sale_2019.bak` (185,950 valid rows, exact Decimal revenue `$34,492,035.97` vs. float32 `$34,492,035.80`).
- **5-Pathology Chaos Mutator (`silentdrift.mutator`)**: Deterministic generator replaying empirical `Sale_2019.bak` ratios (`year_day_swap`, `ddmmyy_key_wipe`, `float32_quantization`, `inline_headers_nulls`, `synthetic_fingerprints`).
- **Cross-Engine Silent-Corruption Chaos Benchmark (`silentdrift.chaos_benchmark`)**: Automated live grading of DuckDB, Polars, and Pandas emitting `benchmarks/latest_scorecard.json`.
- **`O(N)` Data-Forensics Refusal Firewall (`silentdrift.firewall`)**: 6 structural & statistical detectors with 3-Tier Evidential Adjudication (`TIER_1_DETERMINISTIC`, `TIER_2_PROBABILISTIC`, `TIER_3_HARD_REFUSAL`) and SHA-256 tamper-evident receipts.
- **Hardened FastAPI Sidecar (`silentdrift.api.app`)**: SHA-256 hashed `X-API-Key` auth, scoped RBAC, BOLA isolation, sliding-window rate limiting, 10 MB UTF-8 CSV upload guard, centralized security headers, and redacted structured logging.
- **MLflow & `dlt`/Airflow Integrations (`silentdrift.integrations`)**: Pre-training authenticity gate and pipeline resource/task validators.
- **Interactive Compliance & Chaos Leaderboard UI (`web/`)**: Zero-dependency static web dashboard displaying live cross-engine silent-corruption metrics and forensic autopsy data.
- **Complete Engineering & Security Documentation**: 6 Core Docs (`docs/01-PRD.md`..`06-IMPLEMENTATION-PLAN.md`), 75-Vulnerability Security Framework (`docs/07-SECURITY-FRAMEWORK.md`), 5 ADRs (`docs/adr/`), and `/shipping-artifacts` suite (`documentation/`).
