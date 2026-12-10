# SilentDrift Open-Source Roadmap

## v0.1.0 — Core Forensics, Chaos Benchmark & Firewall (Current Release)
- [x] Complete 6-document engineering spec (`docs/01-PRD.md`..`06-IMPLEMENTATION-PLAN.md`), 75-Vulnerability Security Framework, and 5 ADRs.
- [x] Zero-SQL binary MTF/MDF extractor for uncompressed SQL Server `.bak` files (`Sale_2019.bak` Case Study #1).
- [x] Deterministic 5-pathology chaos mutator (`year_day_swap`, `ddmmyy_key_wipe`, `float32_quantization`, `inline_headers_nulls`, `synthetic_fingerprints`).
- [x] Live Cross-Engine Silent-Corruption Chaos Benchmark grading **DuckDB**, **Polars**, and **Pandas**.
- [x] Streaming `O(N)` Data-Forensics Refusal Firewall with 3-Tier Evidential Adjudication (`TIER_1_DETERMINISTIC`, `TIER_2_PROBABILISTIC`, `TIER_3_HARD_REFUSAL`) and SHA-256 immutable receipts.
- [x] Hardened FastAPI sidecar (hashed API keys, scoped RBAC, BOLA isolation, rate limiting, security headers, redacted logs).
- [x] MLflow pre-training gate + `dlt`/Airflow pipeline adapter.
- [x] Static-exportable Compliance & Cross-Engine Leaderboard Web UI (`web/`).

## v0.2.0 — Warehouse Connectors & Compressed Binary Support
- [ ] Compressed SQL Server `.bak` (`WITH COMPRESSION` / LZ77) streaming decoder.
- [ ] Live PostgreSQL `COPY`, ClickHouse, Snowflake, and BigQuery chaos benchmark targets.
- [ ] Optional OR-Tools CP-SAT deterministic primary-key recovery plugin for mangled monotonic keys.

## v0.3.0 — Continuous Governance & Ecosystem
- [ ] GitHub Action (`uses: CollinsNyatundo/silentdrift-action@v1`) for PR-level dataset & migration forensics.
- [ ] OpenTelemetry OTLP native exporter + Prometheus metrics endpoint (`/metrics`).
- [ ] Community pathology registry for real-world financial and healthcare ETL failure signatures.
