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

## v0.2.x — Schema-Agnostic Fintech Engine, Vectorization & Live PyPI Release (Current: v0.2.3)
- [x] Schema-agnostic column inference (`ColumnMapping` + `resolve_columns`) for arbitrary fintech/banking schemas (`amt`, `trans_num`, `txn_id`, `created_at`, normalized `city`/`state`/`zip`/`street`, 4-part `Apt`/`Suite` addresses, ISO-8601 `T`/`Z` timestamps).
- [x] Zero-regex Polars vectorization (`0.92s/1M` desktop, `1.83s/1M` 2-vCPU Colab).
- [x] CLI `silentdrift create-key`, `silentdrift serve`, and zero-config out-of-the-box `silentdrift benchmark`.
- [x] `250,000`-row sync API ceiling + `POST /v1/validate/json` strict `extra="forbid"` DTO + 23/23 tests & 100% test-to-doc parity.
- [x] Published to PyPI (`pip install silentdrift`) and verified live on 7 real Hugging Face & public datasets (100% TPR / 0.0% FPR).
- [x] Complete 4-view standalone static Compliance & Leaderboard Web Console (`web/` + `web/data/`).

## v0.3.0 — Warehouse Connectors & Compressed Binary Support
- [ ] Compressed SQL Server `.bak` (`WITH COMPRESSION` / LZ77) streaming decoder.
- [ ] Live PostgreSQL `COPY`, ClickHouse, Snowflake, and BigQuery chaos benchmark targets.
- [ ] Optional OR-Tools CP-SAT deterministic primary-key recovery plugin for mangled monotonic keys.

## v0.4.0 — Continuous Governance & Ecosystem
- [ ] GitHub Action (`uses: CollinsNyatundo/silentdrift-action@v1`) for PR-level dataset & migration forensics.
- [ ] OpenTelemetry OTLP native exporter + Prometheus metrics endpoint (`/metrics`).
- [ ] Community pathology registry for real-world financial and healthcare ETL failure signatures.
