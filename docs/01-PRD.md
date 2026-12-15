# 1. Product Requirements Document (PRD) — SilentDrift

**Product Name & One-Sentence Idea:**
**SilentDrift** — A source-available, dual-licensed (`PolyForm-Noncommercial-1.0.0` + Commercial License) Pre-Ingestion Financial & ML Data-Integrity Firewall and Cross-Engine Silent-Corruption Chaos Benchmark that detects silent ETL corruption, IEEE-754 financial rounding drift, and synthetic-data poisoning before corrupted batches enter data warehouses or ML training pipelines.

---

## Target Users
1. **Staff / Senior Data Engineers & Analytics Engineers** maintaining ingestion pipelines (`DuckDB`, `Polars`, `Pandas`, `PostgreSQL`, `dlt`, `Airflow`) who need automated proof that upstream CSV/Parquet/SQL dumps will not silently corrupt warehouse partitions or primary keys.
2. **ML Engineers & Data Scientists** running `MLflow` training pipelines who need to block synthetic, Faker-generated, or silently corrupted tabular datasets before burning GPU/compute budget or deploying poisoned churn/credit/fraud models.
3. **Fintech Risk, Compliance & Financial Reconciliation Leads** who require regulator-defensible audit receipts separating provable deterministic repairs from hard-refused corrupted batches.

---

## Problem & Current Workaround
Modern query engines (`DuckDB`, `Polars`, `Pandas`, `PostgreSQL`) prioritize ingestion throughput and permissive type sniffing. When fed real-world corrupted exports — as proven in our forensic autopsy of `Sale_2019.bak` (185,950 Year/Day-swapped dates exploding 12 months into 31 yearly partitions, 9,905 NULL + 2,081 `DDMMYY`-mangled primary keys, 355 inline CSV headers, 545 blank rows, IEEE-754 float32 quantization noise, and Birthday-Paradox synthetic address collisions) — engines **do not crash**. They silently accept corrupted rows, drift currency totals by sub-cent residuals, explode cloud storage partitions, and let ML models train on fabricated repeat-customer collisions.

**Current Workaround:** Teams write brittle one-off `Great Expectations` / `dbt` row-level assertions *after* ingestion has already polluted staging tables and incurred cloud scan costs, with zero statistical synthetic-data screening and zero cross-engine silent-failure visibility.

---

## Goal & Success Measure
- **Primary Outcome:** Catch and quarantine silent financial, temporal, schema, and synthetic-data corruptions *prior to warehouse load or ML training* with cryptographically verifiable audit receipts.
- **Measurable Outside Judges:**
  1. **Cross-Engine Chaos Scorecard:** Reproducible CI benchmark grading `DuckDB`, `Polars`, and `Pandas` across all 5 verified `Sale_2019.bak` pathologies, measuring exact Silent Acceptance vs. Loud Refusal, `Decimal`-vs-`float` drift (basis points), and partition-fanout amplification.
  2. **Out-of-Sample ROC Calibration:** ≥95% True-Positive Rate at ≤2% False-Positive Rate across real transaction datasets vs. synthetic/corrupted ledgers, with **<2.0s streaming overhead per 1M rows**.
  3. **Tier-3 Hard-Refusal Recall:** 100% hard-refusal on injected key-wipe (`DDMMYY`) and inline-header corruptions.
  4. **Zero Critical Security Findings:** 100% pass rate on negative security tests mapped to the 75 Common Web App Vulnerabilities Handbook.

---

## Core Features (v0.1.0)

| Priority | Feature | User Benefit |
| :---: | :--- | :--- |
| **P0** | **Zero-SQL Binary `.bak` Extractor** | Extracts a `Decimal`-exact golden ledger and raw defect dossier directly from uncompressed SQL Server `.bak` MTF/MDF pages without installing SQL Server. |
| **P0** | **5-Pathology Deterministic Chaos Mutator** | Generates reproducible poisoned CSV/Parquet ledgers matching exact empirical corruption ratios (`year_day_swap`, `ddmmyy_key_wipe`, `float32_quantization`, `inline_headers_nulls`, `synthetic_fingerprints`). |
| **P0** | **Cross-Engine Silent-Corruption Chaos Benchmark** | Automatically runs `DuckDB`, `Polars`, and `Pandas` against all mutated ledgers and outputs a machine-readable JSON/Markdown scorecard. |
| **P0** | **`O(N)` Streaming Data-Forensics Refusal Firewall** | Executes 6 joint statistical & structural detectors in a single pass, scoring batches under a **3-Tier Evidential Adjudication Contract** (`TIER_1_DETERMINISTIC`, `TIER_2_PROBABILISTIC`, `TIER_3_HARD_REFUSAL`) with SHA-256 quarantine receipts. |
| **P1** | **Hardened FastAPI Sidecar** | Exposes async pre-ingestion validation (`POST /v1/validate`), benchmark status, and receipt lookup with hashed API key auth, scoped permissions, rate limiting, and strict upload limits. |
| **P1** | **MLflow & Airflow/`dlt` Integrations** | Drop-in `mlflow_gate` pre-training validator and `dlt`/Airflow callable adapter that blocks poisoned batches automatically. |
| **P1** | **Interactive Compliance & Chaos Leaderboard UI** | Static-exportable Next.js/React dashboard displaying the cross-engine silent-corruption matrix, pathology breakdowns, and interactive receipt inspector. |

---

## Out of Scope for Version One (v0.1.0)
- Compressed SQL Server `.bak` (`BACKUP ... WITH COMPRESSION` / LZ77) decompression (deferred to v0.2.0).
- Distributed Spark / Snowflake / BigQuery live cloud warehouse connectors (local DuckDB/Polars/Pandas + optional PostgreSQL `COPY` in v0.1.0).
- Multi-tenant SaaS billing, user signup/OAuth UI, or hosted cloud database (local-first / self-hosted sidecar in v0.1.0).

---

## User Stories & Acceptance Criteria

1. **As a Data Engineer**, I want to run `silentdrift benchmark` against DuckDB, Polars, and Pandas so I can see which engines silently corrupt financial dates, keys, and currency precision.
   - *Acceptance:* Given the 5 mutated CSVs generated from the golden ledger, when `silentdrift benchmark` executes, then a JSON scorecard is emitted with exact row counts, silent-acceptance flags, basis-point currency drift, and partition fanout for all 3 engines.
2. **As an ML Engineer**, I want a pre-training firewall gate in MLflow so that synthetic Birthday-Paradox datasets or corrupted exports cannot enter model training.
   - *Acceptance:* Given a batch with flat weekday distribution + 1-ZIP-per-city entropy + Birthday-Paradox address collisions, when passed to `SilentDriftFirewall.evaluate()`, then it returns `TIER_3_HARD_REFUSAL`, logs `data_authenticity_score` to MLflow, and raises `BatchQuarantinedError`.
3. **As a Fintech Compliance Auditor**, I want every validation decision bound to an immutable SHA-256 receipt so I can prove why a batch was accepted, deterministically repaired, or refused.
   - *Acceptance:* Given any input batch, when validated via CLI or `POST /v1/validate`, then a deterministic SHA-256 receipt (input hash, timestamp, actor/key prefix, detector scores, adjudication tier, offending row indices) is persisted and retrievable via `GET /v1/receipts/{receipt_id}`.

---

## Open Questions (Resolved for v0.1.0)
- **Receipt Storage:** SQLite (local-first, WAL mode, parameterized queries) with optional PostgreSQL DSN override via `SILENTDRIFT_DB_URL`.
- **Auth Model for Sidecar:** Hashed Bearer/Header API Keys (`X-API-Key`) with least-privilege scopes (`validate:write`, `receipts:read`, `benchmark:read`) — no plaintext keys stored or logged.
