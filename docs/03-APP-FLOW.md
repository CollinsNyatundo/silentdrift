# 3. App Flow — SilentDrift

## Entry Points
1. **CLI (`silentdrift`)**: Engineers run `extract`, `benchmark`, `validate`, `ci-gate`, `baseline`, `verify-attestation`, `gate` (`iceberg`/`delta`/`hudi`/`lance`), `recover-keys`, `registry`, `create-key`, or `serve` from terminal / CI pipelines.
2. **FastAPI Sidecar (`http://localhost:8000`)**: Pipelines (`dlt`, Airflow, webhooks) call `POST /v1/validate`, `POST /v1/validate/json`, `GET /v1/receipts/{receipt_id}`, `GET /v1/benchmark/latest`, `GET /metrics` (all authenticated via `X-API-Key`), or `GET /v1/health` (public).
3. **Web Compliance & Leaderboard UI (`web/`)**: Hiring managers, data engineers, and auditors open the dashboard (`https://collinsnyatundo.github.io/silentdrift/`) to inspect the live 5-engine silent-corruption matrix, pathology diagnostics, and interactive quarantine receipts.

---

## Screen Inventory (Web UI)

| Screen / View | Purpose | Required Data |
| :--- | :--- | :--- |
| **Overview & Executive ROI Banner** | Surfaces dollar-impact framing (31× partition fanout, float32 drift bps, synthetic training risk) and headline engine pass/fail rates. | `latest_scorecard.json` summary metrics |
| **Cross-Engine Chaos Matrix** | Side-by-side comparison of `DuckDB`, `Polars`, `Pandas`, `DataFusion`, and `SQLite` across all 5 `Sale_2019.bak` pathologies showing Silent Acceptance vs. Loud Refusal, row loss, and currency drift. | `latest_scorecard.json` engine matrix |
| **Forensic Autopsy (`Sale_2019.bak`)** | Interactive breakdown of the 5 real-world binary/schema bugs and 4 synthetic-data fingerprints uncovered in the 30.49 MB `.bak` file. | `bak_forensic_report.json` |
| **Evidential Receipt Inspector** | Lets users inspect a sample Tier-1, Tier-2, or Tier-3 SHA-256 quarantine receipt (detector z-scores, entropy, p-values, offending row counts) or submit a CSV to a connected local FastAPI sidecar. | Sample receipts JSON / live `POST /v1/validate` |

---

## Primary Journeys

### Journey 1: CLI Chaos Benchmark (Engineer / CI)
`Terminal` → `silentdrift benchmark --golden data/golden_sales_2019.parquet` → `[Mutate 5 pathologies]` → `[Execute DuckDB, Polars, Pandas]` → `[Compute Decimal Drift & Partition Fanout]` → `Write benchmarks/latest_scorecard.json + stdout summary`

### Journey 2: Pre-Ingestion API Validation (Pipeline → Sidecar)
`Pipeline Client` → `POST /v1/validate` (CSV multipart) or `POST /v1/validate/json` (JSON batch, `extra="forbid"`) with `X-API-Key` →
- **Trigger:** Multipart file upload (`<= 10 MB`).
- **Validation:** Verify `X-API-Key` (SHA-256 constant-time), scope `validate:write`, rate limit, content-type/UTF-8 integrity, required columns.
- **Loading State:** Async streaming parse in worker threadpool (`run_in_threadpool`).
- **Success State (`200 OK`):** Returns strict `ValidationReceiptDTO` (`receipt_id`, `tier`, `authenticity_score`, `findings`, `sha256_input_hash`).
- **Quarantine State (`422 Unprocessable Entity` or `200` with `tier=TIER_3_HARD_REFUSAL` depending on `strict_mode`):** Returns receipt with refusal reason and offending row summary; logs immutable receipt to SQLite.
- **Error States:** `401` (invalid/missing key), `403` (missing scope), `413` (body > 10 MB, chunked bodies included, or > 250,000 rows), `429` (rate limit exceeded), `400` (malformed CSV or JSON, JSON nested deeper than 32 levels, or JSON values that type unification would change), `500` (generic error + `correlation_id` only).

### Journey 3: Web Leaderboard Exploration
`Landing` → `[Filter by Engine or Pathology]` → `[Click Cell to Inspect Exact Failure Trace]` → `[Switch to Evidential Receipt Tab]` → `[Inspect SHA-256 Proof & Detector Scores]`

---

## Alternate Journeys & Blocked States
- **Offline / No Sidecar Running:** Web UI gracefully operates in **Read-Only Static Mode** using bundled `latest_scorecard.json` and pre-generated sample receipts, displaying a non-intrusive badge ("Static Benchmark Mode — connect local sidecar for live CSV upload").
- **Invalid API Key / Rate Limited:** Clear error banner showing HTTP status and `correlation_id`, never exposing stack traces or internal paths.
- **Empty Dataset Upload:** Rejected immediately at validation boundary (`400 Bad Request`, `EMPTY_BATCH`) before statistical detectors run.
