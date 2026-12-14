# Architecture — SilentDrift

## Product Overview & Key Assumptions
**SilentDrift** is a source-available, dual-licensed (`PolyForm-Noncommercial-1.0.0` + Commercial License) Pre-Ingestion Financial & ML Data-Integrity Firewall, Lakehouse Incremental Diff Gate, and 5-Engine Silent-Corruption Chaos Benchmark (`Python 3.11+`, pure-Python `polars` + `numpy` core).
- **Core Assumption:** Query engines silently accept corrupted exports; therefore every CSV, Parquet, or cloud-object batch is evaluated by bounded-memory `O(N)` schema-agnostic structural & statistical detectors (auto-resolving arbitrary ID, currency, ISO-8601 date, 3/4-part address, and normalized `city`/`state`/`zip` columns, plus scalar column projection for nested GeoParquet) before warehouse load, lakehouse commit, or MLflow training.
- **No transactional email** — no `emails.md`.
- **No embedded LLM agents or tool-calling workflows** — no `automation.md`.
- **Static leaderboard UI only (no dynamic SSR bot routes)** — no `seo.md`.

## Tech Stack
- **Pure-Python Core & CLI (`py3-none-any.whl`):** Python 3.11+, Polars (`>=1.0.0`), NumPy (`>=1.26.0`), `decimal.Decimal`, SQLite3 (WAL mode).
- **Optional Lazy Extras (exit `78` when uninstalled):**
  - `[crypto]`: `cryptography`, `rfc8785` (DSSE v1.0 Ed25519 signing & air-gapped verification).
  - `[iceberg]` / `[delta]` / `[cloud]`: `pyiceberg`, `deltalake`, `pyarrow`, `pyroaring`, `fsspec` (`s3://`, `gs://`, `abfs://`).
  - `[server]`: FastAPI, Pydantic v2 (`extra="forbid"`), Uvicorn.
  - `[mlflow]`: MLflow pre-training gate & DSSE artifact logging.
  - `[benchmark]`: DuckDB, Pandas, DataFusion (plus built-in Polars & SQLite3).
- **Integrations:** GitHub Marketplace Composite Action (`action.yml`), MLflow pre-training gate, `dlt` resource validator, Airflow PythonOperator adapter.
- **Web Dashboard:** Zero-build static HTML/CSS/JS console (`web/index.html`) reading `web/data/latest_scorecard.json` and `web/data/sample_receipts.json`.

## Auth, Claims & Trust Boundaries
```
[Untrusted Client / Pipeline / Cloud URI]
   │  X-API-Key header + <=10MB UTF-8 CSV or JSON (or CLI/Action local/S3/GCS/ABFS URI; HTTP/HTTPS blocked by default)
   ▼  (Trust Boundary 1: Pre-auth Rate Limit + API Key SHA-256 constant-time lookup + Scope Check)
[FastAPI Sidecar: src/silentdrift/api/app.py  |  Streaming Engine: src/silentdrift/lakehouse/_streaming.py]
   │  Bounded memory budget (--max-memory-mb), scalar column projection, fail-fast CSV quote guard
   ▼  (Trust Boundary 2: Parameterized SQLite WAL INSERT/SELECT + DSSE v1.0 Ed25519 anti-downgrade verification)
[AuditStore: src/silentdrift/storage.py  |  Attestation: src/silentdrift/attestation.py]
```

## Known Risks / Assumptions
- **Compressed SQL Server `.bak` files:** `src/silentdrift/bak_extractor.py` supports both uncompressed and gzip/zlib-compressed MTF/MDF streams (since `v0.3.0`).
- **In-memory rate limiter:** `SlidingWindowRateLimiter` in `src/silentdrift/api/app.py` is process-local; multi-worker deployments should back it with Redis.
- **Regional single-ZIP merchants:** `_detect_zip_city_entropy_and_birthday_collisions` intentionally skips batches with `<3` cities to avoid false positives on local merchants.

## Related Documents
- [flows.md](flows.md) — Runtime permission & side-effect journeys
- [permissions.md](permissions.md) — Static scope & resource access matrix
- [variables.md](variables.md) — Environment configuration & secret surface
- [tests.md](tests.md) — Verification coverage map
- [../docs/07-SECURITY-FRAMEWORK.md](../docs/07-SECURITY-FRAMEWORK.md) — 75-Vulnerability Handbook mapping
