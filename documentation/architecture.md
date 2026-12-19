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
  - `[crypto]`: `cryptography`, `rfc8785` (DSSE v1.0 Ed25519 & SECP256R1 signing, X.509 CRL revocation & air-gapped verification).
  - `[sigstore]` / `[kms]`: `sigstore>=4.0.0` (Rekor v2 in-toto `Statement/v1` bundles) and `boto3>=1.34.0` (`AwsKmsProvider`).
  - `[iceberg]` / `[delta]` / `[hudi]` / `[lance]` / `[cloud]`: `pyiceberg`, `deltalake`, `hudi` (`hudi-rs`), `pylance`, `pyarrow`, `fsspec` (`s3://`, `gs://`, `abfs://`).
  - `[ml]`: `scikit-learn>=1.5.0`, `scipy>=1.11.0` (3-fold `HistGradientBoostingClassifier` C2ST + Spearman/Cramér's V bivariate drift).
  - `[server]` / `[redis]`: FastAPI, Pydantic v2 (`extra="forbid"`), Uvicorn, and `redis>=5.0.0` (atomic Lua distributed rate limiter).
  - `[mlflow]`: MLflow pre-training gate & DSSE artifact logging.
  - `[benchmark]`: DuckDB, Pandas, DataFusion (plus built-in Polars & SQLite3).
- **Integrations:** GitHub Marketplace Composite Action (`CollinsNyatundo/silentdrift@v2`), MLflow pre-training gate, `dlt` resource validator, Airflow PythonOperator adapter.
- **Web Dashboard & Standalone WASM Scanner:** Zero-build static HTML/CSS/JS console (`web/index.html`, live at `https://collinsnyatundo.github.io/silentdrift/`) + standalone Rust/WASM zero-upload browser CSV scanner (`CollinsNyatundo/silentdrift-web`, live at `https://collinsnyatundo.github.io/silentdrift-web/`).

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
- **Rate limiting:** `SlidingWindowRateLimiter` is process-local by default and holds at most 10,000 callers, evicting expired and then least recently seen callers in O(1); multi-worker deployments should configure `SILENTDRIFT_REDIS_URL` with `silentdrift[redis]` (`RedisSlidingWindowRateLimiter`, fail-closed by default).
- **Regional single-ZIP merchants:** `_detect_zip_city_entropy_and_birthday_collisions` intentionally skips batches with `<3` cities to avoid false positives on local merchants.

## Related Documents
- [flows.md](flows.md) — Runtime permission & side-effect journeys
- [permissions.md](permissions.md) — Static scope & resource access matrix
- [variables.md](variables.md) — Environment configuration & secret surface
- [tests.md](tests.md) — Verification coverage map
- [../docs/07-SECURITY-FRAMEWORK.md](../docs/07-SECURITY-FRAMEWORK.md) — 75-Vulnerability Handbook mapping
