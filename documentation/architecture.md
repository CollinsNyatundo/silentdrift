# Architecture — SilentDrift

## Product Overview & Key Assumptions
**SilentDrift** is an open-source Pre-Ingestion Financial & ML Data-Integrity Firewall and Cross-Engine Silent-Corruption Chaos Benchmark (`Python 3.11+`, `FastAPI`, `Polars`, `DuckDB`, `Pandas`, `React/Vite`).
- **Core Assumption:** Query engines silently accept corrupted exports; therefore every CSV/DataFrame batch is parsed strictly as strings (`infer_schema=False`) and evaluated by vectorized `O(N)` schema-agnostic structural & statistical detectors (auto-resolving arbitrary ID, currency, ISO-8601 date, 3/4-part address, and normalized `city`/`state`/`zip` columns) before warehouse load or MLflow training.
- **No transactional email** — no `emails.md`.
- **No scheduled background cron jobs** — no `cron.md`.
- **No embedded LLM agents or tool-calling workflows** — no `automation.md`.
- **Static leaderboard UI only (no dynamic SSR bot routes)** — no `seo.md`.

## Tech Stack
- **Core Library & CLI:** Python 3.11+, Polars, DuckDB, Pandas, NumPy, SciPy, `decimal.Decimal`.
- **Sidecar API:** FastAPI, Pydantic v2 (`extra="forbid"`), Uvicorn, SQLite3 (WAL mode).
- **Integrations:** MLflow pre-training gate, `dlt` resource validator, Airflow PythonOperator adapter.
- **Web Dashboard:** Static React/TypeScript/Vite build (`web/`) reading `benchmarks/latest_scorecard.json`.

## Auth, Claims & Trust Boundaries
```
[Untrusted Client / Pipeline]
   │  X-API-Key header + <=10MB UTF-8 CSV
   ▼  (Trust Boundary 1: API Key SHA-256 constant-time lookup + Scope Check + Rate Limit)
[FastAPI Sidecar: src/silentdrift/api/app.py]
   │  In-memory BytesIO parse (never written to disk)
   ▼  (Trust Boundary 2: Parameterized SQLite WAL INSERT/SELECT only)
[AuditStore: src/silentdrift/storage.py]
```

## Known Risks / Assumptions
- **Compressed SQL Server `.bak` files:** `src/silentdrift/bak_extractor.py` currently parses uncompressed MTF/MDF backups (`Sale_2019.bak`); compressed backups raise `ValueError` until v0.2.0.
- **In-memory rate limiter:** `SlidingWindowRateLimiter` in `src/silentdrift/api/app.py` is process-local; multi-worker deployments should back it with Redis.
- **Regional single-ZIP merchants:** `_detect_zip_city_entropy_and_birthday_collisions` in `src/silentdrift/firewall.py` intentionally skips batches with `<3` cities to avoid false positives on local merchants.

## Related Documents
- [flows.md](flows.md) — Runtime permission & side-effect journeys
- [permissions.md](permissions.md) — Static scope & resource access matrix
- [variables.md](variables.md) — Environment configuration & secret surface
- [tests.md](tests.md) — Verification coverage map
- [../docs/07-SECURITY-FRAMEWORK.md](../docs/07-SECURITY-FRAMEWORK.md) — 75-Vulnerability Handbook mapping
