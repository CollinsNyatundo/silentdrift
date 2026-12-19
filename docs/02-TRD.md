# 2. Technical Requirements Document (TRD) — SilentDrift

## Platforms
- **Core Library & CLI:** Python 3.11+ (Windows, Linux, macOS), packaged via `pyproject.toml` (`hatchling` / `setuptools` wheel + sdist).
- **Sidecar API:** Containerizable FastAPI (`uvicorn`) HTTP/JSON microservice.
- **Web Dashboard:** Static-exportable React / Next.js (or Vite React + TypeScript) dashboard hosted on Vercel / GitHub Pages / `collinsnyagaka.com`.

---

## Frontend & Hosting
- **Framework:** Next.js / React + TypeScript + Tailwind CSS (strict mode, zero `any`).
- **Data Binding:** Reads static `benchmarks/latest_scorecard.json` at build/load time and optionally connects to a local/self-hosted FastAPI sidecar via explicit CORS allowlist.
- **Deployment Target:** Static export (`out/`) compatible with Vercel, Cloudflare Pages, or GitHub Pages. No server-side secrets bundled client-side.

---

## Backend & Data Store
- **Core Compute:** Python 3.11+, `polars` (streaming `O(N)` analytics), `duckdb` (in-process OLAP chaos target), `pandas` (legacy chaos target), `numpy` & `scipy` (chi-squared, KS test, entropy, float32 mantissa inspection), `decimal.Decimal` (exact financial arithmetic).
- **API Service:** `FastAPI` + `Pydantic v2` (`extra="forbid"` strict schemas) + `uvicorn`.
- **Audit Receipt Store:** SQLite3 in WAL mode (`data/silentdrift_audit.db`, parameterized queries only) storing immutable quarantine receipts and key-hash metadata. Optional PostgreSQL support via standard DSN.

---

## Authentication & Roles
- **Mechanism:** Server-issued high-entropy API keys (`secrets.token_urlsafe(32)`), transmitted exclusively via `X-API-Key` HTTP header (never query params/URLs).
- **Storage:** Only `SHA-256` digests + 8-char key prefix are stored in memory/SQLite; verification uses `hmac.compare_digest` (constant-time).
- **Scopes (Least Privilege):**
  - `validate:write` — Submit CSV/JSON batch to `POST /v1/validate` or `POST /v1/validate/json`.
  - `receipts:read` — Retrieve audit receipt metadata via `GET /v1/receipts/{receipt_id}`.
  - `benchmark:read` — Read latest cross-engine chaos scorecard via `GET /v1/benchmark/latest`.
  - `metrics:read` — Scrape Prometheus exposition counters via `GET /metrics`.
- **Public Endpoints (Explicitly Documented):** `GET /v1/health` (liveness only, zero sensitive metadata).

---

## External Services & APIs
- **Local-First Core:** Zero external network calls required for extraction, mutation, benchmarking, or firewall evaluation.
- **Optional Integrations:**
  - `MLflow` (local tracking URI `./mlruns` or configured server) — logs authenticity metrics & tags.
  - `OpenTelemetry` (structured JSON spans/receipts) — exported to stdout/file or OTLP collector.

---

## Architecture & Data Movement

```mermaid
flowchart LR
    BAK["Sale_2019.bak (Raw 8KB MDF)"] --> EXT["Zero-SQL Binary Extractor"]
    EXT --> GOLD["Golden Decimal Ledger (Parquet/CSV)"]
    GOLD --> MUT["5-Pathology Chaos Mutator"]
    MUT --> BENCH["Chaos Benchmark (DuckDB / Polars / Pandas)"]
    BENCH --> SC["latest_scorecard.json"]
    SC --> UI["Compliance & Leaderboard Web UI"]

    BATCH["Incoming CSV / DataFrame Batch"] --> FW["O(N) Data-Forensics Firewall"]
    FW --> ADJ["3-Tier Evidential Adjudicator"]
    ADJ -->|Tier 1/2/3| RCPT["SHA-256 Immutable Audit Receipt (SQLite)"]
    ADJ -->|ML Gate| MLF["MLflow Pre-Training Hook"]
    ADJ -->|API| API["Hardened FastAPI Sidecar"]
```

---

## Security & Privacy
- Full 75-Vulnerability Handbook mapping lives in `docs/07-SECURITY-FRAMEWORK.md`.
- **Hard Controls:**
  - Zero SQL string interpolation; 100% parameterized queries.
  - Zero `pickle`, `eval`, `exec`, or `subprocess(..., shell=True)`.
  - Strict 10 MB upload cap, magic-byte/UTF-8 CSV validation, and row-count ceiling (`250,000` rows per sync API call) to prevent resource exhaustion.
  - Per-key & per-IP sliding-window rate limiting (`429 Too Many Requests`).
  - Security headers middleware (`Content-Security-Policy`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`).
  - Structured JSON logging with automatic redaction of `X-API-Key`, `Authorization`, and raw PII address fields.
  - Generic client error payloads containing only a `correlation_id`; stack traces stay in protected server logs.

---

## Performance & Reliability Targets
- **Firewall Throughput:** `< 2.0s` per `1,000,000` rows in `O(N)` vectorized NumPy/Polars mode (`< 0.4s` for 185,950 rows).
- **API Latency:** `< 250ms` p95 for 10,000-row CSV validation payloads.
- **Determinism:** 100% bit-exact reproducibility on mutator seeds, `Decimal` totals, and SHA-256 receipts.

---

## Environments & Delivery
- **Development:** Local `.venv` (`uv`), `pytest` unit + integration + negative security suite.
- **CI/CD:** GitHub Actions (`.github/workflows/ci.yml`) running `pytest`, chaos benchmark regression check, and `python -m build` wheel verification on every push/PR.

---

## Key Technical Decisions & Tradeoffs
See `docs/adr/ADR-001` through `ADR-005` for full rationale and rejected alternatives.


---

## v1.0.0 Architecture Addendum (2026-12-13)
- **Pure-Python Wheel (`py3-none-any.whl`):** Core runtime depends only on `polars>=1.0.0` and `numpy>=1.26.0`; heavy integrations (`crypto`, `iceberg`, `delta`, `mlflow`, `server`, `benchmark`) are lazy-dispatched optional extras exiting `78` (`EX_CONFIG`) when uninstalled.
- **Lakehouse Incremental Diff Gates:** `src/silentdrift/lakehouse/_streaming.py` enforces `--max-memory-mb` via Parquet footer byte-per-row sizing with a `0.25x` Arrow expansion safety factor. `iceberg_gate.py` audits only `added_data_files` per snapshot/branch; `delta_gate.py` separates pre-write refusal (`gate_delta_write`) from `_delta_log/{version:020d}.json` incremental commit audits (`audit_delta_version`).
- **Approved RFC:** See `docs/designs/silentdrift-v1-three-frontier-architecture.md`.

## v1.1.0 – v1.1.1 Hardening Addendum (2026-12-13)
- **Parser & Precision Guarantees:** `_streaming.py` guards CSV streaming against unclosed quotes (`ValueError` fail-fast), supports multi-encoding/delimiter/comment-prefix parsing, and combines sub-cent decimal mantissa checks (`count_float32_noise_values`) with a Binomial null-tested macro IEEE-754 binary32 ULP detector (`collect_float32_stats` / `build_float32_finding` for `|x| >= 2^25` and native `pl.Float32` columns), protecting 3-decimal currencies, negative refunds, sequential integers, and round base-10 millions with zero false positives.
- **Bounded `O(1)` Full-Stream Parity & MoR/DV Filtering:** `_streaming.py` tracks full-stream `year_day_counts` and `geo_city_zip_counts` alongside localized batch checks; `delta_gate.py` decodes Z85 + Roaring64 Deletion Vectors via `_deletion_vectors.py`; `iceberg_gate.py` filters `POSITION_DELETES` rows and tracks `EQUALITY_DELETES`; `_uris.py` enables zero-download object-store streaming across `s3://`, `gs://`, `abfs://`, and `memory://`.

## v1.2.0 – v2.0.1 Security, Projection & Marketplace Addendum (2026-12-14)
- **Scalar Column Projection & Memory Ceiling:** `_streaming.py` projects only scalar Parquet columns (`use_threads=False`), releases Arrow memory pool allocations per batch, and skips unused reservoirs — reducing 22.2M-row Overture Maps GeoParquet S3 streaming peak RSS by **11.2x** (`5,028.2 MB` → `447.1 MB`).
- **Dual-Licensing (`v2.0.0+`):** Relicensed to `PolyForm-Noncommercial-1.0.0` + Paid Commercial License (`COMMERCIAL-LICENSE.md`); prior `<= v1.2.0` releases remain MIT.
- **GitHub Marketplace Action & OIDC Release Pipeline (`v2.0.1`):** `action.yml` exposes full `v2.0.x` inputs/outputs (`tainted`, `baseline`, `policy`, `sign-key`, `max-memory-mb`, locale/column overrides) tested live via `uses: ./` in `ci.yml`; `.github/workflows/release.yml` publishes to PyPI via OIDC Trusted Publishing on `release: [published]` and maintains the floating `v2` tag.

## v2.1.0 – v2.4.0 Lakehouse, ML Forensics & Enterprise Crypto Addendum (2026-12-14)
- **Iceberg MoR Equality Deletes (`iceberg_gate.py`, `v2.1.0`–`v2.1.1`):** `_read_iceberg_equality_deletes_scoped()` resolves `equality_ids` via `table.schema().find_field(fid)` and enforces Apache Iceberg Table Spec scan-planning rules (`data_seq < delete_seq` strictly + matching partition or global unpartitioned delete) via streaming Polars anti-joins (`how="anti", nulls_equal=True`), preserving same-commit UPSERTs.
- **Distributed Multi-Worker Rate Limiting (`api/app.py`, `silentdrift[redis]`):** `RedisSlidingWindowRateLimiter` executes an atomic Lua sorted-set script (`ZREMRANGEBYSCORE`/`ZCARD`/`ZADD`/`PEXPIRE`) via `SILENTDRIFT_REDIS_URL` (fail-closed by default, verified against live `redis:7-alpine`).
- **ML Statistical Forensics & Giant-Cell Guard (`ml_drift.py`, `baseline.py`, `_streaming.py`, `v2.2.0`):** Optional `silentdrift[ml]` (`scikit-learn>=1.5.0`, `scipy>=1.11.0`) provides 3-fold stratified `HistGradientBoostingClassifier` C2ST (auto-excluding ID/date/address columns, capping categoricals `<= 254` + `__OTHER__` for `max_bins=255`, attributing top drivers via `permutation_importance`) + pairwise Spearman & Bergsma bias-corrected Cramér's V drift against PII-scrubbed `baseline_sample.parquet` (`ml_sample_sha256` bound in `baseline.json`); `_streaming.py` adds `OversizedQuotedCellError(MemoryBudgetExceededError)` and `--max-cell-bytes`.
- **Enterprise Supply-Chain Crypto (`signing_providers.py`, `attestation.py`, `v2.3.0`):** Pluggable `SigningProvider` (`LocalEd25519Provider`, `AwsKmsProvider` defaulting to `ECDSA_SHA_256` `MessageType="DIGEST"` for unlimited PAE size + `ED25519_SHA_512` `<= 4,096 B` guard), `SECP256R1` ECDSA verification, `VerificationStatus.CERTIFICATE_REVOKED` fail-closed X.509 CRL checks, and Sigstore/Rekor v2 in-toto `Statement/v1` (`sigstore>=4.0.0`).
- **Multi-Lakehouse Batch Streaming (`_streaming.py`, `hudi_gate.py`, `lance_gate.py`, `v2.4.0`):** Format-agnostic `audit_batch_stream()` enables zero-JVM `hudi-rs` CoW/MoR incremental audits (`silentdrift[hudi]`) and `pylance` version fragment diffs (`silentdrift[lance]`).
- **Standalone Browser WASM Companion (`CollinsNyatundo/silentdrift-web`):** 2-crate Rust/WASM workspace (`silentdrift-core-rs` + `silentdrift-wasm`, live at `https://collinsnyatundo.github.io/silentdrift-web/`) streaming local CSVs in a Web Worker (`File.slice()`, zero upload) sharing `spec/detectors_v1.json` parity while keeping PyPI `silentdrift` 100% pure-Python.

## v2.4.1 Full-Codebase Hardening Addendum (2026-12-15)
- **55-Bug Security, Crypto, Lakehouse & Streaming Remediation:** Updated `sign_receipt_sigstore()` to `sigstore>=4.0.0` (`ClientTrustConfig.production()` + `SigningContext.from_trust_config` + `IdentityToken`); hardened `verify_sigstore_bundle()` (directory/file chunked SHA-256, `schema_hash`, missing-target fail-closed, subject/predicate schema validation) and `verify_attestation()` (X.509 SPKI binding, fail-closed CRL without cert, issuer/validity/CA-signature checks, `SECP256R1` lock, anti-downgrade); upgraded SSRF guard to `is_global`/`is_multicast` + `allow_redirects=False`; enforced local table-root containment on Delta DVs & commit logs; fixed eager/streaming `--ml-baseline` receipt tainting/re-hashing parity, `audit_batch_stream()` pre-write memory bounds, `audit_lance_version()` in-place fragment update detection, Redis Lua server `TIME` + threadpool offload + pre-auth IP rate limit, `.bak` zip-bomb & bounds guards, and `action.yml` PEP 508 extras & inputs parity (verified by `95` tests + `1` live-Redis = `96` tests, `>= 85%` branch coverage).

## v2.5.0 API Input Hardening Addendum (2026-12-19)
- **Sidecar and Lakehouse Input Hardening:** Streamed request-body cap (`413`), JSON schema inference over every record, `400` for nested-value coercion and for nesting deeper than 32 levels, O(1) LRU rate-limit eviction, connect-time DNS-rebinding and IPv6-embedded-IPv4 refusal for HTTP(S) lakehouse reads, and lossless record frames shared by the API and the dlt adapter (verified by `166` tests + `1` live-Redis = `167` tests, `>= 85%` branch coverage).
