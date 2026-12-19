# SilentDrift Roadmap (Source-Available / Dual-Licensed)

## v0.1.0 – v0.4.0 — Core Forensics, Chaos Benchmark, PK Recovery & Ecosystem (Completed)
- [x] Complete 6-document engineering spec (`docs/01-PRD.md`..`06-IMPLEMENTATION-PLAN.md`), 75-Vulnerability Security Framework, and 5 ADRs.
- [x] Zero-SQL binary MTF/MDF extractor for uncompressed & compressed SQL Server `.bak` files (`bak_extractor.py`).
- [x] Live Cross-Engine Silent-Corruption Chaos Benchmark + Formal 3-Tier Primary-Key Recovery (`pk_recovery.py`).
- [x] Streaming `O(N)` Data-Forensics Refusal Firewall (`0.92s/1M` desktop, `1.83s/1M` 2-vCPU Colab), Hardened FastAPI sidecar, Composite GitHub Action (`action.yml`), OTel/Prometheus `/metrics`, and 8-signature Community Pathology Registry.

## v0.5.0 — Pure-Python Core, Atomic SQLite Migrations, DSSE v1.0 Attestations & 1D Forensics (Completed)
- [x] Reduced base dependencies to `polars` and `numpy` (`py3-none-any.whl`) with lazy optional extras (`[crypto]`, `[iceberg]`, `[delta]`, `[mlflow]`, `[server]`, `[benchmark]`, `[all]`, `[dev]`) and exit code `78` (`EX_CONFIG`).
- [x] Atomic SQLite `PRAGMA user_version` (`v0 -> v1`) migrations inside `BEGIN IMMEDIATE` transactions + FastAPI `ValidationReceiptDTO` parity.
- [x] DSSE v1.0 standard Base64 Ed25519 signing (`rfc8785`) and local/air-gapped verification (`verify-attestation`) with `LEGACY_UNSIGNED_SHA256_VALID` support and metadata-only signing refusal.
- [x] Portable 1D `baseline.json` (v1.0) + IQR/MAD/std-normalized 1D Wasserstein, Laplace-smoothed PSI/TVD, and opt-in scale-invariant Nigrini Benford (`MAD > 0.015`) with `tainted/review-required` metadata tagging.

## v0.6.0 — Lakehouse Incremental Diff Gates & Weekly 5-Engine Leaderboard (Completed)
- [x] Byte-capped Parquet streaming engine (`_streaming.py`, `0.25x` Arrow expansion safety factor, `MemoryBudgetExceededError`, additive counters + `<= 128` baseline-bounded categorical counts + `K = 10,000` reservoir).
- [x] Apache Iceberg append-only snapshot/branch diff gate (`silentdrift[iceberg]`) and Delta Lake pre-write refusal + `_delta_log/{version:020d}.json` incremental commit diff gate (`silentdrift[delta]`).
- [x] Isolated 5-engine chaos benchmark (`DuckDB`, `Polars`, `Pandas`, `DataFusion`, `SQLite`), `scripts/aggregate_leaderboard.py`, least-privilege `.github/workflows/chaos-leaderboard.yml`, and dynamic 5-engine `web/index.html`.

## v1.0.0 — SemVer Freeze & Production Stabilization (Completed)
- [x] Frozen public Python API (`silentdrift.__all__`), CLI exit-code contract (`0`, `1`, `2`, `3`, `78`), `FirewallPolicy` canonical `policy_hash()`, DSSE v1.0 payload type, `BaselineBundle` v1.0 schema, and `LakehouseGateResult` contract (`tests/test_v10_contract_freeze.py`).
- [x] Full documentation sync (`README.md`, `ROADMAP.md`, `CHANGELOG.md`, `docs/02-TRD.md`, `docs/05-BACKEND-SCHEMA.md`, `docs/07-SECURITY-FRAMEWORK.md`, `docs/designs/silentdrift-v1-three-frontier-architecture.md`).

## v1.1.0 – v1.1.3 — Parser Hardening, Full-Stream Parity, Macro Float32 ULP, Delta DVs, Iceberg MoR & Cloud URIs (Completed)
- [x] Fail-fast CSV unclosed-quote guard, `--delimiter`/`--encoding`/`--comment-prefix` support, 3-decimal currency (`KWD`/`BHD`) + negative refund safe IEEE-754 float32 detection, and macro-scale binary32 ULP Binomial z-test (`collect_float32_stats`, `|x| >= 2^25`) catching sovereign/enterprise power-of-2 collapse cleanly.
- [x] Bounded `O(1)` full-stream detector parity for `year_day_swap` and `geo_entropy_birthday_paradox`, nested/Binary GeoParquet safety (`v1.1.2`), and `YYYY-MM-01` monthly panel guard (`v1.1.3`).
- [x] Delta Lake Deletion Vector Z85 + Roaring64 decoding (`_deletion_vectors.py`), Iceberg MoR position-delete filtering & equality-delete metadata, and `s3://`/`gs://`/`abfs://`/`memory://` remote URI streaming (`_uris.py`).

## v1.2.0 — Security-Hardened Attestations, Scalar Parquet Projection & Full-System Audit Remediation (Completed)
- [x] Cryptographic anti-downgrade in `verify_attestation()` (enforcing signed DSSE whenever `--public-key`/`--policy` is supplied, target SHA-256 verification in legacy mode, directory path-traversal defense, authenticated `keyid` attribution).
- [x] Composite `action.yml` shell-quoting and `env:` injection hardening, `ci-gate` fail-closed default (`--fail-on-refusal` / `--no-fail-on-refusal`), SQLite connection/WAL leak fix, bounded `/v1/validate/json` + pre-auth rate limiting + JSON log escaping, and SSRF protection blocking `http://`/`https://` URIs by default.
- [x] Scalar column projection (`columns=scalar_cols, use_threads=False`) + Arrow pool release + unused-reservoir bypass in `_streaming.py`, eager-vs-streaming parity (`ddmmyy_key_wipe` + `float32_quantization`), Delta `add.path` URL-decoding + DV CRC32/cardinality checks, and Iceberg MoR equality-delete tainting.

## v2.0.0 – v2.0.2 — PolyForm Noncommercial + Commercial Dual-Licensing & GitHub Marketplace Action (Completed)
- [x] Dual-licensed starting at `v2.0.0`: `PolyForm-Noncommercial-1.0.0` (`LICENSE`) for non-commercial use + Paid Commercial License (`COMMERCIAL-LICENSE.md`) for for-profit/production use; prior `<= v1.2.0` releases remain MIT.
- [x] Live GitHub Marketplace composite Action (`CollinsNyatundo/silentdrift@v2`, `action.yml` with `v2.0.x` inputs/outputs including `tainted`, `branding:`, `ci-gate` column overrides, live `uses: ./` CI smoke test, and `release.yml` PyPI OIDC Trusted Publishing locked to `v*` tags).
- [x] Unified 5-engine `latest_scorecard.json` leaderboard pipeline, `v2.0.x` `sample_receipts.json`, streaming Parquet/CSV ROC calibration (`scripts/run_public_roc.py`), and live GitHub Pages console (`https://collinsnyatundo.github.io/silentdrift/`).

## v2.1.0 – v2.1.1 — Iceberg MoR Equality-Delete Filtering & Redis Multi-Worker Rate Limiter (Completed)
- [x] Bounded Iceberg v2/v3 MoR equality-delete row filtering with Apache Iceberg Table Spec strict `data_seq < delete_seq` + partition scoping (`_read_iceberg_equality_deletes_scoped`) and streaming Polars anti-join.
- [x] Atomic Lua Redis sliding-window rate limiter (`RedisSlidingWindowRateLimiter`, optional `silentdrift[redis]` extra, `SILENTDRIFT_REDIS_URL`, fail-closed by default, verified against live `redis:7-alpine`).

## v2.2.0 — Optional ML Statistical Forensics (`silentdrift[ml]`) & Giant-Cell Diagnostics (Completed)
- [x] 3-fold `HistGradientBoostingClassifier` C2ST (`<= 254` + `__OTHER__` categoricals, `permutation_importance` top drivers) + pairwise Spearman & bias-corrected Cramér's V bivariate drift (`ml_drift.py`).
- [x] PII-scrubbed `baseline create --include-ml-sample` (`ml_sample_sha256` bound in `baseline.json`) and `OversizedQuotedCellError` + `--max-cell-bytes`.

## v2.3.0 — Enterprise Supply-Chain Cryptography (Completed)
- [x] Pluggable `SigningProvider` protocol with `LocalEd25519Provider` and `AwsKmsProvider` (`ECDSA_SHA_256` `MessageType='DIGEST'` + `ED25519_SHA_512` `<= 4096B` guard), X.509 CRL fail-closed revocation (`VerificationStatus.CERTIFICATE_REVOKED`), and Sigstore/Rekor v2 in-toto `Statement/v1` (`sigstore>=4.0.0`).

## v2.4.0 — Format-Agnostic Batch Streaming + Apache Hudi & Lance Gates (Completed)
- [x] Format-agnostic `audit_batch_stream()` in `_streaming.py`, zero-JVM `hudi-rs` incremental commit gate (`silentdrift[hudi]`), and `pylance` incremental fragment diff gate (`silentdrift[lance]`).

## v2.4.1 — Full-Codebase Security, Streaming, Crypto & Lakehouse Hardening (Completed)
- [x] Resolved all 55 audited bugs (`9` Critical, `28` Intermediate, `18` Normal): `sigstore>=4.0.0` `SigningContext.from_trust_config` + target/schema verification, X.509 SPKI binding + fail-closed CRL/CA checks + `SECP256R1` lock, SSRF `is_global`/`is_multicast` + `allow_redirects=False`, Delta DV & commit-log containment, PK recovery monotonic high-water mark, eager/streaming `--ml-baseline` parity, Redis Lua server `TIME` + threadpool offload + pre-auth IP rate limiting, `.bak` zip-bomb & bounds checks, and `action.yml` PEP 508 extras/inputs parity (`95` tests + `1` live-Redis = `96` tests, `>= 85%` branch coverage).

## v2.5.0 — API Input Hardening for the Sidecar and HTTP Lakehouse Reads (Current Release)
- [x] Streamed request-body cap (`413` for chunked and multipart bodies), JSON late-column inference past row 100, `400` for nested-value coercion and for records nested deeper than 32 levels, O(1) LRU rate-limit eviction with expired keys first, connect-time DNS-rebinding and IPv6-embedded-IPv4 refusal for HTTP(S) lakehouse reads, and lossless record frames shared by the API and the dlt adapter (`166` tests + `1` live-Redis = `167` tests, `>= 85%` branch coverage).

## Standalone Web Frontier
- [x] Shipped standalone [`CollinsNyatundo/silentdrift-web`](https://github.com/CollinsNyatundo/silentdrift-web) (live at [`https://collinsnyatundo.github.io/silentdrift-web/`](https://collinsnyatundo.github.io/silentdrift-web/)) 2-crate Rust/WASM workspace (`silentdrift-core-rs` + `silentdrift-wasm`) + Web Worker `File.slice()` streaming + shared `spec/detectors_v1.json` parity suite (`8/8` Rust tests, `19/19` audit bugs resolved).
