# Changelog

All notable changes to SilentDrift are documented in this file.

## [2.8.0] - 2026-12-21
### Fixes for the Held-Out False Refusals
The 2.7.0 held-out evaluation refused 7 of 844 real files with no confirmable defect, and 25 more got no verdict at all. A first version of this release was then tested on 2,431 fresh files (rung 3b): it still refused 107 of 2,414 without a confirmed defect (4.43%) and gave no verdict on 17 (`docs/validation/rung3b-report.md`). The causes were traced in the raw files (`docs/validation/rung3b-causes.md`) and this release fixes them. **Its false-refusal rate on unseen files has not been measured:** both sets were used to find the causes, so they can no longer test the fix.
- **Fixed:**
  - `ddmmyy_key_wipe` no longer refuses a file because a column it only guessed to be the key has empty cells. In published files such columns are optional or unused fields picked by name (`Reference`, `ASSET_ID`, `RDWY_ID`). A guessed key is now refused (`CRITICAL`) only when it holds ISO-date IDs, the trace of a DDMMYY coercion, and also looks like a key: its other values are unique and no fully filled, fully unique ID-named column sits beside it, or no original value survived. Otherwise it is flagged (`TIER_2_PROBABILISTIC`, severity `MEDIUM`). A key named with `--id-col` is refused on either signal. **Trade-off:** a coercion that leaves only empty cells (small integer IDs) is flagged, not refused, unless the key is named. Blank rows no longer count as missing keys, and a gap-free column of ISO dates is no longer refused. The detector keeps its name and category; only `CRITICAL` structural findings count as `structural_hard_hits`.
  - `year_day_swap` no longer reads real period dates as swapped. Grant and fiscal periods that start on the 1st and end on a month's last day (one file had 14,562 starts on the 1st and 3,058 ends on the 30th) are recognised when 90% or more of dates sit on such boundaries and at least 1% on a month end. A real swap puts the 2-digit year in the day field, so it lands on a month end in at most 7 of 12 months and is still refused; tests cover swapped years 19, 28, 30 and 31.
  - `year_day_swap` no longer refuses a series dated on one day of the month. A swap writes the day of the month as the year, so it can only write 2001 to 2031: a series with more than 10% of its rows outside those years is not a swap. Years still in the future are refused as before, and so are dates that carry clock times, which a fixed-day series does not have. A series that fits both readings (for example 2002 to 2024, always on the 15th) is flagged instead of refused.
  - Rows of bare delimiters (`,,,,` or `"",""`) after the last record, the padding spreadsheets export, are ignored like blank lines. Between records they are still refused. The streaming reader keeps only their count until it knows which they are, so padding of any length fits the memory cap.
  - A repeated header row must match more than half of the named text columns, and at least two. Two equal cells are no longer enough: a column `APEC` can hold the value `APEC`.
  - A file with column names and no data rows is flagged instead of refused.
  - **The streaming reader passed an empty file as `TIER_1_DETERMINISTIC`.** It is now refused, as the in-memory path already did.
  - Line breaks inside a quoted column name no longer stop the reader, and a line feed inside one no longer makes a CRLF file look like an old Mac file.
- **Added:**
  - A verdict for files that cannot be read, instead of a parse error. `validate` and `ci-gate` explain the failure of a local file from its raw bytes and return a `TIER_3_HARD_REFUSAL` receipt with one finding, `input_unreadable`: input that is not UTF-8 (`INPUT_CONFIG`; the line of the first bad byte and a suggested `--encoding`), a first line that uses another delimiter (`INPUT_CONFIG`; a suggested `--delimiter`), rows with more fields than the first row (`STRUCTURAL_HARD`; their line numbers), quotes that are not closed or not escaped (`STRUCTURAL_HARD`; the line number, never the cell's text), or a Parquet file that cannot be decoded (`STRUCTURAL_HARD`; whether its `PAR1` markers are present). Nothing in such a file was audited, so it is always refused. Failures it cannot explain, and remote files, still end with an error. **Exit codes change for these files:** with `--fail-on-refusal` the code is 2, as for any refusal; without it the code is 0, where 2.7.0 returned 1.
  - `tests/test_vv_rung3_false_refusals.py`: files shaped like each refused published file, on the in-memory and streaming paths. 17 of its 27 tests fail on 2.7.0; the other 10 check behaviour that must not change.
  - `tests/test_vv_rung3b_causes.py`: the same for the rung 3b causes. 67 of its 89 tests fail on 2.7.0 and on the version tested in rung 3b; the other 22 check that the nearest real defect is still refused.

## [2.7.0] - 2026-12-21
### Fewer False Refusals, Headerless CSVs & Evidence-Backed Claims
- **Fixed:**
  - A CSV that ends with blank lines after its last record is no longer refused. v2.6.1 counted the blank line as an all-`NULL` row, so `inline_headers_and_nulls` returned `TIER_3_HARD_REFUSAL` for UCI's `adult.data` as published. Whitespace-only lines at the very end of the input are now dropped on every read path (CLI, `evaluate_csv_bytes`, the API upload and the streaming reader). Blank rows between records are still counted and refused, and the streaming reader holds back blank lines at a chunk edge until it knows whether more records follow.
  - A CSV with no header row is no longer reported as thousands of embedded header rows. v2.6.1 read the first record as the header and then matched most rows against it (32,542 of 32,561 for `adult.data`).
  - The `geo_entropy_birthday_paradox` summary now says `H(ZIP | city, state)` and "city/state pairs", matching how the detector groups rows.
- **Added:**
  - `--no-header` and `--column-names a,b,c` on `validate` and `ci-gate`, and `has_header` / `column_names` on `audit_files_streaming` and `SilentDriftFirewall.evaluate_csv_bytes`. Passing `--column-names` without `--no-header` is an error.
  - A new finding, `header_row_looks_like_data` (category `INPUT_CONFIG`, `TIER_2_PROBABILISTIC`): raised when the header row is made of numbers or ISO dates, as when a headerless file is read with its first record as the header. Year-only pivot headers such as `country,2019,2020` are not flagged. It only checks names read from a CSV file's first line: `evaluate_dataframe` takes `csv_header_inferred` (default `False`), so Parquet files, JSON requests and DataFrames built in code are never flagged for their schema. Receipts now carry this extra finding entry (untriggered on normal files), so receipt hashes for the same data differ from 2.6.1.
  - With `--no-header`, a first record that contains a quoted line break is read whole before the column count is taken, on both the UTF-8 and the UTF-16 streaming readers.
  - `silentdrift.csv_io`, one strict CSV reader shared by the CLI, the firewall and the API.
  - A metamorphic test suite (`tests/test_vv_metamorphic.py`): extra blank lines at the end, CRLF/LF line endings, five row shuffles, and a dropped header with the names passed back in must not change the tier or the triggered detectors, on both the in-memory and the streaming paths. With `SILENTDRIFT_NETWORK_TESTS=1` it also runs on four public files pinned by SHA-256.
  - A claim register (`docs/claims/register.yaml`, checked by `tests/test_claim_register.py`) that maps every factual claim in `README.md` and `COMMERCIAL-LICENSE.md` to a test or saved artifact, and requires claims without evidence to be labelled as unverified where they appear. `scripts/claim_report.py` prints it as a table.
  - `benchmarks/silentdrift_185950_suite.json` (SilentDrift verdicts on the 185,950-row extract and its 5 pathologies) and `benchmarks/public4_v2.6.1_recheck.json` (v2.6.1 verdicts on the four public files).
- **Changed (README):**
  - The leaderboard's SilentDrift column now shows measured results: pathology 3 is `TIER_3_HARD_REFUSAL` (it was listed as `TIER_2_PROBABILISTIC`), every row's refusal is explained, and row 5 is noted as the same file as the control.
  - The desktop and Colab throughput figures and the 7-dataset public result are labelled unverified, because no saved output backs them. The test-count badge is replaced by the CI status badge.
- **Validated (held-out, pre-registered):**
  - 844 real published files from data.gov, UCI and OpenML that SilentDrift had never been run or tuned on, evaluated with default settings on Colab CPU VMs. 7 were refused with no confirmable defect: 0.83% (95% CI 0.33% to 1.70%). The target of zero is missed; every false refusal is explained in `docs/validation/rung2-report.md`. 9 further refusals were real blank-row defects.
  - Protocol, candidate list and SHA-256 manifest were committed before the run (`docs/validation/rung2-protocol.md`, `benchmarks/heldout/`). `tests/test_vv_rung2_report.py` recomputes the report from the raw result shards.
  - Raha and REIN clean/dirty benchmarks: 0 of 12 dirty and 0 of 7 clean files flagged, published as measured.
  - No detector was changed after the run. `ddmmyy_key_wipe` key-column guessing (5 of the 7) is left for a later release, to be measured on a fresh held-out set.

## [2.6.1] - 2026-12-20
### GitHub Action Manifest Fix
- **Fixed:**
  - Removed the `${{ secrets.SILENTDRIFT_LICENSE_KEY }}` expression from `inputs.license-key.description` in `action.yml` (GitHub Actions evaluates `${{ ... }}` inside input descriptions, which caused `TemplateValidationException: Unrecognized named-value: 'secrets'` when loading the composite action).
  - Synced `README.md` and `web/index.html` version badges to `v2.6.1`.

## [2.6.0] - 2026-12-20
### Commercial License Verification & License Stamping
- **Added:**
  - `silentdrift.licensing` checks a commercial license key with Polar (`POST /v1/customer-portal/license-keys/validate`, pinned to SilentDrift's organization) and maps the key's benefit to `COMMERCIAL_TEAM` or `COMMERCIAL_ENTERPRISE`. Runs with no key are `NONCOMMERCIAL_ONLY` and make no network call.
  - `SILENTDRIFT_LICENSE_KEY` / `--license-key`, `--require-commercial` (exits `4` before auditing unless a commercial license verifies) and `--license-offline` on `validate`, `ci-gate` and every `gate` subcommand.
  - The run's license mode and evidence (mode, source, key SHA-256 fingerprint, benefit ID, check time) are stamped into the printed JSON, `--out-metadata` (plus `silentdrift.license_mode` snapshot property), the `license_mode` `GITHUB_OUTPUT`, the job summary, signed DSSE statements, Sigstore in-toto predicates, lakehouse gate metadata, and the API sidecar's `license_mode` response field. `FirewallReceipt` and `receipt_sha256` are unchanged, so the same data gives the same receipt hash with or without a license.
  - Action inputs `license-key`, `require-commercial`, `license-offline` and `license-cache` (persists the verification between runs with a SHA-pinned `actions/cache`), and a `license_mode` output. The key is passed through the environment and masked in logs.
  - Offline `SD1.` Ed25519 tokens for air-gapped Enterprise CI, with key IDs for rotation and 5 minutes of clock-skew tolerance (requires `silentdrift[crypto]`; exits `78` without it).
- **Behavior:**
  - Polar `404` means `INVALID_LICENSE` and clears any cached verification. A `429` honours `Retry-After` once (up to 10 s). `429`, `5xx`, other unexpected statuses, timeouts and network errors fall back to `COMMERCIAL_UNVERIFIED_OFFLINE` only when the key verified within the last 7 days; otherwise the run is `NONCOMMERCIAL_ONLY`. A `422` is reported as a SilentDrift bug.
  - Verifications are cached for 24 hours. The cache stores an allowlist of fields only and never the key or any customer data from Polar's response.
- **Changed:**
  - Exit code `4` (`EXIT_UNLICENSED`) is now reserved and frozen in the v1 contract test. Exit `3` stays the documented `--taint-exit-code` convention.
  - `COMMERCIAL-LICENSE.md` no longer describes `SD-` keys as fully offline; it documents what is sent to Polar, what is cached, and the offline options.

## [2.5.1] - 2026-12-19
### PyPI Packaging, README Rendering & Metadata Polish
- **Fixed:**
  - Converted all 27 relative Markdown links in `README.md` to absolute `https://github.com/CollinsNyatundo/silentdrift/blob/main/...` URLs so every documentation, license, benchmark, and Action link resolves cleanly on PyPI.
  - Replaced the raw ```` ```mermaid ```` block in `README.md` with a clean plain-text architecture diagram that renders identically on PyPI, GitHub, and terminals.
  - Added `v2.5.0` safety & breaking-behavior highlights (`413` streaming body caps + `root_path` fix, lossless JSON & `dlt` `LossyRecordsError`, DNS-rebinding & IPv6-embedded IPv4 SSRF checks, O(1) rate limiter eviction) and updated the `silentdrift benchmark` comment to the 5-engine suite.
- **Added:**
  - Expanded `[project.urls]` in `pyproject.toml` with PyPA well-known labels (`Documentation`, `Changelog`, `Security`) and `"Commercial License"` for direct PyPI sidebar links.

## [2.5.0] - 2026-12-19
### Safer API Input Handling for the Sidecar and HTTP Lakehouse Reads
- **Changed:**
  - Oversized request bodies are now refused with `413` while they stream in, including chunked uploads with no `Content-Length`, so a large body can no longer fill server memory. Each route keeps the `413` body it returned before: `{"error": "JSON payload exceeds 10 MB limit."}` for `POST /v1/validate/json` and `{"detail": "Uploaded CSV exceeds 10 MB limit."}` for `POST /v1/validate`.
  - `POST /v1/validate/json` now refuses, with `400`, records nested deeper than 32 levels, and batches whose values Polars would change while building the frame (a struct field nulled, a list of ints turned into a list of objects, or an integer above 2^53 rounded in a float column). Values that Polars turns into text are kept only when the text reads back as the same value. The firewall no longer audits data that differs from what you sent.
  - `dlt_validate_resource()` now raises `LossyRecordsError` (a `ValueError`) before yielding the batch when its records cannot become a frame unchanged, whatever `raise_on_refusal` says. Before, it built the frame with `strict=False`, which turned values that did not fit their column into nulls without telling you, so the firewall audited different rows from the ones dlt then loaded.
- **Fixed:**
  - JSON batches whose columns first appear after row 100 are now kept and audited, instead of failing with `400` (or being dropped silently on older Polars).
  - A JSON record nested about 800 levels deep no longer crashes the API process.
  - The in-memory rate limiter stays fast when full. It evicts the least recently seen client in constant time, removes expired clients first, and no longer resets a busy client's limit during a flood from many addresses.
  - The 10 MB JSON cap now also applies when the API is mounted under a path prefix (`root_path`). In 2.4.1 the check compared the full URL path, so a prefixed JSON route had no body cap at all.
  - HTTP(S) lakehouse reads now check every resolved address at connect time, so a DNS record that changes between the safety check and the request (DNS rebinding) cannot reach private or metadata addresses.
  - The HTTP(S) address check now judges IPv6 addresses by the IPv4 address they carry. Before, NAT64 (`64:ff9b::a9fe:a9fe`) and IPv4-compatible (`::7f00:1`) forms of private, loopback and metadata addresses passed, because Python reports those ranges as global. 6to4, Teredo and local-use NAT64 forms of private addresses are refused too, on every Python version.

## [2.4.1] - 2026-12-15
### Full-Codebase Security, Streaming, Crypto & Lakehouse Hardening (55 Bug Fixes)
- **Cryptographic & X.509 Hardening (`attestation.py`):**
  - Updated `sign_receipt_sigstore()` to `sigstore-python` 4.x (`ClientTrustConfig.production()`, `SigningContext.from_trust_config(...)`, `IdentityToken`).
  - Hardened `verify_sigstore_bundle()` to verify files & directories via chunked SHA-256, reject missing/escaping targets, validate subject/predicate schemas, and verify `schema_hash`.
  - Bound `leaf_cert.public_key()` SPKI DER bytes to `--public-key`, enforced fail-closed CRL verification (`crl_path` without cert, issuer match, validity windows, optional `nextUpdate`, CA signature via `ca_cert_pem`), locked ECDSA to `SECP256R1`, and blocked unsigned legacy downgrade when `cert_pem`/`crl_path` is provided.
- **SSRF & Lakehouse Containment (`_uris.py`, `_deletion_vectors.py`, `delta_gate.py`, `iceberg_gate.py`, `lance_gate.py`, `hudi_gate.py`):**
  - Hardened `_validate_http_uri_safe()` to `not ip_obj.is_global or ip_obj.is_multicast` (blocking CGNAT, Alibaba IMDS, multicast, `0.0.0.0`), disabled HTTP 3xx redirects (`allow_redirects=False`), and wrapped `fsspec.open()` inside `try/except ImportError` for PyArrow FS fallback.
  - Enforced local table-root containment on Delta Deletion Vectors and Delta commit logs, rejected 16-bit Roaring32 run overflows, negative offsets, and truncated CRC32 footers, and cleared stale positions on empty-DV re-`add`.
  - Enforced aggregate Iceberg position-delete memory caps, closed `ParquetFile` handles in `finally`, included equality-delete key columns in Parquet projection, detected in-place Lance fragment updates (`data_files` + `deletion_file`), and validated Hudi `end_timestamp` requires `start_timestamp`.
- **CLI, Streaming, ML Drift & Core Firewall (`cli.py`, `_streaming.py`, `ml_drift.py`, `baseline.py`, `firewall.py`, `drift.py`, `pk_recovery.py`, `bak_extractor.py`, `api/app.py`, `action.yml`):**
  - Fixed eager & streaming `--ml-baseline` receipt tainting/re-hashing parity, `OversizedQuotedCellError` precedence & UTF-16 `max_cell_bytes`, `diagonal_relaxed` reservoir concatenation, and `audit_batch_stream()` pre-write memory guard.
  - Fixed `api/app.py` async threadpool rate-limiting, pre-auth IP rate limiting before SQLite key lookup, Redis server `TIME` in Lua sliding window, and shared Redis client pool.
  - Fixed `pk_recovery.py` monotonic high-water mark after inverted anchors & ASCII digit check, `dlt_validate_resource()` row-100+ schema inference, `mlflow_gate.py` `active_run()` guard, `bak_extractor.py` bounds & zip-bomb cap, `"count"` column `DuplicateError`, `pl.Duration` handling, NULL-state geo entropy, PII scrubbing in `create_ml_baseline_sample()`, and `action.yml` `max-cell-bytes`/`ml-baseline`/PEP 508 extras/case-insensitive booleans.

## [2.4.0] - 2026-12-14
### Format-Agnostic Batch Streaming + Apache Hudi & Lance Incremental Gates
- **Format-Agnostic `audit_batch_stream()` (`lakehouse/_streaming.py`):**
  - Added `audit_batch_stream()` so non-Parquet Arrow `RecordBatch` / Polars `DataFrame` streams share 100% of SilentDrift's additive detectors, bounded accumulators, drift engine, and receipt hashing with zero duplicated logic.
- **Apache Hudi & Lance Incremental Diff Gates (`hudi_gate.py`, `lance_gate.py`, `silentdrift[hudi]`, `silentdrift[lance]`):**
  - Added `audit_lance_version()` (`silentdrift gate lance`) computing version `v` vs `v - 1` newly added fragments (`get_fragments()`) and streaming `fragment.to_batches()` without re-scanning prior versions.
  - Added `audit_hudi_incremental()` (`silentdrift gate hudi`) consuming zero-JVM `hudi-rs` incremental Arrow `RecordBatch`es (supporting both CoW and MoR `.log.*` tables).

## [2.3.0] - 2026-12-14
### Enterprise Supply-Chain Cryptography (Sigstore/Rekor v2, AWS KMS & X.509 CRL)
- **Pluggable `SigningProvider` & AWS KMS (`signing_providers.py`, `silentdrift[kms]`):**
  - Added `SigningProvider` protocol with `LocalEd25519Provider` and `AwsKmsProvider`.
  - Defaults `AwsKmsProvider` to `ECDSA_SHA_256` (`MessageType='DIGEST'`, SHA-256 pre-hash) so arbitrary-size manifests never hit AWS KMS's 4,096-byte `RAW` limit, and extended `verify_attestation()` to verify `SECP256R1` ECDSA alongside Ed25519; optionally supports `ED25519_SHA_512` (`MessageType='RAW'`) strictly when `len(pae) <= 4096`.
- **Sigstore / Rekor v2 Transparency Log (`attestation.py`, `silentdrift[sigstore]`):**
  - Added `build_in_toto_statement()`, `sign_receipt_sigstore()`, and `verify_sigstore_bundle()` wrapping SilentDrift receipts in an in-toto `Statement/v1` (`payloadType: "application/vnd.in-toto+json"`) compatible with `sigstore>=4.0.0`'s `Signer.sign_dsse()` / `Verifier.verify_dsse()`.
- **X.509 Certificate Revocation (`attestation.py`):**
  - Added `VerificationStatus.CERTIFICATE_REVOKED` and fail-closed CRL checking (`crl_path=`, `cert_pem=`) in `verify_attestation()`.

## [2.2.0] - 2026-12-14
### Optional ML Statistical Forensics (`silentdrift[ml]`) & RFC 4180 Giant-Cell Diagnostics
- **3-Fold `HistGradientBoostingClassifier` C2ST & Bivariate Correlation Drift (`ml_drift.py`, `silentdrift[ml]`):**
  - Added optional `ml` extra (`scikit-learn>=1.5.0`, `scipy>=1.11.0`) with zero additions to the pure-Python core wheel (`EX_CONFIG` exit `78` when missing).
  - Detects broken joint distributions (1D-matched synthetic/CTGAN corruption where 1D Wasserstein is `0.0`) via 3-fold stratified `HistGradientBoostingClassifier` (auto-excluding ID/timestamp/address columns, capping categoricals to `<= 254` + `__OTHER__` for `max_bins=255`, attributing top drivers via `permutation_importance(n_repeats=3, max_samples=2000)`), plus pairwise Spearman & Bergsma bias-corrected Cramér's V drift.
- **PII-Scrubbed ML Baseline Sample (`baseline.py`, `cli.py`):**
  - Added `silentdrift baseline create --include-ml-sample` emitting a bounded (`K=10,000`), PII-scrubbed `baseline_sample.parquet` whose SHA-256 is bound as `ml_sample_sha256` inside `baseline.json` and verified by `--ml-baseline`.
- **RFC 4180 Giant Quoted-Cell Diagnostics (`_streaming.py`, `cli.py`):**
  - Added `OversizedQuotedCellError(MemoryBudgetExceededError)` and `--max-cell-bytes` cleanly distinguishing valid oversized multi-line quoted text records from mid-file unclosed-quote syntax errors.

## [2.1.1] - 2026-12-14
### Apache Iceberg Spec Compliance & Live Redis Verification
- **Iceberg MoR Equality-Delete Sequence & Partition Scoping (`iceberg_gate.py`, `_streaming.py`):**
  - Enforced the official Apache Iceberg Table Spec scan-planning rules: equality deletes now apply strictly when `data_file.data_sequence_number < delete_file.data_sequence_number` AND (`data_file.partition == delete_file.partition` or global unpartitioned delete), preventing accidental deletion of freshly upserted rows in the same snapshot.
  - Enforced `data_seq <= delete_seq` and partition equality on position deletes.
- **Live Docker `redis:7-alpine` Verification:** Added guarded multi-worker live Redis integration test (`test_live_redis_container_sliding_window`) proving atomic Lua sliding-window enforcement and window expiry across real Redis.

## [2.1.0] - 2026-12-14
### Lakehouse MoR & Multi-Worker Sidecar Hardening
- **Iceberg MoR Equality-Delete Row Filtering (`iceberg_gate.py`, `_streaming.py`):**
  - Added bounded `_read_iceberg_equality_deletes()` resolving Iceberg v2/v3 `equality_ids` via `table.schema().find_field(fid)` and applying streaming Polars anti-joins (`how="anti", nulls_equal=True`) per batch under `--max-memory-mb`.
  - Surfaces `mor_equality_deleted_rows_filtered` and `mor_equality_deletes_applied` in `LakehouseGateResult.metadata`, while failing safe (`tainted=True`) when any equality-delete file has missing/unresolvable `equality_ids`.
- **Redis Distributed Sliding-Window Rate Limiter (`api/app.py`, `silentdrift[redis]`):**
  - Added `RedisSlidingWindowRateLimiter` using an atomic Lua sorted-set script (`ZREMRANGEBYSCORE`/`ZCARD`/`ZADD`/`PEXPIRE`) for multi-worker FastAPI sidecar deployments, wired via `SILENTDRIFT_REDIS_URL` and optional `SILENTDRIFT_REDIS_FAIL_OPEN` (defaults to fail-closed).
  - Declared optional `silentdrift[redis]` extra (`redis>=5.0.0`) without adding any dependency to the pure-Python core wheel.
- **GitHub Pages Console & Supply-Chain Hardening (`.github/workflows/pages.yml`):**
  - Deployed the 5-engine Compliance & Leaderboard Web Console (`web/`) live to GitHub Pages (`https://collinsnyatundo.github.io/silentdrift/`).
  - Locked the GitHub `pypi` OIDC deployment environment strictly to `v*` release tags.

## [2.0.2] - 2026-12-14
### GitHub Marketplace Metadata Fix
- Shortened `action.yml` `description` to 115 characters (`< 125` char GitHub Marketplace limit) while retaining CSV/Parquet/cloud URI scope and PolyForm/Commercial license notice.
- First release published end-to-end via GitHub Marketplace UI + tokenless PyPI OIDC Trusted Publishing (`.github/workflows/release.yml`).

## [2.0.1] - 2026-12-14
### GitHub Marketplace Action, Release Automation & Pipeline Polish
- **GitHub Marketplace Composite Action (`action.yml`, `cli.py`):**
  - Added optional `branding:` (`shield` / `blue`), full `v2.0.x` inputs (`baseline`, `policy`, `sign-key`, `out-attestation`, `out-metadata`, `max-memory-mb`, `strict-taint`, `taint-exit-code`, `delimiter`, `encoding`, `comment-prefix`, `storage-options`, `id-col`, `price-col`, `date-col`, `address-col`, `extras`, `python-version`, `package-spec`), declared missing `tainted` output, pinned `"silentdrift>=2.0.0,<3.0.0"`, and added explicit `PolyForm-Noncommercial-1.0.0` / Commercial License Marketplace notice.
  - Added `--id-col`, `--price-col`, `--date-col`, and `--address-col` overrides to `silentdrift ci-gate`.
- **CI/CD & OIDC Release Automation (`.github/workflows/ci.yml`, `release.yml`, `chaos-leaderboard.yml`):**
  - Added `concurrency:` cancellation and a live `action-smoke-test` (`uses: ./`) job to `ci.yml`.
  - Added `.github/workflows/release.yml` triggered on `release: types: [published]` (compatible with GitHub Marketplace Web UI publishing), automating wheel/sdist build, tokenless PyPI OIDC Trusted Publishing, and floating `v2` major tag updates.
  - Unified `chaos-leaderboard.yml` and `scripts/aggregate_leaderboard.py` on `latest_scorecard.json` (matching `web/index.html`, `README.md`, and `api/app.py`), regenerated 5-engine `latest_scorecard.json` (`DuckDB`, `Polars`, `Pandas`, `DataFusion`, `SQLite`) and `v2.0.1` `web/data/sample_receipts.json`.
- **Streaming ROC Calibration & Repo Hygiene (`scripts/run_public_roc.py`, docs, `.gitignore`):**
  - Upgraded `scripts/run_public_roc.py` to stream CSV and Parquet via `audit_files_streaming()` and compute empirical `tpr`, `fpr`, and `throughput_rows_per_sec`.
  - Synced `README.md`, `ROADMAP.md`, `documentation/*`, `docs/02-TRD.md`, `docs/07-SECURITY-FRAMEWORK.md`, hardened `.gitignore` (`*.pem`, `*.key`, `.coverage*`, `.hypothesis/`, `clean_venv/`, `artifacts/`), and removed stale `concepts_brief.md`.

## [2.0.0] - 2026-12-14
### Licensing (Breaking Legal Change)
- **Dual-Licensed (`PolyForm-Noncommercial-1.0.0` + Paid Commercial License):**
  - Replaced `LICENSE` with the verbatim **PolyForm Noncommercial License 1.0.0** (free for personal, hobby, academic, non-profit, and government noncommercial use).
  - Added [`COMMERCIAL-LICENSE.md`](COMMERCIAL-LICENSE.md) and [`NOTICE`](NOTICE): **any commercial, for-profit, internal business production, SaaS, or enterprise use requires a paid Commercial License** (contact `cnyagakan@gmail.com` / `https://collinsnyagaka.com`).
  - Prior releases (`v0.1.0`–`v1.2.0`) remain governed by the MIT License. All technical APIs, CLI flags, DSSE v1.0 schemas, and `FirewallPolicy.policy_hash()` remain unchanged from `v1.2.0`.

## [1.2.0] - 2026-12-14
### Security & Cryptography
- **DSSE v1.0 Anti-Downgrade & Directory Path-Traversal Hardening (`attestation.py`):**
  - Enforced `require_signed=True` whenever `public_key_pem` or `expected_policy` is supplied to `verify_attestation()`, preventing unsigned v0.4.0 downgrade attacks. Legacy unsigned mode (explicitly without key/policy) now also hashes and verifies `target_path` against `input_sha256`.
  - Rejected absolute paths, `..` traversal, and symlink escapes in directory-mode verification; returned cryptographically authenticated `expected_keyid` instead of unsigned `sig_entry["keyid"]`; added control-character guards in `compute_file_manifest()` and multi-file schema checks.
- **GitHub Action & CI Security (`action.yml`, `.github/workflows/ci.yml`, `cli.py`):**
  - Fixed unquoted `silentdrift>=0.4.0` bash redirection bug and bridged all `${{ inputs.* }}` via step-level `env:` variables in `action.yml`.
  - Defaulted `silentdrift ci-gate` to fail closed on `TIER_3_HARD_REFUSAL` (`--fail-on-refusal` / `--no-fail-on-refusal`), sanitized `GITHUB_STEP_SUMMARY` Markdown, eliminated 4x file reads/TOCTOU by passing `precomputed_manifest` into `sign_receipt_dsse()`, and added `permissions: { contents: read }` + expanded module coverage enforcement in `ci.yml`.
- **FastAPI Sidecar, SQLite WAL & SSRF Protection (`api/app.py`, `storage.py`, `_uris.py`, `observability.py`):**
  - Fixed SQLite connection/WAL read-lock leaks in `AuditStore` via `@contextlib.contextmanager` closing every connection and moved `PRAGMA journal_mode=WAL` to `_init_schema()` only.
  - Bounded `POST /v1/validate/json` at 10 MB with threadpool DataFrame construction and canonical JSON content hashing; added pre-auth IP rate limiting, `key_id`-keyed quotas with bounded LRU/TTL eviction, full-buffer UTF-8/NUL validation, JSON-escaped logging, and Uvicorn factory launch (`create_app`).
  - Blocked `http://`/`https://` URIs by default in `_uris.py` to prevent SSRF (opt-in `SILENTDRIFT_ALLOW_HTTP_URIS=true` with private/link-local/IMDS IP rejection); wired `BatchSpanProcessor(OTLPSpanExporter())` and Prometheus label escaping in `observability.py`.

### Core Engine, Streaming Memory & Lakehouse Fixes
- **Bounded GeoParquet Memory (`_streaming.py`):** Projected only scalar Parquet columns (`columns=scalar_cols, use_threads=False`), closed `ParquetFile`, released Arrow memory pool (`release_unused()`), skipped unused reservoir allocation, and replaced biased reservoir trimming with exact Algorithm R.
- **Eager-vs-Streaming & Statistical Parity (`_streaming.py`, `firewall.py`, `baseline.py`, `drift.py`, `registry.py`, `pk_recovery.py`, `bak_extractor.py`):**
  - Unified streaming `ddmmyy_key_wipe` (`date_like > 0` trigger) and `float32_quantization` (`threshold=0.05`, `n_valid=f32_n_valid`) with eager mode; added token-boundary column matching and nested-dtype guards across `resolve_columns()` and `registry.py`; fixed Benford IEEE-754 leading-digit epsilon (`+1e-12`), midpoint Wasserstein quantiles, and all-NULL numeric baseline guard; fixed `pk_recovery.py` anchor invalidation and `bak_extractor.py` full deflate decompression + `slot_cnt` bounds.
- **Delta Lake & Iceberg MoR (`delta_gate.py`, `_deletion_vectors.py`, `iceberg_gate.py`):**
  - Added URL-decoding (`unquote`) on Delta `add.path`, same-commit `add`/`remove` reconciliation, `file://` URI normalization, and Delta DV `.bin` CRC32 + cardinality verification; tainted receipts when Iceberg MoR equality deletes (`content == 2`) are present and bounded position-delete index memory.

## [1.1.3] - 2026-12-13
### Fixed
- **Monthly `YYYY-MM-01` Panel Guard in `year_day_swap` (`firewall.py`, `_streaming.py`):**
  - Added `is_monthly_day1_cadence()` shared guard so legitimate multi-decade monthly financial reporting schedules (`YYYY-MM-01` across 20–30 years, e.g. Fannie Mae Loan Performance `Monthly_Reporting_Period` `2000..2025`) pass cleanly as `TIER_1_DETERMINISTIC`, while genuine `MM/DD/YY -> YY-MM-DD` Year/Day swaps (including `2001..2031` future-year swaps and `{01, 02}`/`{19}` swaps) continue to fail deterministically as `TIER_3_HARD_REFUSAL`.

## [1.1.2] - 2026-12-13
### Fixed & Optimized
- **Nested & Binary Parquet Schema Safety (`firewall.py`, `_streaming.py`, `baseline.py`, `drift.py`):**
  - Added `is_nested_or_binary_dtype()` and `is_scalar_string_dtype()` guards across `_detect_inline_headers_and_null_bursts()`, `resolve_columns()`, `extract_geo_components()`, `BaselineBundle.from_dataframe()`, and `evaluate_baseline_drift()` so GeoParquet (`Binary` WKB, `List(Struct)`, `Struct`) and raw-byte Parquet tables (e.g. Overture Maps `s3://`, ClickBench `hits`) audit cleanly without `InvalidOperationError` or `ComputeError: invalid utf8`.
  - Added native `pl.Date` / `pl.Datetime` and numeric `id_col` fast paths avoiding redundant per-row `.cast(pl.String)` allocations across 20M–100M+ row Parquet streams.

## [1.1.1] - 2026-12-13
### Refined
- **Macro-Scale IEEE-754 Float32 ULP Quantization Detector (`firewall.py`, `_streaming.py`):**
  - Extended `float32_quantization` via shared `collect_float32_stats()` and `build_float32_finding()` helpers to catch macro-scale binary32 ULP quantization (`|x| >= 2^25 = 33,554,432`, e.g. sovereign debt / enterprise balance sheets / GDP) alongside sub-cent decimal mantissa drift, plus native `pl.Float32` Parquet columns without lossy string rounding.
  - Applied a Binomial null-hypothesis excess-hit z-test (`z >= 6.0`, distinct value floor `>= 5`, trailing-`00` base-10 exclusion) so clean round base-10 millions/billions, unrounded `$36T` figures, sequential integers, and repeated constants produce `0.0%` false positives.

## [1.1.0] - 2026-12-13
### Added & Hardened
- **CSV Parser & Currency Precision Hardening (`_streaming.py`, `cli.py`, `firewall.py`):**
  - Added fail-fast `O(N)` unclosed-quote detection in `_iter_csv_byte_chunks()` and eager `_load_dataset_frame()` raising `ValueError` (CLI exit `1`) instead of buffering up to `2x budget_bytes` into `MemoryBudgetExceededError` or swallowing trailing rows.
  - Added `--delimiter`, `--encoding` (`utf8`, `latin1`, `cp1252`, `utf-16`, `utf-16le`/`be`), and `--comment-prefix` across CLI validation and bounded streaming, plus classic `\r`-only newline normalization and UTF-8 BOM handling.
  - Replaced `np.round(vals, 2)` in `count_float32_noise_values()` so legitimate 3-decimal currencies (`KWD`, `BHD`, `OMR`, `JOD`, `TND`) and negative refunds never false-positive, triggering strictly on genuine IEEE-754 float32 mantissa quantization noise.
- **Full-Stream Detector Parity (`_streaming.py`):**
  - Replaced `K=10,000` reservoir-only evaluation for `year_day_swap` and `geo_entropy_birthday_paradox` with bounded `O(1)` full-stream accumulators (`<= 256` years x `31` days, `<= 16,384` `(city, state, zip)` counters, `<= 1,024` streets) plus localized batch guards to catch `0.5%` corruptions deterministically across 100M+ row streams.
- **Delta Deletion Vectors, Iceberg MoR & Cloud URIs (`_deletion_vectors.py`, `_uris.py`, `delta_gate.py`, `iceberg_gate.py`, `attestation.py`):**
  - Added pure-Python Z85 + Roaring64 Delta Deletion Vector decoding (`'i'`, `'u'`, `'p'` descriptors) in `audit_delta_version()` and Iceberg Merge-on-Read `POSITION_DELETES` row filtering + `EQUALITY_DELETES` tracking in `audit_iceberg_snapshot()`.
  - Added `fsspec` / `pyarrow.fs.FileSystem.from_uri` streaming and `--storage-options` for `s3://`, `gs://`, `abfs://`, and `memory://` remote URIs across CLI `validate`/`ci-gate`, `audit_delta_version`, `audit_iceberg_snapshot`, and `sign_receipt_dsse`.

## [1.0.2] - 2026-12-13
### Improved
- **True `O(1)` Byte-Chunked CSV Streaming (`_streaming.py`):** Replaced Polars whole-file `scan_csv().collect_batches()` prefetch with quote-aware 4 MB binary chunk slicing (`_iter_csv_byte_chunks`), cutting multi-million-row CSV peak OS RSS from >640 MB down to ~100 MB inside 512 MB containers while preserving RFC 4180 quoted multiline fields, UTF-8 BOM, and CRLF line endings.

## [1.0.1] - 2026-12-13
### Improved
- **Zero-Extras Bounded-Memory Streaming for 100M+ Rows (`_streaming.py` & `cli.py`):**
  - Refactored `audit_files_streaming()` (and `audit_parquet_files()`) to stream both `.parquet` and `.csv` cleanly with **zero `pyarrow` dependency** via Polars (`scan_parquet(..., low_memory=True, parallel="none", cache=False)` / `scan_csv(..., infer_schema=False, low_memory=True)` + `collect_batches`), while retaining the zero-prefetch `pyarrow.parquet` fast path when installed.
  - Added `--max-memory-mb` to `silentdrift validate` and `silentdrift ci-gate` (auto-enabled at `256 MB` for files `>= 64 MB` on disk), preserving exact `FirewallReceipt`, `--registry`, DSSE `--sign-key`, `--out-attestation`, `--out-metadata`, and exit code (`0`/`1`/`2`) contracts.

## [1.0.0] - 2026-12-13
### Stabilized (SemVer 1.0.0 Contract Freeze)
- **Frozen Public Python API & CLI Exit-Code Contract:** Locked `silentdrift.__all__` (including PEP 562 lazy crypto exports), CLI exit codes (`0` = pass/warn, `1` = runtime error, `2` = `TIER_3_HARD_REFUSAL`, `3` = opt-in `--taint-exit-code`, `78` = missing optional extra), `FirewallPolicy.policy_hash()`, `FirewallReceipt` v1.0 schema, `DSSEAttestation` v1.0 (`application/vnd.silentdrift.attestation+json;v=1`), `BaselineBundle` v1.0 schema, and `LakehouseGateResult` (`tests/test_v10_contract_freeze.py`).
- **Production/Stable Release Metadata & Documentation Sync:** Promoted PyPI classifier to `Development Status :: 5 - Production/Stable` and synchronized `README.md`, `ROADMAP.md`, `docs/02-TRD.md`, `docs/05-BACKEND-SCHEMA.md`, and `docs/07-SECURITY-FRAMEWORK.md` with the approved architecture in `docs/designs/silentdrift-v1-three-frontier-architecture.md`.

## [0.6.0] - 2026-12-13
### Added
- **Append-Only Lakehouse Incremental Diff Gates (`silentdrift.lakehouse`, `silentdrift gate iceberg`, `silentdrift gate delta`):**
  - **Byte-Capped Parquet Streaming (`_streaming.py`):** Dynamically derives `batch_size` from Parquet footer byte-per-row metadata with a `0.25x` Arrow expansion safety factor against `--max-memory-mb`, raising `MemoryBudgetExceededError` on oversized rows, combining exact additive counters + `<= 128` baseline-bounded categorical counts + deterministic reservoir sampling (`K = 10,000`, `seed = 42`).
  - **Apache Iceberg Gate (`silentdrift[iceberg]`):** Read-only `audit_iceberg_snapshot()` inspecting only `added_data_files` introduced by a target snapshot or staged branch (`table.inspect.entries(snapshot_id=...)`), logging/skipping delete files, and emitting committed-bytes DSSE v1.0 attestations.
  - **Delta Lake Gate (`silentdrift[delta]`):** Synchronous pre-write refusal gate `gate_delta_write()` (returning `FirewallReceipt` only) plus `audit_delta_version()` parsing `_delta_log/{version:020d}.json` directly for incremental `add` and `remove` actions (never full-table snapshots).
- **Isolated 5-Engine Chaos Benchmark & Weekly Correctness Leaderboard:** Refactored `chaos_benchmark.py` for lazy per-engine imports (zero `pandas` in DuckDB runner, new `DataFusion` and `SQLite` runners, `--engine` CLI flag), added `scripts/aggregate_leaderboard.py`, `.github/workflows/chaos-leaderboard.yml` (least-privilege matrix + schema-validating publish job), and dynamic 5-engine rendering in `web/index.html`.

## [0.5.0] - 2026-12-10
### Added
- **Pure-Python Core Dependency Reduction (`pyproject.toml`):** Base `silentdrift` (`py3-none-any.whl`) now requires only `polars` and `numpy`, moving optional runtimes into lazy extras (`[crypto]`, `[iceberg]`, `[delta]`, `[mlflow]`, `[server]`, `[benchmark]`, `[all]`, `[dev]`). Missing extras exit with code `78` (`EX_CONFIG`) and print the exact `pip install "silentdrift[<extra>]"` command.
- **DSSE v1.0 Ed25519 Attestations & Local Verification (`silentdrift.attestation`, `silentdrift verify-attestation`):** Emits standard RFC 4648 Base64 DSSE v1.0 envelopes serialized with `rfc8785` and signed with Ed25519, bound to committed file manifests (`manifest_sha256`), `schema_hash`, and `policy_hash`. Preserves backward-compatible `LEGACY_UNSIGNED_SHA256_VALID` verification for `v0.4.0` unsigned receipts and refuses signing metadata-only receipts (`input_hash_source != "content"`).
- **Portable 1D Statistical Baseline & Forensics (`silentdrift.baseline`, `silentdrift.drift`, `silentdrift baseline create`):** Builds self-contained `baseline.json` (v1.0) profiles for IQR/MAD/std-normalized 1D Wasserstein, Laplace-smoothed PSI/TVD (skipping high-cardinality ID columns), and opt-in scale-invariant Nigrini Benford conformity (`N >= 500`, `log10(P95/P05) >= 2.0`, `n_unique >= 50`, `top5_share < 0.50`, `MAD > 0.015`). Probabilistic drift defaults to `TIER_2_PROBABILISTIC` + `tainted=True` with `--out-metadata` and opt-in `--taint-exit-code` / `--strict-taint`.
- **Atomic SQLite `PRAGMA user_version` Migrations (`silentdrift.storage`) & FastAPI DTO Parity (`silentdrift.api.app`):** Migrates existing `v0.4.0` audit databases atomically (`v0 -> v1`) inside `BEGIN IMMEDIATE` transactions adding `schema_version`, `attestation_json`, `baseline_sha256`, and `tainted`.
- **Parquet Support in `validate`, `ci-gate`, and `baseline create`**, plus zero-SciPy exact closed-form `df=6` chi-square in `silentdrift.firewall` and DSSE attestation logging in `silentdrift.integrations.mlflow_gate`.

## [0.4.0] - 2026-12-10
### Added (v0.3.0 + v0.4.0 Milestones Complete)
- **Formal 3-Tier Primary-Key Recovery Engine (`silentdrift.pk_recovery` & `silentdrift recover-keys`)**: Recovers `DDMMYY`-corrupted/NULL monotonic keys using surviving anchor bijections and `(Order_Date, Address)` basket ties with `0.00%` Tier-1 false-link rate and `100%` Tier-3 Hard-Refusal on page-swap inversions.
- **Compressed `.bak` Stream Decompression (`decompress_mtf_stream`)**: Supports `gzip`, `zlib`, and MSDA deflate-compressed SQL Server backup streams alongside uncompressed MTF.
- **Extended Warehouse Chaos Targets (`silentdrift.warehouse_targets`)**: Live SQLite3 dynamic-typing target (`5/5` silent corruptions), guarded live PostgreSQL `COPY` runner (`SILENTDRIFT_PG_DSN`), and strict DDL/load contracts for ClickHouse, Snowflake, and BigQuery.
- **Composite GitHub Action (`action.yml` & `silentdrift ci-gate`)**: Drop-in PR forensics gate emitting `$GITHUB_OUTPUT` (`tier`, `authenticity_score`, `receipt_sha256`) and `$GITHUB_STEP_SUMMARY`.
- **OpenTelemetry OTLP Telemetry & Scoped Prometheus `/metrics` (`silentdrift.observability`)**: Native OTel spans + Prometheus counters (`silentdrift_validations_total`, `silentdrift_quarantines_total`, `silentdrift_detector_hits_total`) protected by `metrics:read`.
- **Community Pathology Registry (`silentdrift.registry`, `registry/pathologies.json`, `silentdrift registry`)**: 8 declarative financial & healthcare ETL signatures including `negative_monetary_amount`, `future_dated_settlement`, and `duplicate_idempotency_key`.

## [0.2.3] - 2026-12-10
### Fixed
- **Banking / Card Schema Resolution:** Added `amt`, `fare`, `balance`, `charge`, `fee` to `price_col` hints and `trans_num`, `txn_num`, `invoice_no`, `ref_num` to `id_col` hints, while excluding `cc_num`, `lat`, `long`, `zip`, `unix_time`, and `unnamed` from numeric regex fallback so float32 drift on `amt` is never missed.
- **Normalized Geo Column Support (`city`, `state`, `zip`, `street`):** Extended `ColumnMapping`, `resolve_columns`, and `_detect_zip_city_entropy_and_birthday_collisions` to audit enterprise tables with separate normalized geo columns (with an `avg_rows_per_city >= 50` rural-town false-positive guard).

## [0.2.2] - 2026-12-10
### Fixed
- **4-Part US Address Support (`Apt`/`Suite`):** Updated `_detect_zip_city_entropy_and_birthday_collisions` to index comma-separated address segments from the right (`list.get(-1)` = `STATE ZIP`, `list.get(-2)` = `City`, `list.get(0)` = `Street`), handling both 3-part and 4-part US addresses in O(N) Polars.
- **Zero-Config `silentdrift benchmark`:** Added a built-in deterministic 25,000-row financial ledger fallback in `silentdrift.cli` so `pip install silentdrift && silentdrift benchmark` executes out-of-the-box without external files.
- **Shipping-Artifacts Sync:** Documented `POST /v1/validate/json` and the `250,000`-row ceiling in `documentation/flows.md` and `documentation/permissions.md`, and updated `README.md`.

## [0.2.1] - 2026-12-10
### Fixed
- **ISO-8601 `'T'` / Date-Only Timestamp Parsing:** Updated `_detect_weekday_uniformity` to parse `YYYY-MM-DD` prefixes via `str.slice(0, 10).str.to_date()`, supporting Stripe/Postgres/JSON `YYYY-MM-DDTHH:MM:SSZ` and date-only timestamps alongside space-separated datetimes.
- **Zero-Regex Single-Pass Address Vectorization:** Replaced 4 separate regex `str.extract()` scans in `_detect_zip_city_entropy_and_birthday_collisions` with a single `str.split_exact(",", 2)` pass, cutting 1M-row latency under `<2.0s` even on constrained 2-vCPU Linux Colab runtimes.
- **README Quickstart Refresh:** Added `pip install silentdrift`, `silentdrift create-key`, `silentdrift serve`, and schema-agnostic CLI override examples.

## [0.2.0] - 2026-12-10
### Added
- **Schema-Agnostic Column Inference (`ColumnMapping` + `resolve_columns`)**: Firewall now automatically detects ID, currency/amount, timestamp, and address columns across arbitrary fintech/retail CSV schemas (e.g., `txn_id`, `amount_usd`, `created_at`, `billing_addr`) without hardcoding `Sale_2019` column names.
- **CLI Sidecar & Key Management**: Added `silentdrift create-key` (mints scoped high-entropy API keys stored hashed) and `silentdrift serve` (launches the hardened FastAPI sidecar), plus explicit `--id-col`/`--price-col`/`--date-col`/`--address-col` overrides on `silentdrift validate`.
- **250,000-Row Sync API Ceiling (Vuln #46)** and strict JSON validation endpoint (`POST /v1/validate/json` with `extra="forbid"`).
- **Complete 4-View Standalone Web Console (`web/`)**: Added Sale_2019.bak Forensic Autopsy Panel, Interactive 3-Tier Evidential Receipt Inspector, and self-contained `web/data/*.json` bundle for zero-config static deployment.
- **External Public-Dataset ROC Script (`scripts/run_public_roc.py`)** and 4 new negative security tests (`test_row_ceiling_250k_enforced_413`, `test_mass_assignment_and_scope_escalation_rejected`, `test_log_redaction_strips_api_keys`, `test_generic_error_hides_stack_trace`).

### Changed
- **2.5× Faster Vectorized Polars Firewall**: Replaced pure-Python address parsing loop with vectorized Polars string/group expressions, cutting 185,950-row runtime from `0.431s` (`2.32s/1M`) to `0.171s` (`0.92s/1M`), beating the `<2.0s/1M rows` SLA by >2×.
- Resolved all `setuptools` SPDX license and Starlette HTTP status deprecation warnings (`HTTP_422_UNPROCESSABLE_CONTENT`, `HTTP_413_CONTENT_TOO_LARGE`).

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
