# Bug Report — SilentDrift (`D:\Projects\silentdrift`) — 2026-12-15

## Summary
- Critical: 0 open, 9 fixed
- Intermediate: 0 open, 28 fixed
- Normal: 0 open, 18 fixed

---

## 🔴 Critical
*(None open)*

---

## 🟡 Intermediate
*(None open)*

---

## 🟢 Normal
*(None open)*

---

## ✅ Resolved

### 🔴 Critical (9/9 Fixed — 2026-12-15)
- **BUG-001:** Eager-path `--ml-baseline` tainting now rebuilds `receipt` via `dataclasses.replace(...)`, updates tier/score/hash, and re-attaches `registry_findings` & `ml_findings` (`src/silentdrift/cli.py`).
- **BUG-002:** `verify_sigstore_bundle()` now wraps bundle reads, validates `isinstance(stmt, dict)` / subject & predicate objects, hashes files/dirs via `hash_file_chunked` with path-traversal checks, fails closed on missing targets, and checks `schema_hash` (`src/silentdrift/attestation.py`).
- **BUG-003:** `verify_attestation()` now parses `pub_key` from `public_key_pem` (cert or SPKI) and binds `leaf_cert.public_key()` SPKI DER bytes to `pub_key` (`src/silentdrift/attestation.py`).
- **BUG-033:** `sign_receipt_sigstore()` now uses `sigstore-python` 4.x `ClientTrustConfig.production()` + `SigningContext.from_trust_config(...)` + `IdentityToken` (`detect_credential()` / `Issuer`) (`src/silentdrift/attestation.py`).
- **BUG-034:** `_validate_http_uri_safe()` now enforces `if not ip_obj.is_global or ip_obj.is_multicast: raise ValueError(...)`, blocking CGNAT, Alibaba IMDS, multicast, and `0.0.0.0` (`src/silentdrift/lakehouse/_uris.py`).
- **BUG-035:** HTTP/HTTPS `fsspec` opens now enforce top-level `allow_redirects=False` (`src/silentdrift/lakehouse/_uris.py`).
- **BUG-036:** `resolve_delta_dv_path()` now enforces local `table_uri` containment (`is_relative_to`) and rejects remote URI schemes on local tables (`src/silentdrift/lakehouse/_deletion_vectors.py`).
- **BUG-037:** `recover_primary_keys()` now tracks `invalidated_anchors` and a monotonic high-water mark `max_valid_anchor_id` so swapped pages never emit `TIER_1_DETERMINISTIC` (`src/silentdrift/pk_recovery.py`).
- **BUG-038:** `dlt_validate_resource()` now uses `pl.DataFrame(batch, infer_schema_length=None, strict=False)` (`src/silentdrift/integrations/pipeline_adapter.py`). Superseded in v2.5.0: `strict=False` nulled mismatched values silently, so the adapter now uses `records_to_frame()` from `src/silentdrift/_records.py`, which keeps the full-record schema scan and refuses lossy batches.

### 🟡 Intermediate (28/28 Fixed — 2026-12-15)
- **BUG-004:** `--ml-baseline` wired into `audit_files_streaming()` and `audit_parquet_files()` for full eager/streaming parity (`src/silentdrift/cli.py`, `src/silentdrift/lakehouse/_streaming.py`).
- **BUG-005:** Equality-delete key columns included in Parquet `proj_cols` (`required_columns`), and missing key columns taint the receipt (`src/silentdrift/lakehouse/_streaming.py`).
- **BUG-006:** `len(buf) > cell_limit` checked before `UNCLOSED_QUOTE_LINE_LIMIT`, `nl_count >= 1`, `UNCLOSED_QUOTE_LINE_LIMIT` gated when `max_cell_bytes` is explicit, and `cell_limit` propagated into `_iter_csv_utf16_chunks()` (`src/silentdrift/lakehouse/_streaming.py`).
- **BUG-007:** Reservoir concatenations switched to `how="diagonal_relaxed"` (`src/silentdrift/lakehouse/_streaming.py`).
- **BUG-008:** `audit_lance_version()` now diffs `(data_files, deletion_file)` per fragment to catch in-place `add_columns`/`merge`/`update` (`src/silentdrift/lakehouse/lance_gate.py`).
- **BUG-009:** X.509 CRL validation now fails closed when `leaf_cert is None`, enforces cert validity window, `crl.issuer == leaf_cert.issuer`, optional `crl.next_update_utc`, and CA signature verification (`ca_cert_pem`) (`src/silentdrift/attestation.py`).
- **BUG-010:** ECDSA verification restricted to `ec.SECP256R1`, and `cert_pem`/`crl_path`/`ca_cert_pem` enforce `effective_require_signed` (`src/silentdrift/attestation.py`).
- **BUG-011:** All rate-limiter `.check()` calls wrapped in `await run_in_threadpool(...)` (`src/silentdrift/api/app.py`).
- **BUG-012:** IP-level pre-auth rate limit enforced *before* `store.authenticate_key()` (`src/silentdrift/api/app.py`).
- **BUG-013:** `_REDIS_SLIDING_WINDOW_LUA` computes `now_ms` from Redis server `TIME` (`src/silentdrift/api/app.py`).
- **BUG-014:** Added `.str.strip_chars()` before numeric parsing in `ml_drift.py` (`src/silentdrift/ml_drift.py`).
- **BUG-015:** Capped categorical arrays to top-`MAX_CATEGORICAL_CARDINALITY - 1` + `__OTHER__` (preserving `"__MISSING__"`) and short-circuited `len(ux) >= n` in `_bias_corrected_cramers_v` (`src/silentdrift/ml_drift.py`).
- **BUG-016:** `create_ml_baseline_sample()` drops `resolved.street_col`, case-insensitive PII tokens, and returns `pl.DataFrame()` when empty (`src/silentdrift/baseline.py`).
- **BUG-017:** Declared and forwarded `max-cell-bytes` and `ml-baseline` in `action.yml`.
- **BUG-018:** Replaced naive bash extra splicing in `action.yml` with PEP 508 / `#egg=` / local path (`~`, `.`, `/`) Python merger.
- **BUG-019:** Empty `resolved_paths` branch now applies unresolved equality-delete tainting and uses `dataset_label` (`src/silentdrift/lakehouse/_streaming.py`).
- **BUG-020:** Closed `ParquetFile` handles in `finally` across all Iceberg delete readers and enforced aggregate position-delete memory budget (`src/silentdrift/lakehouse/iceberg_gate.py`).
- **BUG-021:** Forwarded `max_memory_mb` to `audit_hudi_incremental()` and rejected `--sign-key`/`--out-attestation` on ephemeral `gate lance`/`gate hudi` streams (`src/silentdrift/cli.py`, `src/silentdrift/lakehouse/hudi_gate.py`).
- **BUG-039:** Normalized `state_col` with `.fill_null("NA")` and `nulls_equal=True` in `firewall.py`.
- **BUG-040:** Guarded `collect_float32_stats()` with `is_nested_or_binary_dtype` (`src/silentdrift/firewall.py`).
- **BUG-041:** Aliased Series to `"__val__"` / `"__cnt__"` in `value_counts()` across `drift.py` and `baseline.py`.
- **BUG-042:** Wrapped `fsspec.open(...)` inside `try/except ImportError` for clean PyArrow FS fallback (`src/silentdrift/lakehouse/_uris.py`).
- **BUG-043:** Validated `st_val + ln_m1 <= 0xFFFF` in `_decode_roaring32` (`src/silentdrift/lakehouse/_deletion_vectors.py`).
- **BUG-044:** Validated `offset >= 0`, `sizeInBytes <= _MAX_DV_BYTES`, and required full trailing CRC32 footer (`src/silentdrift/lakehouse/_deletion_vectors.py`).
- **BUG-045:** Popped stale `deleted_positions_by_file` on empty-DV re-`add` and computed `dv_count`/`dv_rows_requested` from final active map (`src/silentdrift/lakehouse/delta_gate.py`).
- **BUG-046:** Rejected cross-scheme remote URIs and path escapes in local Delta commit logs (`src/silentdrift/lakehouse/delta_gate.py`).
- **BUG-047:** Added explicit bounds checks in `_parse_record()` and `extract_sale_2019_bak()` (`src/silentdrift/bak_extractor.py`).
- **BUG-048:** Set `BakForensicReport.file_size_bytes = len(raw_disk)` to match `file_sha256` (`src/silentdrift/bak_extractor.py`).

### 🟢 Normal (18/18 Fixed — 2026-12-15)
- **BUG-022:** Forwarded `max_cell_bytes` into `_load_dataset_frame()` and caught `MemoryBudgetExceededError` (`src/silentdrift/cli.py`).
- **BUG-023:** Wrapped `--ml-baseline` file read & Parquet load in `try/except` (`src/silentdrift/cli.py`).
- **BUG-024:** Excluded `pl.Duration` in `ml_drift.py` and `baseline.py`.
- **BUG-025:** Forwarded `max_memory_mb` in `audit_lance_version()` (`src/silentdrift/lakehouse/lance_gate.py`).
- **BUG-026:** Raised `ValueError` when `end_timestamp` is passed without `start_timestamp` in `audit_hudi_incremental()` (`src/silentdrift/lakehouse/hudi_gate.py`).
- **BUG-027:** Shared a single `redis.Redis` client between `limiter` and `preauth_limiter` (`src/silentdrift/api/app.py`).
- **BUG-028:** Checked `df.estimated_size("b") > budget_bytes` before writing temp shards in `audit_batch_stream()` (`src/silentdrift/lakehouse/_streaming.py`).
- **BUG-029:** Clamped `eff_max_rows = max(int(max_rows), 30)` in `evaluate_ml_drift()` (`src/silentdrift/ml_drift.py`).
- **BUG-030:** Skipped constant numeric pairs (`np.ptp(...) == 0.0`) before `scipy.stats.spearmanr` (`src/silentdrift/ml_drift.py`).
- **BUG-031:** Case-normalized `fail-on-refusal` and `strict-taint` booleans in `action.yml`.
- **BUG-032:** Fixed `dataset_name_override=fp.stem` at `scripts/run_public_roc.py:41`.
- **BUG-049:** Aliased `days` Series before `value_counts(name="__cnt__")` in `_detect_year_day_swap()` (`src/silentdrift/firewall.py`).
- **BUG-050:** Guarded `ROLLBACK` with `if con.in_transaction:` (`src/silentdrift/storage.py`).
- **BUG-051:** Checked `import opentelemetry.sdk.trace` in `get_otel_status()` (`src/silentdrift/observability.py`).
- **BUG-052:** Populated matrix heading dynamically from `sc.ground_truth.clean_rows` (`web/index.html`).
- **BUG-053:** Guarded `invert_ddmmyy_date()` with `s.isascii() and s.isdigit()` (`src/silentdrift/pk_recovery.py`).
- **BUG-054:** Enforced `_MAX_MTF_DECOMPRESSED_BYTES` ceiling with `unconsumed_tail` check and `memoryview` slicing (`src/silentdrift/bak_extractor.py`).
- **BUG-055:** Moved `mlflow_module.active_run()` inside telemetry `try/except` guard (`src/silentdrift/integrations/mlflow_gate.py`).
