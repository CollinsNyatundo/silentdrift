# Tests & Verification Map — SilentDrift

## Existing Coverage (CI-Required, Gates Merges to `main`)

| Use Case | Rule | Expected Behavior (incl. Deny Case) | Evidence Source | Status |
| :--- | :--- | :--- | :--- | :---: |
| Cross-Engine Chaos Benchmark | DuckDB/Polars/Pandas graded on 5 pathologies | Non-zero silent corruptions documented; Year/Day swap explodes >=20 years | `tests/test_rung1_chaos.py::test_mutator_and_cross_engine_chaos_benchmark` | Existing |
| Zero-Config CLI Benchmark | `silentdrift benchmark` works with no external `.bak` | Runs built-in ledger and writes valid JSON scorecard (`rc=0`) | `tests/test_rung1_chaos.py::test_cli_benchmark_zero_config_out_of_box` | Existing |
| Schema-Agnostic Auto-Detection | Arbitrary employer CSV columns auto-detected | Stripe-like `txn_id`/`amount_usd`/`created_at` corruptions -> `TIER_3_HARD_REFUSAL` | `tests/test_firewall_roc.py::test_custom_employer_schema_auto_detected` | Existing |
| ISO-8601 `'T'`/`'Z'` Timestamp Parsing | Flat weekday detection on ISO-8601 `T`/`Z` timestamps | `2025-01-01T14:30:00Z` flat Mon–Sun triggers `weekday_uniformity` (`TIER_2`) | `tests/test_firewall_roc.py::test_iso8601_t_timestamp_weekday_uniformity_detected` | Existing |
| 4-Part US Address (`Apt`/`Suite`) Parsing | Multi-comma addresses parsed from right | `123 Main St, Apt 4, City, TX 78701` triggers `geo_entropy_birthday_paradox` | `tests/test_firewall_roc.py::test_multicomma_apt_address_geo_entropy_detected` | Existing |
| Banking/Card Schema & Normalized Geo | `amt`, `trans_num`, separate `city`/`state`/`zip` | Picks `amt` over `cc_num`, detects float32 + normalized geo entropy | `tests/test_firewall_roc.py::test_fintech_cc_fraud_schema_amt_trans_num_and_normalized_geo` | Existing |
| Unit Calibration ROC & Tier-3 Recall | `>=95%` TPR at `<=2%` FPR on synthetic-realistic calibration | 10 realistic batches pass; 10 synthetic/corrupt batches hard-refused | `tests/test_firewall_roc.py::test_out_of_sample_roc_and_tier3_recall` | Existing |
| Float32 Quantization Detection | Single precision defect -> Tier 2 | Emits `TIER_2_PROBABILISTIC` with `float32_quantization` triggered | `tests/test_firewall_roc.py::test_float32_quantization_triggers_tier2_probabilistic` | Existing |
| Vectorized Streaming Throughput | `<2.0s` per 1M rows (`O(N)` Polars) | Strictly asserts extrapolated 1M-row runtime `<2.0s` (measured `0.92s/1M` on 185,950 rows) | `tests/test_firewall_roc.py::test_streaming_throughput_under_2s_per_1m_rows_extrapolated` | Existing |
| MLflow / `dlt` / Airflow Gates | Block Tier-3 before training/load | Clean passes; Tier-3 raises `BatchQuarantinedError` | `tests/test_firewall_roc.py::test_mlflow_gate_and_pipeline_adapters` | Existing |
| Auth Fail-Closed (Vuln #03) | Protected routes require `X-API-Key` | Missing key returns `401`; `/v1/health` returns `200` | `tests/test_security_hardening.py::test_unauthenticated_endpoints_fail_closed` | Existing |
| Scope Enforcement (Vuln #02, #73) | Route requires exact scope | Read-only key calling `POST /v1/validate` returns `403` | `tests/test_security_hardening.py::test_missing_scope_returns_403` | Existing |
| BOLA / IDOR Isolation (Vuln #01) | Caller sees only own receipts | Cross-key `GET /v1/receipts/{id}` returns `404` | `tests/test_security_hardening.py::test_bola_cross_key_receipt_denied` | Existing |
| Hashed Key Storage & Revocation (#07, #72) | Never store plaintext keys | SQLite stores 64-char SHA-256 hex only; revoked key returns `401` | `tests/test_security_hardening.py::test_no_plaintext_keys_stored_in_db`, `test_revoked_key_rejected` | Existing |
| SQLi, Cmd Injection & Path Traversal (#08, #10, #36) | Strict regex + parameterized SQL | Hostile `dataset_name` returns `422`; SQLi receipt ID returns `404` | `tests/test_security_hardening.py::test_path_traversal_and_sql_injection_rejected` | Existing |
| Upload Cap, Row Cap & Binary Check (#38, #39, #46) | `<=10MB`, `<=250k` rows, UTF-8 CSV | `>10MB` or `>250k` rows returns `413`; binary returns `400` | `tests/test_security_hardening.py::test_oversized_and_binary_upload_rejected`, `test_row_ceiling_250k_enforced_413` | Existing |
| Mass Assignment & Scope Escalation (#04, #41, #42) | `extra="forbid"` strict DTOs | Client-supplied `adjudication_tier`/`scopes` rejected with `422` | `tests/test_security_hardening.py::test_mass_assignment_and_scope_escalation_rejected` | Existing |
| URL Secrets, CORS & Headers (#31–33, #49, #53) | No query keys; strict headers/CORS | `?api_key=` returns `400`; CSP/XFO/nosniff set; untrusted Origin blocked | `tests/test_security_hardening.py::test_api_key_in_query_rejected_and_security_headers_present` | Existing |
| Log Redaction & Generic 500 Errors (#50, #51) | Redact secrets; hide stack traces | `sd_*` stripped from logs; unhandled 500 returns `correlation_id` only | `tests/test_security_hardening.py::test_log_redaction_strips_api_keys`, `test_generic_error_hides_stack_trace` | Existing |
| Rate Limiting (Vuln #45) | Sliding-window cap per caller | Burst above limit returns `429` with `Retry-After` | `tests/test_security_hardening.py::test_rate_limiting_enforces_429` | Existing |
| Formal PK Recovery (v0.3.0) | `0.00%` Tier-1 false-link rate + page-swap Tier-3 refusal | Recovers NULL `Order_ID`s deterministically; page swap triggers `TIER_3_HARD_REFUSAL` | `tests/test_v04_ecosystem.py::test_pk_recovery_zero_false_links_and_page_swap_refusal` | Existing |
| Compressed `.bak` Stream (v0.3.0) | Decompress gzip/zlib MTF streams | Round-trip decompression preserves raw `TAPE` + 8KB pages | `tests/test_v04_ecosystem.py::test_compressed_mtf_stream_decompression` | Existing |
| Warehouse Chaos Targets (v0.3.0) | SQLite3 live + Postgres/Snowflake/ClickHouse/BigQuery contracts | SQLite3 accepts 5/5 silently; Postgres skips cleanly without DSN | `tests/test_v04_ecosystem.py::test_warehouse_targets_sqlite_live_and_contracts` | Existing |
| Prometheus `/metrics` & OTel (v0.4.0) | Scoped `metrics:read` exposition | `401` unauth, `403` wrong scope, `200` with `silentdrift_validations_total` | `tests/test_v04_ecosystem.py::test_prometheus_metrics_endpoint_and_scope_enforcement` | Existing |
| Community Pathology Registry (v0.4.0) | Declarative JSON financial & healthcare rules | Detects `negative_monetary_amount`, `future_dated_settlement`, `duplicate_idempotency_key` | `tests/test_v04_ecosystem.py::test_community_pathology_registry_financial_and_healthcare_rules` | Existing |
| GitHub Action `ci-gate` (v0.4.0) | PR gate writes outputs & step summary | Exits `2` on Tier-3 and populates `GITHUB_OUTPUT` + `GITHUB_STEP_SUMMARY` | `tests/test_v04_ecosystem.py::test_github_action_ci_gate_outputs_and_step_summary` | Existing |

## Proposed Tests (External / Live)
- **External Public Dataset ROC Harness** (`guarded live` — `scripts/run_public_roc.py` against user-downloaded UCI Online Retail / Olist / NYC Taxi CSVs in `data/public_real/`).
- **PostgreSQL `COPY` live chaos target** (`guarded live` — requires running Docker Postgres container).

## Gaps
- **Distributed multi-worker rate limiting:** Current rate limiter is in-memory per process; multi-replica deployments need Redis-backed rate-limit integration tests.
