# Tests & Verification Map — SilentDrift

## Existing Coverage (CI-Required, Gates Merges to `main`)

| Use Case | Rule | Expected Behavior (incl. Deny Case) | Evidence Source | Status |
| :--- | :--- | :--- | :--- | :---: |
| Cross-Engine Chaos Benchmark | DuckDB/Polars/Pandas graded on 5 pathologies | Non-zero silent corruptions documented; Year/Day swap explodes >=20 years | `tests/test_rung1_chaos.py::test_mutator_and_cross_engine_chaos_benchmark` | Existing |
| Out-of-Sample ROC & Tier-3 Recall | `>=95%` TPR at `<=2%` FPR | 10 realistic batches pass; 10 synthetic/corrupt batches hard-refused | `tests/test_firewall_roc.py::test_out_of_sample_roc_and_tier3_recall` | Existing |
| Float32 Quantization Detection | Single precision defect -> Tier 2 | Emits `TIER_2_PROBABILISTIC` with `float32_quantization` triggered | `tests/test_firewall_roc.py::test_float32_quantization_triggers_tier2_probabilistic` | Existing |
| Streaming Throughput | `<2.0s` per 1M rows (`O(N)`) | 25k rows evaluated in `<1.0s` | `tests/test_firewall_roc.py::test_streaming_throughput_under_2s_per_1m_rows_extrapolated` | Existing |
| MLflow / `dlt` / Airflow Gates | Block Tier-3 before training/load | Clean passes; Tier-3 raises `BatchQuarantinedError` | `tests/test_firewall_roc.py::test_mlflow_gate_and_pipeline_adapters` | Existing |
| Auth Fail-Closed (Vuln #03) | Protected routes require `X-API-Key` | Missing key returns `401`; `/v1/health` returns `200` | `tests/test_security_hardening.py::test_unauthenticated_endpoints_fail_closed` | Existing |
| Scope Enforcement (Vuln #02, #73) | Route requires exact scope | Read-only key calling `POST /v1/validate` returns `403` | `tests/test_security_hardening.py::test_missing_scope_returns_403` | Existing |
| BOLA / IDOR Isolation (Vuln #01) | Caller sees only own receipts | Cross-key `GET /v1/receipts/{id}` returns `404` | `tests/test_security_hardening.py::test_bola_cross_key_receipt_denied` | Existing |
| Hashed Key Storage (Vuln #07, #72) | Never store plaintext keys | SQLite stores 64-char SHA-256 hex only; revoked key returns `401` | `tests/test_security_hardening.py::test_no_plaintext_keys_stored_in_db`, `test_revoked_key_rejected` | Existing |
| SQLi & Path Traversal (Vuln #08, #36) | Strict regex + parameterized SQL | Hostile `dataset_name` returns `422`; SQLi receipt ID returns `404` | `tests/test_security_hardening.py::test_path_traversal_and_sql_injection_rejected` | Existing |
| Upload Cap & Binary Check (Vuln #38, #46) | `<=10MB`, UTF-8 CSV only | `>10MB` returns `413`; NUL-byte binary returns `400` | `tests/test_security_hardening.py::test_oversized_and_binary_upload_rejected` | Existing |
| URL Secrets, CORS & Headers (#31-33, #49, #53) | No query keys; strict headers/CORS | `?api_key=` returns `400`; CSP/XFO/nosniff set; evil Origin blocked | `tests/test_security_hardening.py::test_api_key_in_query_rejected_and_security_headers_present` | Existing |
| Rate Limiting (Vuln #45) | Sliding-window cap per caller | Burst above limit returns `429` with `Retry-After` | `tests/test_security_hardening.py::test_rate_limiting_enforces_429` | Existing |

## Proposed Tests (v0.2.0)
- **PostgreSQL `COPY` live chaos target** (`guarded live` — requires running Docker Postgres container).
- **Compressed `.bak` LZ77 decoder parity** (`automated unit/integration`).

## Gaps
- **Distributed multi-worker rate limiting:** Current rate limiter is in-memory per process; multi-replica deployments need Redis-backed rate-limit integration tests (Medium risk in single-node sidecar mode).
