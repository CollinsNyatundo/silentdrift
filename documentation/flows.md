# Flows — SilentDrift

Only load-bearing flows touching permissions, data integrity, or audit side effects are mapped here.

## Flow 1: Pre-Ingestion Batch Validation (`POST /v1/validate`)
- **Actor:** Pipeline client (Airflow / `dlt` / CI) with an active `X-API-Key`.
- **Precondition:** Key exists in `api_keys` (`is_active = 1`) and holds `validate:write`.
- **Success Outcome:** Returns signed `ValidationReceiptDTO` (`TIER_1_DETERMINISTIC` / `TIER_2_PROBABILISTIC` / `TIER_3_HARD_REFUSAL`) and appends immutable row to `audit_receipts`.

| Step | Component | Trust Boundary | Authz / Guard Check | Deny Case | Side Effect |
| :---: | :--- | :--- | :--- | :--- | :--- |
| 1 | `security_headers_and_query_guard` | Client → API | Reject credentials in URL query params | `400 Bad Request` | None |
| 2 | `get_caller` | Client → API | IP-level pre-auth rate limit *before* SQLite lookup (offloaded via `run_in_threadpool`, Redis server `TIME` in Lua) + SHA-256 `hmac.compare_digest` on `X-API-Key` + caller sliding-window rate limit | `401 Unauthorized` / `429 Too Many Requests` | Increments rate-limit window |
| 3 | `require_scope("validate:write")` | API | Caller scopes contain `validate:write` | `403 Forbidden` | None |
| 4 | `validate_batch` | API | `dataset_name` regex, `<=10MB`, `<=250,000` rows, UTF-8 / zero NUL bytes | `422` / `413` / `400` | None |
| 5 | `SilentDriftFirewall.evaluate_dataframe` | API → Worker Thread | Strict `infer_schema=False` parse + 6 `O(N)` detectors | `400` on malformed CSV | In-memory only (zero disk writes) |
| 6 | `AuditStore.save_receipt` | API → SQLite | Parameterized `INSERT` into `audit_receipts` | `500` generic + `correlation_id` | Appends immutable SHA-256 receipt |

## Flow 1b: Pre-Ingestion JSON Batch Validation (`POST /v1/validate/json`)
- **Actor:** Pipeline client holding `validate:write`.
- **Authz & Validation:** Same `X-API-Key` + rate-limit + `validate:write` gate as Flow 1; validates request body against `JsonBatchValidateRequest` (`ConfigDict(extra="forbid")` rejecting mass-assignment fields with `422`) and enforces `MAX_SYNC_ROWS = 250,000` (`413`). The body is capped at 10 MB while it streams in, chunked bodies included (`413`, `{"error": "JSON payload exceeds 10 MB limit."}`). Records nested deeper than 32 levels, and batches whose values Polars would null or rewrite while building the frame, are refused with `400`; the schema is inferred from every record, so columns that first appear after row 100 are kept.
- **Side Effect:** Appends immutable SHA-256 receipt to `audit_receipts`.

## Flow 2: Audit Receipt Retrieval (`GET /v1/receipts/{receipt_id}`)
- **Actor:** API caller holding `receipts:read`.
- **Authz Check (BOLA Defense):** `AuditStore.get_receipt_for_caller` verifies `receipt.actor_key_prefix == caller.key_prefix` unless caller holds `admin:read`.
- **Deny Case:** Returns `404 Not Found` for both nonexistent IDs and cross-caller IDs (prevents enumeration).
- **Side Effect:** Read-only.

## Flow 3: MLflow Pre-Training Gate (`validate_mlflow_training_data`)
- **Actor:** ML training script inside an active MLflow run.
- **Guard:** Evaluates DataFrame in-process, logs `silentdrift_authenticity_score` + `silentdrift.receipt_sha256` tags, and raises `BatchQuarantinedError` on `TIER_3_HARD_REFUSAL` before training executes.

## Flow 4: Prometheus Metrics Scrape (`GET /metrics`)
- **Actor:** Observability scraper holding `metrics:read`.
- **Authz Check:** `require_scope("metrics:read")` (unauthenticated → `401`, missing scope → `403`).
- **Side Effect:** Read-only Prometheus text exposition (`silentdrift_validations_total`, `silentdrift_quarantines_total`, `silentdrift_detector_hits_total`).

## Flow 5: Health & Benchmark Scorecard (`GET /v1/health`, `GET /v1/benchmark/latest`)
- **`GET /v1/health`:** Public liveness & version probe (no credentials required).
- **`GET /v1/benchmark/latest`:** Requires `benchmark:read` scope; returns read-only JSON scorecard from `SILENTDRIFT_SCORECARD_PATH`.
