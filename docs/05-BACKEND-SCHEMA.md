# 5. Backend Schema — SilentDrift

## Entities
1. **`api_keys`**: Stores hashed API key credentials, human-readable prefix, scopes, rate-limit tier, and revocation timestamp.
2. **`audit_receipts`**: Immutable append-only ledger of every firewall evaluation, binding the input payload SHA-256 hash to detector scores, adjudication tier, and actor metadata.
3. **`benchmark_runs`**: Stores reproducible cross-engine chaos benchmark executions (`DuckDB`, `Polars`, `Pandas`) and serialized JSON scorecards.

---

## Table Definitions (SQLite WAL / PostgreSQL Compatible)

### 1. `api_keys`
| Column | Type | Constraints | Default | Purpose |
| :--- | :--- | :--- | :--- | :--- |
| `key_id` | `TEXT` | `PRIMARY KEY` | UUIDv4 | Internal key identifier |
| `key_prefix` | `TEXT` | `NOT NULL` | — | First 8 chars for safe log correlation |
| `key_hash` | `TEXT` | `NOT NULL UNIQUE` | — | Hex SHA-256 digest of raw API key |
| `scopes` | `TEXT` | `NOT NULL` | `'validate:write,receipts:read'` | Comma-separated least-privilege scopes |
| `is_active` | `INTEGER` | `NOT NULL` | `1` | Soft-revocation flag (`1` active, `0` revoked) |
| `created_at` | `TEXT` | `NOT NULL` | ISO-8601 UTC | Creation timestamp |

- **Indexes:** `UNIQUE INDEX idx_api_keys_hash ON api_keys(key_hash)`

### 2. `audit_receipts`
| Column | Type | Constraints | Default | Purpose |
| :--- | :--- | :--- | :--- | :--- |
| `receipt_id` | `TEXT` | `PRIMARY KEY` | UUIDv4 | Unique receipt identifier |
| `created_at` | `TEXT` | `NOT NULL` | ISO-8601 UTC | Evaluation timestamp |
| `actor_key_prefix` | `TEXT` | `NOT NULL` | `'cli-local'` | Safe caller identifier (never raw key) |
| `dataset_name` | `TEXT` | `NOT NULL` | — | Sanitized dataset/batch label |
| `input_sha256` | `TEXT` | `NOT NULL` | — | SHA-256 digest of raw input bytes |
| `row_count` | `INTEGER` | `NOT NULL` | — | Total rows evaluated |
| `adjudication_tier` | `TEXT` | `NOT NULL` | — | `TIER_1_DETERMINISTIC` \| `TIER_2_PROBABILISTIC` \| `TIER_3_HARD_REFUSAL` |
| `authenticity_score` | `REAL` | `NOT NULL` | — | Composite score `0.0` (synthetic/corrupt) to `1.0` (clean) |
| `findings_json` | `TEXT` | `NOT NULL` | `'[]'` | Canonical JSON array of detector findings |
| `receipt_sha256` | `TEXT` | `NOT NULL` | — | Tamper-evident hash over receipt payload |

- **Indexes:** `INDEX idx_receipts_created ON audit_receipts(created_at DESC)`, `INDEX idx_receipts_tier ON audit_receipts(adjudication_tier)`, `INDEX idx_receipts_owner ON audit_receipts(actor_key_prefix)`

### 3. `benchmark_runs`
| Column | Type | Constraints | Default | Purpose |
| :--- | :--- | :--- | :--- | :--- |
| `run_id` | `TEXT` | `PRIMARY KEY` | UUIDv4 | Benchmark execution ID |
| `created_at` | `TEXT` | `NOT NULL` | ISO-8601 UTC | Run timestamp |
| `engine_versions_json` | `TEXT` | `NOT NULL` | — | Exact versions of DuckDB, Polars, Pandas |
| `scorecard_json` | `TEXT` | `NOT NULL` | — | Full cross-engine chaos scorecard |

---

## Relationships, Ownership & Authorization Rules
- **Ownership (BOLA/IDOR Prevention — Vuln #01):** Every `audit_receipts` row is tagged with `actor_key_prefix`. `GET /v1/receipts/{receipt_id}` enforces `receipt.actor_key_prefix == caller.key_prefix` unless caller holds explicit `admin:read` scope.
- **Immutability:** `audit_receipts` supports `INSERT` and `SELECT` only in application code — zero `UPDATE` or `DELETE` endpoints exist.
- **Data Validation:** All input DTOs use Pydantic v2 with `ConfigDict(extra="forbid")`, max string lengths, and regex-validated `dataset_name` (`^[a-zA-Z0-9._-]{1,128}$`).
- **Retention & Privacy:** Raw uploaded CSV bytes are processed in memory and **never persisted to disk**; only cryptographic hashes and aggregate statistical findings are stored (zero PII retention).


---

## v1.0.0 Schema Migration Addendum (`PRAGMA user_version = 1`)
- `AuditStore._init_schema()` executes `PRAGMA journal_mode=WAL;` and `PRAGMA foreign_keys=ON;` prior to `BEGIN IMMEDIATE`, creates the 10-column `v0.4.0` base tables if absent, and applies atomic `v0 -> v1` `ALTER TABLE audit_receipts` migrations via individual `con.execute()` calls:
  - `schema_version TEXT NOT NULL DEFAULT '0.4.0'`
  - `attestation_json TEXT`
  - `baseline_sha256 TEXT`
  - `tainted INTEGER NOT NULL DEFAULT 0`
- `ValidationReceiptDTO` (`src/silentdrift/api/app.py`, `ConfigDict(extra="forbid")`) exposes all four columns with backward-compatible defaults; `FindingDTO` remains unchanged.
