# Permissions — SilentDrift

## Scope Derivation
- Scopes are stored server-side in SQLite `api_keys.scopes` (mapped by `SHA-256(X-API-Key)`).
- Client-supplied headers or request fields can never elevate scopes or override `actor_key_prefix`.

## Resource × Operation × Scope Matrix

| Resource | Operation | Required Scope | Ownership / Isolation Rule | Enforcement Location |
| :--- | :--- | :--- | :--- | :--- |
| `/v1/health` | `GET` | Public (none) | Returns liveness & version only | `src/silentdrift/api/app.py` |
| `/v1/validate` | `POST` | `validate:write` | Stamped with caller's `key_prefix`; `<=10MB` & `<=250k` rows | `require_scope("validate:write")` |
| `/v1/validate/json` | `POST` | `validate:write` | Stamped with caller's `key_prefix`; `extra="forbid"`, `<=10MB`, `<=250k` rows & `<=32` nesting levels | `require_scope("validate:write")` |
| `/v1/receipts/{receipt_id}` | `GET` | `receipts:read` | `receipt.actor_key_prefix == caller.key_prefix` (or `admin:read`) | `AuditStore.get_receipt_for_caller` |
| `/v1/benchmark/latest` | `GET` | `benchmark:read` | Shared read-only scorecard | `require_scope("benchmark:read")` |
| `/metrics` | `GET` | `metrics:read` | Prometheus exposition counters & latency | `require_scope("metrics:read")` |
| `audit_receipts` table | `UPDATE` / `DELETE` | **Disallowed** | Append-only by design (no API route exists) | `src/silentdrift/storage.py` |

## Row-Level Security vs. Code-Enforced Isolation
- SQLite does not provide native RLS; object-level isolation on `audit_receipts` is strictly enforced in `AuditStore.get_receipt_for_caller` and pinned by `tests/test_security_hardening.py::test_bola_cross_key_receipt_denied`.
