# 7. Security Framework — SilentDrift (Mapped to the 75-Vulnerability Handbook)

This framework defines the mandatory security controls enforced across the SilentDrift Python library, FastAPI sidecar, SQLite audit store, and static web UI. Every applicable vulnerability class from the *75 Common Vibe-Coded Web App Vulnerabilities Security Handbook* is mapped to a concrete implementation control and an automated negative test in `tests/test_security_hardening.py`.

---

## Threat Model & Trust Boundaries
- **Boundary 1 (Untrusted Client → FastAPI Sidecar):** Uploaded CSV/JSON payloads, HTTP headers, query params, and `X-API-Key` credentials are treated as hostile.
- **Boundary 2 (Sidecar → SQLite Audit Store):** Strictly parameterized queries; append-only receipt writes; key hashes only.
- **Boundary 3 (Untrusted `.bak`/CSV Bytes → Parsers):** Binary MTF/MDF parsing uses bounded `struct.unpack_from` checks with zero `pickle`, `eval`, or shell execution.
- **Boundary 4 (Static Web UI):** Read-only static build with zero embedded API keys, zero `dangerouslySetInnerHTML`, and explicit CORS allowlist.

---

## Vulnerability Control Matrix (75-Vulnerability Handbook Mapping)

| Handbook # | Vulnerability Class | Severity | Applicable? | SilentDrift Control | Verification Test |
| :---: | :--- | :---: | :---: | :--- | :--- |
| **01** | Broken Object Level Authorization (IDOR/BOLA) | High | Yes | `GET /v1/receipts/{receipt_id}` enforces `receipt.actor_key_prefix == caller.key_prefix` (unless `admin:read` scope). | `test_bola_cross_key_receipt_denied` |
| **02** | Broken Function Level Authorization | Critical | Yes | Per-route server-side scope checks (`validate:write`, `receipts:read`, `benchmark:read`); default deny. | `test_missing_scope_returns_403` |
| **03** | Missing Authentication on Sensitive Endpoints | Critical | Yes | All `/v1/*` routes except `GET /v1/health` require valid `X-API-Key`; fail closed with `401`. | `test_unauthenticated_endpoints_fail_closed` |
| **04** | Privilege Escalation | Critical | Yes | Scopes are server-stored in `api_keys` table; never accepted from request bodies or headers. | `test_mass_assignment_and_scope_escalation_rejected` |
| **06, 07, 65** | Exposed Frontend / Hard-Coded / Service-Role Secrets | Critical | Yes | Zero secrets in repo or `web/`; API keys generated via `secrets.token_urlsafe(32)` and stored as SHA-256 digests only. `.env` git-ignored. | `test_no_plaintext_keys_stored_in_db` |
| **08** | SQL Injection | Critical | Yes | 100% parameterized SQLite queries (`?` placeholders) and bound DuckDB parameters; zero string interpolation. | `test_sql_injection_in_dataset_name_and_receipt_id` |
| **10** | OS Command Injection | Critical | Yes | Zero `os.system`, `subprocess(..., shell=True)`, or dynamic CLI invocation from user input. | Static code audit + `test_hostile_filename_rejected` |
| **12, 13, 14** | Stored / Reflected / DOM XSS | High | Yes | React JSX auto-escaping only; zero `dangerouslySetInnerHTML`, `innerHTML`, or `document.write`; strict CSP header. | `test_security_headers_present` |
| **31** | CORS Misconfiguration | High | Yes | Explicit allowlist from `SILENTDRIFT_CORS_ORIGINS` (default `http://localhost:3000`); never wildcard `*` with credentials. | `test_cors_blocks_untrusted_origin` |
| **32, 33, 53** | Missing CSP / Clickjacking / Security Headers | Medium | Yes | Centralized middleware sets `Content-Security-Policy`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Permissions-Policy`. | `test_security_headers_present` |
| **35** | Server-Side Request Forgery (SSRF) | Critical | N/A | API does not fetch user-supplied URLs (explicitly prohibited by design). | Architectural invariant |
| **36, 37** | Path Traversal / Local File Inclusion | High | Yes | Uploaded CSVs are processed strictly in-memory (`io.BytesIO`); `dataset_name` validated via `^[a-zA-Z0-9._-]{1,128}$`; no user input reaches filesystem paths. | `test_path_traversal_dataset_name_rejected` |
| **38, 39** | Unrestricted File Upload / Content-Type Confusion | Critical | Yes | Strict 10 MB byte cap (`413`), UTF-8/CSV structural validation, null-byte rejection, no disk writes to executable paths. | `test_oversized_and_binary_upload_rejected` |
| **41, 42, 48** | Mass Assignment / Parameter Tampering / Excessive Data Exposure | High | Yes | Strict Pydantic v2 DTOs with `ConfigDict(extra="forbid")`; server computes all hashes/tiers/timestamps; explicit response DTOs never expose raw DB rows or key hashes. | `test_mass_assignment_and_scope_escalation_rejected` |
| **45, 46** | Missing Rate Limiting / Resource Exhaustion | High | Yes | Per-key/IP sliding-window rate limiter (`429 Too Many Requests` + `Retry-After`) + 10 MB / 250k-row hard ceiling. | `test_rate_limiting_enforces_429` |
| **49, 50** | Sensitive Data in URLs / Logs | High | Yes | API keys rejected if passed in query string; structured JSON logger redacts `x-api-key`, `authorization`, and raw street addresses. | `test_api_key_in_query_rejected_and_redacted` |
| **51, 52** | Verbose Error Messages / Debug Mode in Production | High | Yes | Global exception handler returns `{error, correlation_id}` only; stack traces logged server-side; OpenAPI docs disabled when `SILENTDRIFT_ENV=production`. | `test_generic_error_hides_stack_trace` |
| **55, 56** | Weak Crypto / Insecure Randomness | High | Yes | Standard library `hashlib.sha256`, `hmac.compare_digest`, and `secrets.token_urlsafe(32)` only. | Unit tests |
| **58** | Insecure Deserialization | Critical | Yes | JSON and CSV only; zero `pickle`, `yaml.load`, or polymorphic object deserialization. | Static audit |
| **64** | Exposed `.env`, `.git`, Backup, or Config Files | Critical | Yes | `.gitignore` blocks `.env`, `*.bak`, `*.db`, `mlruns/`; static web build only publishes `web/dist`. | `.gitignore` check |
| **72, 73** | Insecure API Key Auth / Missing Scope Checks | High | Yes | High-entropy keys shown once at creation, stored hashed, scoped per endpoint, revocable. | `test_revoked_key_rejected` |

*(Non-applicable handbook items — e.g., Password Auth #16–19, OAuth #23–24, Cookies #30, GraphQL #47, Payment Webhooks #68–71, LLM Tool Execution #74–75 — are explicitly out of scope for v0.1.0 because SilentDrift v0.1.0 has no password login, cookies, GraphQL, payment checkout, or embedded LLM tool calling.)*
