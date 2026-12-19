# 7. Security Framework — SilentDrift (Mapped to the 75-Vulnerability Handbook)

Every applicable vulnerability class from the *75 Common Vibe-Coded Web App Vulnerabilities Security Handbook* is mapped below 1-to-1 to its implemented control and automated negative test in `tests/test_security_hardening.py`.

| Handbook # | Vulnerability Class | Severity | Control Implemented | Exact Verification Test |
| :---: | :--- | :---: | :--- | :--- |
| **01** | Broken Object Level Authorization (IDOR/BOLA) | High | `AuditStore.get_receipt_for_caller` enforces `actor_key_prefix == caller.key_prefix` (or `admin:read`). | `test_bola_cross_key_receipt_denied` |
| **02, 73** | Broken Function Level Auth / Missing API Scopes | Critical | Per-route server-side `require_scope(...)` checks; default deny. | `test_missing_scope_returns_403` |
| **03** | Missing Authentication on Sensitive Endpoints | Critical | All `/v1/*` routes except `GET /v1/health`, plus `GET /metrics`, require valid `X-API-Key`; fail closed `401`. | `test_unauthenticated_endpoints_fail_closed` |
| **04, 41, 42, 48** | Privilege Escalation / Mass Assignment / Tampering / Data Exposure | Critical | Strict Pydantic v2 DTOs (`ConfigDict(extra="forbid")`); server computes all tiers/hashes/scopes. | `test_mass_assignment_and_scope_escalation_rejected` |
| **06, 07, 65, 72** | Exposed / Hard-Coded Secrets & API Key Auth | Critical | High-entropy keys (`secrets.token_urlsafe(32)`), stored as SHA-256 hex only, revocable, zero frontend secrets. | `test_no_plaintext_keys_stored_in_db`, `test_revoked_key_rejected` |
| **08, 10, 36, 37** | SQLi / OS Command Injection / Path Traversal / LFI | Critical | 100% parameterized SQLite queries, zero `shell=True`, in-memory CSV parsing, strict `DATASET_NAME_RE`. | `test_path_traversal_and_sql_injection_rejected` |
| **12–14, 31–33, 49, 53** | XSS / CORS / CSP / Clickjacking / URL Creds / Headers | High | React/DOM `textContent` escaping only, strict CORS allowlist, CSP + XFO + nosniff middleware, query-param key rejection. | `test_api_key_in_query_rejected_and_security_headers_present` |
| **38, 39** | Unrestricted File Upload / Content-Type Confusion | Critical | 10 MB byte cap (`413`), UTF-8/zero-NUL-byte validation (`400`), never written to disk. | `test_oversized_and_binary_upload_rejected` |
| **45** | Missing Rate Limiting on Sensitive APIs | High | Per-caller sliding-window rate limiter (`429` + `Retry-After`). | `test_rate_limiting_enforces_429` |
| **46** | Resource Exhaustion / Unbounded Requests | High | `MAX_UPLOAD_BYTES = 10 MB` AND `MAX_SYNC_ROWS = 250,000` enforced (`413`). | `test_row_ceiling_250k_enforced_413` |
| **50** | Sensitive Data in Logs | High | `_RedactingFormatter` strips `sd_*` API keys and `Bearer` tokens from server logs. | `test_log_redaction_strips_api_keys` |
| **51, 52** | Verbose Error Messages / Debug Mode | High | Global exception handler returns `{error, correlation_id}` only; `/docs` disabled when `SILENTDRIFT_ENV=production`. | `test_generic_error_hides_stack_trace` |
| **55, 56, 58, 64** | Weak Crypto / Deserialization / Exposed Backups | High | Stdlib `sha256`/`hmac.compare_digest`/`secrets`, JSON/CSV only (zero `pickle`), `.gitignore` blocks `.env`/`*.bak`/`*.db`. | Enforced by architecture & `.gitignore` |


---

## v1.0.0 Cryptographic & Supply-Chain Security Addendum
- **DSSE v1.0 Ed25519 Attestations (`src/silentdrift/attestation.py`):** Uses standard RFC 4648 Section 4 Base64 encoding, `rfc8785` canonical JSON, DSSE PAE signing, and `keyid = sha256(spki_der)[:16]`. Refuses to sign metadata-only receipts (`input_hash_source != "content"`), closing TOCTOU gaps.
- **Legacy `v0.4.0` Verification Allowlist:** `LEGACY_UNSIGNED_SHA256_VALID` separates the 12 hashed fields from allowed non-hashed envelope keys (`elapsed_ms`, `receipt_sha256`, `registry_findings`) and rejects unallowlisted keys.
- **Least-Privilege Weekly Leaderboard CI (`.github/workflows/chaos-leaderboard.yml`):** Per-engine matrix jobs run with `permissions: contents: read`; only the final schema-validating `publish` job receives `permissions: contents: write`.

## v1.2.0 – v2.0.1 Security & Supply-Chain Hardening Addendum (2026-12-14)
- **Cryptographic Anti-Downgrade (`attestation.py`):** `verify_attestation()` enforces signed DSSE envelopes whenever `--public-key` or `--policy` is supplied, validates target SHA-256 in legacy unsigned mode, blocks directory traversal (`..` / absolute paths) in manifest entries, and binds `keyid` attribution.
- **SSRF & Sidecar Hardening (`_uris.py`, `api/app.py`, `storage.py`):** `http://`/`https://` URIs are blocked by default (`SILENTDRIFT_ALLOW_HTTP_URIS` opt-in required); `/v1/validate/json` enforces a 10 MB body cap, threadpool offloading, and pre-auth sliding-window rate limiting; SQLite connections close deterministically to prevent WAL handle leaks.
- **CI/CD & Supply-Chain Security (`action.yml`, `release.yml`, `.gitignore`):** All composite Action inputs are passed via `env:` and double-quoted `"$VAR"` arguments (zero `${{ inputs.* }}` shell injection); `.github/workflows/release.yml` uses tokenless PyPI OIDC Trusted Publishing (`id-token: write`); `*.pem` and `*.key` are gitignored to prevent accidental Ed25519 private key commits.

## v2.1.0 – v2.4.0 Enterprise Crypto, Distributed Rate-Limiting & CI Hardening Addendum (2026-12-14)
- **PyPI OIDC Environment Lock:** GitHub `environments/pypi` enforces `custom_branch_policies: true` with tag rule `v*` only (`id: 70888018`), preventing any non-release branch or workflow from minting PyPI OIDC tokens.
- **Distributed Fail-Closed Rate Limiting (`api/app.py`):** `RedisSlidingWindowRateLimiter` uses an atomic Redis Lua sorted-set script (`ZREMRANGEBYSCORE`/`ZCARD`/`ZADD`/`PEXPIRE`) shared across worker replicas and fails closed (`429`) when Redis is unreachable unless `SILENTDRIFT_REDIS_FAIL_OPEN=true` is explicitly opted in.
- **PII-Scrubbed ML Baseline Integrity (`baseline.py`, `cli.py`):** `baseline create --include-ml-sample` automatically strips resolved ID, date/timestamp, and address/PII columns before writing `baseline_sample.parquet` and binds `ml_sample_sha256` inside `baseline.json` (verified before ML drift execution).
- **KMS, Sigstore/Rekor v2 & X.509 CRL Revocation (`signing_providers.py`, `attestation.py`):** `AwsKmsProvider` avoids AWS KMS's 4,096-byte `RAW` limit by hashing arbitrary-size PAEs via `ECDSA_SHA_256` (`MessageType="DIGEST"`) and hard-guarding `ED25519_SHA_512` at `<= 4,096 B`; `verify_attestation()` supports fail-closed X.509 CRL checks (`VerificationStatus.CERTIFICATE_REVOKED`); Sigstore bundles wrap receipts in in-toto `Statement/v1` verified against Rekor v2.
- **Resilient CI Topology (`ci.yml`, `macos-ci.yml`):** Primary CI runs fast deterministic Linux + Windows matrices (`9/9` jobs), while macOS verification is isolated in `macos-ci.yml` so GitHub macOS ARM64 runner queue outages never create false red CI signals.

## v2.4.1 Security & Cryptographic Audit Remediation Addendum (2026-12-15)
- **SSRF Allowlist & Redirect Blocking (`_uris.py`):** Replaced IP denylist with `not ip_obj.is_global or ip_obj.is_multicast` (blocking CGNAT `100.64.0.0/10`, Alibaba Cloud IMDS `100.100.100.200`, multicast, and `0.0.0.0`) and disabled HTTP 3xx redirects (`allow_redirects=False`).
- **Delta Containment & Binary Bounds (`_deletion_vectors.py`, `delta_gate.py`, `bak_extractor.py`):** Enforced local table-root containment on Delta DVs and commit-log paths (rejecting `../` traversal and cross-scheme `s3://`/`http://` injections in local tables), Roaring32 16-bit run bounds, mandatory trailing CRC32 footers, and bounded MTF decompression (`_MAX_MTF_DECOMPRESSED_BYTES` + `unconsumed_tail` check) to block zip bombs.
- **X.509 & Sigstore Fail-Closed Verification (`attestation.py`):** Bound `leaf_cert.public_key()` SPKI DER bytes to `--public-key`, failed closed when `crl_path` is passed without a certificate, enforced cert validity windows, CRL issuer/expiry/CA-signature checks, `ec.SECP256R1` curve lock, anti-downgrade on `cert_pem`/`crl_path`, and `verify_sigstore_bundle()` chunked file/directory + `schema_hash` verification.
- **Sidecar DoS & Clock-Skew Defense (`api/app.py`):** Moved IP pre-auth rate limiting *before* SQLite `store.authenticate_key()`, offloaded all limiter `.check()` calls via `run_in_threadpool`, and switched `_REDIS_SLIDING_WINDOW_LUA` to Redis server `TIME`. Verified in `tests/test_v241_audit_bugfixes.py`.

## v2.5.0 API Input Hardening Addendum (2026-12-19)
- **Streamed Body Cap (`api/app.py`):** A pure-ASGI `RequestBodySizeLimitMiddleware` counts received bytes, so chunked bodies with no `Content-Length` get `413` instead of being read into memory. `/v1/validate/json` keeps an exact 10 MB cap; uploads get 10 MB plus 64 KB of multipart overhead. Caps match the path relative to `root_path`, so a mounted or prefixed app keeps them, and each route returns the same `413` body whether the size is declared in `Content-Length` or found mid-stream.
- **Lossless Record Frames (`_records.py`, used by `api/app.py` and the dlt adapter):** `records_to_frame()` reads every record for the schema (`infer_schema_length=None`, `strict=True`), then checks the built frame: top-level null counts must match, and struct, list and float columns, plus text columns built from non-text values, are compared value by value. Any value Polars nulled or rewrote raises `LossyRecordsError`: `400` from `/v1/validate/json`, an exception from `dlt_validate_resource()` before the batch is yielded.
- **Nesting Depth Bound (`_records.py`):** Records nested deeper than `MAX_RECORD_NESTING_DEPTH` (32) are refused before Polars sees them; about 800 levels overflowed Polars' native stack and killed the process.
- **Rate-Limiter Eviction (`api/app.py`):** The in-memory limiter is an `OrderedDict` in last-hit order. Expired keys go first, then the least recently seen, both in amortized O(1).
- **Connect-Time SSRF Check (`_uris.py`):** HTTP(S) reads use an aiohttp resolver that refuses any non-global address when the connection opens, closing the DNS-rebinding gap after the pre-flight check. Verified in `tests/test_v242_audit_followups.py`.
