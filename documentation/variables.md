# Variables & Secrets — SilentDrift

## Configuration Inventory

| Name | Used By | Scope | Source | Rotation | Risk |
| :--- | :--- | :---: | :--- | :--- | :--- |
| `SILENTDRIFT_ENV` | FastAPI app (`app.py`) | Server | Env var (`development` / `production`) | N/A | Setting `development` in prod exposes `/docs` |
| `SILENTDRIFT_DB_PATH` | `AuditStore` (`app.py`) | Server | Env var (default `data/silentdrift_audit.db`) | N/A | Contains hashed API keys & audit receipts; keep off web root |
| `SILENTDRIFT_SCORECARD_PATH` | FastAPI app (`app.py`) | Server | Env var (default `benchmarks/latest_scorecard.json`) | N/A | Read-only benchmark artifact |
| `SILENTDRIFT_CORS_ORIGINS` | CORSMiddleware (`app.py`) | Server | Env var (comma-separated allowlist; default `http://localhost:3000,http://127.0.0.1:3000`) | N/A | Wildcard `*` explicitly stripped at startup |
| `SILENTDRIFT_REDIS_URL` | `RedisSlidingWindowRateLimiter` (`app.py`) | Server | Env var (optional `redis://` or `rediss://` URL) | Rotate Redis password per policy | Enables atomic multi-worker rate limiting (`silentdrift[redis]`) |
| `SILENTDRIFT_REDIS_FAIL_OPEN` | `RedisSlidingWindowRateLimiter` (`app.py`) | Server | Env var (`true`/`false`, default `false`) | N/A | Fail-closed by default when Redis is unreachable; opt-in fail-open if required |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | `observability.py` | Server | Env var (optional OTLP collector URL) | N/A | When set, initializes OpenTelemetry SDK spans |
| `SILENTDRIFT_PG_DSN` | `warehouse_targets.py` | Server | Env var (optional PostgreSQL DSN) | Rotate DB password per policy | Used only for guarded live PostgreSQL COPY target |
| `GITHUB_OUTPUT` / `GITHUB_STEP_SUMMARY` | `cli.py` (`ci-gate`) | CI Runner | GitHub Actions runtime env vars | N/A | Writes non-secret tier/tainted/score/hash/license_mode outputs in CI |
| `SILENTDRIFT_SIGNING_KEY_PATH` | `cli.py` | CLI / CI | Env var (path to Ed25519 private key PEM) | Rotate keypair per policy | Grants DSSE v1.0 attestation signing authority; keep outside repo (`*.pem` gitignored) |
| `SILENTDRIFT_SIGNING_KEY_PEM` | `cli.py` | CLI / CI | Env var (inline Ed25519 private key PEM) | Rotate keypair per policy | Secret signing key material; inject only via CI secret manager |
| `SILENTDRIFT_LICENSE_KEY` | `licensing.py` (`cli.py`, `app.py`, `action.yml`) | CLI / CI / Server | Env var or Action input `license-key` (commercial `SD-` key or `SD1.` offline token) | Rotate in the Polar Customer Portal if exposed | Paid license credential; inject only via CI secret manager. Sent only to `api.polar.sh`; never logged, cached or stamped (only its SHA-256 fingerprint is) |
| `SILENTDRIFT_LICENSE_CACHE_DIR` | `licensing.py` | CLI / CI | Env var (default `$XDG_CACHE_HOME/silentdrift/license` or `~/.cache/silentdrift/license`; the Action uses `$RUNNER_TEMP/silentdrift-license`) | N/A | Holds fingerprint, status, tier, expiry and check time only; no key or customer data |
| `SILENTDRIFT_LICENSE_OFFLINE` | `app.py` | Server | Env var (`1`/`true`/`yes`; default disabled) | N/A | Sidecar never contacts Polar; relies on a verification from the last 7 days or an SD1 token |
| `SILENTDRIFT_ALLOW_HTTP_URIS` | `_uris.py` | CLI / Lakehouse | Env var (`1`/`true`/`yes` to opt in; default disabled) | N/A | SSRF defense: `http://`/`https://` URIs are blocked unless explicitly opted in; non-global/multicast IPs and 3xx redirects remain blocked |
| `SILENTDRIFT_TEST_REDIS_URL` | `tests/test_v210_iceberg_eq_and_redis.py` | Local Test / CI | Env var (optional `redis://` URL) | N/A | Enables live Docker `redis:7-alpine` integration test (skipped when unset) |
| `X-API-Key` (runtime header) | API Clients → Sidecar | Client → Server | Issued once via `AuditStore.create_api_key`, stored hashed | Revoke via `revoke_api_key()` & reissue | Compromised key allows scoped calls until revoked |

## Client-Side Secret Confirmation
- Confirmed: `web/` static bundle contains **zero** API keys, database URLs, or private tokens.

## Pre-Go-Live Checklist
- [ ] Set `SILENTDRIFT_ENV=production` (disables `/docs`, `/redoc`, `/openapi.json`).
- [ ] Restrict `SILENTDRIFT_CORS_ORIGINS` to exact production HTTPS origin(s).
- [ ] Ensure `data/*.db`, `*.bak`, and `.env` are outside any static web root and remain in `.gitignore`.
- [ ] Run `pytest tests/test_security_hardening.py` before every deployment.
