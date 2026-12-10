# ADR-005: Hardened FastAPI Sidecar Security Baseline

- **Status:** Accepted
- **Context:** Deploying a pre-ingestion validation API in fintech/ML environments exposes a sensitive upload and audit surface vulnerable to common AI-coded web app flaws (BOLA, missing auth/scopes, rate-limit abuse, path traversal, verbose stack traces).
- **Decision:** Build the FastAPI sidecar (`src/silentdrift/api/app.py`) with SHA-256 hashed `X-API-Key` auth, per-route scope enforcement, per-key receipt ownership isolation (BOLA defense), in-memory-only CSV parsing with 10 MB ceiling, sliding-window rate limiting, centralized security headers, strict Pydantic v2 DTOs (`extra="forbid"`), and redacted structured JSON logging.
- **Consequences:** Zero Critical/High findings against the 75-Vulnerability Handbook, verified by automated negative security tests in CI.
