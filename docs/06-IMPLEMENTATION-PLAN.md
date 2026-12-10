# 6. Implementation Plan — SilentDrift (Rung 1 → Rung 3)

## Milestone 1: Documentation, Security Framework & Project Setup
- **Owner:** Agent / Collins
- **Inputs:** Forensic findings from `Sale_2019.bak`, 6-Doc Template, 75-Vulnerability Security Handbook, `/shipping-artifacts` spec.
- **Outputs:** `docs/01-PRD.md`..`07-SECURITY-FRAMEWORK.md`, `docs/adr/ADR-001`..`005.md`, `pyproject.toml`, `.gitignore`, `LICENSE`, `ROADMAP.md`, `CONTRIBUTING.md`, `SECURITY.md`.
- **Definition of Done:** All 6 core docs + Security Framework + 5 ADRs committed with zero contradictions; clean `.venv` with `duckdb`, `polars`, `pandas`, `scipy`, `fastapi`, `mlflow`, `pytest`.

## Milestone 2 (Rung 1): Zero-SQL Extractor, 5-Pathology Mutator & Chaos Benchmark
- **Inputs:** `c:\Users\COLLINS\Downloads\Sale_2019.bak`
- **Outputs:**
  - `src/silentdrift/bak_extractor.py` → extracts `data/golden_sales_2019.parquet` (185,950 clean `Decimal`-exact rows) + `benchmarks/bak_forensic_report.json`.
  - `src/silentdrift/mutator.py` → deterministic 5-pathology chaos mutator generating `data/mutated/*.csv`.
  - `src/silentdrift/chaos_benchmark.py` → live `DuckDB` vs. `Polars` vs. `Pandas` silent-corruption benchmark emitting `benchmarks/latest_scorecard.json`.
  - `tests/test_rung1_chaos.py`
- **Definition of Done:** Golden ledger verified bit-exact (`185,950` rows, `Decimal` revenue sum verified), all 3 engines executed live on all 5 pathologies, `pytest` green.

## Milestone 3 (Rung 2): Streaming `O(N)` Firewall, 3-Tier Adjudicator & Integrations
- **Inputs:** Golden ledger, mutated ledgers, real vs. synthetic calibration datasets.
- **Outputs:**
  - `src/silentdrift/firewall.py` (6 statistical/structural detectors + 3-Tier Evidential Adjudication + SHA-256 receipts).
  - `src/silentdrift/storage.py` (SQLite WAL immutable receipt store + hashed API key store).
  - `src/silentdrift/api/app.py` (hardened FastAPI sidecar implementing all applicable controls from `docs/07-SECURITY-FRAMEWORK.md`).
  - `src/silentdrift/integrations/mlflow_gate.py` & `pipeline_adapter.py` (`dlt`/Airflow).
  - `src/silentdrift/cli.py` (`silentdrift` CLI entry point).
- **Definition of Done:** Out-of-sample ROC validation achieves `>=95%` TPR at `<=2%` FPR and `<2.0s / 1M rows` throughput; 100% Tier-3 recall on key-wipe & inline-header batches.

## Milestone 4 (Quality & Security Verification): Negative Security & Coverage Audit
- **Outputs:**
  - `tests/test_firewall_roc.py` (out-of-sample real vs. synthetic ROC & throughput benchmark).
  - `tests/test_security_hardening.py` (BOLA/IDOR cross-key denial, missing auth, missing scope, rate-limit 429, oversized upload 413, path traversal rejection, security headers, generic error masking, SQL injection attempts).
  - `documentation/architecture.md`, `flows.md`, `permissions.md`, `variables.md`, `tests.md` (`/shipping-artifacts`).
- **Definition of Done:** Full `pytest` suite passes with zero skips/failures; every documented rule in `documentation/tests.md` pinned to a real test.

## Milestone 5 (Rung 3): Interactive Compliance & Chaos Leaderboard Web UI + Packaging
- **Outputs:**
  - `web/` (Next.js / Vite React + TypeScript dashboard consuming `latest_scorecard.json` & `bak_forensic_report.json`, built cleanly with `npm run build`).
  - `.github/workflows/ci.yml` (automated pytest + wheel build + web build).
  - Built wheel & sdist in `dist/` via `python -m build`.
  - `README.md`, `CHANGELOG.md`, `VERSION`.
- **Definition of Done:** `npm run build` and `python -m build` both succeed with exit code 0; git commits cleanly organized on `main`.

## Milestone 6 (Rung 3b): Release, Ship & LinkedIn Launch via Composio
- **Outputs:**
  - Clean git repository ready/pushed to GitHub (checking auth/Composio GitHub if `gh` token is expired).
  - Fact-audited, human-voice, zero-dashes LinkedIn launch post published via Composio LinkedIn tool (using real measured benchmark numbers from `latest_scorecard.json`).
- **Definition of Done:** All tests green, artifacts built, LinkedIn post published (or explicitly reported if connection requires user re-auth), `<!-- GOAL_COMPLETE -->` emitted.
