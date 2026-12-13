# SilentDrift v1.0.0 — Three-Frontier Architecture

* **Author:** CollinsNyatundo
* **Date:** 2026-12-10

## Overview

SilentDrift v0.4.0 is a pure-Python data forensics firewall (`0.92s` per 1M rows on desktop, `1.83s` per 1M rows on 2-vCPU Colab) that detects silent financial and tabular corruptions across CSV, Parquet, and SQL Server `.bak` files. This brief scopes the architecture to evolve SilentDrift into `v1.0.0` across three connected frontiers while remaining maintainable by a solo maintainer:

1. **Frontier A — Lakehouse Pre-Commit Gate (Apache Iceberg & Delta Lake):** Block corrupt tabular writes before downstream BI dashboards or ML training jobs consume them, without loading full multi-gigabyte tables into CI runner RAM.
2. **Frontier B — Browser WASM Forensics & Living Chaos Leaderboard:** Run zero-upload client-side CSV and `.bak` forensics in the browser on `https://collinsnyagaka.com`, paired with a weekly automated correctness leaderboard benchmarking DuckDB, Polars, Pandas, DataFusion, and SQLite.
3. **Frontier C — Cryptographic Data Attestations & Statistical Forensics:** Emit offline-verifiable, Ed25519-signed data attestation envelopes bound to immutable dataset digests, alongside gated Benford's Law and baseline-compared distribution drift detectors.

Five independent review passes (Design, Structural, Comprehension, Inventive Catalyst, and Zoom-Out) exposed four load-bearing architectural contradictions in a naive big-bang `v1.0.0` implementation. This document captures those risks, the engineering resolutions, and the open scope decisions required before drafting the formal RFC.

## Analysis

### 1. Packaging Contradiction: `PyO3` Inside Pure-Python `silentdrift` Breaks Automatic Fallback
* **Failure mode:** Adding `maturin` and `PyO3` directly inside the main `silentdrift` PyPI package converts a universal `py3-none-any.whl` into platform/ABI-specific wheels. `maturin` does not natively support pure-Python fallback inside a single build-backend package (`PyO3/maturin#1839`); any user on an unsupported platform falls back to building from source (`sdist`), which crashes `pip install silentdrift` when `rustc` is absent. Even with `abi3-py310` limited-API wheels (5 wheels across Linux/macOS/Windows), maintaining dual-backend publishing (`hatchling` for pure Python + `maturin` for native wheels) or a lockstep companion package (`silentdrift-native`) adds CI, Arrow C Data Interface, and parity-testing overhead for a Python core that already runs at `0.92s/1M` rows via Polars' compiled Rust engine.
* **Resolution (Locked):** Keep `silentdrift` 100% pure Python (`py3-none-any.whl`) and **drop `PyO3` (`silentdrift-native`) for `v1.0.0`**. Scope Rust to a 2-crate Cargo workspace:
  * `silentdrift-core`: Stateless, pure-Rust byte-scanning primitives (MTF/MDF `.bak` page parser, streaming CSV lexical scanner, streaming Benford digit counters).
  * `silentdrift-wasm`: Standalone `wasm32-unknown-unknown` build compiled for `https://collinsnyagaka.com`, executed inside a Web Worker with chunked `File.slice()` reads and a 16–64 MB bounded heap ceiling so 100 MB+ browser files do not crash the tab.
* **Future escape hatch & parity guardrail:** Because `silentdrift-core` is isolated from WASM bindings, adding an optional `silentdrift-native` PyO3 wheel remains a zero-rewrite `v1.1+` option only if users hit a measured bottleneck on multi-GB `.bak` archives. Both pure-Python and `silentdrift-wasm` paths must pass a single shared golden fixture corpus in CI to prevent behavioral drift.

### 2. Lakehouse Protocol Asymmetry & CI Memory Ceiling (Iceberg vs. Delta Lake)
* **Failure mode:** Apache Iceberg supports native snapshot branching on REST and Nessie catalogs, whereas OSS `deltalake` (`delta-rs`) has no native Git-style branching. Treating both under a single uniform "Write-Audit-Publish branch manager" forces broken abstractions. Furthermore, bundling `pyiceberg` and `deltalake` inside one `[lakehouse]` extra risks transitive `pyarrow` and `pydantic` version conflicts, and full-table scans will OOM standard 7–16 GB GitHub Actions or Airflow workers.
* **Resolution:**
  * Split into separate optional extras: `silentdrift[iceberg]` and `silentdrift[delta]`.
  * Keep SilentDrift strictly a **read-only / pre-write verification gate** rather than a catalog branch orchestrator. For Iceberg, audit staged branch snapshots (`added_data_files` since parent snapshot) and leave branch fast-forward to Airflow, Dagster, or Nessie. For Delta Lake, audit pre-write Arrow/Polars batches before `write_deltalake()` (or audit incremental `Add` actions on a staging table).
  * Enforce **incremental diff-only scanning** (`O(delta)` instead of `O(table)`) with bounded streaming row-group reads and explicit memory caps.

### 3. Unversioned Receipts, SQLite Migrations, and TOCTOU Trust Boundaries
* **Failure mode:** In `v0.4.0`, `FirewallReceipt` (`src/silentdrift/firewall.py`) has no `schema_version` field, and `AuditStore` (`src/silentdrift/storage.py`) has no schema migration runner. Signing only summary metrics (row counts or pass/fail status) creates a Time-of-Check-to-Time-of-Use (TOCTOU) hole: an attacker or buggy pipeline can swap the underlying Parquet/CSV files while presenting a valid signature.
* **Resolution:**
  * Wrap signed outputs in a versioned **in-toto / DSSE Attestation Envelope** (`schema_version: "1.0"`, RFC 8785 canonical JSON, Ed25519 signature + `keyid`).
  * Cryptographically bind every attestation to immutable content and execution identity: `(engine, table_uri, snapshot_id_or_version, sorted_file_sha256_merkle_root, policy_hash, schema_hash, tool_version)`.
  * Preserve backward compatibility by classifying legacy `v0.4.0` unsigned receipts as `LEGACY_UNSIGNED_SHA256_VALID` during verification.
  * Add a `PRAGMA user_version` SQLite migration runner in `src/silentdrift/storage.py` before persisting new attestation or baseline tables.
  * Define a minimal, honest key trust model for `v1.0.0`: offline verification against a pinned `--public-key` or local JWKS file, with key revocation and Rekor transparency logs explicitly deferred to `v1.1+`.

### 4. Statistical Detector False Positives & CTGAN Mathematical Limits
* **Failure mode:**
  * **Benford's Law:** Financial datasets with fixed SKU prices (such as `Sale_2019` items at `\$1700.00`, `\$999.99`, or `\$2.99`), subscription tiers, or bounded ranges naturally violate Benford's Law, causing chronic 3 AM pipeline pages if enabled as a hard blocker.
  * **CTGAN Detection:** Empirical benchmarks (Kindji et al., *Neurocomputing* 2025; Achterberg et al., 2026) show that CTGAN, TVAE, and SMOTE routinely score `~0.96` vs `0.99` real-copy on univariate column shape, and 1D Wasserstein is unsuitable for categorical columns. Claiming "CTGAN detection" from 1D Wasserstein alone overstates mathematical capability. Conversely, tree-based Classifier Two-Sample Tests (C2ST) achieve `~0.82`–`0.99` ROC-AUC on CTGAN/TVAE, but require a real reference sample, heavier ML dependencies, and signal joint-distribution divergence rather than zero-baseline forensic proof.
  * **Correlated Multi-Axis Triggers:** Requiring `>= 2` triggered axes fails if two metrics measure the same column artifact.
* **Resolution (Locked):**
  * Partition detectors into orthogonal **signal families**: (a) deterministic byte/schema integrity (hard fail), (b) 1D marginal distribution drift, and (c) multivariate association/joint-distribution drift. Escalate from warning to block only across distinct families or explicit policy overrides.
  * **Core lightweight drift (`v0.5.0`, zero heavy ML deps):** Baseline-compared 1D marginal drift (Wasserstein for numeric + PSI/TVD for categorical) and bivariate association drift (Spearman rank correlation L2 delta for numeric + Cramér's V / contingency TVD for categorical), plus opt-in Benford's Law gated behind automatic eligibility preconditions (`N >= 500`, strictly positive continuous values, spanning `>= 2`–`3` orders of magnitude).
  * **Optional multivariate C2ST (`silentdrift[ml]`):** 3-fold tree-based Classifier Two-Sample Test (`scikit-learn` `HistGradientBoostingClassifier` holdout ROC-AUC + top discriminating features) against a committed reference sample for teams requiring CTGAN/TVAE joint-distribution shift detection, framed honestly as joint-distribution divergence rather than zero-baseline proof.
  * **Operational policy:** All probabilistic detectors default to `WARN` and attach a **beforehand-cushioning `tainted/review-required` metadata tag** so strict downstream consumers can halt without paging on-call engineers at 3 AM.

### 5. Base Dependency Bloat & Leaderboard Noise
* **Failure mode:** `pyproject.toml` currently installs `duckdb`, `pandas`, `fastapi`, and `uvicorn` in the base package. Meanwhile, running a weekly performance leaderboard on shared GitHub Actions runners produces noisy latency numbers, and installing five competing dataframe engines in one environment causes dependency collisions.
* **Resolution:**
  * Slim base `silentdrift` dependencies to core CLI + Polars/stdlib, moving heavy runtimes into optional extras (`[server]`, `[benchmark]`, `[iceberg]`, `[delta]`, `[crypto]`, `[mlflow]`, `[native]`) with lazy imports and actionable `pip install silentdrift[<extra>]` error messages.
  * Frame the weekly GitHub Actions Living Chaos Leaderboard as a **correctness-first silent-failure matrix** (did the engine silently corrupt or drop rows?), running each engine (`duckdb`, `polars`, `pandas`, `datafusion`, `sqlite`) in an isolated matrix job so dependency trees never collide.

### 6. Ideal Final Result
A solo-maintained pure-Python `silentdrift` core that installs in seconds anywhere, enforces deterministic + diff-only lakehouse gates, emits tamper-evident DSSE/Ed25519 attestations bound to content digests, and shares a single verified byte-scanning spec with a zero-upload browser WASM tool on `https://collinsnyagaka.com`.

## Goals vs. Non-Goals

### Goals
* Keep `pip install silentdrift` 100% pure Python (`py3-none-any.whl`) with slim core dependencies and lazy optional extras (`[iceberg]`, `[delta]`, `[crypto]`, `[ml]`, `[mlflow]`, `[server]`, `[benchmark]`).
* Support incremental, diff-only pre-commit auditing for Apache Iceberg staged snapshots and Delta Lake pre-write batches within bounded CI memory.
* Emit and offline-verify RFC 8785 canonical DSSE/Ed25519 attestations bound to content Merkle roots, policy hashes, and schema hashes, while preserving `v0.4.0` receipt readability.
* Ship two-layer statistical forensics: lightweight baseline-compared marginal (Wasserstein + PSI/TVD) and pairwise-association drift (Spearman + Cramér's V) plus eligibility-gated Benford's Law in core, and an optional tree-based C2ST (`silentdrift[ml]`) for joint-distribution/CTGAN shift, all defaulting to `WARN` + `tainted/review-required` tagging.
* Ship zero-upload browser forensics on `https://collinsnyagaka.com` via a 2-crate Rust workspace (`silentdrift-core` + `silentdrift-wasm` chunked Web Worker) and a weekly isolated correctness-first Chaos Leaderboard on GitHub Actions.
* Sequence delivery across `v0.5.0` -> `v0.6.0` -> `v1.0.0` so SemVer 1.0 contracts freeze only after live verification.

### Non-Goals
* Building a catalog branch orchestrator or replacing Airflow, Dagster, or Nessie branch management.
* Rewriting statistical detectors, lakehouse adapters, or the FastAPI server in Rust.
* Claiming universal zero-baseline CTGAN or deepfake tabular detection.
* Shipping PKI key revocation, KMS/HSM rotation, or Rekor/Sigstore transparency log integration in `v1.0.0` (deferred to `v1.1+`).
* Turning the weekly GitHub Actions leaderboard into a wall-clock speed benchmark on noisy shared runners.

## Alternatives Weighed

| Decision Area | Option Considered | Trade-Off & Disposition |
| :--- | :--- | :--- |
| **Rust Acceleration (`PyO3`)** | **A. Drop `PyO3` for `v1.0.0`** *(Adopted)*: rely on Polars (already Rust at `0.92s/1M`) for Python and ship a 2-crate Rust workspace (`silentdrift-core` + `silentdrift-wasm`) for the browser. | Eliminates cross-platform wheel builds, Arrow C Data Interface bridging, and dual-backend CI overhead while keeping `silentdrift-core` ready for a zero-rewrite `v1.1+` native wheel if multi-GB `.bak` demand appears. |
| **Rust Acceleration (`PyO3`)** | **B. Optional companion `silentdrift-native` PyPI wheel** (`silentdrift[native]`) *(Deferred to `v1.1+`)* | Adds 5-platform `abi3` maturin CI, lockstep release coordination, and Arrow C bridging with minimal real speedup over Polars for tabular workloads. |
| **Rust Packaging** | **C. Embed `PyO3` directly in `silentdrift`** *(Rejected)* | Breaks `py3-none-any.whl` and fails `pip install` on machines without `rustc`. |
| **Lakehouse WAP** | **A. Unified `[lakehouse]` extra with internal Iceberg/Delta branch manager** *(Rejected)* | Delta OSS lacks native branching; combined extra risks `pyarrow`/`pydantic` conflicts; duplicates orchestrator responsibilities. |
| **Lakehouse WAP** | **B. Separate `[iceberg]` & `[delta]` extras; read-only / pre-write diff-only gate** *(Adopted)* | Matches each engine's real protocol, prevents CI OOMs, and integrates cleanly with Airflow/Dagster/Nessie. |
| **Release Cadence** | **A. Big-bang `v1.0.0` shipping all 3 frontiers at once** *(Rejected)* | Freezes untested attestation schemas, lakehouse hooks, and WASM contracts under SemVer 1.0 stability guarantees. |
| **Release Cadence** | **B. Sequenced `v0.5.0` -> `v0.6.0` -> `v1.0.0`** *(Adopted)* | Validates each frontier in production/Colab before locking `v1.0.0` public APIs. |

## Key Decisions & Staging for Next Steps

### Locked Sequenced Rollout (Confirmed)
1. **`v0.5.0` — Core Slimming, Attestations & Statistical Forensics:**
   * Slim base `pyproject.toml` dependencies into optional extras (`[iceberg]`, `[delta]`, `[crypto]`, `[ml]`, `[mlflow]`, `[server]`, `[benchmark]`) with lazy CLI imports.
   * Add `PRAGMA user_version` SQLite migrations in `src/silentdrift/storage.py`.
   * Implement DSSE/Ed25519 attestation signing & offline verification (`silentdrift[crypto]`, `silentdrift verify-attestation`) with `LEGACY_UNSIGNED_SHA256_VALID` support for `v0.4.0` receipts.
   * Implement eligibility-gated Benford's Law, baseline-compared marginal (Wasserstein + PSI/TVD) and pairwise-association drift (Spearman + Cramér's V), optional tree-based C2ST (`silentdrift[ml]`), orthogonal signal families, and `tainted/review-required` metadata tagging.
2. **`v0.6.0` — Lakehouse Pre-Commit Gates & Living Chaos Leaderboard:**
   * Implement `silentdrift[iceberg]` (staged snapshot `added_data_files` diff gate) and `silentdrift[delta]` (pre-write Arrow/Polars batch gate) with bounded streaming memory.
   * Deploy the weekly GitHub Actions correctness-first Chaos Leaderboard using isolated per-engine matrix jobs (`duckdb`, `polars`, `pandas`, `datafusion`, `sqlite`).
3. **`v1.0.0` — Browser WASM Forensics & Frozen SemVer:**
   * Ship 2-crate Rust workspace (`silentdrift-core` + `silentdrift-wasm`, chunked Web Worker, 16–64 MB heap cap) embedded in `https://collinsnyagaka.com`, validated against the shared golden fixture corpus.
   * Freeze `v1.0.0` CLI, DSSE attestation schema, and Python API contracts.

### Status
All three open calls are resolved based on research and user confirmation. Ready for Step 4 Handoff Gate into formal RFC drafting (`/egm-draft`) or further revision if requested.
