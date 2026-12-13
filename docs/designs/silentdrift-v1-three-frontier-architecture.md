# SilentDrift v1.0.0 — Architecture Design

*   **Author:** CollinsNyatundo
*   **Status:** Approved
*   **Date:** 2026-12-10

---

## Overview

SilentDrift `v0.4.0` is a pure-Python data-integrity scanner (measured at `0.92s` per 1M rows on a local Windows desktop and `1.83s` per 1M rows on a 2-vCPU Google Colab runtime using the 6-column `Sale_2019` benchmark fixture) that detects silent financial and tabular corruptions across CSV, Parquet, and uncompressed `Sale_2019` SQL Server `.bak` files before ingestion. Today it operates primarily as a local CLI and HTTP service issuing unsigned SHA-256 receipts.

This design extends SilentDrift into a `v1.0.0` data-integrity library and CLI across three sequenced milestones (`v0.5.0` -> `v0.6.0` -> `v1.0.0`):

1.  **Core Dependency Reduction, Cryptographic Attestations & 1D Statistical Forensics (`v0.5.0`):** Reduce base dependencies to `polars` and `numpy` (`py3-none-any.whl`), add atomic SQLite schema migrations (`PRAGMA user_version`), emit local/air-gapped verifiable Dead Simple Signing Envelope (DSSE) v1.0 Ed25519 attestations bound to immutable file manifests, and add portable 1D baseline drift and opt-in Nigrini Benford checks that quarantine probabilistic warnings without blocking pipelines.
2.  **Lakehouse Incremental Pre-Commit Gates & Weekly Engine Correctness Leaderboard (`v0.6.0`):** Audit append-only Apache Iceberg staged snapshots (`added_data_files`) and Delta Lake writes/staging commits (`Add` actions) within bounded CI memory, paired with a weekly isolated-engine GitHub Actions correctness leaderboard across DuckDB, Polars, Pandas, DataFusion, and SQLite.
3.  **SemVer `1.0.0` API, CLI & Schema Freeze (`v1.0.0`):** Stabilize public Python exports, `FirewallPolicy`, `BaselineBundle`, `DSSEAttestation`, and CLI exit-code contracts after live CI and Colab verification of `v0.5.0` and `v0.6.0`. (The zero-upload `wasm-pack --target web` CSV browser scanner for `https://collinsnyagaka.com` is decoupled into a separate post-`v1.0.0` web repository so Python SemVer stability does not depend on Rust/WASM CI.)

## The Problem

Data and ML pipelines face three failure modes that standard schema validation and post-ingestion observability do not prevent:

1.  **Silent Ingestion Corruption Reaches Lakehouse Production Tables:** Type coercion, float32 currency rounding, Year/Day date swaps, embedded CSV headers, and mangled primary keys pass standard `NOT NULL` and schema checks. Once committed to an Apache Iceberg or Delta Lake table, bad rows corrupt downstream financial totals and ML training splits. Full-table scans of multi-gigabyte tables exceed memory limits on 7–16 GB CI runners, while tighter integration often requires modifying pipeline orchestrators.
2.  **Unverifiable Compliance & ML Audit Trails:** Regulatory auditors and ML governance teams need cryptographic proof that a specific immutable dataset passed integrity checks under a specific policy before training or reporting. Unsigned summary receipts (including SilentDrift `v0.4.0`'s unversioned `FirewallReceipt`, and metadata-only `input_sha256` hashes when `raw_bytes=None`) leave a Time-of-Check-to-Time-of-Use (TOCTOU) gap between scan time and consumption time.
3.  **Dependency Bloat & Alert Fatigue:**
    *   In `v0.4.0`, `pyproject.toml` installs `duckdb`, `pandas`, `pyarrow`, `scipy`, `fastapi`, `pydantic`, and `uvicorn` in base dependencies, slowing installs and increasing transitive conflict risk with lakehouse SDKs.
    *   Treating statistical checks (such as Benford's Law on fixed-price SKU catalogs or 1D Wasserstein on shifted batches) as hard pipeline blockers produces high false-positive rates, leading teams to bypass or disable quality gates.

## Goals

*   **Pure-Python Wheel Reliability:** Keep `pip install silentdrift` a universal pure-Python wheel (`py3-none-any.whl`) with two core runtime dependencies (`polars>=1.0.0`, `numpy>=1.26.0`) and lazy optional extras (`[crypto]`, `[iceberg]`, `[delta]`, `[mlflow]`, `[server]`, `[benchmark]`, `[all]`, `[dev]`).
*   **Tamper-Evident Local/Air-Gapped Attestations:** Emit DSSE v1.0 envelopes (standard RFC 4648 Base64, RFC 8785 canonical JSON, Ed25519 signature) bound to `(engine, table_uri, snapshot_id_or_version, manifest_sha256, audited_files, policy_hash, schema_hash, baseline_sha256, tool_version)` and verify them locally via `silentdrift verify-attestation --public-key <pem>`, while preserving `LEGACY_UNSIGNED_SHA256_VALID` verification for `v0.4.0` receipts.
*   **Atomic Versioned Local Storage:** Add a `PRAGMA user_version` SQLite migration runner in `AuditStore` using `BEGIN IMMEDIATE` transactions and explicit `con.execute()` DDL statements, updating `ValidationReceiptDTO` in `src/silentdrift/api/app.py` so `v0.4.0` databases upgrade cleanly without HTTP 500 errors.
*   **Low-Noise 1D Statistical Forensics:** Provide a self-contained portable `baseline.json` (numeric 256-bin quantiles + tail extremes + IQR/MAD/std stats; categorical top-128 frequency maps) for 1D Wasserstein, Laplace-smoothed Population Stability Index (PSI), Total Variation Distance (TVD), and opt-in Nigrini Benford's Law (`N >= 500`, `log10(P95/P05) >= 2.0`, `n_unique >= 50`, `top5_share < 0.50`, `MAD > 0.015`), all defaulting to `TIER_2_PROBABILISTIC` + `tainted/review-required` tagging while preserving `v0.4.0` ROC guarantees.
*   **Bounded-Memory Append-Only Lakehouse Gates:** Audit only newly added data files (`added_data_files` for Iceberg snapshots; pre-write Polars/Arrow batches or incremental `Add` actions for Delta Lake) using byte-derived Parquet batch sizing under `--max-memory-mb` without mutating catalog branches.
*   **Weekly Correctness-First Engine Leaderboard:** Run isolated per-engine GitHub Actions matrix jobs (`duckdb`, `polars`, `pandas`, `datafusion`, `sqlite`) with read-only permissions, aggregating verified silent-corruption rates into `benchmarks/leaderboard_latest.json` and `web/data/leaderboard_latest.json`.
*   **Sequenced SemVer Stabilization:** Ship `v0.5.0`, `v0.6.0`, and `v1.0.0` incrementally so each milestone passes full CI and 2-vCPU Colab verification before freezing `v1.0.0` public contracts.

## Non-Goals

*   **Catalog Branch Orchestration:** SilentDrift will not fast-forward, merge, or manage Iceberg/Nessie branches or replace Airflow/Dagster orchestration.
*   **Delete-File / Merge-on-Read Lakehouse Diffing in `v1.0.0`:** Iceberg `added_delete_files` (position/equality deletes) and Delta `Remove`/compaction-only commits are logged and skipped rather than evaluated as row-level deltas.
*   **Multivariate C2ST (`silentdrift[ml]`) & Bivariate Drift in `v0.5.0`–`v1.0.0`:** Classifier Two-Sample Tests (C2ST), `baseline_sample.parquet`, and pairwise Spearman/Cramér's V drift are deferred to `v1.1+`.
*   **Rust/WASM Browser Engine & `PyO3` Native Wheels in `v1.0.0`:** Both `PyO3` (`silentdrift-native`) and the `wasm-pack --target web` CSV browser scanner for `https://collinsnyagaka.com` are decoupled from the Python `v1.0.0` release (deferred to `v1.1+` and a separate `silentdrift-web` repository respectively).
*   **Enterprise PKI / JWKS / Transparency Logs in `v1.0.0`:** Key revocation lists, KMS/HSM auto-rotation, local JWKS parsing, and Sigstore/Rekor transparency logs are deferred to `v1.1+`; `v1.0.0` verifies locally against pinned PEM `--public-key` files.
*   **Wall-Clock Speed Benchmarking on Shared Runners:** The weekly GitHub Actions leaderboard measures silent-corruption correctness, not noisy runner latency.

## Open Questions

*   *None currently open.*

## Critical User Journeys (CUJs)

### CUJ 1: CI/Airflow Lakehouse Pre-Commit Gate (`v0.6.0`)

*   **Given**: A data pipeline stages an append-only batch onto an Apache Iceberg branch (e.g., `audit_2026_12_10`) or prepares an Arrow/Polars batch prior to `write_deltalake()`, running on a 7 GB GitHub Actions or Airflow worker with `silentdrift[iceberg]` or `silentdrift[delta]` installed.
*   **When**: The pipeline invokes `silentdrift gate iceberg` (against the staged snapshot diff) or `gate_delta_write()` / `silentdrift gate delta` with `--policy policy.json` and `--out-metadata meta.json`.
*   **Then**: SilentDrift scans only the newly added files/rows within `--max-memory-mb`. When SilentDrift detects deterministic corruptions (such as embedded CSV headers, Year/Day date swaps, or mangled primary keys), it exits with code `2` to block branch promotion or writes. When it detects only new probabilistic drift or Benford warnings, it exits `0` by default (or `3` if `--taint-exit-code 3` is set) and writes `tainted=true` plus `taint_reasons` into `meta.json` so the orchestrator can attach `silentdrift.tainted=true` to snapshot metadata without triggering false-positive on-call alerts.

### CUJ 2: Cryptographic Dataset Attestation & Local/Air-Gapped Verification (`v0.5.0`)

*   **Given**: An ML or finance team has `silentdrift[crypto]` installed and holds an Ed25519 private signing key in CI and a pinned PEM public key in their compliance or MLflow verification environment.
*   **When**: The CI pipeline runs `silentdrift validate <dataset> --policy policy.json --sign-key <pem>` to emit a DSSE v1.0 attestation envelope alongside the dataset (or MLflow run artifact), and an auditor later runs `silentdrift verify-attestation --public-key <pub.pem> <attestation.dsse.json> <dataset_or_dir>`.
*   **Then**: Verification succeeds locally with zero external PKI network calls only if the Ed25519 signature, standard Base64 DSSE PAE payload, sorted file manifest (`manifest_sha256`), schema hash, and policy hash all match the actual target bytes. Any post-scan file mutation fails verification immediately; legacy `v0.4.0` unsigned receipts report `LEGACY_UNSIGNED_SHA256_VALID` unless `--require-signed` is passed.

### CUJ 3: Minimal-Footprint Pure-Python Installation & Weekly Engine Correctness Check (`v0.5.0`–`v0.6.0`)

*   **Given**: A Python developer runs `pip install silentdrift` on a clean machine with no Rust compiler, no FastAPI, and no lakehouse SDKs installed.
*   **When**: They run core CSV/Parquet validation (`silentdrift validate`), invoke an uninstalled extra subcommand (`silentdrift gate iceberg`), or inspect the weekly Engine Correctness Leaderboard.
*   **Then**: Base installation installs from a `py3-none-any.whl` wheel with only `polars` and `numpy`; invoking an uninstalled extra exits with code `78` (`EX_CONFIG`) and prints `Missing optional dependency '<module>'. Install with: pip install "silentdrift[<extra>]"`; and the weekly GitHub Actions leaderboard reports reproducible silent-failure rates across DuckDB, Polars, Pandas, DataFusion, and SQLite.

## Technical Plan (Architecture)

### High-Level Component Architecture

```text
+------------------------------------------------------------------------------+
|                  SilentDrift Core (Pure-Python Wheel: py3-none-any)          |
|                  Base deps: polars, numpy                                    |
|  [cli.py (lazy dispatch)] --> [firewall.py (v1.0 schema + FirewallPolicy)]   |
|                           --> [drift.py (1D Wasserstein/PSI/TVD + Benford)]  |
|                           --> [baseline.py (portable baseline.json v1.0)]    |
|                           --> [storage.py (SQLite WAL + BEGIN IMMEDIATE)]    |
+-------+--------------------+---------------------+--------------------+------+
        |                    |                     |                    |
  [crypto] extra       [iceberg]/[delta]       [server] extra     [benchmark] extra
(cryptography,rfc8785) (pyiceberg/deltalake) (fastapi,pydantic,   (duckdb,pandas,
        |                    |                uvicorn)             datafusion,pyarrow)
        v                    v                     v                    v
  DSSE v1.0 / Ed25519  Append-Only Diff      HTTP API +           Isolated Weekly
  Manifest SHA-256     Pre-Commit Gates      ValidationReceiptDTO Engine Correctness
  Local Verification   (byte-capped RAM)     (updated schema)     Matrix Leaderboard
```

### 1. Packaging, Lazy Dispatch & Exit-Code Contract (`v0.5.0`)

*   **Core Dependencies (`pyproject.toml`):** Base `silentdrift` depends only on `polars>=1.0.0` and `numpy>=1.26.0` (universal `py3-none-any.whl`). `pydantic` moves to `[server]` (core modules use stdlib `@dataclass`), and `scipy` moves to `[dev]` (replacing `stats.chisquare` for `df=6` in `firewall.py` with the exact closed-form survival function `math.exp(-x / 2.0) * (1.0 + x / 2.0 + (x / 2.0) ** 2 / 2.0)` verified against `scipy` in unit tests).
*   **Optional Extras:**
    *   `[crypto]`: `cryptography>=43.0.0`, `rfc8785>=0.1.2`.
    *   `[iceberg]`: `pyiceberg>=0.7.0`, `pyarrow>=15.0.0`.
    *   `[delta]`: `deltalake>=0.19.0`, `pyarrow>=15.0.0`.
    *   `[mlflow]`: `mlflow>=2.12.0`.
    *   `[server]`: `fastapi>=0.111.0`, `pydantic>=2.7.0`, `uvicorn>=0.29.0`, `python-multipart>=0.0.9`.
    *   `[benchmark]`: `duckdb>=1.0.0`, `pandas>=2.1.0`, `pyarrow>=15.0.0`, `datafusion>=40.0.0`.
    *   `[all]`: union of `[crypto,iceberg,delta,mlflow,server,benchmark]`.
    *   `[dev]`: `pytest>=8.0.0`, `pytest-asyncio>=0.23.0`, `pytest-cov>=5.0.0`, `httpx>=0.27.0`, `build>=1.2.0`, `ruff>=0.6.0`, `mypy>=1.11.0`, `scipy>=1.11.0`.
*   **CLI Subcommands & Exit Codes (`src/silentdrift/cli.py`):**
    *   Remove top-level imports of `uvicorn` and `chaos_benchmark`. Resolve optional dependencies through `_require_extra(module_name: str, extra_name: str)`, exiting with code **`78` (`EX_CONFIG`)** and printing `Missing optional dependency '<module>'. Install with: pip install "silentdrift[<extra>]"`.
    *   **Reserved Exit Codes:** `0` = pass or untainted/default warning, `1` = unexpected runtime error, `2` = `TIER_3_HARD_REFUSAL` (preserving existing `cli.py:178`), `3` = opt-in taint exit (`--taint-exit-code 3`), `78` = missing optional extra / invalid configuration.
    *   **Subcommand Updates:**
        *   Existing `validate` and `ci-gate`: add `--policy <policy.json>`, `--baseline <baseline.json>`, `--sign-key <pem_path>`, `--out-attestation <path>`, `--out-metadata <json_path>`, `--strict-taint`, `--taint-exit-code <int>` (default `0`). Both support CSV and `.parquet` inputs using chunked SHA-256 file hashing.
        *   New `baseline create <dataset_path> --out <baseline.json> [--bins 256] [--top-k 128]` (supports CSV and `.parquet`).
        *   New `verify-attestation <attestation_path> <target_path> --public-key <pem_path> [--policy <policy.json>] [--require-signed]`.
        *   New `gate iceberg <table_identifier> --catalog-config <json_path> [--snapshot-id <id> | --branch <name>] [--policy <policy.json>] [--baseline <baseline.json>] [--sign-key <pem>] [--max-memory-mb 1024] [--strict-taint] [--taint-exit-code <int>] [--out-metadata <json>]` (exits `2` on `TIER_3_HARD_REFUSAL` by default).
        *   New `gate delta <table_uri> --version <int> [--policy <policy.json>] [--baseline <baseline.json>] [--sign-key <pem>] [--max-memory-mb 1024] [--strict-taint] [--taint-exit-code <int>] [--out-metadata <json>]` (exits `2` on `TIER_3_HARD_REFUSAL` by default).
        *   Existing `benchmark`: add `--engine <all|duckdb|polars|pandas|datafusion|sqlite>` (defaulting to the 3 legacy engines `duckdb,polars,pandas` when called via `run_chaos_benchmark()` with no engine argument so `tests/test_rung1_chaos.py` passes unchanged). Repository-internal leaderboard aggregation lives in `scripts/aggregate_leaderboard.py` rather than the public `v1.0.0` CLI.

### 2. Atomic SQLite Migrations, API DTOs & DSSE v1.0 Ed25519 Attestations (`v0.5.0`)

*   **Atomic SQLite Migrations (`src/silentdrift/storage.py`):**
    *   Execute `PRAGMA journal_mode=WAL;` and `PRAGMA foreign_keys=ON;` *before* `BEGIN IMMEDIATE`. Keep `CREATE TABLE IF NOT EXISTS audit_receipts` at the 10-column `v0.4.0` base schema so both fresh and migrated DBs start at `PRAGMA user_version = 0` and apply `v0 -> v1` safely via individual `con.execute()` DDL statements inside `BEGIN IMMEDIATE ... COMMIT` (never `con.executescript()`).
    *   Migration `v0 -> v1` adds `schema_version TEXT NOT NULL DEFAULT '0.4.0'`, `attestation_json TEXT`, `baseline_sha256 TEXT`, and `tainted INTEGER NOT NULL DEFAULT 0`.
    *   Update `save_receipt(self, receipt: FirewallReceipt, attestation_json: str | None = None, baseline_sha256: str | None = None) -> None` and `get_receipt_for_caller()` (converting `bool(row["tainted"])`) to persist and return these fields.
*   **HTTP Sidecar Compatibility (`src/silentdrift/api/app.py`):**
    *   Keep `DetectorFinding` and `FindingDTO` (`ConfigDict(extra="forbid")`) unchanged so existing validation and receipt routes never fail.
    *   Extend `ValidationReceiptDTO` with optional fields `schema_version: str = "0.4.0"`, `attestation_json: str | None = None`, `baseline_sha256: str | None = None`, and `tainted: bool = False`, and pass `schema_version=receipt.schema_version` and `tainted=receipt.tainted` in `validate_batch` and `validate_json_batch`.
*   **DSSE v1.0 Ed25519 Attestation (`src/silentdrift/attestation.py`, `silentdrift[crypto]`):**
    *   **Envelope:** Standard in-toto / DSSE v1.0 JSON (`payloadType: "application/vnd.silentdrift.attestation+json;v=1"`, `payload`: **standard RFC 4648 Section 4 Base64** of RFC 8785 canonical JSON bytes serialized via `rfc8785`, `signatures: [{keyid, sig}]` where `keyid = sha256(spki_der)[:16]` and `sig` is standard Base64 Ed25519 signature over DSSE Pre-Authentication Encoding `PAE(payloadType, decoded_payload_bytes)`).
    *   **TOCTOU Content Binding (`manifest_sha256`):**
        *   Instead of a Merkle tree (no partial inclusion proofs are issued), bind `manifest_sha256` as the SHA-256 hex digest over sorted UTF-8 NFC lines `f"{posix_rel_path}\t{byte_size}\t{file_sha256}\n"`, and embed the `audited_files` list directly inside the signed payload so local verification knows the exact subset of files (e.g., Iceberg `added_data_files`) to hash without catalog access.
        *   Signed payload fields: `schema_version`, `engine`, `table_uri`, `snapshot_id_or_version`, `manifest_sha256`, `audited_files`, `policy_hash`, `schema_hash`, `baseline_sha256`, `tool_version`, and `receipt`.
        *   **Canonical `schema_hash`:** SHA-256 hex of compact JSON `[[col, str(dtype)] ...]` in column order (with `"String"` for `infer_schema=False` CSVs and Arrow/Polars dtype names for Parquet), shared identically by `baseline.py` and `attestation.py`.
        *   **Metadata-Only Refusal:** `FirewallReceipt` carries `input_hash_source: str = "content"` (`"content"` when hashed from file/raw bytes, `"metadata_only"` when `raw_bytes=None`). `sign_receipt_dsse()` refuses to sign any receipt where `input_hash_source != "content"`.
    *   **Local/Air-Gapped Verification (`verify_attestation`):**
        *   Signature: `verify_attestation(attestation_path, target_path, public_key_pem, expected_policy=None, require_signed=False) -> VerificationResult`.
        *   Returns `VerificationResult(status: VerificationStatus, keyid: str | None, details: str)` where `VerificationStatus` is an enum: `VERIFIED`, `LEGACY_UNSIGNED_SHA256_VALID`, `SIGNATURE_INVALID`, `CONTENT_MISMATCH`, `SCHEMA_MISMATCH`, `POLICY_MISMATCH`, `MALFORMED_ENVELOPE`.
        *   Requires zero external PKI network calls while requiring readable access to target bytes (`--public-key <pem_path>` only).
        *   For legacy `v0.4.0` unsigned receipt JSONs (no `payloadType`/`signatures`), separates the 12 hashed canonical fields from the allowed non-hashed envelope fields (`elapsed_ms`, `receipt_sha256`, optional `registry_findings`), rejects any other unexpected keys, and returns `LEGACY_UNSIGNED_SHA256_VALID` unless `--require-signed` is passed. `v0.5.0` `receipt_sha256` hashes the 12 base fields plus `schema_version`, `tainted`, and `taint_reasons`.

### 3. Refusal Tiers, Detector Mapping, Portable `baseline.json` & 1D Statistical Forensics (`v0.5.0`)

*   **Refusal Tier Taxonomy & Backward-Compatible Detector Mapping (`src/silentdrift/firewall.py`):**
    *   `TIER_1_DETERMINISTIC`: Clean pass (zero blocking or probabilistic hits).
    *   `TIER_2_PROBABILISTIC`: Soft warning (`tainted = True`, exit `0` by default).
    *   `TIER_3_HARD_REFUSAL`: Hard quarantine refusal (exit `2` under `--fail-on-refusal`).
    *   Keep `DetectorFinding` unchanged (`category` remains `STRUCTURAL_HARD`, `FINANCIAL_PRECISION`, `STATISTICAL_SYNTHETIC` — no redundant `signal_family` field, preserving `FindingDTO` and `registry.py` compatibility).
    *   **Detector Escalation Table:**

| Detector | `category` | Default Escalation |
| :--- | :--- | :--- |
| Embedded CSV headers, all-NULL rows, Year/Day date swap, mangled PKs, `registry/pathologies.json` regex rules | `STRUCTURAL_HARD` | `>= 1` hit -> `TIER_3_HARD_REFUSAL` |
| `float32_quantization` | `FINANCIAL_PRECISION` | `TIER_2_PROBABILISTIC` (`TIER_3` if `policy.block_float32=True`) |
| `weekday_uniformity`, `geo_entropy_birthday_paradox` | `STATISTICAL_SYNTHETIC` | `>= 2` hits -> `TIER_3_HARD_REFUSAL` (preserves `test_firewall_roc.py` `1.00` TPR) |
| `wasserstein_1d`, `categorical_psi_tvd`, `benford_nigrini` *(new `v0.5.0`)* | `STATISTICAL_SYNTHETIC` | `TIER_2_PROBABILISTIC` + `tainted=True` (`TIER_3` only if `policy.strict_taint=True`) |

    *   Define frozen `FirewallPolicy` dataclass (with stdlib canonical JSON `policy_hash()` in core so core never imports `rfc8785`) and add `schema_version: str = "1.0"`, `input_hash_source: str = "content"`, `tainted: bool = False`, and `taint_reasons: list[str] = field(default_factory=list)` to `FirewallReceipt`.
    *   **Orchestrator Taint Side-Channel:** When `--out-metadata <json>` is passed, write `{adjudication_tier, tainted, taint_reasons, manifest_sha256, snapshot_properties: {"silentdrift.tainted": "true|false", "silentdrift.receipt_id": "..."}}` so read-only lakehouse gates pass taint tags cleanly to Airflow/Dagster/GitHub Actions.
*   **Portable Baseline Bundle (`src/silentdrift/baseline.py`):**
    *   `baseline.json` (versioned schema `1.0`, typically 5–50 KB, Git/S3-friendly, hashed into `baseline_sha256` inside DSSE attestations and `AuditStore`) stores:
        *   `schema_version: "1.0"`, `created_at_utc`, `schema_hash`, `row_count`.
        *   Per numeric column: `quantiles` (256 equal-frequency bins, or exact sorted unique values when `< 256` distinct values), `min`, `p001`, `p999`, `max`, `iqr`, `mad`, `std`, `null_rate`.
        *   Per categorical column: `top_k_freqs` (top 128 categories + `__OTHER__` share), `n_unique`, `null_rate`.
*   **1D Statistical Forensics & Exact Thresholds (`src/silentdrift/drift.py`):**
    *   **Numeric 1D Wasserstein (`wasserstein_1d`):** Compute 1D Wasserstein between candidate and `baseline.json` quantiles, normalized by `scale = max(iqr, 1.4826 * mad, std, 1e-9)`. Default trigger: `normalized_wasserstein >= 0.25` (constant columns trigger if any non-null value differs from the baseline constant).
    *   **Categorical Drift (`categorical_psi_tvd`):** Compute Laplace-smoothed PSI (`eps = 1e-6`, default trigger `PSI >= 0.20`) and TVD (default trigger `TVD >= 0.15`). Automatically skip ID-like high-cardinality columns where `other_mass > 0.50` (logged as `SKIPPED_HIGH_CARDINALITY`).
    *   **Opt-In Nigrini Benford's Law (`benford_nigrini`, `policy.enable_benford = False` by default):** Automatically skips ineligible columns unless ALL four scale-invariant preconditions pass: `N >= 500`, `log10(P95 / P05) >= 2.0`, `n_unique >= 50`, and `top5_share < 0.50`. Uses Nigrini's Mean Absolute Deviation (MAD) across first digits `1..9`, flagging when `MAD > 0.015` (nonconformity).

### 4. Bounded-Memory Append-Only Lakehouse Gates & Weekly Engine Leaderboard (`v0.6.0`)

*   **Shared Streaming Memory Engine (`src/silentdrift/lakehouse/_streaming.py`):**
    *   For each added Parquet file, inspect Parquet footer metadata (`total_byte_size / num_rows`) and apply a `0.25x` Arrow/Polars expansion safety factor against `--max-memory-mb` (default `1024 MB`, i.e., `<= 256 MB` compressed per batch), raising `MemoryBudgetExceededError` if a single row exceeds the cap.
    *   Stream batches via `pyarrow.parquet.ParquetFile.iter_batches(batch_size=...)`:
        *   **Exact additive counters:** `row_count`, `inline_headers_and_null_bursts`, `ddmmyy_key_wipe`, `float32_quantization`, `weekday_uniformity`, `benford_nigrini` digit histograms, and `categorical_psi_tvd` frequency counts bounded strictly to the `<= 128` categories from `baseline.json` + `__OTHER__` (`O(128)` RAM; skipped when no baseline).
        *   **Bounded deterministic reservoir sample (`K = 10,000`, `seed = 42`):** `wasserstein_1d`, `year_day_swap`, and `geo_entropy_birthday_paradox` (scaled to reservoir density).
    *   Returns `LakehouseGateResult(receipt: FirewallReceipt, attestation: DSSEAttestation | None, audited_files: list[dict], skipped_delete_files: int, metadata: dict)`.
*   **Apache Iceberg Gate (`src/silentdrift/lakehouse/iceberg_gate.py`, `silentdrift[iceberg]`):**
    *   `audit_iceberg_snapshot(catalog_config: dict[str, Any], table_identifier: str, snapshot_id: int | None = None, branch: str | None = None, policy: FirewallPolicy | None = None, baseline: BaselineBundle | None = None, sign_key_pem: Path | None = None, max_memory_mb: int = 1024) -> LakehouseGateResult`.
    *   Precedence: explicit `snapshot_id` overrides `branch`; if both are `None`, audits the current main snapshot. Inspects only `added_data_files` relative to the parent snapshot (logging and skipping `added_delete_files`). Read-only: never fast-forwards or mutates branches.
*   **Delta Lake Gate (`src/silentdrift/lakehouse/delta_gate.py`, `silentdrift[delta]`):**
    *   `gate_delta_write(data: pl.DataFrame | pa.Table, policy: FirewallPolicy | None = None, baseline: BaselineBundle | None = None) -> FirewallReceipt`: Synchronous pre-write refusal gate run before `write_deltalake()` (raises `BatchQuarantinedError` on `TIER_3_HARD_REFUSAL`; emits no DSSE file attestation because on-disk Parquet files do not exist yet).
    *   `audit_delta_version(table_uri: str, version: int, policy: FirewallPolicy | None = None, baseline: BaselineBundle | None = None, sign_key_pem: Path | None = None, max_memory_mb: int = 1024) -> LakehouseGateResult`: Parses `_delta_log/{version:020d}.json` directly for `add` and `remove` actions (or computes the path set-difference between `version` and `version - 1` when `version > 0` — never scanning the full snapshot from `get_add_actions()`), streams only those incremental Parquet files under `max_memory_mb`, and emits a DSSE attestation bound to the committed `manifest_sha256`.
*   **Weekly Engine Correctness Leaderboard (`.github/workflows/chaos-leaderboard.yml`):**
    *   Scheduled weekly (`cron: '0 6 * * 1'`) plus `workflow_dispatch`.
    *   Matrix jobs (`duckdb`, `polars`, `pandas`, `datafusion`, `sqlite`) run with `permissions: contents: read`, install only `silentdrift` + the single target engine, and run `silentdrift benchmark --engine <name>` to upload a per-engine JSON artifact.
    *   A separate `publish` job (`permissions: contents: write`) validates every uploaded engine JSON against a strict schema (`{"engine": "DuckDB"|"Polars"|"Pandas"|"DataFusion"|"SQLite", "engine_version": str, "pathologies": [...]}`), runs `python scripts/aggregate_leaderboard.py`, writes `benchmarks/leaderboard_latest.json` and copies it to `web/data/leaderboard_latest.json` (which `web/index.html` fetches for static hosting on `https://collinsnyagaka.com`).

## Alternatives Considered

### Alternative A: Embed `PyO3` / `maturin` Directly Inside `silentdrift`

*   **Pros**: Single PyPI package name (`silentdrift`) delivers native Rust extensions automatically on supported platforms.
*   **Cons**: Replaces the universal `py3-none-any.whl` with platform/ABI-specific wheels. `maturin` does not support pure-Python fallback inside a single build-backend package ([PyO3/maturin#1839](https://github.com/PyO3/maturin/issues/1839)); any user on an unsupported architecture or Python version falls back to building from source (`sdist`), crashing `pip install silentdrift` whenever `rustc` is absent.
*   **Reason for Rejection**: Breaks zero-compiler pure-Python installation reliability for solo-maintained distribution.

### Alternative B: Publish Optional Companion `silentdrift-native` (`PyO3`) Wheel in `v1.0.0`

*   **Pros**: Keeps base `silentdrift` pure Python (`py3-none-any.whl`) while offering optional native acceleration via `pip install silentdrift[native]`.
*   **Cons**: Even with `abi3-py310` limited-API wheels (5 platform wheels across Linux, macOS, and Windows), it requires maintaining cross-platform maturin release CI, lockstep PyPI versioning, Arrow C Data Interface bridging, and dual-engine parity testing. Because Polars already executes SilentDrift's tabular scans in compiled Rust (`0.92s` per 1M rows on the `Sale_2019` fixture), `PyO3` does not address an active throughput bottleneck.
*   **Reason for Rejection**: Cross-platform wheel CI overhead is not justified while Polars handles tabular scans in Rust; deferred to `v1.1+`.

### Alternative C: Ship 2-Crate Rust/WASM Browser Engine Inside Python `v1.0.0`

*   **Pros**: Bundles zero-upload browser CSV forensics directly into the `v1.0.0` repository and release milestone.
*   **Cons**: Couples Python SemVer `1.0` CI to `cargo`, `wasm-pack`, `clippy`, Playwright, and cross-language golden parity maintenance. Furthermore, `bak_extractor.py` only parses uncompressed `TABLES_SALE_2019` (`obj_id`s 222–234), not arbitrary SQL Server `.bak` files.
*   **Reason for Rejection**: Doubles solo-maintainer maintenance cost and delays Python `v1.0.0` stabilization; decoupled into a dedicated post-`v1.0.0` `silentdrift-web` (`wasm-pack --target web`) CSV tool for `https://collinsnyagaka.com`.

### Alternative D: Ship `silentdrift[ml]` 3-Fold C2ST & Bivariate Drift in `v0.5.0`

*   **Pros**: Adds joint-distribution shift detection (useful against CTGAN/TVAE synthetic tabular data) immediately in `v0.5.0`.
*   **Cons**: Requires `scikit-learn`, `OrdinalEncoder` high-cardinality capping (`<= 254`), monotonic ID/timestamp auto-exclusion heuristics, `permutation_importance` latency budgets, and cross-runner `baseline_sample.parquet` path resolution—all for a `WARN`-only optional signal.
*   **Reason for Rejection**: Expands `v0.5.0` surface area unnecessarily before core attestations and lakehouse gates are validated; deferred to `v1.1+`.

### Alternative E: RFC 6962 Binary Merkle Tree, Hand-Rolled RFC 8785 & Local JWKS

*   **Pros**: Supports partial file inclusion proofs and multi-key JWKS bundles.
*   **Cons**: `verify-attestation` always hashes all audited files (never verifying partial Merkle proofs), hand-rolled RFC 8785 invites IEEE-754/UTF-16 bugs, and local JWKS duplicates PEM parsing for a deferred PKI use case.
*   **Reason for Rejection**: Flat sorted-manifest `manifest_sha256`, vetted `rfc8785`, and PEM-only `--public-key` deliver identical TOCTOU guarantees with minimal attack surface.

### Alternative F: Unified `[lakehouse]` Extra with Built-In Branch Orchestration & Pre-Write Delta Attestations

*   **Pros**: Single install extra and one CLI verb that creates, audits, and fast-forwards branches.
*   **Cons**: OSS Delta Lake lacks Iceberg's native snapshot branching, bundling `pyiceberg` and `deltalake` increases transitive dependency conflict risk, and binding DSSE file attestations to pre-write in-memory Arrow batches creates a TOCTOU gap against post-write Parquet files.
*   **Reason for Rejection**: Separate `[iceberg]` and `[delta]` extras, read-only/pre-write refusal separation, and committed-bytes-only DSSE attestations match each engine's actual storage protocol.

### Alternative G: 1D Wasserstein as "CTGAN Detector" and Hard-Blocking Benford's Law

*   **Pros**: Minimal implementation with immediate pass/fail exit codes.
*   **Cons**: Empirical benchmarks ([Kindji et al., *Neurocomputing* 2025](https://doi.org/10.1016/j.neucom.2025.131655); [Achterberg et al., 2026](https://doi.org/10.31224/6576)) show CTGAN and TVAE match 1D marginals closely (`~0.96` shape score), and 1D Wasserstein is unsuitable for categorical columns. Hard-blocking Benford's Law produces frequent false positives on fixed-price SKU catalogs (e.g., `$1700.00`, `$999.99`, `$2.99`), causing recurring false-alarm pipeline failures.
*   **Reason for Rejection**: Mathematically inaccurate claim and unacceptable false-positive operational cost. Replaced by `WARN`-default 1D drift + scale-invariant Nigrini Benford + `tainted/review-required` metadata tagging.

---

## Risks & Mitigations

| Risk | Operational Impact / Limit | Mitigation |
| :--- | :--- | :--- |
| **Signing key compromise under `v1.0.0` trust model** | `v1.0.0` has no key revocation list or transparency log; a leaked CI key could sign forged attestations until rotated. | Load private keys only from CI secret mounts/env vars (never logged or stored in SQLite); pin explicit PEM public keys per pipeline; defer CRL/Rekor/KMS to `v1.1+`. |
| **Wide-row or pathological Parquet OOM in CI** | A single huge row or high-cardinality column can exceed memory limits on 7 GB CI runners. | Compute `batch_size` dynamically from Parquet footer byte-per-row metadata against `--max-memory-mb`, abort with `MEMORY_BUDGET_EXCEEDED` on oversized rows, and bound reservoir/frequency maps. |
| **Append-only lakehouse delete/compaction blind spot** | Iceberg `added_delete_files` and Delta `Remove` actions are not evaluated as row-level deltas in `v0.6.0`. | Explicitly record `skipped_delete_files` in `LakehouseGateResult` and attestation metadata so auditors see non-append mutations clearly. |
| **Univariate drift false positives on benign shift** | Production studies show univariate PSI/Wasserstein can alarm at `41%`–`53%` FPR on benign covariate shift. | Default all 1D drift and Benford detectors to `TIER_2_PROBABILISTIC` + `tainted/review-required` (exit `0`), requiring explicit opt-in (`--strict-taint` / `--taint-exit-code`) to block. |
| **Concurrent SQLite WAL migration races** | Two workers starting simultaneously on a `v0.4.0` DB could race `ALTER TABLE` statements. | Use `isolation_level=None`, acquire `BEGIN IMMEDIATE` before reading `PRAGMA user_version`, and run individual `con.execute()` DDL statements atomically. |

---

## Non-Functional Requirements

*   **Security & Privacy**:
    *   Private Ed25519 signing keys are loaded only from file paths or environment variables (`SILENTDRIFT_SIGNING_KEY_PATH` / `SILENTDRIFT_SIGNING_KEY_PEM`) and are never logged, persisted in SQLite, or embedded in attestation outputs.
    *   Attestation verification fails closed on signature mismatch, malformed canonical JSON, missing files, or manifest/schema/policy hash mismatch.
    *   Weekly leaderboard matrix jobs run with `permissions: contents: read`; only the schema-validating `publish` job receives `contents: write`.
*   **Performance & Latency**:
    *   Core pure-Python tabular scanning maintains `< 2.0s` per 1M rows on desktop (`tests/test_firewall_roc.py:160`) and `<= 2.5s` per 1M rows on 2-vCPU Colab/CI runners.
    *   Lakehouse diff gates enforce `--max-memory-mb` (default `1024 MB`) via byte-derived Parquet row-group streaming to bound peak scanner memory within 7 GB CI runners.
*   **Rollout & Rollback**:
    *   SQLite `PRAGMA user_version` migrations execute inside an atomic `BEGIN IMMEDIATE` transaction (`v0 -> v1`), rolling back on error to preserve existing `v0.4.0` receipt rows.
    *   `silentdrift verify-attestation` retains `LEGACY_UNSIGNED_SHA256_VALID` verification for `v0.4.0` unsigned receipts.
    *   Moving `fastapi`, `duckdb`, and `pandas` into optional extras is a documented `v0.5.0` packaging change; users requiring those commands install `silentdrift[server]` or `silentdrift[benchmark]`, or pin `silentdrift==0.4.0`.

---

## Additional Resources

*   Predecessor ideation brief: [concepts_brief.md](../../concepts_brief.md)
*   Existing `v0.4.0` codebase: [pyproject.toml](../../pyproject.toml), [firewall.py](../../src/silentdrift/firewall.py), [storage.py](../../src/silentdrift/storage.py), [cli.py](../../src/silentdrift/cli.py), [app.py](../../src/silentdrift/api/app.py), [chaos_benchmark.py](../../src/silentdrift/chaos_benchmark.py), [warehouse_targets.py](../../src/silentdrift/warehouse_targets.py)
*   External references: [PyO3/maturin#1839](https://github.com/PyO3/maturin/issues/1839), [Kindji et al. (Neurocomputing 2025)](https://doi.org/10.1016/j.neucom.2025.131655), [Achterberg et al. (2026)](https://doi.org/10.31224/6576), [DSSE v1.0 Spec](https://github.com/secure-systems-lab/dsse/blob/master/protocol.md), [RFC 8785 (JCS)](https://www.rfc-editor.org/rfc/rfc8785)

## Future Improvements

*   **Zero-Upload Browser CSV Scanner (`silentdrift-web` post-`v1.0.0`):** Standalone `wasm-pack --target web` ES module running in a Web Worker on `https://collinsnyagaka.com` with `4 MB` `File.slice()` chunking and `< 64 MB` heap cap for client-side CSV forensics.
*   **Multivariate C2ST & Bivariate Drift (`v1.1+`, `silentdrift[ml]`):** Optional 3-fold `HistGradientBoostingClassifier` C2ST (`OrdinalEncoder`, cardinality `<= 254`, ID/timestamp auto-exclusion, `permutation_importance`) + `baseline_sample.parquet` + Spearman/Cramér's V drift.
*   **Enterprise Attestation Trust & Key Lifecycle (`v1.1+`):** Sigstore/Rekor transparency log submission, KMS/HSM signing providers (AWS KMS / GCP KMS), local JWKS support, and CRL/OCSP key revocation.
*   **Additional Lakehouse Engines (`v1.1+`):** Extend append-only diff gates to Apache Hudi or Lance datasets and support Iceberg delete-file evaluation.

---

## Detailed Implementation Plan

All files below are ordered by release milestone (`v0.5.0` -> `v0.6.0` -> `v1.0.0`) inside one unified implementation list.

### Target Files to Create/Modify

#### Milestone 1: `v0.5.0` — Core Slimming, Atomic Migrations, DSSE v1.0 Attestations & 1D Statistical Forensics

#### 1. `pyproject.toml` (Modify)
*   **Type / Scope**: Build Configuration & Packaging
*   **Proposed Changes**: Reduce `[project.dependencies]` to `polars>=1.0.0` and `numpy>=1.26.0` (`py3-none-any.whl`). Define extras: `[crypto]` (`cryptography>=43.0.0`, `rfc8785>=0.1.2`), `[iceberg]` (`pyiceberg>=0.7.0`, `pyarrow>=15.0.0`), `[delta]` (`deltalake>=0.19.0`, `pyarrow>=15.0.0`), `[mlflow]` (`mlflow>=2.12.0`), `[server]` (`fastapi>=0.111.0`, `pydantic>=2.7.0`, `uvicorn>=0.29.0`, `python-multipart>=0.0.9`), `[benchmark]` (`duckdb>=1.0.0`, `pandas>=2.1.0`, `pyarrow>=15.0.0`, `datafusion>=40.0.0`), `[all]` (union of runtime extras), and `[dev]` (`pytest>=8.0.0`, `pytest-asyncio>=0.23.0`, `pytest-cov>=5.0.0`, `httpx>=0.27.0`, `build>=1.2.0`, `ruff>=0.6.0`, `mypy>=1.11.0`, `scipy>=1.11.0`). Add `[tool.mypy]` overrides (`ignore_missing_imports = true` for untyped optional deps). Bump version to `0.5.0`.

#### 2. `VERSION` & `src/silentdrift/__init__.py` (Modify)
*   **Type / Scope**: Package Version & Public Exports
*   **Proposed Changes**: Update `__version__` per milestone (`0.5.0` -> `0.6.0` -> `1.0.0`). Export `FirewallReceipt`, `FirewallPolicy`, and `BaselineBundle` directly from core; expose `DSSEAttestation`, `VerificationResult`, `VerificationStatus`, and `verify_attestation` lazily via PEP 562 module-level `__getattr__` so importing `silentdrift` never requires `silentdrift[crypto]`.

#### 3. `src/silentdrift/cli.py` (Modify)
*   **Type / Scope**: CLI Entrypoint & Lazy Dispatch
*   **Proposed Changes**: Remove top-level imports of `uvicorn` and `chaos_benchmark`. Add `_require_extra(module_name: str, extra_name: str)` exiting with code `78` (`EX_CONFIG`) and printing `Missing optional dependency '<module>'. Install with: pip install "silentdrift[<extra>]"`. Preserve exit code `2` exclusively for `TIER_3_HARD_REFUSAL`. Add `--policy`, `--baseline`, `--sign-key`, `--out-attestation`, `--out-metadata`, `--strict-taint`, and `--taint-exit-code` plus `.parquet` dispatch and chunked SHA-256 hashing to `validate` and `ci-gate`. Register `baseline create`, `verify-attestation` (with `--policy`), `gate {iceberg,delta}` (wired in `v0.6.0`), and `benchmark --engine`.

#### 4. `src/silentdrift/storage.py` (Modify)
*   **Type / Scope**: SQLite WAL Persistence & Atomic Schema Migrations
*   **Proposed Changes**: Execute `PRAGMA journal_mode=WAL;` before `BEGIN IMMEDIATE`. Keep `CREATE TABLE IF NOT EXISTS audit_receipts` at the 10-column `v0.4.0` base schema and run `v0 -> v1` `ALTER TABLE` statements individually via `con.execute()` inside `BEGIN IMMEDIATE` (setting `PRAGMA user_version = 1`). Update `save_receipt(receipt, attestation_json=None, baseline_sha256=None)` and `get_receipt_for_caller()` (converting `bool(row["tainted"])`).

#### 5. `src/silentdrift/api/app.py` (Modify)
*   **Type / Scope**: FastAPI Sidecar Schema Compatibility (`silentdrift[server]`)
*   **Proposed Changes**: Keep `FindingDTO` unchanged. Extend `ValidationReceiptDTO` (`ConfigDict(extra="forbid")`) with optional fields `schema_version: str = "0.4.0"`, `attestation_json: str | None = None`, `baseline_sha256: str | None = None`, and `tainted: bool = False`, and pass `schema_version=receipt.schema_version` and `tainted=receipt.tainted` in `validate_batch` and `validate_json_batch`.

#### 6. `src/silentdrift/firewall.py` (Modify)
*   **Type / Scope**: Core Refusal Firewall, `FirewallPolicy` & Zero-SciPy Chi-Square
*   **Proposed Changes**: Replace `scipy.stats.chisquare` (`df=6`) with exact closed-form survival function. Define frozen `FirewallPolicy` dataclass (with `from_json(path)` and stdlib canonical `policy_hash()`) and `compute_schema_hash(df)`. Keep `DetectorFinding` unchanged. Extend `FirewallReceipt` with `schema_version: str = "1.0"`, `input_hash_source: str = "content"`, `tainted: bool = False`, and `taint_reasons: list[str] = field(default_factory=list)`. Update `evaluate_dataframe()` / `evaluate_csv_bytes()` to accept optional `policy` and `baseline`, preserve `v0.4.0` `synthetic_hits >= 2 -> TIER_3_HARD_REFUSAL` for built-in detectors, and default new `drift.py` findings to `TIER_2_PROBABILISTIC` + `tainted = True`.

#### 7. `src/silentdrift/attestation.py` (Create)
*   **Type / Scope**: DSSE v1.0 Ed25519 Signing & Local Verification (`silentdrift[crypto]`)
*   **Proposed Changes**: Implement `compute_file_manifest(paths)` -> `(manifest_sha256, audited_files)` over sorted UTF-8 NFC `posix_rel_path\tbyte_size\tfile_sha256\n` lines; `DSSEAttestation` (standard RFC 4648 Base64 payload/signature, `rfc8785.dumps` canonical JSON, `keyid = sha256(spki_der)[:16]`, DSSE PAE signing); `sign_receipt_dsse()` refusing `receipt.input_hash_source != "content"`; and `verify_attestation(attestation_path, target_path, public_key_pem, expected_policy=None, require_signed=False) -> VerificationResult` supporting `v0.4.0` non-hashed envelope fields (`elapsed_ms`, `receipt_sha256`, optional `registry_findings`) for `LEGACY_UNSIGNED_SHA256_VALID`.

#### 8. `src/silentdrift/baseline.py` (Create)
*   **Type / Scope**: Portable 1D Baseline Builder & Loader
*   **Proposed Changes**: Implement `BaselineBundle` (`schema_version: "1.0"`) JSON builder/loader computing `schema_hash`, numeric 256-bin quantiles (exact sorted uniques when `< 256` distinct values), `min`/`p001`/`p999`/`max`/`iqr`/`mad`/`std`/`null_rate`, and categorical top-128 frequencies (`+ __OTHER__`) into a single self-contained `baseline.json`.

#### 9. `src/silentdrift/drift.py` (Create)
*   **Type / Scope**: 1D Statistical Forensics Engine
*   **Proposed Changes**: Implement `evaluate_baseline_drift(df, baseline, policy)` and `evaluate_benford(df, policy)` using pure `polars`/`numpy`: IQR/MAD/std-normalized 1D Wasserstein (`>= 0.25`), Laplace-smoothed PSI (`eps=1e-6`, `>= 0.20`) and TVD (`>= 0.15`, skipping `other_mass > 0.50`), and opt-in Nigrini Benford (`N >= 500`, `log10(P95/P05) >= 2.0`, `n_unique >= 50`, `top5_share < 0.50`, `MAD > 0.015`).

#### 10. `src/silentdrift/integrations/mlflow_gate.py` (Modify)
*   **Type / Scope**: MLflow Governance Integration
*   **Proposed Changes**: Extend `validate_mlflow_training_data(df, dataset_name, block_on_tier3=True, mlflow_module=None, policy=None, baseline=None, sign_key_pem=None, source_path=None)` to log `silentdrift.tainted`, `silentdrift.schema_version`, and `silentdrift.baseline_sha256` tags. When `sign_key_pem` is provided, require `source_path` (hashing `source_path` bytes into `raw_bytes` / `compute_file_manifest([source_path])`), fail closed if `silentdrift[crypto]` is absent, and log `silentdrift_attestation.dsse.json` via `log_dict`; when `sign_key_pem is None`, skip signing silently.

#### 11. `.github/workflows/ci.yml` (Modify — Milestone 1, extended in Milestone 2)
*   **Type / Scope**: Primary CI Pipeline
*   **Proposed Changes**: Update full test job in Milestone 1 to install `pip install -e ".[all,dev]"` (preventing `v0.5.0` breakage), add a clean `no-extras` pure-Python wheel verification job (installing `dist/*.whl` with zero extras and confirming core `validate` passes while `serve`/`gate` exit with code `78`), and add `ruff check src tests`, `mypy src/silentdrift`, and `pytest --cov` (`>= 85%` line and branch coverage on new modules).

#### 12. `tests/test_v05_attestation_and_drift.py` (Create)
*   **Type / Scope**: Unit & Integration Tests (`v0.5.0`)
*   **Proposed Changes**: Test atomic `BEGIN IMMEDIATE` `v0 -> v1` SQLite migration on a pre-populated `v0.4.0` DB fixture and `GET /v1/receipts/{id}` via `ValidationReceiptDTO`; closed-form `df=6` chi-square equivalence against `scipy`; DSSE v1.0 standard Base64 sign/verify round-trip, 1-byte tamper failure, metadata-only refusal, and `LEGACY_UNSIGNED_SHA256_VALID` allowlist enforcement; Nigrini Benford auto-skip on `_build_builtin_golden()` fixed-price SKUs vs. trigger on manipulated continuous totals; and `IQR == 0` Wasserstein + Laplace PSI edge cases.

#### Milestone 2: `v0.6.0` — Append-Only Lakehouse Diff Gates & Weekly Engine Correctness Leaderboard

#### 13. `src/silentdrift/lakehouse/__init__.py` & `src/silentdrift/lakehouse/_streaming.py` (Create)
*   **Type / Scope**: Lakehouse Namespace & Byte-Capped Streaming Engine
*   **Proposed Changes**: Define `LakehouseGateResult`, `MemoryBudgetExceededError`, Parquet footer byte-per-row `batch_size` derivation against `--max-memory-mb`, additive counter/histogram streaming aggregator, and bounded reservoir sampler (`K = 10,000`, `seed = 42`) with lazy SDK imports.

#### 14. `src/silentdrift/lakehouse/iceberg_gate.py` (Create)
*   **Type / Scope**: Apache Iceberg Append-Only Snapshot Gate (`silentdrift[iceberg]`)
*   **Proposed Changes**: Implement `audit_iceberg_snapshot(catalog_config, table_identifier, snapshot_id=None, branch=None, policy=None, baseline=None, sign_key_pem=None, max_memory_mb=1024) -> LakehouseGateResult`. Resolves only `added_data_files` relative to the parent snapshot (logging/skipping `added_delete_files`), streams batches via `_streaming.py`, and emits a DSSE attestation bound to committed `manifest_sha256` and `audited_files`.

#### 15. `src/silentdrift/lakehouse/delta_gate.py` (Create)
*   **Type / Scope**: Delta Lake Pre-Write & Staging-Version Gate (`silentdrift[delta]`)
*   **Proposed Changes**: Implement `gate_delta_write(data, policy=None, baseline=None) -> FirewallReceipt` (synchronous pre-write refusal only, no DSSE file attestation) and `audit_delta_version(table_uri, version, policy=None, baseline=None, sign_key_pem=None, max_memory_mb=1024) -> LakehouseGateResult` parsing `_delta_log/{version:020d}.json` directly for `add` and `remove` actions (or set-diffing `version` vs `version - 1`), streaming incremental Parquet files, and emitting a committed-bytes DSSE attestation.

#### 16. `src/silentdrift/chaos_benchmark.py`, `src/silentdrift/warehouse_targets.py` & `scripts/aggregate_leaderboard.py` (Modify / Create)
*   **Type / Scope**: Isolated Single-Engine Chaos Benchmark & Repo Aggregator
*   **Proposed Changes**: Convert `chaos_benchmark.py` top-level `duckdb`/`pandas` imports to lazy per-engine imports (re-raising `ImportError`/`ModuleNotFoundError` rather than catching as `LOUD_REFUSAL`); keep `run_chaos_benchmark()` defaulting to `engines=("duckdb", "polars", "pandas")` so `tests/test_rung1_chaos.py:63` passes; populate `engine_versions` dynamically; rewrite `_run_duckdb()` to use native DuckDB SQL `fetchall()` (zero `pandas`); implement `_run_datafusion()` and lazily import `warehouse_targets.run_sqlite_chaos_target()` inside `_run_sqlite()`; create `scripts/aggregate_leaderboard.py` to validate and merge per-engine JSONs into `leaderboard_latest.json`.

#### 17. `.github/workflows/chaos-leaderboard.yml` & `web/index.html` (Create / Modify)
*   **Type / Scope**: Weekly Automated Leaderboard CI & Static UI
*   **Proposed Changes**: Run weekly Monday (`cron: '0 6 * * 1'`) + `workflow_dispatch` isolated matrix jobs (`duckdb`, `polars`, `pandas`, `datafusion`, `sqlite`) with `permissions: contents: read`. Add a final `publish` job (`permissions: contents: write`) that validates each uploaded engine JSON against a strict schema, runs `silentdrift benchmark-aggregate` to write `benchmarks/leaderboard_latest.json`, copies the same JSON to `web/data/leaderboard_latest.json`, and commits updates. Update `web/index.html` (deployed statically to `https://collinsnyagaka.com`) to fetch `./data/leaderboard_latest.json` and render all 5 engines dynamically.

#### 18. `tests/test_v06_lakehouse_gates.py` (Create)
*   **Type / Scope**: Lakehouse & Isolated Benchmark Tests (`v0.6.0`)
*   **Proposed Changes**: Test Iceberg local SQLite catalog staged-branch diff scanning (verifying parent-snapshot files are not rescanned and `added_delete_files` are logged/skipped), Delta Lake `gate_delta_write()` refusal vs. `audit_delta_version()` `Add`-action diff scanning + DSSE verification, `--max-memory-mb` byte-capped streaming + `MemoryBudgetExceededError`, isolated `--engine` runs, and exit code `78` when `[iceberg]`/`[delta]` are absent.

#### Milestone 3: `v1.0.0` — SemVer Freeze, Contract Hardening & Documentation

#### 19. `README.md`, `ROADMAP.md`, `CHANGELOG.md`, `docs/02-TRD.md`, `docs/05-BACKEND-SCHEMA.md`, `docs/07-SECURITY-FRAMEWORK.md` (Modify)
*   **Type / Scope**: Documentation & SemVer `1.0.0` Release Notes
*   **Proposed Changes**: Document the slimmed extras matrix, `FirewallPolicy` schema, DSSE v1.0 Ed25519 signing and local verification workflow, portable `baseline.json` + Nigrini Benford guide, Iceberg/Delta append-only diff gate examples, weekly 5-engine leaderboard, and `v0.5.0` / `v0.6.0` / `v1.0.0` changelog entries.

### Verification Plan

*   **Compilation / Build**:
    *   Python wheel & sdist: `python -m build` (verify output produces `silentdrift-<ver>-py3-none-any.whl` with zero platform tags).
*   **Unit Tests**:
    *   `pytest -v` covering `test_rung1_chaos.py`, `test_firewall_roc.py` (preserving `1.00` TPR and `< 2.0s/1M` desktop throughput assertion), `test_security_hardening.py`, `test_v04_ecosystem.py`, `test_v05_attestation_and_drift.py`, and `test_v06_lakehouse_gates.py`.
    *   Clean-environment pure-Python install test in CI (`pip install dist/*.whl` with zero extras and no `rustc` in `PATH`) verifying core `silentdrift validate` passes and uninstalled extra subcommands exit with code `78` and print `pip install "silentdrift[<extra>]"`.
*   **Static Analysis & Linting**:
    *   `ruff check src tests`
    *   `mypy src/silentdrift`
*   **Test Coverage Requirement**:
    *   `>= 85%` line coverage and `>= 85%` branch coverage (measured via `pytest-cov`) across new `v0.5.0`–`v1.0.0` modules (`attestation.py`, `baseline.py`, `drift.py`, `storage.py` migrations, `lakehouse/_streaming.py`, `lakehouse/iceberg_gate.py`, `lakehouse/delta_gate.py`).
*   **E2E / Integration**:
    *   Run a 2-vCPU Google Colab verification notebook after each PyPI release (`v0.5.0`, `v0.6.0`, `v1.0.0`) to verify throughput (`<= 2.5s` per 1M rows), DSSE v1.0 local tamper rejection, `LEGACY_UNSIGNED_SHA256_VALID` backward compatibility, and Iceberg/Delta append-only diff gating.

---

*Drafted with EGM*
