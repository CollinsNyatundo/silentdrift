# SilentDrift

**Pre-Ingestion Financial & ML Data-Integrity Firewall and Cross-Engine Silent-Corruption Chaos Benchmark.**

Modern query engines (`DuckDB`, `Polars`, `Pandas`) optimize for speed and permissive type sniffing. When fed real-world corrupted exports, they rarely crash — they **silently accept** 31× year-day partition explosions, date-coerced `NULL` primary keys, embedded CSV headers, IEEE-754 float32 currency drift, and synthetic Birthday-Paradox training data.

**SilentDrift (`v2.6.1`)** stops silent corruption *before* lakehouse commits, warehouse ingestion, or ML training, binding every batch decision to an offline-verifiable **DSSE v1.0 Ed25519 attestation** under a **3-Tier Evidential Adjudication Contract**.

[![PyPI](https://img.shields.io/badge/PyPI-silentdrift%202.6.1-38BDF8)](https://pypi.org/project/silentdrift/)
[![Tests](https://img.shields.io/badge/pytest-207%20passed%20%C2%B7%201%20skipped-10B981)](https://github.com/CollinsNyatundo/silentdrift/blob/main/documentation/tests.md)
[![License](https://img.shields.io/badge/license-PolyForm%20Noncommercial%201.0.0%20%7C%20Commercial-F59E0B)](https://github.com/CollinsNyatundo/silentdrift/blob/main/COMMERCIAL-LICENSE.md)

---

## Verified Real-World Performance (v0.2.3 Outside-Judge Benchmarks)
- **Real-World Hugging Face & Public Datasets (Linux Colab):** **0.0% False Positive Rate (0/7)** across `CIS435-CreditCardFraudDetection`, `imodels/credit-card`, `adult-census-income`, `churn-prediction`, `remote-worker-productivity`, `NYC Taxis`, and `diamonds`, with **100.0% True Positive Rate (5/5)** on real-dataset corruption injections (including float32 drift on `amt`, Year/Day swaps, and inline CSV headers).
- **Schema-Agnostic Resolution:** Automatically resolves arbitrary fintech/retail schemas (`txn_id`, `trans_num`, `amt`, `amount_usd`, `bill_amt1`, `created_at`, `pickup`), ISO-8601 `T`/`Z` timestamps, 3-part & 4-part (`Apt`/`Suite`) US addresses, and normalized `city`/`state`/`zip`/`street` columns.
- **Vectorized `O(N)` Throughput:** **0.92s per 1M rows** on desktop CPU (`0.171s` on 185,950 rows) and **1.83s per 1M rows** on a 2-vCPU Linux Colab VM — beating the `<2.0s / 1M rows` SLA.
- **Security Hardening:** 100% 1-to-1 test traceability against applicable classes in the 75 Common Web App Vulnerabilities Handbook ([07-SECURITY-FRAMEWORK.md](https://github.com/CollinsNyatundo/silentdrift/blob/main/docs/07-SECURITY-FRAMEWORK.md)).

---

## Live Cross-Engine Silent-Corruption Leaderboard (185,950-Row Forensic Suite)

Grounded in our raw binary MTF/MDF autopsy of a real 30.49 MB SQL Server 2022 backup (`Sale_2019.bak`, exact Decimal revenue `$34,492,035.97` vs. raw float32 `$34,492,035.80`):

| Pathology (Empirical Ratio) | DuckDB | Polars | Pandas | SilentDrift Firewall |
| :--- | :---: | :---: | :---: | :---: |
| **1. Year/Day Swap** (`MM/DD/YY` → 31 yearly partitions) | `SILENT CORRUPTION` (31 yrs) | `SILENT CORRUPTION` (31 yrs) | `SILENT CORRUPTION` (31 yrs) | **`TIER_3_HARD_REFUSAL`** |
| **2. `DDMMYY` Key Wipe** (164,978 `NULL` + `DATE` keys) | `SILENT CORRUPTION` (`DATE`) | `SILENT CORRUPTION` (`Date`) | `SILENT CORRUPTION` (`str`) | **`TIER_3_HARD_REFUSAL`** |
| **3. Float32 Quantization** (`999.989990234375`, `$0.17` drift) | `SILENT CORRUPTION` (`$0.17`) | `SILENT CORRUPTION` (`$0.17`) | `SILENT CORRUPTION` (`$0.17`) | **`TIER_2_PROBABILISTIC`** |
| **4. Inline CSV Headers + NULL Bursts** (353 hdrs + 538 NULLs) | `SILENT CORRUPTION` (`VARCHAR`) | **`LOUD REFUSAL`** (9.8ms) | `SILENT CORRUPTION` (`str`) | **`TIER_3_HARD_REFUSAL`** |
| **5. Synthetic Fingerprints** (48 streets, 10 ZIPs, flat DOW) | `SILENT CORRUPTION` | `SILENT CORRUPTION` | `SILENT CORRUPTION` | **`TIER_3_HARD_REFUSAL`** |
| **Silent Failure Rate** | **100% (5/5)** | **80% (4/5)** | **100% (5/5)** | **0% (0/5)** |

Full reproducible JSON scorecard: [`benchmarks/latest_scorecard.json`](https://github.com/CollinsNyatundo/silentdrift/blob/main/benchmarks/latest_scorecard.json).

### 20M–100M+ Row Real-World Scale Certification (`v1.1.2`–`v1.1.3`, 2-vCPU Linux)

| Dataset / Workload | Rows Audited | Size / Format | Wall Time | Throughput | Outcome |
| :--- | :---: | :---: | :---: | :---: | :--- |
| **UK HM Land Registry (`pp-complete.csv`)** | 31,791,593 | 5,299.64 MB CSV (`--max-memory-mb 64`) | 265.29s | 119,837 rows/s | `TIER_1_DETERMINISTIC` (`209.9 MB` RSS, 0 FP) |
| **NYC TLC FHVHV (`2024-01`)** | 19,663,930 | 450.86 MB Parquet (`--max-memory-mb 64`) | 17.10s | 1,149,937 rows/s | `TIER_1_DETERMINISTIC` (`321.1 MB` RSS, 0 FP) |
| **Overture Maps (`s3://` live `anon=True`)** | 22,237,029 | 1,149.99 MB GeoParquet (`List`/`Struct`/`Binary`) | 390.80s | 56,901 rows/s | `TIER_1_DETERMINISTIC` (0 FP, 0 crashes) |
| **NYC TLC FHVHV 5-Month Stream (`2024-01..05`)** | 100,741,442 | 2,305.86 MB Parquet (`max_memory_mb=64`) | 129.50s | 777,926 rows/s | `TIER_1_DETERMINISTIC` (`346.0 MB` RSS, 0 FP) |
| **NYC FHVHV Jan Baseline vs. May Drift** | 20,704,538 | 44.8 KB `BaselineBundle` vs. May Parquet | 29.69s | 697,357 rows/s | `TIER_2_PROBABILISTIC` (`wasserstein_1d=0.3312`) |
| **100.7M Stream + ~95M Needle Injections** | 100,741,442 | `0.5%` `year_day_swap` + macro `float32` @ ~95M | 124.78s | 807,353 rows/s | `TIER_3_HARD_REFUSAL` (100% dual detection) |
| **ClickBench (`hits_0..hits_19`)** | 20,000,000 | 2,585.86 MB Parquet (105 cols, 28 `Binary`) | 59.98s | 333,445 rows/s | `TIER_1_DETERMINISTIC` (0 FP) |
| **Fannie Mae Loan Performance (`2000Q1+`)** | 20,526,001 | 188.24 MB Parquet (108 cols, 26-yr `YYYY-MM-01`) | 69.24s | 296,447 rows/s | `TIER_1_DETERMINISTIC` (`664.0 MB` `VmHWM`, 0 FP) |

Full measured JSON report: [`benchmarks/scale_20m_100m_report.json`](https://github.com/CollinsNyatundo/silentdrift/blob/main/benchmarks/scale_20m_100m_report.json).

---

## Architecture

```text
Benchmark Path:
  Raw SQL Server .bak (8KB MDF)
    -> Zero-SQL Binary Extractor
    -> Decimal-Exact Golden Ledger
    -> 5-Pathology Chaos Mutator
    -> 5-Engine Chaos Benchmark (DuckDB / Polars / Pandas / DataFusion / SQLite)
    -> Compliance & Leaderboard Web UI (web/)

Firewall & Gate Path:
  CSV / Parquet / s3:// / Iceberg / Delta / Hudi / Lance
    + Portable 1D Baseline (baseline.json)
    -> O(N) Streaming Data-Forensics Firewall
    -> 3-Tier Evidential Adjudicator
    -> SHA-256 Receipt + DSSE v1.0 Ed25519 Attestation
    -> MLflow / Airflow / dlt / GitHub Action Gate / FastAPI Sidecar (SQLite WAL)
```

---

## Quickstart

### Installation (Pure-Python Core + Optional Extras)

Base `silentdrift` (`py3-none-any.whl`) requires only `polars` and `numpy`. Install only the extras you need:

```bash
pip install silentdrift                  # Core CLI + Polars/NumPy firewall + portable 1D baselines
pip install "silentdrift[crypto]"        # DSSE v1.0 Ed25519/ECDSA signing, X.509 CRL & local verification
pip install "silentdrift[cloud]"         # fsspec remote URI streaming (s3://, gs://, abfs://)
pip install "silentdrift[iceberg]"       # Apache Iceberg append-only & MoR (position + equality delete) gate
pip install "silentdrift[delta]"         # Delta Lake pre-write & _delta_log + Deletion Vector diff gate
pip install "silentdrift[server]"        # Hardened FastAPI sidecar (uvicorn + pydantic)
pip install "silentdrift[redis]"         # Distributed atomic Lua Redis rate limiter for multi-worker sidecars
pip install "silentdrift[ml]"            # 3-fold HistGradientBoosting C2ST + Spearman/Cramér's V bivariate drift
pip install "silentdrift[sigstore]"      # Sigstore/Rekor v2 in-toto Statement/v1 transparency log signing
pip install "silentdrift[kms]"           # AWS KMS ECDSA_SHA_256 / Ed25519 signing provider
pip install "silentdrift[hudi]"          # Apache Hudi CoW/MoR incremental commit gate (zero-JVM hudi-rs)
pip install "silentdrift[lance]"         # Lance incremental fragment diff gate (pylance)
pip install "silentdrift[benchmark]"     # 5-engine chaos benchmark (DuckDB, Polars, Pandas, DataFusion, SQLite)
pip install "silentdrift[mlflow]"        # MLflow pre-training gate + DSSE artifact logging
pip install "silentdrift[all]"           # Core bundle (crypto, iceberg, delta, mlflow, server, benchmark, cloud, redis, ml)
```

### v2.5.0 Highlights & Breaking Safety Changes
- **Streaming `413` Body Caps:** Oversized uploads (including chunked requests without `Content-Length`) are rejected while streaming on both `POST /v1/validate` and `POST /v1/validate/json`, including when mounted under a `root_path` prefix.
- **Lossless JSON & `dlt` Frame Validation:** `POST /v1/validate/json` rejects records nested deeper than 32 levels and lossy Polars coercions with `400`; `dlt_validate_resource()` now raises `LossyRecordsError` (a `ValueError`) before yielding whenever records cannot convert unchanged into a DataFrame.
- **DNS-Rebinding & IPv6 SSRF Hardening:** HTTP(S) lakehouse reads validate every resolved address at connect time and inspect IPv4 addresses embedded inside IPv6 NAT64, IPv4-compatible, 6to4, and Teredo ranges.
- **O(1) Rate Limiter Eviction:** The in-memory rate limiter evicts expired and least-recently-seen clients in constant time without resetting active client limits during multi-address floods.

See [`CHANGELOG.md`](https://github.com/CollinsNyatundo/silentdrift/blob/main/CHANGELOG.md) for full details.

### v2.5.x Workflows (Baselines, ML C2ST, DSSE/Sigstore, Lakehouse MoR/DV, Hudi/Lance & Cloud URIs)

```bash
# 1. Create a portable 1D baseline bundle (+ optional PII-scrubbed ML sample for C2ST & bivariate drift)
silentdrift baseline create data/golden.parquet --out baseline.json --include-ml-sample

# 2. Validate local or cloud CSV/Parquet with drift checks, ML C2ST & DSSE Ed25519 attestation
silentdrift validate s3://lake-bucket/incoming.parquet \
  --storage-options '{"anon": false}' \
  --baseline baseline.json \
  --ml-baseline baseline_sample.parquet \
  --sign-key keys/ed25519_private.pem \
  --out-attestation incoming.dsse.json \
  --out-metadata gate_meta.json \
  --fail-on-refusal

# Custom delimiter, encoding (latin1/utf-16), comment-prefix & RFC 4180 giant-cell ceiling
silentdrift validate export_eu.csv --delimiter ";" --encoding latin1 --comment-prefix "#" --max-memory-mb 128 --max-cell-bytes 1048576

# 3. Verify locally (air-gapped; zero external PKI calls)
silentdrift verify-attestation incoming.dsse.json data/incoming.parquet \
  --public-key keys/ed25519_public.pem --require-signed

# 4. Lakehouse incremental diff gates (Iceberg MoR, Delta DVs, Lance fragments, Hudi CoW/MoR)
silentdrift gate iceberg fin.orders --catalog-config catalog.json --branch staging --max-memory-mb 1024
silentdrift gate delta s3://lake/delta_orders --version 42 --sign-key keys/ed25519_private.pem
silentdrift gate lance ./lake/features.lance --version 5 --max-memory-mb 512
silentdrift gate hudi ./lake/orders_hudi --start-timestamp 20260101000000 --max-memory-mb 512
```

### Install from PyPI
```bash
pip install silentdrift
```
Live package: [pypi.org/project/silentdrift](https://pypi.org/project/silentdrift/)

### CLI Usage (Works on Any Fintech / Retail CSV or Parquet Schema)
```bash
# Run the live 5-engine Chaos Benchmark (DuckDB, Polars, Pandas, DataFusion, SQLite) out-of-the-box
silentdrift benchmark

# Extract a Decimal-exact golden ledger directly from an uncompressed SQL Server .bak (zero SQL Server needed)
silentdrift extract path/to/Sale_2019.bak

# Validate any CSV or Parquet (auto-streams files >= 64 MB, or enforce explicit RAM ceiling for 100M+ rows)
silentdrift validate path/to/payouts.csv --max-memory-mb 256 --fail-on-refusal

# Or pass explicit column overrides
silentdrift validate payouts.csv --id-col txn_id --price-col amount_usd --date-col created_at

# Mint a scoped high-entropy API key (stored SHA-256 hashed in SQLite)
silentdrift create-key --scopes validate:write,receipts:read,benchmark:read,metrics:read

# Launch the hardened FastAPI pre-ingestion firewall sidecar
# Routes: GET /v1/health (public), POST /v1/validate, POST /v1/validate/json,
#         GET /v1/receipts/{receipt_id}, GET /v1/benchmark/latest, GET /metrics
silentdrift serve --host 127.0.0.1 --port 8000

# Recover DDMMYY-corrupted monotonic primary keys with 3-tier evidential proof
silentdrift recover-keys path/to/corrupted_keys.csv

# Inspect or export the 8-signature Community Pathology Registry
silentdrift registry

# Run as a GitHub Actions PR gate (or use `uses: CollinsNyatundo/silentdrift@v2`)
silentdrift ci-gate path/to/payouts.csv --fail-on-refusal
```

### GitHub Actions Marketplace Gate
> **Licensing Notice:** Free for non-commercial use under `PolyForm-Noncommercial-1.0.0`; commercial/for-profit CI usage requires a [Commercial License](https://github.com/CollinsNyatundo/silentdrift/blob/main/COMMERCIAL-LICENSE.md).

```yaml
- name: SilentDrift Data-Integrity Gate
  id: sd
  uses: CollinsNyatundo/silentdrift@v2
  with:
    path: data/incoming_payouts.parquet
    dataset-name: nightly-payouts
    max-memory-mb: "256"
    fail-on-refusal: "true"
    license-key: ${{ secrets.SILENTDRIFT_LICENSE_KEY }}  # commercial use (v2.6.0+)
    # Optional: require-commercial, license-offline, license-cache, baseline, ml-baseline, policy, registry, sign-key, out-attestation,
    # out-metadata, max-cell-bytes, strict-taint, taint-exit-code, delimiter,
    # encoding, comment-prefix, storage-options, id-col, price-col, date-col,
    # address-col, extras, python-version, package-spec
```
Outputs: `steps.sd.outputs.tier`, `steps.sd.outputs.tainted`, `steps.sd.outputs.authenticity_score`, `steps.sd.outputs.receipt_sha256`, `steps.sd.outputs.license_mode`. See [action.yml](https://github.com/CollinsNyatundo/silentdrift/blob/main/action.yml) for all 29 inputs and [documentation/variables.md](https://github.com/CollinsNyatundo/silentdrift/blob/main/documentation/variables.md) for all environment variables.

### Local Development & Tests
```bash
git clone https://github.com/CollinsNyatundo/silentdrift.git
cd silentdrift
uv venv .venv
uv pip install -e ".[all,dev]"
pytest -v
```

### Python / MLflow Pre-Training Gate
```python
import polars as pl
from silentdrift.integrations.mlflow_gate import validate_mlflow_training_data

df = pl.read_csv("incoming_transactions.csv", infer_schema=False)
receipt = validate_mlflow_training_data(df, dataset_name="q4_transactions", block_on_tier3=True)
print(receipt.adjudication_tier, receipt.receipt_sha256)
```

---

## Engineering & Security Documentation
- **Live 5-Engine Compliance Console:** [`https://collinsnyatundo.github.io/silentdrift/`](https://collinsnyatundo.github.io/silentdrift/)
- **Zero-Upload Browser WASM CSV Scanner:** [`https://collinsnyatundo.github.io/silentdrift-web/`](https://collinsnyatundo.github.io/silentdrift-web/) ([repo](https://github.com/CollinsNyatundo/silentdrift-web))
- **6 Core Specifications:** [01-PRD](https://github.com/CollinsNyatundo/silentdrift/blob/main/docs/01-PRD.md) · [02-TRD](https://github.com/CollinsNyatundo/silentdrift/blob/main/docs/02-TRD.md) · [03-App-Flow](https://github.com/CollinsNyatundo/silentdrift/blob/main/docs/03-APP-FLOW.md) · [04-UI-UX-Brief](https://github.com/CollinsNyatundo/silentdrift/blob/main/docs/04-UI-UX-DESIGN-BRIEF.md) · [05-Backend-Schema](https://github.com/CollinsNyatundo/silentdrift/blob/main/docs/05-BACKEND-SCHEMA.md) · [06-Implementation-Plan](https://github.com/CollinsNyatundo/silentdrift/blob/main/docs/06-IMPLEMENTATION-PLAN.md)
- **Security Framework (75-Vulnerability Handbook Mapped):** [07-SECURITY-FRAMEWORK.md](https://github.com/CollinsNyatundo/silentdrift/blob/main/docs/07-SECURITY-FRAMEWORK.md)
- **Architecture Decision Records:** [ADR-001](https://github.com/CollinsNyatundo/silentdrift/blob/main/docs/adr/ADR-001-zero-sql-binary-bak-extraction.md) · [ADR-002](https://github.com/CollinsNyatundo/silentdrift/blob/main/docs/adr/ADR-002-three-tier-evidential-adjudication.md) · [ADR-003](https://github.com/CollinsNyatundo/silentdrift/blob/main/docs/adr/ADR-003-multi-signal-joint-scoring-firewall.md) · [ADR-004](https://github.com/CollinsNyatundo/silentdrift/blob/main/docs/adr/ADR-004-decimal-exact-monetary-reconciliation.md) · [ADR-005](https://github.com/CollinsNyatundo/silentdrift/blob/main/docs/adr/ADR-005-hardened-fastapi-sidecar-security.md)
- **Shipping Review Artifacts:** [architecture.md](https://github.com/CollinsNyatundo/silentdrift/blob/main/documentation/architecture.md) · [flows.md](https://github.com/CollinsNyatundo/silentdrift/blob/main/documentation/flows.md) · [permissions.md](https://github.com/CollinsNyatundo/silentdrift/blob/main/documentation/permissions.md) · [variables.md](https://github.com/CollinsNyatundo/silentdrift/blob/main/documentation/variables.md) · [tests.md](https://github.com/CollinsNyatundo/silentdrift/blob/main/documentation/tests.md)

## License & Commercial Use
SilentDrift `v2.0.0+` is **dual-licensed**:
- **Noncommercial Use (Free):** Governed by the [PolyForm Noncommercial License 1.0.0](https://github.com/CollinsNyatundo/silentdrift/blob/main/LICENSE) (personal study, academic research, charities, public research, and government institutions).
- **Commercial / Production Business Use (Paid):** Requires a **Commercial License** — instant self-serve checkout via Polar.sh:
  - **Commercial Team (Monthly — $149/mo):** [Subscribe Monthly](https://buy.polar.sh/polar_cl_eoHdiK3jxcGB0nl2KYSoneccOmi3z0BjoJ8Vj3jzrru) *(flat per org, unlimited pipelines & nodes)*
  - **Commercial Team (Annual — $1,490/yr, save 2 months):** [Subscribe Annually](https://buy.polar.sh/polar_cl_mNyJCvXc0DfS2Su41mmkGewdu10cac5t8dcxX19TKjP)
  - **Enterprise (Annual — $4,999/yr, affiliate-wide + priority SLA):** [Subscribe Enterprise](https://buy.polar.sh/polar_cl_qI3Y8CGCt0Qe43eeeDsqfvLaxVZbpk69dp8AA154qeC)
  - Or email `cnyagakan@gmail.com` for PO/invoicing and custom agreements — see [COMMERCIAL-LICENSE.md](https://github.com/CollinsNyatundo/silentdrift/blob/main/COMMERCIAL-LICENSE.md).
  - **Using your key (v2.6.0+):** set `SILENTDRIFT_LICENSE_KEY` (or the Action's `license-key` input). Each run stamps its license mode into receipts' metadata, attestations and CI summaries; `--require-commercial` exits `4` when no commercial license verifies. Verifying sends only the key to `api.polar.sh` — see [Using Your License Key](https://github.com/CollinsNyatundo/silentdrift/blob/main/COMMERCIAL-LICENSE.md#using-your-license-key-v260).
- Prior releases (`<= v1.2.0`) remain under the MIT License.

Created by **Collins Nyatundo Nyagaka** ([collinsnyagaka.com](https://collinsnyagaka.com) · [github.com/CollinsNyatundo](https://github.com/CollinsNyatundo)).
