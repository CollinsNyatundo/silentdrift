# SilentDrift

**Pre-Ingestion Financial & ML Data-Integrity Firewall and Cross-Engine Silent-Corruption Chaos Benchmark.**

Modern query engines (`DuckDB`, `Polars`, `Pandas`) optimize for speed and permissive type sniffing. When fed real-world corrupted exports, they rarely crash — they **silently accept** 31× year-day partition explosions, date-coerced `NULL` primary keys, embedded CSV headers, IEEE-754 float32 currency drift, and synthetic Birthday-Paradox training data.

**SilentDrift (`v0.4.0`)** stops silent corruption *before* warehouse ingestion or ML training, binding every batch decision to an immutable SHA-256 receipt under a **3-Tier Evidential Adjudication Contract**.

[![PyPI](https://img.shields.io/badge/PyPI-silentdrift%200.4.0-38BDF8)](https://pypi.org/project/silentdrift/0.4.0/)
[![Tests](https://img.shields.io/badge/pytest-29%2F29%20passing-10B981)](documentation/tests.md)
[![License](https://img.shields.io/badge/license-MIT-94A3B8)](LICENSE)

---

## Verified Real-World Performance (v0.2.3 Outside-Judge Benchmarks)
- **Real-World Hugging Face & Public Datasets (Linux Colab):** **0.0% False Positive Rate (0/7)** across `CIS435-CreditCardFraudDetection`, `imodels/credit-card`, `adult-census-income`, `churn-prediction`, `remote-worker-productivity`, `NYC Taxis`, and `diamonds`, with **100.0% True Positive Rate (5/5)** on real-dataset corruption injections (including float32 drift on `amt`, Year/Day swaps, and inline CSV headers).
- **Schema-Agnostic Resolution:** Automatically resolves arbitrary fintech/retail schemas (`txn_id`, `trans_num`, `amt`, `amount_usd`, `bill_amt1`, `created_at`, `pickup`), ISO-8601 `T`/`Z` timestamps, 3-part & 4-part (`Apt`/`Suite`) US addresses, and normalized `city`/`state`/`zip`/`street` columns.
- **Vectorized `O(N)` Throughput:** **0.92s per 1M rows** on desktop CPU (`0.171s` on 185,950 rows) and **1.83s per 1M rows** on a 2-vCPU Linux Colab VM — beating the `<2.0s / 1M rows` SLA.
- **Security Hardening:** 100% 1-to-1 test traceability against applicable classes in the 75 Common Web App Vulnerabilities Handbook ([07-SECURITY-FRAMEWORK.md](docs/07-SECURITY-FRAMEWORK.md)).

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

Full reproducible JSON scorecard: [`benchmarks/latest_scorecard.json`](benchmarks/latest_scorecard.json).

---

## Architecture

```mermaid
flowchart LR
    BAK["Raw SQL Server .bak (8KB MDF)"] --> EXT["Zero-SQL Binary Extractor"]
    EXT --> GOLD["Decimal-Exact Golden Ledger"]
    GOLD --> MUT["5-Pathology Chaos Mutator"]
    MUT --> BENCH["Chaos Benchmark (DuckDB / Polars / Pandas)"]
    BENCH --> UI["Compliance & Leaderboard Web UI (web/)"]

    IN["Incoming CSV / DataFrame"] --> FW["O(N) Data-Forensics Firewall"]
    FW --> ADJ["3-Tier Evidential Adjudicator"]
    ADJ --> RCPT["SHA-256 Immutable Receipt (SQLite WAL)"]
    ADJ --> MLF["MLflow Pre-Training Gate"]
    ADJ --> API["Hardened FastAPI Sidecar"]
```

---

## Quickstart

### Install from PyPI
```bash
pip install silentdrift
```
Live package: [pypi.org/project/silentdrift](https://pypi.org/project/silentdrift/0.4.0/)

### CLI Usage (Works on Any Fintech / Retail CSV Schema)
```bash
# Run the live DuckDB vs Polars vs Pandas Chaos Benchmark out-of-the-box (zero external files needed)
silentdrift benchmark

# Extract a Decimal-exact golden ledger directly from an uncompressed SQL Server .bak (zero SQL Server needed)
silentdrift extract path/to/Sale_2019.bak

# Validate any CSV (auto-detects ID, amount/price, date, and address columns)
silentdrift validate path/to/payouts.csv --fail-on-refusal

# Or pass explicit column overrides
silentdrift validate payouts.csv --id-col txn_id --price-col amount_usd --date-col created_at

# Mint a scoped high-entropy API key (stored SHA-256 hashed in SQLite)
silentdrift create-key --scopes validate:write,receipts:read,benchmark:read

# Launch the hardened FastAPI pre-ingestion firewall sidecar (includes scoped Prometheus /metrics)
silentdrift serve --host 127.0.0.1 --port 8000

# Recover DDMMYY-corrupted monotonic primary keys with 3-tier evidential proof
silentdrift recover-keys path/to/corrupted_keys.csv

# Inspect or export the 8-signature Community Pathology Registry
silentdrift registry

# Run as a GitHub Actions PR gate (or use `uses: CollinsNyatundo/silentdrift@v0.4.0`)
silentdrift ci-gate path/to/payouts.csv --fail-on-refusal
```

### Local Development & Tests
```bash
git clone https://github.com/CollinsNyatundo/silentdrift.git
cd silentdrift
uv venv .venv
uv pip install -e ".[dev,mlflow]"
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
- **6 Core Specifications:** [01-PRD](docs/01-PRD.md) · [02-TRD](docs/02-TRD.md) · [03-App-Flow](docs/03-APP-FLOW.md) · [04-UI-UX-Brief](docs/04-UI-UX-DESIGN-BRIEF.md) · [05-Backend-Schema](docs/05-BACKEND-SCHEMA.md) · [06-Implementation-Plan](docs/06-IMPLEMENTATION-PLAN.md)
- **Security Framework (75-Vulnerability Handbook Mapped):** [07-SECURITY-FRAMEWORK.md](docs/07-SECURITY-FRAMEWORK.md)
- **Architecture Decision Records:** [ADR-001](docs/adr/ADR-001-zero-sql-binary-bak-extraction.md) · [ADR-002](docs/adr/ADR-002-three-tier-evidential-adjudication.md) · [ADR-003](docs/adr/ADR-003-multi-signal-joint-scoring-firewall.md) · [ADR-004](docs/adr/ADR-004-decimal-exact-monetary-reconciliation.md) · [ADR-005](docs/adr/ADR-005-hardened-fastapi-sidecar-security.md)
- **Shipping Review Artifacts:** [architecture.md](documentation/architecture.md) · [flows.md](documentation/flows.md) · [permissions.md](documentation/permissions.md) · [variables.md](documentation/variables.md) · [tests.md](documentation/tests.md)

## License & Author
MIT License — Created by **Collins Nyatundo Nyagaka** ([collinsnyagaka.com](https://collinsnyagaka.com) · [github.com/CollinsNyatundo](https://github.com/CollinsNyatundo)).
