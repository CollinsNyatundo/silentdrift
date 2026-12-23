# SilentDrift

**Pre-Ingestion Financial & ML Data-Integrity Firewall and Cross-Engine Silent-Corruption Chaos Benchmark.**

Modern query engines (`DuckDB`, `Polars`, `Pandas`) optimize for speed and permissive type sniffing. When fed real-world corrupted exports, they rarely crash — they **silently accept** 31× year-day partition explosions, date-coerced `NULL` primary keys, embedded CSV headers, IEEE-754 float32 currency drift, and synthetic Birthday-Paradox training data.

**SilentDrift (`v2.8.0`)** stops silent corruption *before* lakehouse commits, warehouse ingestion, or ML training, binding every batch decision to an offline-verifiable **DSSE v1.0 Ed25519 attestation** under a **3-Tier Evidential Adjudication Contract**.

[![PyPI](https://img.shields.io/badge/PyPI-silentdrift%202.7.0-38BDF8)](https://pypi.org/project/silentdrift/)
[![CI](https://github.com/CollinsNyatundo/silentdrift/actions/workflows/ci.yml/badge.svg)](https://github.com/CollinsNyatundo/silentdrift/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-PolyForm%20Noncommercial%201.0.0%20%7C%20Commercial-F59E0B)](https://github.com/CollinsNyatundo/silentdrift/blob/main/COMMERCIAL-LICENSE.md)

---

## Measured Performance and Known Limits
- **Second held-out evaluation (a pre-release build of v2.8.0, Linux Colab, pre-registered):** on 2,414 fresh published files from catalogues never used before (data.gov.uk, data.gov.au, open.canada.ca, HDX, data.gov.ie, data.qld.gov.au), **107 refusals had no confirmable defect: 4.43% (95% CI 3.65% to 5.33%)**. 17 more files got no verdict. The targets were zero for both, so both were missed. The [results](docs/validation/rung3b-report.md) and [causes](docs/validation/rung3b-causes.md) are published as measured.
  - **The false-refusal rate of the released v2.8.0 on unseen files is not known.** The causes were fixed from these same files. Run on them again (in-sample), v2.8.0 leaves [19 such refusals and no file without a verdict](docs/validation/rung3b-replay-report.md): 13 use another delimiter than the one given, 3 have broken quoting, and 3 matched the repeated-header or blank-row rule, one of which was [fixed afterwards](docs/validation/rung3-replay-check.md).
  - **About one file in five was refused (20.13% in the replay),** mostly because it could not be read with default settings: 329 of the 489 refused files are not UTF-8. The refusal names the `--encoding` or `--delimiter` to use.
  - **Many real corruptions are not refused.** Pathologies were injected into these same files. v2.8.0 caught 99.9% of repeated headers and blank rows (1,590 of 1,591), 35% of float32 drift (166 of 475), 15% of Year/Day swaps (27 of 185) and 13% of key wipes (38 of 303).
  - **Name your key.** v2.7.0 caught 27% of those key wipes (82 of 303). v2.8.0 only flags (`TIER_2_PROBABILISTIC`) a key it guessed by name if the wipe left empty cells and no dates, because published files are full of optional ID columns that look the same. With `--id-col` it refuses.
- **First held-out evaluation (v2.7.0, Linux Colab, pre-registered):** SilentDrift refused 7 of 844 real published files (data.gov, UCI, OpenML) that it had never been run or tuned on, where no real defect could be confirmed: **0.83% adjudicated false refusals (95% CI 0.33% to 1.70%)**. That misses the target of zero, so the rate is published as measured. The [protocol](docs/validation/rung2-protocol.md), frozen SHA-256 manifest and adjudication rules were committed before the run; the [results](docs/validation/rung2-report.md) explain every false refusal.
  - **5 of the 7 come from `ddmmyy_key_wipe`**, which guesses the primary key from column names and picked sparse reference columns (`Reference`, `RDWY_ID`, `universalreferenceid`) that are not keys. 1 is `year_day_swap` on grant dates that really do start on the 1st of the month, and 1 is a UCI record written as `NaN` in every cell.
  - **9 more refusals were real defects:** blank rows inside published CDC, USBR, ORNL and OpenML files, confirmed in the raw bytes by a check that does not use SilentDrift code.
  - **25 of 844 files (2.96%) could not be read with default settings:** 13 are not UTF-8 (use `--encoding`) and 11 have rows with different field counts. v2.7.0 exited with an error; v2.8.0 returns a `TIER_3_HARD_REFUSAL` verdict that says why.
  - **SilentDrift does not detect ordinary cleaning errors.** On the Raha (hospital, flights, beers, rayyan) and REIN (bikes, smart_factory, soccer) benchmarks it flagged 0 of 12 dirty files and 0 of 7 clean ones. Their errors are typos, missing values, rule violations and outliers, which are outside the five pathologies SilentDrift targets.
- **Public datasets (v0.2.3, Linux Colab, in-sample):** none of 7 public datasets (`CIS435-CreditCardFraudDetection`, `imodels/credit-card`, `adult-census-income`, `churn-prediction`, `remote-worker-productivity`, `NYC Taxis`, `diamonds`) was reported as a false positive, and 5 of 5 corruptions injected into them were caught (float32 drift on `amt`, Year/Day swaps, inline CSV headers). Both the v0.2.2 run that first reported these figures and the v0.2.3 rerun counted only `TIER_3_HARD_REFUSAL` as a false positive; all 7 datasets returned `TIER_1_DETERMINISTIC` in both runs (unverified: the output of these runs is not saved in this repository; `scripts/run_public_roc.py` is the script that produced them).
  - **Only part of each dataset was tested, not the file as published.** Each run used the first 5,000 rows of each dataset (1,500 for `remote-worker-productivity`), with every value converted to text and missing values converted to empty strings. The v0.2.3 rerun reused the same in-memory tables rather than loading the data again.
  - **These results are in-sample.** The same 7 datasets exposed column-resolution gaps in v0.2.2 (`amt`, `trans_num`, `cc_num`), which v0.2.3 fixed before the rerun. Before that fix, 4 of the 5 injections were caught.
  - **7 datasets is a small sample.** With 0 false positives in 7, the true rate on unseen data could still be as high as about 41% (two-sided 95% Clopper-Pearson upper bound). The held-out evaluation above replaces this figure.
  - **3 of the 7 datasets are not real-world data:**
    - `CIS435-CreditCardFraudDetection` (`fraudTrain.csv`) is simulated with the [Sparkov generator](https://github.com/namebrandon/Sparkov_Data_Generation) ([source](https://github.com/amazon-science/fraud-dataset-benchmark/)). Later versions flag it `TIER_2_PROBABILISTIC` through `geo_entropy_birthday_paradox`, which is a correct synthetic-origin flag.
    - `churn-prediction` is IBM's sample data for "a fictional telecommunication company" ([dataset card](https://huggingface.co/datasets/scikit-learn/churn-prediction)).
    - `remote-worker-productivity` describes "built-in meaningful relationships" and "built-in research insights" in its [dataset card](https://huggingface.co/datasets/nprak26/remote-worker-productivity), so its correlations were designed rather than observed.
  - **The fraud mirror tested is damaged, and SilentDrift did not report the damage.** The [`dazzle-nu` copy](https://huggingface.co/datasets/dazzle-nu/CIS435-CreditCardFraudDetection) of `fraudTrain.csv` has the marks of a round trip through Excel:
    - 1,048,575 rows (Excel's sheet limit minus the header) instead of the source's 1,296,675; rows stop at `3/10/20 16:08`.
    - Timestamps rewritten from `2019-01-01 00:00:18` to `1/1/19 0:00`: seconds dropped and a 2-digit year.
    - 16-digit `cc_num` values rounded to 15 significant digits (`2703186189652095` became `2703190000000000.0`).
    - Two stray columns (`Unnamed: 23`, `6006`).

    Local and Colab runs returned `TIER_2_PROBABILISTIC` for synthetic origin only. None of this damage was reported, so the file counts as a missed detection, not as a clean pass.
  - **On the 4 real datasets tested as published files, v2.7.0 passes all 4; v2.6.1 refused 1 of 4.** The files are pinned by SHA-256 in `tests/test_vv_metamorphic.py` (run with `SILENTDRIFT_NETWORK_TESTS=1`):
    - `TIER_1_DETERMINISTIC`: the `imodels/credit-card` `train.csv` (24,000 rows, a port of the [UCI Taiwan credit default data](https://archive.ics.uci.edu/dataset/350/default%2Bof%2Bcredit%2Bcard%2Bclients)), seaborn `taxis.csv` (6,433 NYC TLC yellow and green trips, picked up between 28 February and 31 March 2019), seaborn `diamonds.csv` (53,940 rows), and UCI's [`adult.data`](https://archive.ics.uci.edu/ml/machine-learning-databases/adult/adult.data) with a header row added.
    - The v2.6.1 verdicts on these files, from a Linux Colab VM with the same hashes as Windows, are saved in [`benchmarks/public4_v2.6.1_recheck.json`](https://github.com/CollinsNyatundo/silentdrift/blob/main/benchmarks/public4_v2.6.1_recheck.json).
    - **Fixed in 2.7.0:** `adult.data` as published ends with one blank line after the last record. v2.6.1 counted it as an all-NULL row and refused the file (`TIER_3_HARD_REFUSAL`, "1 all-NULL blank rows"). Blank lines after the last record are now ignored; blank rows between records are still refused. An earlier suite run removed that line before reporting `TIER_1_DETERMINISTIC`, so its result did not cover the file as published.
    - The same tests check that extra blank lines at the end, CRLF or LF line endings, shuffled rows, and a dropped header (with the names passed back in) leave each verdict unchanged, on both the in-memory and the streaming read paths.
  - **Fixed in 2.7.0: headerless CSV files were misread.** `adult.data` has no header row. v2.6.1 took its first record as the header and reported 32,542 of the remaining 32,561 rows as "embedded CSV header rows" (`TIER_3_HARD_REFUSAL`). Now a header row that reads like data is reported once as `header_row_looks_like_data` (`TIER_2_PROBABILISTIC`), and `--no-header` with `--column-names` reads the file correctly (`TIER_1_DETERMINISTIC`).
  - **Some errors are outside the detectors' scope.** `diamonds.csv` contains 23 rows with impossible dimensions (for example `z = 0.0`), 3 of them in the first 5,000 rows. No detector checks physical value ranges, so these were not reported.
- **Column resolution:** resolves common fintech and retail column names from a built-in alias list (`txn_id`, `trans_num`, `amt`, `amount_usd`, `bill_amt1`, `created_at`, `pickup`, and others), ISO-8601 `T`/`Z` timestamps, 3-part and 4-part (`Apt`/`Suite`) US addresses, and normalized `city`/`state`/`zip`/`street` columns. Several aliases were added after testing on the datasets above. Use `--id-col`, `--date-col` and the other column overrides when your names differ.
- **Vectorized `O(N)` Throughput:** **0.92s per 1M rows** on desktop CPU (`0.171s` on 185,950 rows) and **1.83s per 1M rows** on a 2-vCPU Linux Colab VM (unverified: no saved measurement backs these two figures). The test suite checks the `<2.0s / 1M rows` target by extrapolating a timed run on generated rows.
- **Security Hardening:** 100% 1-to-1 test traceability against applicable classes in the 75 Common Web App Vulnerabilities Handbook ([07-SECURITY-FRAMEWORK.md](https://github.com/CollinsNyatundo/silentdrift/blob/main/docs/07-SECURITY-FRAMEWORK.md)).

---

## Live Cross-Engine Silent-Corruption Leaderboard (185,950-Row Forensic Suite)

Built from a raw binary MTF/MDF autopsy of a 30.49 MB SQL Server 2022 backup (`Sale_2019.bak`, exact Decimal revenue `$34,492,035.97` vs. raw float32 `$34,492,035.80`).

**Where the data comes from:** the backup holds Keith Galli's tutorial sales data, which was generated by [`Misc/create_data.py`](https://github.com/KeithGalli/Pandas-Data-Science-Tasks/blob/master/Misc/create_data.py). That script draws addresses from 48 street names with one ZIP code per city/state pair (its city list has Portland twice: Portland, OR `97035` and Portland, ME `04101`), and inserts header rows (probability `0.002`) and blank rows (probability `0.003`) on purpose. So pathologies 4 and 5 come from the generator, not from a failed export. Pathologies 1–3 do not appear in the generator's output and were introduced afterwards, consistent with the import into SQL Server.

| Pathology (Empirical Ratio) | DuckDB | Polars | Pandas | SilentDrift Firewall |
| :--- | :---: | :---: | :---: | :---: |
| **0. Golden Control** (the 185,950-row extract, no injected pathologies) | `CLEAN_PASS` | `CLEAN_PASS` | `CLEAN_PASS` | **`TIER_3_HARD_REFUSAL`** (synthetic origin) |
| **1. Year/Day Swap** (`MM/DD/YY` → 31 yearly partitions) | `SILENT CORRUPTION` (31 yrs) | `SILENT CORRUPTION` (31 yrs) | `SILENT CORRUPTION` (31 yrs) | **`TIER_3_HARD_REFUSAL`** |
| **2. `DDMMYY` Key Wipe** (164,978 `NULL` + `DATE` keys) | `SILENT CORRUPTION` (`DATE`) | `SILENT CORRUPTION` (`Date`) | `SILENT CORRUPTION` (`str`) | **`TIER_3_HARD_REFUSAL`** |
| **3. Float32 Quantization** (`999.989990234375`, `$0.17` drift) | `SILENT CORRUPTION` (`$0.17`) | `SILENT CORRUPTION` (`$0.17`) | `SILENT CORRUPTION` (`$0.17`) | **`TIER_3_HARD_REFUSAL`** (`float32_quantization` fires) |
| **4. Inline CSV Headers + NULL Bursts** (353 hdrs + 538 NULLs) | `SILENT CORRUPTION` (`VARCHAR`) | **`LOUD REFUSAL`** (9.8ms) | `SILENT CORRUPTION` (`str`) | **`TIER_3_HARD_REFUSAL`** |
| **5. Synthetic Fingerprints** (48 streets, 10 ZIPs, flat DOW) | `SILENT CORRUPTION` | `SILENT CORRUPTION` | `SILENT CORRUPTION` | **`TIER_3_HARD_REFUSAL`** (same file as row 0) |
| **Silent Failure Rate** (rows 1–5) | **100% (5/5)** | **80% (4/5)** | **100% (5/5)** | **0% (0/5)** |

The golden control is the clean 185,950-row extract (`data/golden_sales_2019.parquet`, exact revenue `$34,492,035.97`), the same rows the pathologies were built from. The engines' `CLEAN_PASS` results come from the v0.1.0 scorecard. SilentDrift v2.6.1 refuses it because two synthetic-origin checks fire: `geo_entropy_birthday_paradox` (each of the 10 city/state pairs has exactly one ZIP across 48 street names, so `H(ZIP | city, state) = 0` bits) and `weekday_uniformity` (orders are spread almost evenly across weekdays, CV `0.0100`). The extract is not in the repository; `scripts/run_rung1.py` (or the CLI's extract command) writes it from `Sale_2019.bak`. For this generated data those flags are correct, but they are a statement about where the data came from, not about corruption. The control is not counted in the Silent Failure Rate.

The SilentDrift column was measured with v2.7.0 and is recorded in [`benchmarks/silentdrift_185950_suite.json`](https://github.com/CollinsNyatundo/silentdrift/blob/main/benchmarks/silentdrift_185950_suite.json), with each file's SHA-256. Every row, including the control, is refused because the two synthetic-origin checks fire on the generated source data, so the refusal alone does not show that a pathology was found. What does show it: the pathology's own detector fires in rows 1–4 (`year_day_swap`, `ddmmyy_key_wipe`, `float32_quantization`, `inline_headers_and_nulls`). Row 5 is byte-identical to row 0: the source data already carries the synthetic fingerprints, so the mutator writes it unchanged. Row 3 was previously listed as `TIER_2_PROBABILISTIC`; that is the tier `float32_quantization` gives on its own, without the synthetic-origin flags.

The DuckDB, Polars and Pandas figures in this table come from the v0.1.0 scorecard ([`benchmarks/latest_scorecard.json` at commit `9cc5fa1`](https://github.com/CollinsNyatundo/silentdrift/blob/9cc5fa1/benchmarks/latest_scorecard.json)), which ran on the 185,950-row extract. That scorecard has no SilentDrift results. Since the v2.0.1 release (14 December 2026), that file has been replaced, and the weekly CI job now overwrites [`benchmarks/latest_scorecard.json`](https://github.com/CollinsNyatundo/silentdrift/blob/main/benchmarks/latest_scorecard.json) with a run on a different, 25,000-row ledger that `silentdrift benchmark` builds in code, so its numbers differ from this table (for example 28 years instead of 31 for pathology 1).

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

These runs certify throughput and memory at scale. Their "0 FP" results are not an independent accuracy measure: the Fannie Mae `YYYY-MM-01` panel exposed a `year_day_swap` false positive that v1.1.3 fixed (`is_monthly_day1_cadence()`) before this run.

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
  - **Using your key (v2.6.0+):** set `SILENTDRIFT_LICENSE_KEY` (or the Action's `license-key` input). Each run stamps its license mode into receipts' metadata, attestations and CI summaries; `--require-commercial` exits `4` when no commercial license verifies. Verifying sends the key and SilentDrift's Polar organization ID to `api.polar.sh`, and nothing about your data — see [Using Your License Key](https://github.com/CollinsNyatundo/silentdrift/blob/main/COMMERCIAL-LICENSE.md#using-your-license-key-v260).
- Prior releases (`<= v1.2.0`) remain under the MIT License.

Created by **Collins Nyatundo Nyagaka** ([collinsnyagaka.com](https://collinsnyagaka.com) · [github.com/CollinsNyatundo](https://github.com/CollinsNyatundo)).
