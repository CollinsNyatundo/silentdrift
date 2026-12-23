# Rung 3b protocol: fresh held-out evaluation of SilentDrift 2.8.0

Written and committed before the candidate list is built and before any run. Changes after that are listed under "Amendments", with dates.

## Question

What share of real published CSV files, from publishers SilentDrift has never been run on, does 2.8.0 refuse with default settings without a defect that can be confirmed in the raw file? Rung 2 measured 0.83% for 2.7.0 (`docs/validation/rung2-report.md`). The 2.8.0 fixes were designed from those 844 files, so they cannot test it. This set can.

## Files

- Sources: the CKAN catalogues of data.gov.uk, open.canada.ca and data.gov.au. None was used in rung 2 or earlier.
- Every dataset the catalogue lists with a CSV resource is a candidate; its first CSV resource with a URL is the file.
- Excluded before the pick, by the rung-2 rules: a title or description that names generated or simulated data, or data SilentDrift was already run or tuned on; and any URL in the rung-2 manifest.
- Pick: ordered by `sha256("<source>:<dataset id>")`, at most 8 datasets per publishing organisation, up to 700 per catalogue (`scripts/vv_rung3/build_candidates.py`, output `benchmarks/heldout_r3/candidates.json`).
- Freeze: on a fresh Colab CPU VM with SilentDrift not installed, every candidate is downloaded once (files over 200 MB are skipped and recorded) and its SHA-256 recorded (`scripts/vv_rung2/colab_freeze.py`, output `benchmarks/heldout_r3/manifest.json`). The manifest is committed before any SilentDrift run.

## Run

SilentDrift 2.8.0, installed from GitHub at the SHA named in the run log, on Colab CPU VMs. Each frozen file is downloaded again, its SHA-256 checked, and run through `silentdrift validate <file>` with default settings. A file whose bytes changed is recorded as `changed_since_freeze` and not run.

## Outcomes

- `verdict`: a receipt was returned (including `input_unreadable` receipts).
- `crash`: no receipt (parse error exit, timeout after 600 s, or any other failure to return one).
- `download_failed`, `changed_since_freeze`: not run.

## Adjudication of `TIER_3_HARD_REFUSAL` verdicts

Each refused file is checked against its raw bytes by code that does not import SilentDrift. A finding is **confirmed** when:

| Finding | Confirmed when the raw file shows |
|---|---|
| `inline_headers_and_nulls` | a data row equal to the header (case and spaces ignored), or a row between records whose every cell is empty or one of `NaN`, `NULL`, `null` |
| `input_unreadable`, encoding (`INPUT_CONFIG`) | the bytes are not valid UTF-8 (Python strict decode fails) |
| `input_unreadable`, rows with extra fields | a row with more fields than the first row (Python `csv` module) |
| `input_unreadable`, Parquet | not applicable here (all files are CSV) |

**NaN-row rule (decided now, before any run):** a row between records whose cells are all missing-value tokens (`NaN`, `NULL`, `null`) or empty is a real defect, the same as an empty row. Rung 2 counted only empty cells, and recorded UCI 938's all-`NaN` row as a false positive under that rule; that result stands for rung 2.

A refused file is a **false refusal** if any finding that fired in it is not confirmed. Findings with no independent check (for example `ddmmyy_key_wipe`, `year_day_swap`, `float32_quantization`, `weekday_uniformity`, `geo_entropy_birthday_paradox`, `header_row_looks_like_data`) are never confirmed, so a refused file in which any of them fired counts as a false refusal. This is the rung-2 rule, unchanged.

Encoding refusals are reported in their own line as well: the input is refused because it could not be audited, which is correct behaviour but not a data defect.

## Measures and targets

- False-refusal rate: false refusals / files with a verdict, with an exact two-sided 95% Clopper-Pearson interval.
- **Target: 0 false refusals, with the 95% upper bound at or below 0.25%.** At 0 false refusals that needs at least 1,474 files with a verdict.
- **Target: 0 crashes.**
- Also reported: confirmed refusals by finding, `TIER_2` rate by finding, and every false refusal with its explanation from the raw file.

Results are published as measured, whether or not the targets are met.

## Amendments

- 2026-12-21, before the freeze (candidate list built, no file downloaded, no SilentDrift run). Added a detection test on these fresh files, because rung 3a led to a change in `ddmmyy_key_wipe` and its own rerun is in-sample. Every frozen file also gets the rung-3a background and injected variants (`docs/validation/rung3-injection-protocol.md`, including the 2,000,000-cell cap), run under 2.7.0 (`4873256`) and the 2.8.0 SHA of the main run. Pass rule: no file lost, where lost means detected by 2.7.0 and not by 2.8.0, **except** files where 2.7.0 already fired the target detector on the un-injected background (decided now, from the cause found in rung 3a). Such files are listed, not hidden. Detection rates are reported with Clopper-Pearson intervals, as measured.
- 2026-12-22, before the freeze (still no file downloaded and no SilentDrift run on these files):
  - **Version under test.** After rung 3a run 2, `ddmmyy_key_wipe` was changed again: a guessed key column in which every cell is empty or an ISO date, with at least one empty, is refused. This could wrongly refuse a valid file whose guessed ID column is simply unused. Such a refusal has no independent check, so it counts as a false refusal here. The 2.8.0 SHA under test is `6de715f`.
  - **What is frozen.** A download that is plainly not CSV text by its first bytes (HTML, XML, JSON, ZIP, gzip, PDF, old Excel) is recorded as `not_csv` and not frozen. Of files with identical bytes only the first, by source and id, is frozen. A file whose SHA-256 is in the rung-2 manifest is not frozen.
  - **Runner.** `scripts/vv_rung3/colab_inject.py` calls the CLI entry point (`silentdrift.cli.main(["validate", <file>])`) in a worker process, several files per process. If a worker dies or hangs, each of its files is run alone with the 600 s limit, and a file that then dies or times out is a crash.
  - **Raw check.** Rows are split only at real line ends. The earlier code also split at form feeds and similar characters, which could have invented empty rows and confirmed a refusal wrongly.
  - **Reporting.** Refusals for rows with extra fields are given on their own line, as encoding refusals are, and so is the share of all files refused, confirmed or not.
- 2026-12-22, after the first freeze and before any SilentDrift run on these files. Only 1,127 of the 1,863 candidates gave a usable CSV (dead or blocked links, HTML pages, ZIP archives), fewer than the 1,474 verdicts the target needs. The set is topped up from three more catalogues never used before: data.gov.ie, data.humdata.org (HDX) and data.qld.gov.au, with the same exclusions, order, cap of 8 per organisation and limit of 700 per catalogue (`build_candidates.py topup`, output `candidates_topup.json`). They are frozen the same way into `manifest_topup.json`; a file whose bytes are already in the rung-2 or first rung-3b manifest is left out. Every file of both manifests is run and counted; nothing in the first manifest changes. Both manifests are run once, and no further files are added after that, whatever the number of verdicts.
- 2026-12-22, 14:28 (UTC+3). The run on the first manifest was started by mistake before the top-up was frozen, and stopped within a minute, while the Colab VM was still being created. No file was downloaded or checked and no result was produced. The order above stands: the top-up is frozen and committed first.
- 2026-12-23, after the results and the cause analysis (`rung3b-causes.md`). The code was changed to fix those causes, so these files are now **in-sample**. They are run once more with the changed code to check that the fixes work on the known cases and what they cost in detection. That replay is kept apart in `benchmarks/heldout_r3/replay/`; it does not replace `rung3b-report.md`, and no accuracy claim may be made from it. A new claim needs another set of files from publishers not used so far.
- 2026-12-23. Parser errors for 4 files quoted the cell text they failed on. It was removed from the committed results and reports, and `decode_files.py` now removes it. The rung-3b report also gained a count of refusals for another delimiter (0 there). No verdict or rate changed.
