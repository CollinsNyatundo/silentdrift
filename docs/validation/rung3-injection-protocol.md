# Rung 3a protocol: detection on real backgrounds, before and after the 2.8.0 fixes

Written and committed before any run. Changes after the first run are listed under "Amendments", with dates.

## Question

2.8.0 removes the causes of the 7 false refusals found in rung 2 (`docs/validation/rung2-report.md`). Fewer false refusals can be bought by missing real corruption. This run asks: on real published data, does 2.8.0 still catch every pathology that 2.7.0 caught?

It also replays the 857 frozen rung-2 files on both versions. That replay is **in-sample**: the fixes were designed from those files, so it shows the fixes work on the cases they target and changes nothing else. It is not a held-out result. The held-out test of 2.8.0 is rung 3b, on a new frozen set.

## Versions

- Before: `4873256` (main, SilentDrift 2.7.0).
- After: the head of `fix/vv-rung3-false-refusals` named in the run log (SilentDrift 2.8.0).

Both are installed from GitHub at those SHAs on the same Colab CPU VM. Each file variant is run through `silentdrift validate <file>` with default settings, in-process, under each version (`scripts/vv_rung3/colab_inject.py`).

## Files

Every `frozen` non-zip record of `benchmarks/heldout/manifest.json` with no `ground_truth` (857 files: OpenML 397, data.gov 270, UCI 190). Each is downloaded again and its SHA-256 checked against the manifest. A changed or missing file is recorded as such and not run.

## Variants per file

1. `original`: the published bytes. Run on both versions (the in-sample replay).
2. `background`: the first 50,000 rows, read with Polars as text (`infer_schema=False`; Parquet columns cast to text, nested columns dropped), written back as CSV. Files Polars cannot read get no background and no injections.
3. Up to 4 injected copies of the background, each with one pathology, made with the same rules as `silentdrift.mutator`:

| Pathology | Applies when | Injection | Target detector | Counts as detected |
|---|---|---|---|---|
| p1 year/day swap | a text column has at least 50 values starting `YYYY-MM-DD` with year 2001–2031 (the column with most such values) | each such value `Y-M-D` becomes `(2000+D)-M-(Y-2000)`, the rest of the value kept | `year_day_swap` | target triggered with severity `CRITICAL` |
| p2 key wipe | a column is fully filled, all digits and unique, with at least 50 rows (one whose name contains `id` first, else the first such column) | each value goes through `_int_to_ddmmyy_or_null` (DDMMYY date or empty) | `ddmmyy_key_wipe` | target triggered with severity `CRITICAL` |
| p3 float32 | a column has at least 50 values, and 90% or more of its filled values, matching `-?\d+\.\d+` | each such value becomes `repr(float(np.float32(v)))` | `float32_quantization` | target triggered (default policy makes it `TIER_2_PROBABILISTIC`) |
| p4 inline headers and blank rows | the background has at least 10 rows | a copy of the header row after every 526th row and an empty row after every 345th; files under 1,052 rows get one header row at n/3 and one empty row at 2n/3 | `inline_headers_and_nulls` | target triggered with severity `CRITICAL` |

A `CRITICAL` structural finding always makes the tier `TIER_3_HARD_REFUSAL`; the finding is checked rather than the tier because a file can be refused for other reasons. In 2.7.0 these detectors are `CRITICAL` whenever they trigger; in 2.8.0 a key wipe on a guessed key that is only partly empty is `MEDIUM`, which does not count.

The injected column is chosen without looking at which column SilentDrift would pick. If SilentDrift resolves another column, the injection is missed: that is a real limit and is reported, the same for both versions.

## Measures

- For each pathology: files where it applies, files detected by 2.7.0, files detected by 2.8.0, each rate with an exact two-sided 95% Clopper-Pearson interval.
- Paired comparison on the same files: detected by 2.7.0 only (**lost**) and by 2.8.0 only (gained). Every lost file is listed with both receipts' triggered findings.
- Background (no injection): tier under each version.
- Replay: tier and triggered detectors of each original under each version, and how many of the 25 rung-2 read errors now get a verdict.

## Pass rule

2.8.0 passes rung 3a only if **no** file is lost for any pathology (lost = 0). A loss blocks the fix until it is explained and removed, whatever the overall rates. The replay must also show the 9 confirmed rung-2 defects still refused. Rates are reported as measured, whatever they are.

## Amendments

- 2026-12-21, before any result was seen. A pilot of shard 0 of 8 hit Colab's 55-minute limit while still preparing variants and returned nothing. Cause: the inline-header injection built rows as Python tuples, which is very slow on wide OpenML tables. Changes: (1) the injection now places the header and empty rows with Polars, same positions as above; (2) a background is the first 50,000 rows **or the first 2,000,000 cells, whichever is fewer** (at least 100 rows); (3) files run in batches of 6 and each file's result is printed as soon as it is done; (4) 16 shards instead of 8. The pathology rules, detection rules and pass rule are unchanged.
- 2026-12-21, after the first run (shards 0–11 and 15 of 16 seen; 12–14 refused by Colab capacity and completed later with the same code). The pass rule failed: 15 files lost (key wipe 14, year/day swap 1). In 3 of them 2.7.0 already fired the target detector on the un-injected background, on another column than the one injected (the rung-2 false refusals on `universalreferenceid`, `RDWY_ID` and HRSA's period dates); those detections were the false refusals, not catches. The other 12 were small-integer keys (`id`, `ID`, `row_id`) that DDMMYY coercion turned into empty cells with no dates, which 2.8.0 graded `MEDIUM` because it applied its key-likeness test only to date-shaped keys. The rule was changed to apply it to empty-cell signals too. The first run is kept as recorded. A second run of all 16 shards with the changed code follows; it is **in-sample for detection** (the change was made from these files). The out-of-sample detection check moves to rung 3b.
- 2026-12-22, after the second run (9 of 16 shards completed; Colab capacity errors stopped the other 7). Lost: 5, all key wipe. In 3 of them 2.7.0 already fired `ddmmyy_key_wipe` on the un-injected background (the rung-2 false refusals on `universalreferenceid`, `RDWY_ID` and `Reference`); from this run on, such files are listed in the report but not counted as lost, because 2.7.0's verdict on them was the false refusal, not a catch of the injection. The rung-3b protocol already uses this rule. The other 2 were tables with several unique ID columns (`id` beside `document_id`; `id` beside `ObjectId` and `cam_id`), found with a probe that printed key-evidence counts only. The rule was changed again: a guessed column in which no original value survived (every cell empty or an ISO date, with at least one empty) counts as key evidence, and a gap-free all-date column does not. A third run of all 16 shards follows with that code; it is in-sample for detection, like the second. The second run's partial results are kept in `benchmarks/heldout/rung3a/run2/`.
- 2026-12-23, after rung 3b and before run 4. The rung-3b causes led to more changes (CHANGELOG 2.8.0). One of them accepts a detection drop: a guessed key with empty cells and no ISO dates is flagged (`MEDIUM`) instead of refused, because in published files it is nearly always an optional field; the project owner chose this knowing the cost. Run 4 repeats all 16 shards with that code. Its key-wipe losses are therefore expected and are **not** excused: they are reported in full, split into those with no ISO date in the guessed key (the accepted drop) and any others. A loss of any other kind still blocks the fix. Under the original rule (lost = 0) run 4 is expected to fail, and will be reported so. Run 4 is in-sample.
- 2026-12-23, after run 4 (`c1786c4`, 16 of 16 shards, **failed**: 11 counted losses). One loss was not a key wipe: `uci 357`, a sensor log whose swapped dates all fall in past years, was graded `MEDIUM`. The code was changed again: collapsed dates that carry clock times are `CRITICAL`. That rule can only change a finding that run 4 or the rung-3b replay graded `MEDIUM`, and quoted empty padding rows (`"",""`) are now ignored like bare ones, so no full rerun is made; `scripts/vv_rung3/colab_check_losses.py` runs the final code on every lost detection, every remaining false refusal and every flagged swap, and gives the reason for each. Results: `docs/validation/rung3-replay-check.md`.
