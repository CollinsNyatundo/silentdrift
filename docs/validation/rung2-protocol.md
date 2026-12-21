# Rung 2 held-out evaluation: protocol

This protocol was committed before any SilentDrift run on the files it covers.
The git history shows the order: protocol and candidate list first, then the frozen
manifest, then the results. Nothing in this file may change after the results commit.
Any later correction gets a dated note at the end instead.

## Question

How often does SilentDrift 2.7.0, run with default settings, refuse (`TIER_3_HARD_REFUSAL`)
or flag (`TIER_2_PROBABILISTIC`) real published data that it was never tuned on? And how
often does it flag the dirty half of third-party clean/dirty benchmark pairs?

## Corpus

**Held-out real files.** Candidates come from publisher metadata only
(`scripts/vv_rung2/build_candidates.py`). No data file is opened while building the list.

| Source | File used | Target (max) | Origin evidence |
|---|---|---|---|
| data.gov catalog | the dataset's first CSV `downloadURL` | 400 | publisher, landing page |
| UCI ML Repository | `data_url` CSV served by UCI | 250 | repository page, DOI, year |
| OpenML | `parquet_url` served by OpenML | 400 | OpenML page, original data URL, collection date |

The rules:

- **Order:** candidates are taken in SHA-256 order of `source:id`, which doesn't depend on popularity or content.
- **Spread across publishers:** at most 8 data.gov files per publisher.
- **One OpenML version per name:** the newest is used.
- **No duplicates of UCI:** OpenML copies whose original data URL is UCI are dropped.
- **Generated data:** dropped by keyword screen of name, abstract, tags and description:
  synthetic, simulated, artificial, generated, generator, BNG, fri_c, Friedman, fake, mock, dummy, toy, Sparkov, Faker.
- **Previously seen data:** anything matching data SilentDrift was already run or tuned on is dropped:
  adult/census income, credit card, taxis, diamonds, fraud, churn, remote worker, the 2019 sales tutorial data, ledgers.
- **Provenance required:** OpenML entries with no original URL, citation or collection date are dropped.

Every dropped candidate is kept in `candidates.json` with its reason. The keyword screen
over-excludes on purpose: dropping a real file only lowers n, while keeping a generated file
would add a false positive by construction.

Origin labels come from publisher metadata. They are not independently verified. A file
labelled real can still be generated. Any `TIER_3` flagged by a synthetic-data detector
is reported with its source so a reader can check the origin.

**Third-party ground truth.**

- **Raha:** hospital, flights, beers and rayyan, as `clean.csv` and `dirty.csv` each, from `BigDaMa/raha`.
- **REIN:** every clean/dirty pair inside `rein_data.zip` from `mohamedyd/data_cleaning_with_latent_operators`.
  This archive comes from the same author as REIN (Abdelaal et al., EDBT 2023).

Their errors are typos, missing values, rule violations and outliers. SilentDrift does not
claim to detect those. The detection rates are published as measured, low or not.

## Freeze

`scripts/vv_rung2/colab_freeze.py` runs on a fresh Colab CPU VM with SilentDrift **not installed**.
It downloads each candidate and records:

- SHA-256 and byte size;
- HTTP status;
- the reason for any skip: over 200 MB, timeout, HTTP error, or empty file.

Its output, `benchmarks/heldout/manifest.json`, is committed before the evaluation run.
Only files in the manifest are evaluated.

## Run

`scripts/vv_rung2/colab_run.py` runs on a fresh Colab CPU VM:

- **Install:** SilentDrift is installed from this repository at the commit that holds the manifest.
- **Download and check:** each file is downloaded again, and its SHA-256 is checked against the manifest.
  A file whose bytes changed since the freeze is reported as `changed_since_freeze` and left out of every rate.
- **Command:** `silentdrift validate <file>` with default settings and no flags.
  This is the command a new user runs. Each file has a 600-second limit.
- **Outcomes:**
  - the tier and every detector that fired, with its summary;
  - `read_error` when the CLI exits non-zero without a verdict, for example on a non-UTF-8 file;
  - `timeout`.

  A read error is not a tier. It is reported separately with its stderr, because a blocked
  pipeline matters to a user even when no verdict was given.

## Adjudication (fixed before the run)

Every `TIER_3` on a held-out real file is checked by `independent_check` in `colab_run.py`.
That function reads the raw file with Python's `csv` module (CSV) or Polars (Parquet).
It does not import SilentDrift.

- `inline_headers_and_nulls` is **confirmed** when the raw file holds at least one of these:
  - a data row equal to the header line (after trimming and lower-casing);
  - an all-empty row before the last non-empty row.

  Trailing blank lines don't count, matching 2.7.0.
- Every other detector that fires on a held-out real file is a **false positive**. That covers
  `geo_entropy_birthday_paradox`, `weekday_uniformity`, `float32_quantization`, `year_day_swap`
  and `ddmmyy_key_wipe`. No outside check can show that real published data is corrupted in those ways.
- A `TIER_3` file is a confirmed real defect only when every detector that fired is confirmed.
  Otherwise it is a false positive.

## Reporting

All bounds are exact two-sided 95% Clopper-Pearson intervals.

- **Headline:** adjudicated `TIER_3` false positives / evaluated held-out real files.
- **Also reported:**
  - the raw `TIER_3` rate;
  - the `TIER_2` rate;
  - the `read_error` rate;
  - the `changed_since_freeze` count.
- **Per detector, held-out set:** files where it fired, confirmed, unconfirmed (false positive),
  and the false-positive rate with its bound.
- **Per detector, Raha and REIN:** TP, FN, FP and TN, with dirty = positive and clean = negative.
  File-level "flagged" means any tier other than `TIER_1_DETERMINISTIC`.

The pass target from the rung-2 brief: 0 adjudicated `TIER_3` false positives, with an upper
bound of at most 0.5% (this needs at least 736 evaluated files). If that is missed, the
measured rate is published with every false positive listed and explained.

## What this PR does with a miss

Nothing in the detectors changes in this PR. Tuning a detector on this set would make it a
training set. Fixes go in a later PR and are measured on a fresh held-out set.

## Amendment, 2026-12-21, before the run

The first freeze showed that `rein_data.zip` names its dirty files `dirty01.csv`, `dirty02.csv`
and `dirty03.csv`, not `dirty.csv`. The archive holds four datasets: adult, bikes,
smart_factory and soccer_PLAYER. The freeze now takes `<dataset>/clean.csv` and every
`<dataset>/dirtyNN.csv`. The adult pair is left out under the "previously seen data" rule,
because SilentDrift was already run and tuned on UCI adult. The freeze was run again from
scratch, and only that second manifest is committed. No SilentDrift run had happened.
