"""Regression tests for the false refusals found by the rung-2 held-out evaluation (measured on v2.7.0).

Each test builds a small file shaped like the published file that was refused (see
benchmarks/heldout/false_positive_notes.json), and a matching test shows that the real
pathology is still caught. They failed on 2.7.0 and pass after the fix.

1. ddmmyy_key_wipe picked a key column from its name alone ('Reference', 'RDWY_ID',
   'universalreferenceid') and refused the file because the column was partly empty.
2. year_day_swap read real grant periods (start on the 1st, end on the 30th) as swapped dates.
3. 25 files had no verdict at all: the CLI stopped with a parse error (not UTF-8, rows with
   extra fields, a damaged Parquet file).
"""

from __future__ import annotations

import datetime as dt
import json
import random
from pathlib import Path

import polars as pl
import pytest

from silentdrift import SilentDriftFirewall
from silentdrift.firewall import (
    TIER_1_DETERMINISTIC,
    TIER_2_PROBABILISTIC,
    TIER_3_HARD_REFUSAL,
    ColumnMapping,
)


@pytest.fixture(scope="module")
def mutated(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Path]:
    """Built here because data/ is not in the repository."""
    from silentdrift.cli import _build_builtin_golden
    from silentdrift.mutator import generate_chaos_suite

    return generate_chaos_suite(
        _build_builtin_golden(rows=5000), tmp_path_factory.mktemp("mutated"), sample_rows=5000, seed=42
    )


def _finding(receipt: object, name: str) -> object:
    return next(f for f in receipt.findings if f.detector == name)  # type: ignore[attr-defined]


def _eval(df: pl.DataFrame, mapping: ColumnMapping | None = None) -> object:
    return SilentDriftFirewall().evaluate_dataframe(df, dataset_name="t", column_mapping=mapping)


# --------------------------------------------------------------------------- ddmmyy_key_wipe


def _sparse_reference_table(n: int = 400) -> pl.DataFrame:
    """FWS ServCat shape: a real unique key (OID_) and a sparse 'Reference' text field."""
    rng = random.Random(0)
    refs = ['"', "USFWS 2011", "See report", "Smith et al.", "N/A"] + [f"Doc {i}" for i in range(12)]
    return pl.DataFrame(
        {
            "OID_": [str(i) for i in range(1, n + 1)],
            "Name": [f"Unit {i % 37}" for i in range(n)],
            "Reference": [rng.choice(refs) if rng.random() < 0.3 else None for _ in range(n)],
        }
    )


def _optional_unique_crossref(n: int = 400) -> pl.DataFrame:
    """ArcGIS shape: OBJECTID is the key; universalreferenceid is unique where filled, mostly empty."""
    return pl.DataFrame(
        {
            "OBJECTID": [str(i) for i in range(1, n + 1)],
            "universalreferenceid": [f"U-{i:06d}" if i % 5 == 0 else None for i in range(n)],
            "kind": [("a", "b", "c")[i % 3] for i in range(n)],
        }
    )


def _roadway_code(n: int = 400) -> pl.DataFrame:
    """RDWY_ID shape: 2 distinct values, mostly empty; OBJECTID is the key."""
    return pl.DataFrame(
        {
            "OBJECTID": [str(i) for i in range(1, n + 1)],
            "RDWY_ID": [("1", "2")[i % 2] if i % 3 == 0 else None for i in range(n)],
        }
    )


@pytest.mark.parametrize(
    "build", [_sparse_reference_table, _optional_unique_crossref, _roadway_code], ids=["reference", "crossref", "rdwy"]
)
def test_guessed_sparse_key_is_not_a_hard_refusal(build: object) -> None:
    receipt = _eval(build())  # type: ignore[operator]
    assert receipt.adjudication_tier != TIER_3_HARD_REFUSAL  # type: ignore[attr-defined]
    f = _finding(receipt, "ddmmyy_key_wipe")
    assert f.category == "STRUCTURAL_HARD"  # receipt contract unchanged  # type: ignore[attr-defined]
    assert f.severity != "CRITICAL"  # type: ignore[attr-defined]


def test_guessed_sparse_key_is_flagged_with_how_to_declare_it() -> None:
    receipt = _eval(_sparse_reference_table())
    f = _finding(receipt, "ddmmyy_key_wipe")
    assert f.triggered  # type: ignore[attr-defined]
    assert receipt.adjudication_tier == TIER_2_PROBABILISTIC  # type: ignore[attr-defined]
    assert "--id-col" in f.summary  # type: ignore[attr-defined]


def test_declared_key_with_empty_cells_is_still_refused() -> None:
    df = _sparse_reference_table()
    receipt = _eval(df, ColumnMapping(id_col="Reference"))
    assert receipt.adjudication_tier == TIER_3_HARD_REFUSAL  # type: ignore[attr-defined]
    assert _finding(receipt, "ddmmyy_key_wipe").severity == "CRITICAL"  # type: ignore[attr-defined]


def test_date_coerced_key_fixture_is_still_refused(mutated: dict[str, Path]) -> None:
    df = pl.read_csv(mutated["p2_ddmmyy_key_wipe"], infer_schema=False)
    receipt = _eval(df)
    assert receipt.adjudication_tier == TIER_3_HARD_REFUSAL  # type: ignore[attr-defined]
    assert _finding(receipt, "ddmmyy_key_wipe").severity == "CRITICAL"  # type: ignore[attr-defined]


def test_date_coerced_key_with_repeated_dates_is_still_refused() -> None:
    """Coerced IDs often collapse onto the same few dates; uniqueness is judged on the other IDs."""
    n = 600
    ids = [str(100000 + i) for i in range(n)]
    for i in range(0, n, 4):
        ids[i] = "2019-04-01"
    df = pl.DataFrame({"order_id": ids, "qty": [str(i % 4) for i in range(n)]})
    assert _eval(df).adjudication_tier == TIER_3_HARD_REFUSAL  # type: ignore[attr-defined]


# --------------------------------------------------------------------------- year_day_swap


def _grant_periods(n: int = 3000) -> pl.DataFrame:
    """HRSA shape: project periods start on the 1st or end on a 30-day month's 30th, over 22 years."""
    rng = random.Random(1)
    out = []
    for _ in range(n):
        year = rng.randint(2003, 2024)
        r = rng.random()
        if r < 0.80:
            out.append(dt.date(year, rng.randint(1, 12), 1))
        elif r < 0.97:
            out.append(dt.date(year, rng.choice((4, 6, 9, 11)), 30))
        else:
            out.append(dt.date(year, rng.randint(1, 12), rng.randint(2, 28)))
    return pl.DataFrame(
        {"Grant Number": [f"G{i:05d}" for i in range(n)], "Project Period Start Date": [d.isoformat() for d in out]}
    )


def test_period_boundary_dates_are_not_a_swap() -> None:
    receipt = _eval(_grant_periods(), ColumnMapping(date_col="Project Period Start Date"))
    assert not _finding(receipt, "year_day_swap").triggered  # type: ignore[attr-defined]
    assert receipt.adjudication_tier != TIER_3_HARD_REFUSAL  # type: ignore[attr-defined]


def test_swap_fixture_is_still_refused(mutated: dict[str, Path]) -> None:
    df = pl.read_csv(mutated["p1_year_day_swap"], infer_schema=False)
    receipt = _eval(df)
    assert _finding(receipt, "year_day_swap").triggered  # type: ignore[attr-defined]
    assert receipt.adjudication_tier == TIER_3_HARD_REFUSAL  # type: ignore[attr-defined]


@pytest.mark.parametrize("true_year", [19, 28, 30, 31])
def test_swap_whose_day_value_can_be_a_month_end_is_still_refused(true_year: int) -> None:
    """MM/DD/YY read as YY-MM-DD: the 'day' is the real 2-digit year, the 'year' is 2000+real day."""
    rng = random.Random(true_year)
    rows = []
    for _ in range(2000):
        month, day = rng.randint(1, 12), rng.randint(1, 31)
        rows.append(f"{2000 + day:04d}-{month:02d}-{true_year:02d}")
    df = pl.DataFrame({"order_date": rows, "order_id": [str(i) for i in range(2000)]})
    assert _finding(_eval(df), "year_day_swap").triggered  # type: ignore[attr-defined]


# --------------------------------------------------------------------------- crashes become verdicts


def _cli(capsys: pytest.CaptureFixture[str], argv: list[str]) -> tuple[int, dict[str, object]]:
    from silentdrift.cli import main as cli_main

    code = cli_main(argv)
    out = capsys.readouterr().out
    return code, (json.loads(out[out.index("{") :]) if "{" in out else {})


def _unreadable(receipt: dict[str, object]) -> dict[str, object]:
    findings = receipt["findings"]
    assert isinstance(findings, list)
    return next(f for f in findings if f["detector"] == "input_unreadable")


STREAM = pytest.mark.parametrize("extra", [[], ["--max-memory-mb", "1"]], ids=["eager", "streaming"])


@STREAM
def test_non_utf8_csv_gets_a_verdict_naming_the_encoding(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], extra: list[str]
) -> None:
    path = tmp_path / "cp1252.csv"
    path.write_bytes("id,name\n1,Ann\n2,Bob\n3,Caf\u00e9\n".encode("cp1252"))
    code, receipt = _cli(capsys, ["validate", str(path), "--fail-on-refusal", *extra])
    assert code == 2
    assert receipt["adjudication_tier"] == TIER_3_HARD_REFUSAL
    f = _unreadable(receipt)
    assert f["category"] == "INPUT_CONFIG"
    assert "line 4" in str(f["summary"])
    assert "--encoding cp1252" in str(f["summary"])


@STREAM
def test_ragged_csv_gets_a_verdict_with_line_numbers(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], extra: list[str]
) -> None:
    path = tmp_path / "ragged.csv"
    path.write_text("a,b,c\n1,2,3\n4,5,6\n7,8,9\n10,11,12,13\n14,15,16\n", encoding="utf-8")
    code, receipt = _cli(capsys, ["validate", str(path), "--fail-on-refusal", *extra])
    assert code == 2
    assert receipt["adjudication_tier"] == TIER_3_HARD_REFUSAL
    f = _unreadable(receipt)
    assert f["category"] == "STRUCTURAL_HARD"
    assert "line 5" in str(f["summary"])


def test_truncated_parquet_gets_a_verdict(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    good = tmp_path / "good.parquet"
    pl.DataFrame({"a": list(range(1000)), "b": [str(i) for i in range(1000)]}).write_parquet(good)
    bad = tmp_path / "bad.parquet"
    bad.write_bytes(good.read_bytes()[:-50])
    code, receipt = _cli(capsys, ["validate", str(bad), "--fail-on-refusal"])
    assert code == 2
    assert receipt["adjudication_tier"] == TIER_3_HARD_REFUSAL
    assert _unreadable(receipt)["category"] == "STRUCTURAL_HARD"


def test_readable_file_tier_is_unchanged_by_the_classifier(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = tmp_path / "ok.csv"
    path.write_text("a,b\n1,2\n3,4\n", encoding="utf-8")
    code, receipt = _cli(capsys, ["validate", str(path), "--fail-on-refusal"])
    assert code == 0
    assert receipt["adjudication_tier"] == TIER_1_DETERMINISTIC
    assert all(f["detector"] != "input_unreadable" for f in receipt["findings"])  # type: ignore[union-attr]


# --------------------------------------------------------------------------- streaming path


def _stream(path: Path, mapping: ColumnMapping | None = None) -> object:
    from silentdrift.lakehouse import audit_files_streaming

    return audit_files_streaming(
        [path], engine="polars", table_uri=str(path), snapshot_id_or_version="t", max_memory_mb=1, column_mapping=mapping
    ).receipt


def test_streaming_guessed_sparse_key_is_not_a_hard_refusal(tmp_path: Path) -> None:
    path = tmp_path / "ref.csv"
    _sparse_reference_table(5000).write_csv(path)
    receipt = _stream(path)
    assert receipt.adjudication_tier == TIER_2_PROBABILISTIC  # type: ignore[attr-defined]
    assert _finding(receipt, "ddmmyy_key_wipe").severity == "MEDIUM"  # type: ignore[attr-defined]
    declared = _stream(path, ColumnMapping(id_col="Reference"))
    assert declared.adjudication_tier == TIER_3_HARD_REFUSAL  # type: ignore[attr-defined]


def test_streaming_fixtures_are_still_refused(mutated: dict[str, Path]) -> None:
    for name, detector in (("p2_ddmmyy_key_wipe", "ddmmyy_key_wipe"), ("p1_year_day_swap", "year_day_swap")):
        receipt = _stream(mutated[name])
        assert receipt.adjudication_tier == TIER_3_HARD_REFUSAL, name  # type: ignore[attr-defined]
        assert _finding(receipt, detector).severity == "CRITICAL", name  # type: ignore[attr-defined]


def test_streaming_period_boundary_dates_are_not_a_swap(tmp_path: Path) -> None:
    path = tmp_path / "grants.csv"
    _grant_periods(20000).write_csv(path)
    receipt = _stream(path, ColumnMapping(date_col="Project Period Start Date"))
    assert not _finding(receipt, "year_day_swap").triggered  # type: ignore[attr-defined]


def test_unreadable_receipt_contract(tmp_path: Path) -> None:
    """Receipts for unreadable input carry exactly one finding; added in 2.8.0."""
    from silentdrift.unreadable import build_unreadable_receipt, classify_read_failure

    path = tmp_path / "x.csv"
    path.write_bytes(b"a,b\n1,\xff\n")
    finding = classify_read_failure(path, ValueError("x"))
    assert finding is not None
    receipt = build_unreadable_receipt(finding, dataset_name="x", content_sha256=None, target=path, actor_key_prefix="t")
    assert [f.detector for f in receipt.findings] == ["input_unreadable"]
    assert receipt.adjudication_tier == TIER_3_HARD_REFUSAL
    assert receipt.row_count == 0 and len(receipt.receipt_sha256) == 64


def test_small_integer_key_wiped_to_empty_is_refused_only_when_declared() -> None:
    """DDMMYY coercion of ids 1..n gives day 00, so the key becomes empty with no dates.

    Rung 3b: published files are full of guessed keys that look like this and are fine, so a guess
    is flagged. Declaring the key refuses it.
    """
    n = 800
    ids = [str(i) if i % 50 == 0 else None for i in range(1, n + 1)]
    df = pl.DataFrame({"id": ids, "species": [("a", "b", "c")[i % 3] for i in range(n)], "len": [f"{i % 9}.5" for i in range(n)]})
    assert _finding(_eval(df), "ddmmyy_key_wipe").severity == "MEDIUM"  # type: ignore[attr-defined]
    declared = SilentDriftFirewall(column_mapping=ColumnMapping(id_col="id")).evaluate_dataframe(df, dataset_name="t")
    assert declared.adjudication_tier == TIER_3_HARD_REFUSAL


def test_wiped_key_beside_other_unique_ids_is_still_refused() -> None:
    """Dates and gaps with no original value left: refused even beside another unique ID column."""
    n = 120
    df = pl.DataFrame(
        {
            "id": [None] * n,
            "document_id": [f"D{i:05d}" for i in range(n)],
            "text": [("a", "b", "c")[i % 3] for i in range(n)],
        }
    )
    assert _finding(_eval(df), "ddmmyy_key_wipe").severity == "MEDIUM"  # empty only: flagged
    mixed = df.with_columns(pl.Series("id", ["2019-01-%02d" % (i % 28 + 1) if i % 5 == 0 else None for i in range(n)]))
    receipt = _eval(mixed.with_columns(pl.Series("ObjectId", [str(i) for i in range(n)])))
    assert receipt.adjudication_tier == TIER_3_HARD_REFUSAL
    assert _finding(receipt, "ddmmyy_key_wipe").severity == "CRITICAL"


def test_optional_reference_beside_unique_key_with_real_values_is_not_refused() -> None:
    """A sparse field that keeps some real values is not a wipe when a unique ID column exists."""
    n = 120
    df = pl.DataFrame(
        {
            "universalreferenceid": [f"U{i}" if i % 5 == 0 else None for i in range(n)],
            "OBJECTID": [str(i) for i in range(n)],
            "v": [str(i % 7) for i in range(n)],
        }
    )
    assert _eval(df).adjudication_tier != TIER_3_HARD_REFUSAL


def test_date_keyed_column_without_gaps_is_not_refused() -> None:
    n = 120
    df = pl.DataFrame({"date_id": ["2020-%02d-%02d" % (i % 12 + 1, i % 28 + 1) for i in range(n)], "v": [str(i) for i in range(n)]})
    assert _eval(df).adjudication_tier != TIER_3_HARD_REFUSAL
