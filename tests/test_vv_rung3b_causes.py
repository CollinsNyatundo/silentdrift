"""Causes of the rung 3b false refusals and crashes (docs/validation/rung3b-causes.md).

Each file is shaped like the published files that were wrongly refused, on the in-memory and
streaming paths. The `still_refused` tests check that the nearest real defect is still caught.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from silentdrift.cli import main
from silentdrift.firewall import TIER_1_DETERMINISTIC, TIER_2_PROBABILISTIC, TIER_3_HARD_REFUSAL

PATHS = pytest.mark.parametrize("extra", [[], ["--max-memory-mb", "2"]], ids=["eager", "streaming"])


def _run(path: Path, capsys: pytest.CaptureFixture[str], extra: list[str]) -> dict:
    code = main(["validate", str(path), *extra])
    got = capsys.readouterr()
    assert "{" in got.out, f"no verdict (exit {code}): {got.err}"
    return json.loads(got.out[got.out.index("{") :])


def _fired(receipt: dict) -> dict[str, dict]:
    return {f["detector"]: f for f in receipt["findings"] if f["triggered"]}


def _write(tmp_path: Path, text: str) -> Path:
    path = tmp_path / "f.csv"
    path.write_bytes(text.encode("utf-8"))
    return path


ROWS = "".join(f"{i},{('x', 'y', 'z')[i % 3]},{i % 7}\n" for i in range(40))


# ------------------------------------------------------------------ rows of bare delimiters


@PATHS
@pytest.mark.parametrize("tail", [",,\n" * 5, ",,\r\n" * 5, ",,\n\n , ,\n", ",,\n,,", '"","",""\r\n', ',,\n"","",""\n,,\n"",,""'], ids=["lf", "crlf", "mixed", "no-eol", "quoted", "quoted-mixed"])
def test_delimiter_rows_after_last_record_are_ignored(tmp_path, capsys, extra, tail) -> None:
    receipt = _run(_write(tmp_path, "n,kind,v\n" + ROWS + tail), capsys, extra)
    assert receipt["adjudication_tier"] == TIER_1_DETERMINISTIC
    assert receipt["row_count"] == 40


@PATHS
def test_delimiter_rows_between_records_are_still_refused(tmp_path, capsys, extra) -> None:
    receipt = _run(_write(tmp_path, "n,kind,v\n" + ROWS + ",,\n" * 3 + "41,x,1\n" + ",,\n" * 4), capsys, extra)
    assert receipt["adjudication_tier"] == TIER_3_HARD_REFUSAL
    assert _fired(receipt)["inline_headers_and_nulls"]["affected_rows"] == 3


@PATHS
def test_trailing_rows_of_nan_tokens_are_still_refused(tmp_path, capsys, extra) -> None:
    receipt = _run(_write(tmp_path, "n,kind,v\n" + ROWS + "NaN,NaN,NaN\n"), capsys, extra)
    assert receipt["adjudication_tier"] == TIER_3_HARD_REFUSAL


@PATHS
@pytest.mark.parametrize("last", ['41,"a\n\n",""\n', '41,"x\n,,\n",1\n', '"""",,\n'], ids=["blank-lines", "delimiters", "a-quote"])
def test_quoted_last_record_is_never_cut(tmp_path, capsys, extra, last) -> None:
    receipt = _run(_write(tmp_path, "n,kind,v\n" + ROWS + last + ",,\n"), capsys, extra)
    assert receipt["row_count"] == 41


@PATHS
def test_last_record_ending_in_empty_fields_is_kept(tmp_path, capsys, extra) -> None:
    receipt = _run(_write(tmp_path, "n,kind,v\n" + ROWS + "41,,\n,,\n"), capsys, extra)
    assert receipt["row_count"] == 41


@pytest.mark.parametrize("more", ["", "1,x,1\n"], ids=["at-end", "then-a-record"])
@pytest.mark.parametrize("encoding", ["utf8", "utf-16"])
def test_delimiter_rows_spanning_many_chunks(tmp_path, more, encoding) -> None:
    """More filler than one 512 KB read: held back, then dropped at the end or counted if data follows."""
    from silentdrift.lakehouse._streaming import _iter_csv_byte_chunks

    n = 700_000
    path = tmp_path / "f.csv"
    path.write_bytes(("n,kind,v\n" + ROWS + ",,\n" * n + more).encode(encoding))
    rows = sum(len(b) for b in _iter_csv_byte_chunks(path, max_memory_mb=2, encoding=encoding))
    assert rows == (40 + n + 1 if more else 40)


@PATHS
def test_semicolon_filler_uses_the_given_delimiter(tmp_path, capsys, extra) -> None:
    text = "n;kind;v\n" + ROWS.replace(",", ";") + ";;\n;;\n"
    receipt = _run(_write(tmp_path, text), capsys, ["--delimiter", ";", *extra])
    assert (receipt["adjudication_tier"], receipt["row_count"]) == (TIER_1_DETERMINISTIC, 40)


# ------------------------------------------------------------------ header and no records


@PATHS
@pytest.mark.parametrize("text", ["a,b,c\n", "a,b,c", "a,b,c\n,,\n,,\n"], ids=["lf", "no-eol", "filler"])
def test_header_without_records_is_flagged_not_refused(tmp_path, capsys, extra, text) -> None:
    receipt = _run(_write(tmp_path, text), capsys, extra)
    assert receipt["adjudication_tier"] == TIER_2_PROBABILISTIC
    assert "no data rows" in _fired(receipt)["inline_headers_and_nulls"]["summary"]


@PATHS
def test_file_without_a_header_or_records_is_still_refused(tmp_path, capsys, extra) -> None:
    assert _run(_write(tmp_path, ""), capsys, extra)["adjudication_tier"] == TIER_3_HARD_REFUSAL


# ------------------------------------------------------------------ values equal to column names


@PATHS
def test_two_values_equal_to_their_column_names_are_data(tmp_path, capsys, extra) -> None:
    body = "".join(f"C{i},{i},{'APEC' if i % 3 else 'Non-APEC'},{'ASEAN' if i % 2 else 'Non-ASEAN'},Open\n" for i in range(60))
    receipt = _run(_write(tmp_path, "country,v,APEC,ASEAN,status\n" + body), capsys, extra)
    assert receipt["adjudication_tier"] == TIER_1_DETERMINISTIC


@PATHS
@pytest.mark.parametrize("header", ["n,kind,v", "n,,", "n,kind,kind"], ids=["named", "blank-names", "duplicate-names"])
def test_repeated_header_row_is_still_refused(tmp_path, capsys, extra, header) -> None:
    text = f"{header}\n{ROWS}{header}\n{ROWS}"
    receipt = _run(_write(tmp_path, text), capsys, extra)
    if header == "n,,":  # one named column cannot be told from a value; same as before
        assert receipt["adjudication_tier"] == TIER_1_DETERMINISTIC
    else:
        assert receipt["adjudication_tier"] == TIER_3_HARD_REFUSAL


# ------------------------------------------------------------------ guessed keys


@PATHS
@pytest.mark.parametrize("ids", ["empty", "partly"])
def test_guessed_key_without_dates_is_flagged(tmp_path, capsys, extra, ids) -> None:
    body = "".join(f"{'' if ids == 'empty' or i % 3 else 1000 + i},s{i % 5},{i % 7}\n" for i in range(90))
    path = _write(tmp_path, "id,name,v\n" + body)
    receipt = _run(path, capsys, extra)
    assert receipt["adjudication_tier"] == TIER_2_PROBABILISTIC
    assert "--id-col" in _fired(receipt)["ddmmyy_key_wipe"]["summary"]
    assert _run(path, capsys, ["--id-col", "id", *extra])["adjudication_tier"] == TIER_3_HARD_REFUSAL


@PATHS
def test_guessed_key_with_dates_and_gaps_is_still_refused(tmp_path, capsys, extra) -> None:
    body = "".join(f"{f'2019-01-{i % 28 + 1:02d}' if i % 4 == 0 else ''},s{i % 5},{i % 7}\n" for i in range(90))
    receipt = _run(_write(tmp_path, "id,name,v\n" + body), capsys, extra)
    assert receipt["adjudication_tier"] == TIER_3_HARD_REFUSAL


@PATHS
def test_blank_rows_are_not_missing_keys(tmp_path, capsys, extra) -> None:
    body = "".join(f"{i},s{i % 5},{i % 7}\n" + (",,\n" if i % 4 == 0 else "") for i in range(1, 60))
    fired = _fired(_run(_write(tmp_path, "id,name,v\n" + body), capsys, extra))
    assert set(fired) == {"inline_headers_and_nulls"}


# ------------------------------------------------------------------ one fixed day of the month


def _monthly(day: int, first_year: int, last_year: int) -> str:
    return "date,item,price\n" + "".join(
        f"{y}-{m:02d}-{day:02d},rice{k},{y % 7}.{m}\n" for y in range(first_year, last_year + 1) for m in range(1, 13) for k in range(3)
    )


@PATHS
def test_series_on_the_15th_with_years_a_swap_cannot_write_is_clean(tmp_path, capsys, extra) -> None:
    receipt = _run(_write(tmp_path, _monthly(15, 1980, 2024)), capsys, extra)
    assert "year_day_swap" not in _fired(receipt)


@PATHS
@pytest.mark.parametrize("day,first", [(15, 2002), (28, 2004)])
def test_series_that_could_be_either_is_flagged_not_refused(tmp_path, capsys, extra, day, first) -> None:
    """2002..2024 on one day is also what a swap of days 2..24 looks like, so it is not passed silently."""
    receipt = _run(_write(tmp_path, _monthly(day, first, 2024)), capsys, extra)
    assert receipt["adjudication_tier"] == TIER_2_PROBABILISTIC
    assert _fired(receipt)["year_day_swap"]["severity"] == "MEDIUM"


@PATHS
def test_long_series_mostly_on_two_days_is_not_a_swap(tmp_path, capsys, extra) -> None:
    text = _monthly(1, 1971, 2024) + "".join(f"{1972 + i % 50}-06-{i % 28 + 1:02d},x,1.5\n" for i in range(120))
    assert "year_day_swap" not in _fired(_run(_write(tmp_path, text), capsys, extra))


@PATHS
@pytest.mark.parametrize("sep", [" ", "T"])
def test_swapped_sensor_log_is_still_refused_by_its_clock_times(tmp_path, capsys, extra, sep) -> None:
    """Replay of UCI 357: days 2..18 of one month swap into past years only, but the times survive."""
    body = "".join(f"{2000 + d}-02-15{sep}{h:02d}:{m:02d}:00,{d * m % 9}\n" for d in range(2, 19) for h in range(24) for m in (1, 31))
    receipt = _run(_write(tmp_path, "date,v\n" + body), capsys, extra)
    assert _fired(receipt)["year_day_swap"]["severity"] == "CRITICAL"


@PATHS
def test_midnight_is_not_a_clock_time(tmp_path, capsys, extra) -> None:
    text = _monthly(15, 2002, 2024).replace("-15,", "-15T00:00:00.000Z,")
    assert _fired(_run(_write(tmp_path, text), capsys, extra))["year_day_swap"]["severity"] == "MEDIUM"


@pytest.mark.parametrize("clock", [True, False])
def test_clock_times_in_native_datetime_columns(tmp_path, clock) -> None:
    import polars as pl

    from silentdrift import SilentDriftFirewall
    from silentdrift.lakehouse import audit_files_streaming

    stamps = [f"{2000 + d}-02-15 {h if clock else 0:02d}:00:00" for d in range(2, 19) for h in range(1, 24)]
    df = pl.DataFrame({"date": stamps, "v": range(len(stamps))}).with_columns(pl.col("date").str.to_datetime())
    path = tmp_path / "f.parquet"
    df.write_parquet(path)
    streamed = audit_files_streaming([path], engine="polars", table_uri="t", snapshot_id_or_version="1").receipt
    want = "CRITICAL" if clock else "MEDIUM"
    for receipt in (SilentDriftFirewall().evaluate_dataframe(df, dataset_name="t"), streamed):
        assert next(f for f in receipt.findings if f.detector == "year_day_swap").severity == want


@PATHS
@pytest.mark.parametrize("yy", [15, 19])
def test_swap_of_one_year_is_still_refused(tmp_path, capsys, extra, yy) -> None:
    body = "".join(f"{2000 + d}-{m:02d}-{yy:02d},{d * m % 9}\n" for m in range(1, 13) for d in range(1, 29 if m == 2 else 31))
    receipt = _run(_write(tmp_path, "date,v\n" + body), capsys, extra)
    assert _fired(receipt)["year_day_swap"]["severity"] == "CRITICAL"


# ------------------------------------------------------------------ headers and quoting that crashed


@PATHS
@pytest.mark.parametrize("eol", ["\n", "\r\n", "\r"], ids=["lf", "crlf", "cr"])
def test_line_break_inside_a_quoted_column_name(tmp_path, capsys, extra, eol) -> None:
    text = 'City,"Sales\n4Q ""2019""","Median\n\n4Q"\n' + ROWS
    receipt = _run(_write(tmp_path, text.replace("\n", eol)), capsys, extra)
    assert (receipt["adjudication_tier"], receipt["row_count"]) == (TIER_1_DETERMINISTIC, 40)


@PATHS
def test_lf_inside_a_column_name_of_a_crlf_file(tmp_path, capsys, extra) -> None:
    text = 'City,"Sales\n4Q",v\r\n' + ROWS.replace("\n", "\r\n")
    receipt = _run(_write(tmp_path, text), capsys, extra)
    assert (receipt["adjudication_tier"], receipt["row_count"]) == (TIER_1_DETERMINISTIC, 40)


def test_line_break_inside_a_quoted_column_name_utf16(tmp_path) -> None:
    from silentdrift.lakehouse._streaming import _iter_csv_byte_chunks

    path = tmp_path / "f.csv"
    path.write_bytes(('City,"Sales\n4Q",v\n' + ROWS).encode("utf-16"))
    frames = list(_iter_csv_byte_chunks(path, max_memory_mb=2, encoding="utf-16"))
    assert (frames[0].columns, sum(map(len, frames))) == (["City", "Sales\n4Q", "v"], 40)


@PATHS
@pytest.mark.parametrize(
    "text",
    ['a,"b\n' + ROWS * 5, "a,b,c\n" + ROWS + '41,""Maryville"" The Batteries,2\n' + ROWS],
    ids=["header-never-closed", "unescaped-quotes"],
)
def test_broken_quoting_gets_a_refusal_verdict(tmp_path, capsys, extra, text) -> None:
    receipt = _run(_write(tmp_path, text), capsys, extra)
    assert receipt["adjudication_tier"] == TIER_3_HARD_REFUSAL
    finding = _fired(receipt)["input_unreadable"]
    assert "quot" in finding["summary"]
    assert "Maryville" not in finding["summary"]  # receipts are shared: no cell contents


@PATHS
def test_unreadable_file_with_another_delimiter_suggests_it(tmp_path, capsys, extra) -> None:
    text = "WKT\ttype\tname\n" + '"P ((1,2),(3,4))"\tpoly\tA\n' * 5
    finding = _fired(_run(_write(tmp_path, text), capsys, extra))["input_unreadable"]
    assert finding["category"] == "INPUT_CONFIG"
    assert "--delimiter" in finding["summary"]
