"""Regression tests for the two false refusals reproduced on UCI adult.data (v2.6.1, Windows and Linux).

1. One blank line after the last record made `inline_headers_and_nulls` refuse the whole file.
2. A headerless CSV had its first record read as the header, and most rows were then counted
   as "embedded CSV header rows".
"""

from __future__ import annotations

from pathlib import Path

import pytest
from _vv_data import ADULT_HEADER, adult_like_rows, to_csv_bytes

from silentdrift import SilentDriftFirewall
from silentdrift.cli import _is_parquet_target, _load_dataset_frame
from silentdrift.firewall import TIER_1_DETERMINISTIC, TIER_2_PROBABILISTIC, TIER_3_HARD_REFUSAL
from silentdrift.lakehouse import audit_files_streaming


def _triggered(receipt: object) -> dict[str, str]:
    return {f.detector: f.summary for f in receipt.findings if f.triggered}  # type: ignore[attr-defined]


def _eval_eager(path: Path, **kw: object) -> object:
    df = _load_dataset_frame(path, **kw)  # type: ignore[arg-type]
    # Same rule as the CLI: names read from a CSV file's first line are checked as a header.
    return SilentDriftFirewall().evaluate_dataframe(
        df,
        dataset_name=path.stem,
        csv_header_inferred=bool(kw.get("has_header", True)) and not _is_parquet_target(str(path)),
    )


def _eval_stream(path: Path, **kw: object) -> object:
    res = audit_files_streaming(
        [path],
        engine="polars",
        table_uri=str(path),
        snapshot_id_or_version="vv",
        max_memory_mb=1,
        **kw,  # type: ignore[arg-type]
    )
    return res.receipt


@pytest.mark.parametrize("suffix", [b"\n", b"\n\n\n", b"\r\n\r\n", b"\n \n\t\n"])
@pytest.mark.parametrize("evaluate", [_eval_eager, _eval_stream], ids=["eager", "streaming"])
def test_trailing_blank_lines_do_not_refuse(tmp_path: Path, suffix: bytes, evaluate: object) -> None:
    body = to_csv_bytes(adult_like_rows(), ADULT_HEADER)
    clean = tmp_path / "clean.csv"
    clean.write_bytes(body)
    padded = tmp_path / "padded.csv"
    padded.write_bytes(body + suffix)

    base = evaluate(clean)  # type: ignore[operator]
    got = evaluate(padded)  # type: ignore[operator]

    assert "inline_headers_and_nulls" not in _triggered(got)
    assert got.adjudication_tier == base.adjudication_tier
    assert got.row_count == base.row_count


def test_trailing_blank_lines_csv_bytes_path() -> None:
    body = to_csv_bytes(adult_like_rows(), ADULT_HEADER)
    fw = SilentDriftFirewall()
    base = fw.evaluate_csv_bytes(body, "clean")
    got = fw.evaluate_csv_bytes(body + b"\n", "padded")
    assert "inline_headers_and_nulls" not in _triggered(got)
    assert got.adjudication_tier == base.adjudication_tier


@pytest.mark.parametrize("evaluate", [_eval_eager, _eval_stream], ids=["eager", "streaming"])
def test_interior_blank_rows_still_refused(tmp_path: Path, evaluate: object) -> None:
    rows = adult_like_rows()
    lines = [",".join(ADULT_HEADER)] + [",".join(r) for r in rows[:300]] + ["", ""] + [
        ",".join(r) for r in rows[300:]
    ]
    path = tmp_path / "interior.csv"
    path.write_bytes(("\n".join(lines) + "\n\n").encode("utf-8"))

    got = evaluate(path)  # type: ignore[operator]
    assert "inline_headers_and_nulls" in _triggered(got)
    assert got.adjudication_tier == TIER_3_HARD_REFUSAL


@pytest.mark.parametrize("evaluate", [_eval_eager, _eval_stream], ids=["eager", "streaming"])
def test_headerless_csv_is_not_read_as_embedded_headers(tmp_path: Path, evaluate: object) -> None:
    path = tmp_path / "headerless.csv"
    path.write_bytes(to_csv_bytes(adult_like_rows(), header=None))

    got = evaluate(path)  # type: ignore[operator]
    trig = _triggered(got)
    assert "inline_headers_and_nulls" not in trig
    assert "header_row_looks_like_data" in trig
    assert got.adjudication_tier == TIER_2_PROBABILISTIC


@pytest.mark.parametrize("evaluate", [_eval_eager, _eval_stream], ids=["eager", "streaming"])
def test_no_header_option_matches_headed_file(tmp_path: Path, evaluate: object) -> None:
    rows = adult_like_rows()
    headed = tmp_path / "headed.csv"
    headed.write_bytes(to_csv_bytes(rows, ADULT_HEADER))
    headerless = tmp_path / "headerless.csv"
    headerless.write_bytes(to_csv_bytes(rows, header=None))

    base = evaluate(headed)  # type: ignore[operator]
    got = evaluate(headerless, has_header=False, column_names=ADULT_HEADER)  # type: ignore[operator]

    assert got.adjudication_tier == base.adjudication_tier
    assert set(_triggered(got)) == set(_triggered(base))
    assert got.row_count == base.row_count == len(rows)


def test_column_names_length_mismatch_is_rejected(tmp_path: Path) -> None:
    path = tmp_path / "headerless.csv"
    path.write_bytes(to_csv_bytes(adult_like_rows(20), header=None))
    with pytest.raises(ValueError, match="column_names"):
        _load_dataset_frame(path, has_header=False, column_names=ADULT_HEADER[:5])


def test_year_pivot_header_is_not_data_like(tmp_path: Path) -> None:
    path = tmp_path / "pivot.csv"
    lines = ["country,2019,2020,2021"] + [f"c{i},{i},{i * 2},{i * 3}" for i in range(50)]
    path.write_bytes(("\n".join(lines) + "\n").encode("utf-8"))
    got = _eval_eager(path)
    assert "header_row_looks_like_data" not in _triggered(got)
    assert got.adjudication_tier == TIER_1_DETERMINISTIC


def _cli_tier(capsys: pytest.CaptureFixture[str], argv: list[str]) -> tuple[int, dict[str, object]]:
    import json

    from silentdrift.cli import main as cli_main

    code = cli_main(argv)
    out = capsys.readouterr().out
    return code, (json.loads(out[out.index("{") :]) if "{" in out else {})


@pytest.mark.parametrize("stream", [False, True], ids=["eager", "streaming"])
def test_cli_no_header_flags(tmp_path: Path, capsys: pytest.CaptureFixture[str], stream: bool) -> None:
    rows = adult_like_rows()
    headed = tmp_path / "headed.csv"
    headed.write_bytes(to_csv_bytes(rows, ADULT_HEADER) + b"\n")
    headerless = tmp_path / "headerless.csv"
    headerless.write_bytes(to_csv_bytes(rows, header=None) + b"\n")
    extra = ["--max-memory-mb", "1"] if stream else []

    _, base = _cli_tier(capsys, ["validate", str(headed), *extra])
    _, plain = _cli_tier(capsys, ["validate", str(headerless), *extra])
    _, flagged = _cli_tier(
        capsys,
        ["validate", str(headerless), "--no-header", "--column-names", ",".join(ADULT_HEADER), *extra],
    )

    assert plain["adjudication_tier"] == TIER_2_PROBABILISTIC
    assert flagged["adjudication_tier"] == base["adjudication_tier"]
    assert flagged["row_count"] == base["row_count"] == len(rows)


def test_cli_column_names_requires_no_header(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = tmp_path / "f.csv"
    path.write_bytes(to_csv_bytes(adult_like_rows(20), ADULT_HEADER))
    from silentdrift.cli import main as cli_main

    code = cli_main(["validate", str(path), "--column-names", "a,b"])
    err = capsys.readouterr().err
    assert code != 0
    assert "--no-header" in err


def test_header_finding_contract(tmp_path: Path) -> None:
    """Every receipt from 2.7.0 on carries this finding; consumers that count findings must allow it."""
    path = tmp_path / "f.csv"
    path.write_bytes(to_csv_bytes(adult_like_rows(50), ADULT_HEADER))
    for receipt in (_eval_eager(path), _eval_stream(path)):
        found = [f for f in receipt.findings if f.detector == "header_row_looks_like_data"]  # type: ignore[attr-defined]
        assert len(found) == 1
        assert found[0].category == "INPUT_CONFIG"
        assert found[0].triggered is False


# --- PR #10 review findings ---------------------------------------------------------------


def _numeric_named_frame() -> object:
    import polars as pl

    # Column names that look like data: fine for a schema, suspicious only for a CSV header line.
    return pl.DataFrame({"1": ["a", "b", "c"], "2.5": ["x", "y", "z"], "2024-01-01": ["p", "q", "r"]})


def test_schema_column_names_are_not_checked_as_csv_header(tmp_path: Path) -> None:
    df = _numeric_named_frame()
    receipt = SilentDriftFirewall().evaluate_dataframe(df, dataset_name="json")  # type: ignore[arg-type]
    assert "header_row_looks_like_data" not in _triggered(receipt)
    assert receipt.adjudication_tier == TIER_1_DETERMINISTIC

    pq = tmp_path / "numeric_names.parquet"
    df.write_parquet(pq)  # type: ignore[attr-defined]
    for r in (_eval_eager(pq), _eval_stream(pq)):
        assert "header_row_looks_like_data" not in _triggered(r)
        assert r.adjudication_tier == TIER_1_DETERMINISTIC  # type: ignore[attr-defined]


def test_api_json_endpoint_does_not_flag_numeric_keys() -> None:
    import polars as pl

    from silentdrift.firewall import _detect_header_row_looks_like_data

    names = pl.DataFrame({"1": [1], "2": [2], "3": [3]}).columns
    assert _detect_header_row_looks_like_data(names, csv_header_inferred=False).triggered is False
    assert _detect_header_row_looks_like_data(names, csv_header_inferred=True).triggered is True


@pytest.mark.parametrize("encoding", ["utf8", "utf-16"])
@pytest.mark.parametrize("evaluate", ["eager", "stream"])
def test_headerless_first_record_with_quoted_newline(tmp_path: Path, encoding: str, evaluate: str) -> None:
    rows = adult_like_rows(300)
    first = [*rows[0][:-1], '"multi\nline\n\nnote"']
    lines_headed = [",".join(ADULT_HEADER), ",".join(first)] + [",".join(r) for r in rows[1:]]
    lines_headerless = lines_headed[1:]
    codec = "utf-8" if encoding == "utf8" else "utf-16"
    headed = tmp_path / "h.csv"
    headerless = tmp_path / "n.csv"
    headed.write_bytes(("\n".join(lines_headed) + "\n").encode(codec))
    headerless.write_bytes(("\n".join(lines_headerless) + "\n").encode(codec))

    if evaluate == "eager":
        if encoding != "utf8":
            pytest.skip("the in-memory loader reads utf-8")
        base = _eval_eager(headed)
        got = _eval_eager(headerless, has_header=False, column_names=ADULT_HEADER)
    else:
        base = _eval_stream(headed, encoding=encoding)
        got = _eval_stream(headerless, encoding=encoding, has_header=False, column_names=ADULT_HEADER)
    assert got.adjudication_tier == base.adjudication_tier  # type: ignore[attr-defined]
    assert _triggered(got).keys() == _triggered(base).keys()
    assert got.row_count == base.row_count == len(rows)  # type: ignore[attr-defined]
