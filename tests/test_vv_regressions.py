"""Regression tests for the two false refusals reproduced on UCI adult.data (v2.6.1, Windows and Linux).

1. One blank line after the last record made `inline_headers_and_nulls` refuse the whole file.
2. A headerless CSV had its first record read as the header, and most rows were then counted
   as "embedded CSV header rows".
"""

from __future__ import annotations

from pathlib import Path

import pytest

from silentdrift import SilentDriftFirewall
from silentdrift.cli import _load_dataset_frame
from silentdrift.firewall import TIER_1_DETERMINISTIC, TIER_2_PROBABILISTIC, TIER_3_HARD_REFUSAL
from silentdrift.lakehouse import audit_files_streaming
from tests._vv_data import ADULT_HEADER, adult_like_rows, to_csv_bytes


def _triggered(receipt: object) -> dict[str, str]:
    return {f.detector: f.summary for f in receipt.findings if f.triggered}  # type: ignore[attr-defined]


def _eval_eager(path: Path, **kw: object) -> object:
    df = _load_dataset_frame(path, **kw)  # type: ignore[arg-type]
    return SilentDriftFirewall().evaluate_dataframe(df, dataset_name=path.stem)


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
