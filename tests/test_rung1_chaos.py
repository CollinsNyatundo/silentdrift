"""Rung 1 Tests: Chaos Mutator and Cross-Engine Silent-Corruption Benchmark."""

from __future__ import annotations

from pathlib import Path

import polars as pl

from silentdrift.chaos_benchmark import run_chaos_benchmark
from silentdrift.mutator import generate_chaos_suite


def _make_sample_golden(n: int = 2000) -> pl.DataFrame:
    cities = [
        ("San Francisco", "CA", "94016"),
        ("Los Angeles", "CA", "90001"),
        ("New York City", "NY", "10001"),
        ("Boston", "MA", "02215"),
        ("Austin", "TX", "73301"),
    ]
    rows = []
    for i in range(n):
        c, st, z = cities[i % len(cities)]
        day = (i % 28) + 1
        month = (i % 12) + 1
        rows.append(
            {
                "Order_ID": 150502 + i,
                "Product": "ThinkPad Laptop" if i % 2 == 0 else "USB-C Charging Cable",
                "Quantity_Ordered": 1 + (i % 3),
                "Price_Each": "999.99" if i % 2 == 0 else "11.95",
                "Order_Date": f"2019-{month:02d}-{day:02d} {(i % 24):02d}:15:00",
                "Purchase_Address": f"{100 + (i % 900)} Main St, {c}, {st} {z}",
            }
        )
    return pl.DataFrame(rows)


def test_mutator_and_cross_engine_chaos_benchmark(tmp_path: Path) -> None:
    golden = _make_sample_golden(2000)
    mutated = generate_chaos_suite(golden, tmp_path / "mutated", sample_rows=2000, seed=42)
    assert set(mutated.keys()) == {
        "clean_golden",
        "p1_year_day_swap",
        "p2_ddmmyy_key_wipe",
        "p3_float32_quantization",
        "p4_inline_headers_nulls",
        "p5_synthetic_fingerprints",
    }

    scorecard = run_chaos_benchmark(mutated, out_scorecard_json=tmp_path / "scorecard.json")
    assert (tmp_path / "scorecard.json").exists()
    assert scorecard["ground_truth"]["clean_rows"] == 2000

    # Outside Judge 1: prove non-zero silent corruptions across DuckDB, Polars, and Pandas
    for eng in ("DuckDB", "Polars", "Pandas"):
        summary = scorecard["engine_summary"][eng]
        assert summary["pathologies_tested"] == 5
        assert summary["silent_corruptions"] >= 3, f"{eng} unexpectedly had <3 silent corruptions"

    # Verify Year/Day swap exploded partitions to >15 years across all 3 engines
    p1_rows = [r for r in scorecard["matrix"] if r["pathology"] == "p1_year_day_swap"]
    assert len(p1_rows) == 3
    for r in p1_rows:
        assert r["outcome"] == "SILENT_CORRUPTION"
        assert r["distinct_years"] >= 20


def test_cli_benchmark_zero_config_out_of_box(tmp_path: Path) -> None:
    """Verify `silentdrift benchmark` runs zero-config without any external .bak or parquet."""
    from silentdrift.cli import main

    out_sc = tmp_path / "sc.json"
    rc = main(["benchmark", "--mutated-dir", str(tmp_path / "mut"), "--out-scorecard", str(out_sc), "--rows", "1000"])
    assert rc == 0
    assert out_sc.exists()
