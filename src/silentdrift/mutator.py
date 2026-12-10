"""Deterministic 5-Pathology Chaos Mutator grounded in Sale_2019.bak empirical ratios."""

from __future__ import annotations

import csv
import datetime
from pathlib import Path
from typing import Any

import numpy as np
import polars as pl

CSV_COLUMNS = [
    "Order_ID",
    "Product",
    "Quantity_Ordered",
    "Price_Each",
    "Order_Date",
    "Purchase_Address",
]


def _int_to_ddmmyy_or_null(order_id: int) -> str:
    """Replicate SQL Server SSMS flat-file wizard DDMMYY date coercion on 6-digit Order_IDs."""
    s = f"{order_id:06d}"[-6:]
    dd, mm, yy = int(s[0:2]), int(s[2:4]), int(s[4:6])
    year = 2000 + yy if yy <= 49 else 1900 + yy
    try:
        d = datetime.date(year, mm, dd)
        return d.isoformat()
    except ValueError:
        return ""


def _swap_year_day(dt_str: str) -> str:
    """Replicate Sale_2019.bak MM/DD/YY -> YY-MM-DD year/day swap (e.g. 2019-01-31 -> 2031-01-19)."""
    dt = datetime.datetime.strptime(dt_str, "%Y-%m-%d %H:%M:%S")
    swapped_year = 2000 + dt.day
    swapped_day = dt.year - 2000
    return f"{swapped_year:04d}-{dt.month:02d}-{swapped_day:02d} {dt.hour:02d}:{dt.minute:02d}:{dt.second:02d}"


def generate_chaos_suite(
    golden_df: pl.DataFrame,
    out_dir: Path | str,
    sample_rows: int = 25000,
    seed: int = 42,
) -> dict[str, Path]:
    """Generate clean control + 5 isolated single-pathology CSVs matching Sale_2019.bak."""
    out_path = Path(out_dir)
    out_path.mkdir(parents=True, exist_ok=True)

    # Deterministic subsample (or full set if sample_rows >= len)
    if sample_rows < len(golden_df):
        base_df = golden_df.sample(n=sample_rows, seed=seed, shuffle=True).sort("Order_ID")
    else:
        base_df = golden_df.sort("Order_ID")

    rows: list[dict[str, Any]] = base_df.select(CSV_COLUMNS).to_dicts()
    outputs: dict[str, Path] = {}

    def _write_csv(name: str, records: list[list[Any]]) -> Path:
        fp = out_path / f"{name}.csv"
        with fp.open("w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            writer.writerow(CSV_COLUMNS)
            writer.writerows(records)
        outputs[name] = fp
        return fp

    # 0. Clean Control
    _write_csv(
        "clean_golden",
        [[r[c] for c in CSV_COLUMNS] for r in rows],
    )

    # 1. Pathology 1: Year/Day Swap (31x yearly partition explosion)
    p1_rows = [
        [
            r["Order_ID"],
            r["Product"],
            r["Quantity_Ordered"],
            r["Price_Each"],
            _swap_year_day(r["Order_Date"]),
            r["Purchase_Address"],
        ]
        for r in rows
    ]
    _write_csv("p1_year_day_swap", p1_rows)

    # 2. Pathology 2: DDMMYY Date-Cast Key Wipe (~82.6% NULL + ~17.4% mangled date strings)
    p2_rows = [
        [
            _int_to_ddmmyy_or_null(int(r["Order_ID"])),
            r["Product"],
            r["Quantity_Ordered"],
            r["Price_Each"],
            r["Order_Date"],
            r["Purchase_Address"],
        ]
        for r in rows
    ]
    _write_csv("p2_ddmmyy_key_wipe", p2_rows)

    # 3. Pathology 3: IEEE-754 float32 quantization noise
    p3_rows = []
    for r in rows:
        f32 = float(np.float32(float(r["Price_Each"])))
        p3_rows.append(
            [
                r["Order_ID"],
                r["Product"],
                r["Quantity_Ordered"],
                repr(f32),
                r["Order_Date"],
                r["Purchase_Address"],
            ]
        )
    _write_csv("p3_float32_quantization", p3_rows)

    # 4. Pathology 4: Inline CSV Headers (0.19%) + All-NULL Blank Rows (0.29%)
    rng = np.random.default_rng(seed)
    p4_rows: list[list[Any]] = []
    header_every = max(1, int(round(1 / 0.0019)))  # ~526 rows
    null_every = max(1, int(round(1 / 0.0029)))    # ~345 rows
    for idx, r in enumerate(rows):
        if idx > 0 and idx % header_every == 0:
            p4_rows.append(list(CSV_COLUMNS))
        if idx > 0 and idx % null_every == 0:
            p4_rows.append(["", "", "", "", "", ""])
        p4_rows.append([r[c] for c in CSV_COLUMNS])
    _write_csv("p4_inline_headers_nulls", p4_rows)

    # 5. Pathology 5: Synthetic Fingerprints (Birthday-Paradox addresses + 1-ZIP/city + flat DOW)
    # Note: Golden data from Sale_2019.bak ALREADY exhibits these synthetic fingerprints;
    # we explicitly emit it as p5_synthetic_fingerprints for firewall & engine parity testing.
    _write_csv(
        "p5_synthetic_fingerprints",
        [[r[c] for c in CSV_COLUMNS] for r in rows],
    )
    _ = rng  # reserved for reproducible extensions

    return outputs
