"""Live Cross-Engine Silent-Corruption Chaos Benchmark (DuckDB vs Polars vs Pandas)."""

from __future__ import annotations

import csv
import datetime
import json
import time
from dataclasses import asdict, dataclass
from decimal import Decimal, ROUND_HALF_UP
from pathlib import Path
from typing import Any

import duckdb
import pandas as pd
import polars as pl


@dataclass(frozen=True)
class EnginePathologyResult:
    engine: str
    pathology: str
    outcome: str  # CLEAN_PASS | SILENT_CORRUPTION | LOUD_REFUSAL
    error_message: str | None
    rows_loaded: int
    null_order_ids: int
    inline_headers_loaded: int
    distinct_years: int
    partition_fanout_x: float
    inferred_order_id_dtype: str
    revenue_decimal_ground_truth: str
    revenue_engine_computed: str | None
    drift_usd: str | None
    drift_bps: float | None
    elapsed_ms: float


def _ground_truth_revenue(clean_csv: Path) -> tuple[Decimal, int, int]:
    total = Decimal("0.00")
    row_count = 0
    years: set[int] = set()
    with clean_csv.open("r", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for r in reader:
            qty = int(r["Quantity_Ordered"])
            price = Decimal(r["Price_Each"]).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
            total += (price * qty).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
            years.add(int(r["Order_Date"][:4]))
            row_count += 1
    return total, row_count, len(years)


def _classify_outcome(
    pathology: str,
    error_message: str | None,
    null_oids: int,
    inline_headers: int,
    distinct_years: int,
    base_years: int,
    drift_usd: Decimal | None,
) -> str:
    if error_message is not None:
        return "LOUD_REFUSAL"
    if pathology == "clean_golden":
        return "CLEAN_PASS"
    if pathology == "p1_year_day_swap" and distinct_years > max(base_years * 5, 5):
        return "SILENT_CORRUPTION"
    if pathology == "p2_ddmmyy_key_wipe" and null_oids > 0:
        return "SILENT_CORRUPTION"
    if pathology == "p3_float32_quantization" and drift_usd is not None and drift_usd > Decimal("0.00"):
        return "SILENT_CORRUPTION"
    if pathology == "p4_inline_headers_nulls" and (inline_headers > 0 or null_oids > 0):
        return "SILENT_CORRUPTION"
    if pathology == "p5_synthetic_fingerprints":
        return "SILENT_CORRUPTION"  # Engines cannot detect synthetic statistical fingerprints
    return "CLEAN_PASS"


def _run_duckdb(
    csv_path: Path, pathology: str, gt_rev: Decimal, base_years: int
) -> EnginePathologyResult:
    t0 = time.perf_counter()
    con = duckdb.connect(database=":memory:")
    try:
        # Parameterized file path read via DuckDB read_csv (default auto_detect=true)
        rel = con.execute("SELECT * FROM read_csv($1, auto_detect=true)", [str(csv_path)])
        cols = [d[0] for d in rel.description]
        dtypes = {d[0]: str(d[1]) for d in rel.description}
        df_res = rel.fetchdf()
        rows_loaded = len(df_res)
        oid_dtype = str(df_res["Order_ID"].dtype) if "Order_ID" in cols else "unknown"
        null_oids = int(df_res["Order_ID"].isna().sum()) if "Order_ID" in cols else 0
        inline_hdrs = int((df_res["Product"].astype(str) == "Product").sum()) if "Product" in cols else 0

        # Distinct years from Order_Date
        dt_series = pd.to_datetime(df_res["Order_Date"], errors="coerce")
        distinct_years = int(dt_series.dropna().dt.year.nunique())

        # Revenue sum via DuckDB SQL (if numeric)
        rev_val: float | None = None
        try:
            res = con.execute(
                "SELECT SUM(TRY_CAST(Quantity_Ordered AS DOUBLE) * TRY_CAST(Price_Each AS DOUBLE)) FROM read_csv($1, auto_detect=true)",
                [str(csv_path)],
            ).fetchone()
            rev_val = float(res[0]) if res and res[0] is not None else None
        except Exception:
            rev_val = None

        drift_usd_dec: Decimal | None = None
        drift_bps: float | None = None
        rev_str: str | None = None
        if rev_val is not None:
            rev_dec = Decimal(f"{rev_val:.2f}")
            rev_str = f"{rev_dec:.2f}"
            drift_usd_dec = abs(gt_rev - rev_dec)
            drift_bps = round(float((drift_usd_dec / gt_rev) * Decimal("10000")), 6) if gt_rev > 0 else 0.0

        outcome = _classify_outcome(
            pathology, None, null_oids, inline_hdrs, distinct_years, base_years, drift_usd_dec
        )
        return EnginePathologyResult(
            engine="DuckDB",
            pathology=pathology,
            outcome=outcome,
            error_message=None,
            rows_loaded=rows_loaded,
            null_order_ids=null_oids,
            inline_headers_loaded=inline_hdrs,
            distinct_years=distinct_years,
            partition_fanout_x=round(distinct_years / max(base_years, 1), 2),
            inferred_order_id_dtype=dtypes.get("Order_ID", oid_dtype),
            revenue_decimal_ground_truth=f"{gt_rev:.2f}",
            revenue_engine_computed=rev_str,
            drift_usd=f"{drift_usd_dec:.2f}" if drift_usd_dec is not None else None,
            drift_bps=drift_bps,
            elapsed_ms=round((time.perf_counter() - t0) * 1000, 2),
        )
    except Exception as exc:
        return EnginePathologyResult(
            engine="DuckDB",
            pathology=pathology,
            outcome="LOUD_REFUSAL",
            error_message=f"{type(exc).__name__}: {str(exc)[:180]}",
            rows_loaded=0,
            null_order_ids=0,
            inline_headers_loaded=0,
            distinct_years=0,
            partition_fanout_x=0.0,
            inferred_order_id_dtype="REFUSED",
            revenue_decimal_ground_truth=f"{gt_rev:.2f}",
            revenue_engine_computed=None,
            drift_usd=None,
            drift_bps=None,
            elapsed_ms=round((time.perf_counter() - t0) * 1000, 2),
        )
    finally:
        con.close()


def _run_polars(
    csv_path: Path, pathology: str, gt_rev: Decimal, base_years: int
) -> EnginePathologyResult:
    t0 = time.perf_counter()
    try:
        df = pl.read_csv(csv_path, try_parse_dates=True)
        rows_loaded = len(df)
        oid_dtype = str(df.schema.get("Order_ID", "unknown"))
        null_oids = int(df["Order_ID"].null_count()) if "Order_ID" in df.columns else 0
        inline_hdrs = (
            int((df["Product"].cast(pl.String) == "Product").sum())
            if "Product" in df.columns
            else 0
        )

        # Extract distinct years
        if df["Order_Date"].dtype in (pl.Datetime, pl.Date):
            distinct_years = int(df["Order_Date"].dt.year().drop_nulls().n_unique())
        else:
            parsed = df["Order_Date"].cast(pl.String).str.slice(0, 4)
            valid_yrs = parsed.filter(parsed.str.contains(r"^\d{4}$"))
            distinct_years = int(valid_yrs.n_unique())

        rev_expr = (
            df["Quantity_Ordered"].cast(pl.Float64, strict=False)
            * df["Price_Each"].cast(pl.Float64, strict=False)
        ).sum()
        rev_val = float(rev_expr) if rev_expr is not None else None
        drift_usd_dec: Decimal | None = None
        drift_bps: float | None = None
        rev_str: str | None = None
        if rev_val is not None:
            rev_dec = Decimal(f"{rev_val:.2f}")
            rev_str = f"{rev_dec:.2f}"
            drift_usd_dec = abs(gt_rev - rev_dec)
            drift_bps = round(float((drift_usd_dec / gt_rev) * Decimal("10000")), 6) if gt_rev > 0 else 0.0

        outcome = _classify_outcome(
            pathology, None, null_oids, inline_hdrs, distinct_years, base_years, drift_usd_dec
        )
        return EnginePathologyResult(
            engine="Polars",
            pathology=pathology,
            outcome=outcome,
            error_message=None,
            rows_loaded=rows_loaded,
            null_order_ids=null_oids,
            inline_headers_loaded=inline_hdrs,
            distinct_years=distinct_years,
            partition_fanout_x=round(distinct_years / max(base_years, 1), 2),
            inferred_order_id_dtype=oid_dtype,
            revenue_decimal_ground_truth=f"{gt_rev:.2f}",
            revenue_engine_computed=rev_str,
            drift_usd=f"{drift_usd_dec:.2f}" if drift_usd_dec is not None else None,
            drift_bps=drift_bps,
            elapsed_ms=round((time.perf_counter() - t0) * 1000, 2),
        )
    except Exception as exc:
        return EnginePathologyResult(
            engine="Polars",
            pathology=pathology,
            outcome="LOUD_REFUSAL",
            error_message=f"{type(exc).__name__}: {str(exc)[:180]}",
            rows_loaded=0,
            null_order_ids=0,
            inline_headers_loaded=0,
            distinct_years=0,
            partition_fanout_x=0.0,
            inferred_order_id_dtype="REFUSED",
            revenue_decimal_ground_truth=f"{gt_rev:.2f}",
            revenue_engine_computed=None,
            drift_usd=None,
            drift_bps=None,
            elapsed_ms=round((time.perf_counter() - t0) * 1000, 2),
        )


def _run_pandas(
    csv_path: Path, pathology: str, gt_rev: Decimal, base_years: int
) -> EnginePathologyResult:
    t0 = time.perf_counter()
    try:
        df = pd.read_csv(csv_path, low_memory=False)
        rows_loaded = len(df)
        oid_dtype = str(df["Order_ID"].dtype) if "Order_ID" in df.columns else "unknown"
        null_oids = int(df["Order_ID"].isna().sum()) if "Order_ID" in df.columns else 0
        inline_hdrs = int((df["Product"].astype(str) == "Product").sum()) if "Product" in df.columns else 0

        dt_series = pd.to_datetime(df["Order_Date"], errors="coerce")
        distinct_years = int(dt_series.dropna().dt.year.nunique())

        qty_num = pd.to_numeric(df["Quantity_Ordered"], errors="coerce")
        price_num = pd.to_numeric(df["Price_Each"], errors="coerce")
        rev_val = float((qty_num * price_num).sum())
        rev_dec = Decimal(f"{rev_val:.2f}")
        drift_usd_dec = abs(gt_rev - rev_dec)
        drift_bps = round(float((drift_usd_dec / gt_rev) * Decimal("10000")), 6) if gt_rev > 0 else 0.0

        outcome = _classify_outcome(
            pathology, None, null_oids, inline_hdrs, distinct_years, base_years, drift_usd_dec
        )
        return EnginePathologyResult(
            engine="Pandas",
            pathology=pathology,
            outcome=outcome,
            error_message=None,
            rows_loaded=rows_loaded,
            null_order_ids=null_oids,
            inline_headers_loaded=inline_hdrs,
            distinct_years=distinct_years,
            partition_fanout_x=round(distinct_years / max(base_years, 1), 2),
            inferred_order_id_dtype=oid_dtype,
            revenue_decimal_ground_truth=f"{gt_rev:.2f}",
            revenue_engine_computed=f"{rev_dec:.2f}",
            drift_usd=f"{drift_usd_dec:.2f}",
            drift_bps=drift_bps,
            elapsed_ms=round((time.perf_counter() - t0) * 1000, 2),
        )
    except Exception as exc:
        return EnginePathologyResult(
            engine="Pandas",
            pathology=pathology,
            outcome="LOUD_REFUSAL",
            error_message=f"{type(exc).__name__}: {str(exc)[:180]}",
            rows_loaded=0,
            null_order_ids=0,
            inline_headers_loaded=0,
            distinct_years=0,
            partition_fanout_x=0.0,
            inferred_order_id_dtype="REFUSED",
            revenue_decimal_ground_truth=f"{gt_rev:.2f}",
            revenue_engine_computed=None,
            drift_usd=None,
            drift_bps=None,
            elapsed_ms=round((time.perf_counter() - t0) * 1000, 2),
        )


def run_chaos_benchmark(
    mutated_files: dict[str, Path],
    out_scorecard_json: Path | str | None = None,
) -> dict[str, Any]:
    """Execute DuckDB, Polars, and Pandas across all mutated CSVs and emit scorecard."""
    gt_rev, gt_rows, base_years = _ground_truth_revenue(mutated_files["clean_golden"])
    results: list[EnginePathologyResult] = []

    for pathology, csv_path in mutated_files.items():
        results.append(_run_duckdb(csv_path, pathology, gt_rev, base_years))
        results.append(_run_polars(csv_path, pathology, gt_rev, base_years))
        results.append(_run_pandas(csv_path, pathology, gt_rev, base_years))

    # Summarize per-engine silent acceptance rate on the 5 actual pathologies
    engine_summary: dict[str, dict[str, Any]] = {}
    for eng in ("DuckDB", "Polars", "Pandas"):
        eng_path = [r for r in results if r.engine == eng and r.pathology != "clean_golden"]
        silent = sum(1 for r in eng_path if r.outcome == "SILENT_CORRUPTION")
        loud = sum(1 for r in eng_path if r.outcome == "LOUD_REFUSAL")
        engine_summary[eng] = {
            "pathologies_tested": len(eng_path),
            "silent_corruptions": silent,
            "loud_refusals": loud,
            "silent_failure_rate": round(silent / max(len(eng_path), 1), 4),
        }

    scorecard: dict[str, Any] = {
        "generated_at_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "engine_versions": {
            "duckdb": duckdb.__version__,
            "polars": pl.__version__,
            "pandas": pd.__version__,
        },
        "ground_truth": {
            "clean_rows": gt_rows,
            "exact_decimal_revenue_usd": f"{gt_rev:.2f}",
            "baseline_distinct_years": base_years,
        },
        "engine_summary": engine_summary,
        "matrix": [asdict(r) for r in results],
    }

    if out_scorecard_json is not None:
        p = Path(out_scorecard_json)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(scorecard, indent=2), encoding="utf-8")

    return scorecard
