"""Live Cross-Engine Silent-Corruption Chaos Benchmark (DuckDB, Polars, Pandas, DataFusion, SQLite)."""

from __future__ import annotations

import csv
import datetime
import json
import sqlite3
import time
from dataclasses import asdict, dataclass
from decimal import ROUND_HALF_UP, Decimal
from pathlib import Path
from typing import Any, Sequence

import polars as pl

ENGINE_DISPLAY_NAMES: dict[str, str] = {
    "duckdb": "DuckDB",
    "polars": "Polars",
    "pandas": "Pandas",
    "datafusion": "DataFusion",
    "sqlite": "SQLite",
}
DEFAULT_LEGACY_ENGINES: tuple[str, ...] = ("duckdb", "polars", "pandas")
ALL_ENGINES: tuple[str, ...] = ("duckdb", "polars", "pandas", "datafusion", "sqlite")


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
        return "SILENT_CORRUPTION"
    return "CLEAN_PASS"


def _run_duckdb(
    csv_path: Path, pathology: str, gt_rev: Decimal, base_years: int
) -> EnginePathologyResult:
    import duckdb

    t0 = time.perf_counter()
    con = duckdb.connect(database=":memory:")
    try:
        con.execute("CREATE TEMP TABLE staged AS SELECT * FROM read_csv($1, auto_detect=true)", [str(csv_path)])
        desc_rows = con.execute("DESCRIBE staged").fetchall()
        dtypes = {str(r[0]): str(r[1]) for r in desc_rows}
        oid_dtype = dtypes.get("Order_ID", "unknown")

        agg = con.execute(
            """
            SELECT
                COUNT(*),
                SUM(CASE WHEN Order_ID IS NULL THEN 1 ELSE 0 END),
                SUM(CASE WHEN CAST(Product AS VARCHAR) = 'Product' THEN 1 ELSE 0 END),
                COUNT(DISTINCT EXTRACT(YEAR FROM TRY_CAST(Order_Date AS TIMESTAMP))),
                SUM(TRY_CAST(Quantity_Ordered AS DOUBLE) * TRY_CAST(Price_Each AS DOUBLE))
            FROM staged
            """
        ).fetchone()
        assert agg is not None
        rows_loaded = int(agg[0] or 0)
        null_oids = int(agg[1] or 0)
        inline_hdrs = int(agg[2] or 0)
        distinct_years = int(agg[3] or 0)
        rev_val = float(agg[4]) if agg[4] is not None else None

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
            inferred_order_id_dtype=oid_dtype,
            revenue_decimal_ground_truth=f"{gt_rev:.2f}",
            revenue_engine_computed=rev_str,
            drift_usd=f"{drift_usd_dec:.2f}" if drift_usd_dec is not None else None,
            drift_bps=drift_bps,
            elapsed_ms=round((time.perf_counter() - t0) * 1000, 2),
        )
    except ImportError:
        raise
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
    except ImportError:
        raise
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
    import pandas as pd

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
    except ImportError:
        raise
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


def _run_datafusion(
    csv_path: Path, pathology: str, gt_rev: Decimal, base_years: int
) -> EnginePathologyResult:
    from datafusion import SessionContext

    t0 = time.perf_counter()
    try:
        ctx = SessionContext()
        df_df = ctx.read_csv(str(csv_path))
        pa_table = df_df.to_arrow_table()
        pl_df = pl.from_arrow(pa_table)
        assert isinstance(pl_df, pl.DataFrame)

        rows_loaded = len(pl_df)
        oid_dtype = str(pl_df.schema.get("Order_ID", "unknown"))
        null_oids = int(pl_df["Order_ID"].null_count()) if "Order_ID" in pl_df.columns else 0
        inline_hdrs = (
            int((pl_df["Product"].cast(pl.String) == "Product").sum())
            if "Product" in pl_df.columns
            else 0
        )
        parsed = pl_df["Order_Date"].cast(pl.String).str.slice(0, 4)
        valid_yrs = parsed.filter(parsed.str.contains(r"^\d{4}$"))
        distinct_years = int(valid_yrs.n_unique())

        rev_expr = (
            pl_df["Quantity_Ordered"].cast(pl.Float64, strict=False)
            * pl_df["Price_Each"].cast(pl.Float64, strict=False)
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
            engine="DataFusion",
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
    except ImportError:
        raise
    except Exception as exc:
        return EnginePathologyResult(
            engine="DataFusion",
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


def _run_sqlite(
    csv_path: Path,
    pathology: str,
    gt_rev: Decimal,
    base_years: int,
    *,
    clean_csv: Path | None = None,
) -> EnginePathologyResult:
    # Lazy import avoids circular dependency with warehouse_targets.py
    from silentdrift.warehouse_targets import run_sqlite_chaos_target

    payload = {"clean_golden": clean_csv or csv_path, pathology: csv_path}
    res_list = run_sqlite_chaos_target(payload)
    hit = next((r for r in res_list if r.pathology == pathology), res_list[-1])
    drift_usd_dec = Decimal(hit.drift_usd) if hit.drift_usd is not None else None
    drift_bps = (
        round(float((drift_usd_dec / gt_rev) * Decimal("10000")), 6)
        if drift_usd_dec is not None and gt_rev > 0
        else None
    )
    return EnginePathologyResult(
        engine="SQLite",
        pathology=pathology,
        outcome=hit.outcome,
        error_message=hit.detail if hit.outcome == "LOUD_REFUSAL" else None,
        rows_loaded=hit.rows_loaded,
        null_order_ids=hit.null_order_ids,
        inline_headers_loaded=hit.inline_headers_loaded,
        distinct_years=hit.distinct_years,
        partition_fanout_x=round(hit.distinct_years / max(base_years, 1), 2),
        inferred_order_id_dtype="DYNAMIC_AFFINITY",
        revenue_decimal_ground_truth=f"{gt_rev:.2f}",
        revenue_engine_computed=None,
        drift_usd=hit.drift_usd,
        drift_bps=drift_bps,
        elapsed_ms=hit.elapsed_ms,
    )


def _get_engine_version(engine_key: str) -> str:
    if engine_key == "duckdb":
        import duckdb

        return str(duckdb.__version__)
    if engine_key == "polars":
        return str(pl.__version__)
    if engine_key == "pandas":
        import pandas as pd

        return str(pd.__version__)
    if engine_key == "datafusion":
        import datafusion

        return str(getattr(datafusion, "__version__", "unknown"))
    if engine_key == "sqlite":
        return str(sqlite3.sqlite_version)
    return "unknown"


_ENGINE_RUNNERS = {
    "duckdb": _run_duckdb,
    "polars": _run_polars,
    "pandas": _run_pandas,
    "datafusion": _run_datafusion,
    "sqlite": _run_sqlite,
}


def run_chaos_benchmark(
    mutated_files: dict[str, Path],
    out_scorecard_json: Path | str | None = None,
    *,
    engines: Sequence[str] = DEFAULT_LEGACY_ENGINES,
) -> dict[str, Any]:
    """Execute selected engines across all mutated CSVs and emit scorecard."""
    gt_rev, gt_rows, base_years = _ground_truth_revenue(mutated_files["clean_golden"])
    normalized = [e.lower() for e in engines]
    for e in normalized:
        if e not in _ENGINE_RUNNERS:
            raise ValueError(f"Unknown engine '{e}'. Expected one of {sorted(_ENGINE_RUNNERS)}.")

    clean_csv_path = mutated_files["clean_golden"]
    results: list[EnginePathologyResult] = []
    for pathology, csv_path in mutated_files.items():
        for eng_key in normalized:
            if eng_key == "sqlite":
                results.append(
                    _run_sqlite(csv_path, pathology, gt_rev, base_years, clean_csv=clean_csv_path)
                )
            else:
                results.append(_ENGINE_RUNNERS[eng_key](csv_path, pathology, gt_rev, base_years))

    engine_summary: dict[str, dict[str, Any]] = {}
    engine_versions: dict[str, str] = {}
    for eng_key in normalized:
        display = ENGINE_DISPLAY_NAMES[eng_key]
        engine_versions[eng_key] = _get_engine_version(eng_key)
        eng_path = [r for r in results if r.engine == display and r.pathology != "clean_golden"]
        silent = sum(1 for r in eng_path if r.outcome == "SILENT_CORRUPTION")
        loud = sum(1 for r in eng_path if r.outcome == "LOUD_REFUSAL")
        engine_summary[display] = {
            "pathologies_tested": len(eng_path),
            "silent_corruptions": silent,
            "loud_refusals": loud,
            "silent_failure_rate": round(silent / max(len(eng_path), 1), 4),
        }

    scorecard: dict[str, Any] = {
        "generated_at_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "engine_versions": engine_versions,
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
