"""Extended Multi-Warehouse Chaos Benchmark Targets (SQLite, PostgreSQL COPY, ClickHouse/Snowflake/BigQuery DDL)."""

from __future__ import annotations

import csv
import os
import sqlite3
import time
from dataclasses import asdict, dataclass
from decimal import Decimal
from pathlib import Path
from typing import Any

from silentdrift.chaos_benchmark import _classify_outcome, _ground_truth_revenue


@dataclass(frozen=True)
class WarehouseTargetResult:
    warehouse: str
    pathology: str
    status: str  # EXECUTED | SKIPPED_NO_CONNECTION
    outcome: str  # CLEAN_PASS | SILENT_CORRUPTION | LOUD_REFUSAL | SKIPPED
    rows_loaded: int
    null_order_ids: int
    inline_headers_loaded: int
    distinct_years: int
    drift_usd: str | None
    elapsed_ms: float
    detail: str


def run_sqlite_chaos_target(mutated_files: dict[str, Path]) -> list[WarehouseTargetResult]:
    """Run live SQLite3 ingestion chaos target (demonstrates dynamic typing silent acceptance)."""
    gt_rev, _, base_years = _ground_truth_revenue(mutated_files["clean_golden"])
    results: list[WarehouseTargetResult] = []

    for pathology, csv_path in mutated_files.items():
        t0 = time.perf_counter()
        con = sqlite3.connect(":memory:")
        try:
            con.execute(
                """
                CREATE TABLE sales (
                    Order_ID INTEGER,
                    Product TEXT,
                    Quantity_Ordered INTEGER,
                    Price_Each REAL,
                    Order_Date TEXT,
                    Purchase_Address TEXT
                )
                """
            )
            with csv_path.open("r", encoding="utf-8") as f:
                reader = csv.reader(f)
                _ = next(reader, None)
                batch = [
                    tuple(None if cell == "" else cell for cell in row)
                    for row in reader
                    if len(row) == 6
                ]
            con.executemany("INSERT INTO sales VALUES (?, ?, ?, ?, ?, ?)", batch)

            rows_loaded = int(con.execute("SELECT COUNT(*) FROM sales").fetchone()[0])
            null_oids = int(con.execute("SELECT COUNT(*) FROM sales WHERE Order_ID IS NULL").fetchone()[0])
            inline_hdrs = int(con.execute("SELECT COUNT(*) FROM sales WHERE Product = 'Product'").fetchone()[0])
            distinct_years = int(
                con.execute(
                    "SELECT COUNT(DISTINCT substr(Order_Date, 1, 4)) FROM sales WHERE Order_Date GLOB '[0-9][0-9][0-9][0-9]-*'"
                ).fetchone()[0]
            )
            rev_val = con.execute(
                "SELECT SUM(CAST(Quantity_Ordered AS REAL) * CAST(Price_Each AS REAL)) FROM sales WHERE Product != 'Product'"
            ).fetchone()[0]
            drift_dec = abs(gt_rev - Decimal(f"{float(rev_val):.2f}")) if rev_val is not None else None
            outcome = _classify_outcome(
                pathology, None, null_oids, inline_hdrs, distinct_years, base_years, drift_dec
            )
            results.append(
                WarehouseTargetResult(
                    warehouse="SQLite3",
                    pathology=pathology,
                    status="EXECUTED",
                    outcome=outcome,
                    rows_loaded=rows_loaded,
                    null_order_ids=null_oids,
                    inline_headers_loaded=inline_hdrs,
                    distinct_years=distinct_years,
                    drift_usd=f"{drift_dec:.2f}" if drift_dec is not None else None,
                    elapsed_ms=round((time.perf_counter() - t0) * 1000, 2),
                    detail="SQLite dynamic type affinity silently accepted mismatched types into INTEGER/REAL columns.",
                )
            )
        except Exception as exc:
            results.append(
                WarehouseTargetResult(
                    warehouse="SQLite3",
                    pathology=pathology,
                    status="EXECUTED",
                    outcome="LOUD_REFUSAL",
                    rows_loaded=0,
                    null_order_ids=0,
                    inline_headers_loaded=0,
                    distinct_years=0,
                    drift_usd=None,
                    elapsed_ms=round((time.perf_counter() - t0) * 1000, 2),
                    detail=f"{type(exc).__name__}: {str(exc)[:140]}",
                )
            )
        finally:
            con.close()
    return results


def build_warehouse_copy_contracts() -> dict[str, dict[str, str]]:
    """Generate parameterized strict-schema COPY/LOAD contracts for PostgreSQL, ClickHouse, Snowflake & BigQuery."""
    return {
        "postgresql": {
            "ddl": (
                "CREATE TEMP TABLE silentdrift_stage ("
                "Order_ID INTEGER NOT NULL, Product TEXT NOT NULL, "
                "Quantity_Ordered SMALLINT NOT NULL, Price_Each NUMERIC(12,2) NOT NULL, "
                "Order_Date TIMESTAMP NOT NULL, Purchase_Address TEXT NOT NULL);"
            ),
            "load_cmd": "COPY silentdrift_stage FROM STDIN WITH (FORMAT csv, HEADER true);",
            "env_var": "SILENTDRIFT_PG_DSN",
        },
        "clickhouse": {
            "ddl": (
                "CREATE TABLE silentdrift_stage ("
                "Order_ID Int64, Product String, Quantity_Ordered UInt16, "
                "Price_Each Decimal(12,2), Order_Date DateTime, Purchase_Address String"
                ") ENGINE = MergeTree ORDER BY (Order_Date, Order_ID);"
            ),
            "load_cmd": "INSERT INTO silentdrift_stage FORMAT CSVWithNames",
            "env_var": "SILENTDRIFT_CLICKHOUSE_URL",
        },
        "snowflake": {
            "ddl": (
                "CREATE OR REPLACE TEMP TABLE silentdrift_stage ("
                "Order_ID NUMBER(10,0) NOT NULL, Product VARCHAR NOT NULL, "
                "Quantity_Ordered NUMBER(5,0) NOT NULL, Price_Each NUMBER(12,2) NOT NULL, "
                "Order_Date TIMESTAMP_NTZ NOT NULL, Purchase_Address VARCHAR NOT NULL);"
            ),
            "load_cmd": "COPY INTO silentdrift_stage FROM @stage FILE_FORMAT=(TYPE=CSV SKIP_HEADER=1) ON_ERROR='ABORT_STATEMENT';",
            "env_var": "SILENTDRIFT_SNOWFLAKE_DSN",
        },
        "bigquery": {
            "ddl": (
                "CREATE TEMP TABLE silentdrift_stage ("
                "Order_ID INT64 NOT NULL, Product STRING NOT NULL, "
                "Quantity_Ordered INT64 NOT NULL, Price_Each NUMERIC NOT NULL, "
                "Order_Date DATETIME NOT NULL, Purchase_Address STRING NOT NULL);"
            ),
            "load_cmd": "bq load --source_format=CSV --skip_leading_rows=1 --max_bad_records=0 dataset.silentdrift_stage file.csv",
            "env_var": "SILENTDRIFT_BQ_PROJECT",
        },
    }


def run_postgres_copy_target(
    mutated_files: dict[str, Path], dsn: str | None = None
) -> list[WarehouseTargetResult]:
    """Execute live PostgreSQL COPY chaos benchmark if SILENTDRIFT_PG_DSN and psycopg are available."""
    conn_str = dsn or os.getenv("SILENTDRIFT_PG_DSN")
    if not conn_str:
        return [
            WarehouseTargetResult(
                warehouse="PostgreSQL",
                pathology=p,
                status="SKIPPED_NO_CONNECTION",
                outcome="SKIPPED",
                rows_loaded=0,
                null_order_ids=0,
                inline_headers_loaded=0,
                distinct_years=0,
                drift_usd=None,
                elapsed_ms=0.0,
                detail="Set SILENTDRIFT_PG_DSN to execute live PostgreSQL COPY target.",
            )
            for p in mutated_files
        ]
    try:
        import psycopg  # type: ignore[import-not-found]
    except ImportError:
        return [
            WarehouseTargetResult(
                warehouse="PostgreSQL",
                pathology=p,
                status="SKIPPED_NO_CONNECTION",
                outcome="SKIPPED",
                rows_loaded=0,
                null_order_ids=0,
                inline_headers_loaded=0,
                distinct_years=0,
                drift_usd=None,
                elapsed_ms=0.0,
                detail="Install psycopg[binary] to run live PostgreSQL COPY target.",
            )
            for p in mutated_files
        ]

    gt_rev, _, base_years = _ground_truth_revenue(mutated_files["clean_golden"])
    results: list[WarehouseTargetResult] = []
    contract = build_warehouse_copy_contracts()["postgresql"]
    with psycopg.connect(conn_str, autocommit=True) as con:
        for pathology, csv_path in mutated_files.items():
            t0 = time.perf_counter()
            try:
                with con.cursor() as cur:
                    cur.execute("DROP TABLE IF EXISTS pg_temp.silentdrift_stage;")
                    cur.execute(contract["ddl"])
                    with cur.copy(contract["load_cmd"]) as copy:
                        with csv_path.open("rb") as fh:
                            while True:
                                chunk = fh.read(1_048_576)
                                if not chunk:
                                    break
                                copy.write(chunk)
                    cur.execute("SELECT COUNT(*) FROM silentdrift_stage;")
                    rows_loaded = int(cur.fetchone()[0])
                    cur.execute("SELECT COUNT(DISTINCT EXTRACT(YEAR FROM Order_Date)) FROM silentdrift_stage;")
                    distinct_years = int(cur.fetchone()[0])
                    cur.execute("SELECT SUM(Quantity_Ordered * Price_Each) FROM silentdrift_stage;")
                    rev_raw = cur.fetchone()[0]
                    rev_dec = Decimal("0.00") if rev_raw is None else Decimal(str(rev_raw))
                    drift_dec = abs(gt_rev - rev_dec)
                    outcome = _classify_outcome(pathology, None, 0, 0, distinct_years, base_years, drift_dec)
                    results.append(
                        WarehouseTargetResult(
                            warehouse="PostgreSQL",
                            pathology=pathology,
                            status="EXECUTED",
                            outcome=outcome,
                            rows_loaded=rows_loaded,
                            null_order_ids=0,
                            inline_headers_loaded=0,
                            distinct_years=distinct_years,
                            drift_usd=f"{drift_dec:.2f}",
                            elapsed_ms=round((time.perf_counter() - t0) * 1000, 2),
                            detail="Live PostgreSQL COPY executed.",
                        )
                    )
            except Exception as exc:
                results.append(
                    WarehouseTargetResult(
                        warehouse="PostgreSQL",
                        pathology=pathology,
                        status="EXECUTED",
                        outcome="LOUD_REFUSAL",
                        rows_loaded=0,
                        null_order_ids=0,
                        inline_headers_loaded=0,
                        distinct_years=0,
                        drift_usd=None,
                        elapsed_ms=round((time.perf_counter() - t0) * 1000, 2),
                        detail=f"{type(exc).__name__}: {str(exc)[:140]}",
                    )
                )
    return results


def export_warehouse_results(results: list[WarehouseTargetResult]) -> list[dict[str, Any]]:
    return [asdict(r) for r in results]
