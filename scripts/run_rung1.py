"""Execute Rung 1: Extract golden ledger from Sale_2019.bak and run Chaos Benchmark."""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from silentdrift.bak_extractor import extract_sale_2019_bak
from silentdrift.chaos_benchmark import run_chaos_benchmark
from silentdrift.mutator import generate_chaos_suite


def main() -> None:
    parser = argparse.ArgumentParser(description="Extract golden ledger from a SQL Server .bak and run Chaos Benchmark.")
    parser.add_argument(
        "--bak-path",
        type=Path,
        default=Path(os.environ["SILENTDRIFT_BAK_PATH"]) if "SILENTDRIFT_BAK_PATH" in os.environ else None,
        help="Path to Sale_2019.bak (or set SILENTDRIFT_BAK_PATH env var).",
    )
    args = parser.parse_args()
    if args.bak_path is None or not args.bak_path.is_file():
        print("Error: Provide --bak-path <path/to/Sale_2019.bak> or set SILENTDRIFT_BAK_PATH.", file=sys.stderr)
        sys.exit(2)

    root = Path(__file__).resolve().parent.parent
    df, report = extract_sale_2019_bak(
        args.bak_path,
        out_parquet=root / "data/golden_sales_2019.parquet",
        out_report_json=root / "benchmarks/bak_forensic_report.json",
    )
    print("=== BAK EXTRACTION ===")
    print(
        f"Valid rows: {report.valid_sales_rows:,d} | "
        f"Exact Decimal Rev: ${report.exact_decimal_revenue_usd} | "
        f"Raw Float Rev: ${report.raw_float_revenue_usd} | "
        f"Float32 Drift: ${report.float32_drift_usd} ({report.float32_drift_bps} bps)"
    )

    mutated = generate_chaos_suite(df, root / "data/mutated", sample_rows=185950, seed=42)
    sc = run_chaos_benchmark(mutated, out_scorecard_json=root / "benchmarks/latest_scorecard.json")

    print("\n=== ENGINE SUMMARY (FULL 185,950-ROW CHAOS SUITE) ===")
    for eng, s in sc["engine_summary"].items():
        print(
            f"  {eng:8s} | silent_corruptions={s['silent_corruptions']}/5 | "
            f"loud_refusals={s['loud_refusals']}/5 | "
            f"silent_rate={s['silent_failure_rate'] * 100:.0f}%"
        )

    print("\n=== MATRIX DETAILS ===")
    for row in sc["matrix"]:
        if row["pathology"] == "clean_golden":
            continue
        print(
            f"{row['engine']:7s} | {row['pathology']:26s} | {row['outcome']:17s} | "
            f"rows={row['rows_loaded']:6d} | null_oid={row['null_order_ids']:6d} | "
            f"hdrs={row['inline_headers_loaded']:3d} | yrs={row['distinct_years']:2d} | "
            f"drift=${row['drift_usd']} | dtype={row['inferred_order_id_dtype']:10s} | {row['elapsed_ms']}ms"
        )


if __name__ == "__main__":
    main()
