"""Command-line interface for SilentDrift."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import polars as pl

from silentdrift import __version__
from silentdrift.bak_extractor import extract_sale_2019_bak
from silentdrift.chaos_benchmark import run_chaos_benchmark
from silentdrift.firewall import TIER_3_HARD_REFUSAL, SilentDriftFirewall
from silentdrift.mutator import generate_chaos_suite


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="silentdrift",
        description="SilentDrift: Financial & ML Data-Integrity Firewall and Chaos Benchmark",
    )
    parser.add_argument("--version", action="version", version=f"silentdrift {__version__}")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_ext = sub.add_parser("extract", help="Extract Decimal-exact golden ledger from uncompressed SQL Server .bak")
    p_ext.add_argument("bak_path", type=Path)
    p_ext.add_argument("--out-parquet", type=Path, default=Path("data/golden_sales_2019.parquet"))
    p_ext.add_argument("--out-report", type=Path, default=Path("benchmarks/bak_forensic_report.json"))

    p_bench = sub.add_parser("benchmark", help="Run DuckDB vs Polars vs Pandas Silent-Corruption Chaos Benchmark")
    p_bench.add_argument("--golden", type=Path, default=Path("data/golden_sales_2019.parquet"))
    p_bench.add_argument("--mutated-dir", type=Path, default=Path("data/mutated"))
    p_bench.add_argument("--out-scorecard", type=Path, default=Path("benchmarks/latest_scorecard.json"))
    p_bench.add_argument("--rows", type=int, default=185950)

    p_val = sub.add_parser("validate", help="Evaluate a CSV file through the O(N) Data-Forensics Firewall")
    p_val.add_argument("csv_path", type=Path)
    p_val.add_argument("--name", type=str, default=None)
    p_val.add_argument("--fail-on-refusal", action="store_true")

    args = parser.parse_args(argv)

    if args.cmd == "extract":
        _, report = extract_sale_2019_bak(
            args.bak_path, out_parquet=args.out_parquet, out_report_json=args.out_report
        )
        print(json.dumps(report.__dict__, indent=2))
        return 0

    if args.cmd == "benchmark":
        df = pl.read_parquet(args.golden)
        mutated = generate_chaos_suite(df, args.mutated_dir, sample_rows=args.rows, seed=42)
        sc = run_chaos_benchmark(mutated, out_scorecard_json=args.out_scorecard)
        print(json.dumps(sc["engine_summary"], indent=2))
        return 0

    if args.cmd == "validate":
        raw = args.csv_path.read_bytes()
        fw = SilentDriftFirewall(actor_key_prefix="cli-local")
        receipt = fw.evaluate_csv_bytes(raw, dataset_name=args.name or args.csv_path.stem)
        print(json.dumps(receipt.to_dict(), indent=2))
        if args.fail_on_refusal and receipt.adjudication_tier == TIER_3_HARD_REFUSAL:
            return 2
        return 0

    return 1


if __name__ == "__main__":
    sys.exit(main())
