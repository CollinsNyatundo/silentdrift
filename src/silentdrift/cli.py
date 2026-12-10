"""Command-line interface for SilentDrift."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import polars as pl
import uvicorn

from silentdrift import __version__
from silentdrift.bak_extractor import extract_sale_2019_bak
from silentdrift.chaos_benchmark import run_chaos_benchmark
from silentdrift.firewall import TIER_3_HARD_REFUSAL, ColumnMapping, SilentDriftFirewall
from silentdrift.mutator import generate_chaos_suite
from silentdrift.storage import AuditStore


def _build_builtin_golden(rows: int = 25000) -> pl.DataFrame:
    """Deterministic zero-config financial ledger so `silentdrift benchmark` works out-of-the-box."""
    cities = [
        ("San Francisco", "CA", "94016"),
        ("Los Angeles", "CA", "90001"),
        ("New York City", "NY", "10001"),
        ("Boston", "MA", "02215"),
        ("Atlanta", "GA", "30301"),
        ("Dallas", "TX", "75001"),
    ]
    skus = [
        ("Macbook Pro Laptop", "1700.00"),
        ("ThinkPad Laptop", "999.99"),
        ("iPhone", "700.00"),
        ("USB-C Charging Cable", "11.95"),
        ("AAA Batteries (4-pack)", "2.99"),
    ]
    records = []
    for i in range(rows):
        c, st, z = cities[i % len(cities)]
        prod, price = skus[i % len(skus)]
        records.append(
            {
                "Order_ID": 150502 + i,
                "Product": prod,
                "Quantity_Ordered": 1 + (i % 3),
                "Price_Each": price,
                "Order_Date": f"2019-{(i % 12) + 1:02d}-{(i % 28) + 1:02d} {(i % 24):02d}:15:00",
                "Purchase_Address": f"{100 + (i % 900)} {(i % 48) + 1}th St, {c}, {st} {z}",
            }
        )
    return pl.DataFrame(records)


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
    p_bench.add_argument("--golden", type=Path, default=None, help="Optional golden Parquet path; uses built-in 25k ledger if omitted")
    p_bench.add_argument("--mutated-dir", type=Path, default=Path("data/mutated"))
    p_bench.add_argument("--out-scorecard", type=Path, default=Path("benchmarks/latest_scorecard.json"))
    p_bench.add_argument("--rows", type=int, default=25000)

    p_val = sub.add_parser("validate", help="Evaluate any CSV file through the O(N) Data-Forensics Firewall")
    p_val.add_argument("csv_path", type=Path)
    p_val.add_argument("--name", type=str, default=None)
    p_val.add_argument("--id-col", type=str, default=None)
    p_val.add_argument("--price-col", type=str, default=None)
    p_val.add_argument("--date-col", type=str, default=None)
    p_val.add_argument("--address-col", type=str, default=None)
    p_val.add_argument("--fail-on-refusal", action="store_true")

    p_key = sub.add_parser("create-key", help="Mint a scoped high-entropy API key (stored hashed in SQLite)")
    p_key.add_argument("--db", type=Path, default=Path("data/silentdrift_audit.db"))
    p_key.add_argument("--scopes", type=str, default="validate:write,receipts:read,benchmark:read")

    p_srv = sub.add_parser("serve", help="Run the hardened FastAPI pre-ingestion firewall sidecar")
    p_srv.add_argument("--host", type=str, default="127.0.0.1")
    p_srv.add_argument("--port", type=int, default=8000)

    args = parser.parse_args(argv)

    if args.cmd == "extract":
        _, report = extract_sale_2019_bak(
            args.bak_path, out_parquet=args.out_parquet, out_report_json=args.out_report
        )
        print(json.dumps(report.__dict__, indent=2))
        return 0

    if args.cmd == "benchmark":
        if args.golden is not None and args.golden.exists():
            df = pl.read_parquet(args.golden)
        else:
            df = _build_builtin_golden(rows=args.rows)
        mutated = generate_chaos_suite(df, args.mutated_dir, sample_rows=args.rows, seed=42)
        sc = run_chaos_benchmark(mutated, out_scorecard_json=args.out_scorecard)
        print(json.dumps(sc["engine_summary"], indent=2))
        return 0

    if args.cmd == "validate":
        raw = args.csv_path.read_bytes()
        mapping = ColumnMapping(
            id_col=args.id_col,
            price_col=args.price_col,
            date_col=args.date_col,
            address_col=args.address_col,
        )
        fw = SilentDriftFirewall(actor_key_prefix="cli-local", column_mapping=mapping)
        receipt = fw.evaluate_csv_bytes(raw, dataset_name=args.name or args.csv_path.stem)
        print(json.dumps(receipt.to_dict(), indent=2))
        if args.fail_on_refusal and receipt.adjudication_tier == TIER_3_HARD_REFUSAL:
            return 2
        return 0

    if args.cmd == "create-key":
        store = AuditStore(args.db)
        scopes = [s.strip() for s in args.scopes.split(",") if s.strip()]
        raw_key, prefix = store.create_api_key(scopes)
        print(
            json.dumps(
                {
                    "api_key": raw_key,
                    "key_prefix": prefix,
                    "scopes": scopes,
                    "warning": "Store this key securely now; only its SHA-256 hash is persisted.",
                },
                indent=2,
            )
        )
        return 0

    if args.cmd == "serve":
        uvicorn.run("silentdrift.api.app:app", host=args.host, port=args.port, reload=False)
        return 0

    return 1


if __name__ == "__main__":
    sys.exit(main())
