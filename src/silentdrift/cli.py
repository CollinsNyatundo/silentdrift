"""Command-line interface for SilentDrift (v0.4.0)."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

import polars as pl
import uvicorn

from silentdrift import __version__
from silentdrift.bak_extractor import extract_sale_2019_bak
from silentdrift.chaos_benchmark import run_chaos_benchmark
from silentdrift.firewall import (
    TIER_3_HARD_REFUSAL,
    ColumnMapping,
    SilentDriftFirewall,
    resolve_columns,
)
from silentdrift.mutator import generate_chaos_suite
from silentdrift.pk_recovery import recover_primary_keys
from silentdrift.registry import PathologyRegistry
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
        description="SilentDrift: Financial & ML Data-Integrity Firewall, PK Recovery & Chaos Benchmark",
    )
    parser.add_argument("--version", action="version", version=f"silentdrift {__version__}")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_ext = sub.add_parser("extract", help="Extract Decimal-exact golden ledger from SQL Server .bak")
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
    p_val.add_argument("--registry", type=Path, default=None)
    p_val.add_argument("--fail-on-refusal", action="store_true")

    p_ci = sub.add_parser("ci-gate", help="GitHub Actions PR gate emitting step summary & action outputs")
    p_ci.add_argument("csv_path", type=Path)
    p_ci.add_argument("--name", type=str, default="ci-dataset")
    p_ci.add_argument("--registry", type=Path, default=None)
    p_ci.add_argument("--fail-on-refusal", action="store_true")

    p_pk = sub.add_parser("recover-keys", help="Run 3-tier formal primary-key recovery on DDMMYY-corrupted CSV")
    p_pk.add_argument("csv_path", type=Path)
    p_pk.add_argument("--id-col", type=str, default="Order_ID")
    p_pk.add_argument("--date-col", type=str, default="Order_Date")
    p_pk.add_argument("--address-col", type=str, default="Purchase_Address")

    p_reg = sub.add_parser("registry", help="Inspect or export the Community Pathology Registry")
    p_reg.add_argument("--export", type=Path, default=None)

    p_key = sub.add_parser("create-key", help="Mint a scoped high-entropy API key (stored hashed in SQLite)")
    p_key.add_argument("--db", type=Path, default=Path("data/silentdrift_audit.db"))
    p_key.add_argument("--scopes", type=str, default="validate:write,receipts:read,benchmark:read,metrics:read")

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

    if args.cmd in ("validate", "ci-gate"):
        raw = args.csv_path.read_bytes()
        mapping = (
            ColumnMapping(
                id_col=args.id_col,
                price_col=args.price_col,
                date_col=args.date_col,
                address_col=args.address_col,
            )
            if args.cmd == "validate"
            else None
        )
        fw = SilentDriftFirewall(actor_key_prefix="github-action" if args.cmd == "ci-gate" else "cli-local", column_mapping=mapping)
        df = pl.read_csv(raw, infer_schema=False, ignore_errors=False, null_values=["", "NULL", "null", "NaN"])
        receipt = fw.evaluate_dataframe(df, dataset_name=args.name or args.csv_path.stem, raw_bytes=raw)
        out_dict = receipt.to_dict()

        if args.registry is not None:
            reg = PathologyRegistry.from_json(args.registry)
            resolved = resolve_columns(df, mapping)
            custom_findings = reg.evaluate_custom_rules(df, resolved)
            out_dict["registry_findings"] = [f.__dict__ for f in custom_findings]

        if args.cmd == "ci-gate":
            gh_out = os.getenv("GITHUB_OUTPUT")
            if gh_out:
                with Path(gh_out).open("a", encoding="utf-8") as fh:
                    fh.write(f"tier={receipt.adjudication_tier}\n")
                    fh.write(f"authenticity_score={receipt.authenticity_score}\n")
                    fh.write(f"receipt_sha256={receipt.receipt_sha256}\n")
            gh_sum = os.getenv("GITHUB_STEP_SUMMARY")
            if gh_sum:
                md = (
                    f"## SilentDrift CI Gate — `{receipt.dataset_name}`\n\n"
                    f"- **Tier:** `{receipt.adjudication_tier}`\n"
                    f"- **Authenticity Score:** `{receipt.authenticity_score}`\n"
                    f"- **Rows:** `{receipt.row_count:,d}`\n"
                    f"- **Receipt SHA-256:** `{receipt.receipt_sha256}`\n"
                )
                with Path(gh_sum).open("a", encoding="utf-8") as fh:
                    fh.write(md)

        print(json.dumps(out_dict, indent=2))
        if args.fail_on_refusal and receipt.adjudication_tier == TIER_3_HARD_REFUSAL:
            return 2
        return 0

    if args.cmd == "recover-keys":
        df = pl.read_csv(args.csv_path, infer_schema=False, null_values=["", "NULL", "null", "NaN"])
        summary = recover_primary_keys(
            df.to_dicts(), id_col=args.id_col, date_col=args.date_col, address_col=args.address_col
        )
        print(
            json.dumps(
                {
                    "total_rows": summary.total_rows,
                    "anchor_rows": summary.anchor_rows,
                    "tier1_deterministic": summary.tier1_deterministic,
                    "tier2_probabilistic": summary.tier2_probabilistic,
                    "tier3_hard_refusal": summary.tier3_hard_refusal,
                },
                indent=2,
            )
        )
        return 0

    if args.cmd == "registry":
        reg = PathologyRegistry()
        if args.export is not None:
            reg.to_json(args.export)
            print(f"Exported {len(reg.signatures)} signatures to {args.export}")
        else:
            print(json.dumps(reg.list_summary(), indent=2))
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
