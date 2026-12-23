"""Command-line interface for SilentDrift (v1.2.0) with lazy optional-extra dispatch."""

from __future__ import annotations

import argparse
import importlib
import json
import os
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import polars as pl

from silentdrift import __version__, licensing
from silentdrift.attestation import compute_file_manifest
from silentdrift.bak_extractor import extract_sale_2019_bak
from silentdrift.baseline import BaselineBundle, compute_schema_hash
from silentdrift.csv_io import validate_column_names
from silentdrift.firewall import (
    TIER_3_HARD_REFUSAL,
    ColumnMapping,
    DetectorFinding,
    FirewallPolicy,
    SilentDriftFirewall,
    resolve_columns,
)
from silentdrift.lakehouse._streaming import (
    LakehouseGateResult,
    MemoryBudgetExceededError,
    _iter_csv_byte_chunks,
    audit_files_streaming,
)
from silentdrift.lakehouse._uris import is_remote_uri
from silentdrift.mutator import generate_chaos_suite
from silentdrift.pk_recovery import recover_primary_keys
from silentdrift.registry import PathologyRegistry
from silentdrift.storage import AuditStore

EXIT_OK = 0
EXIT_RUNTIME_ERROR = 1
EXIT_HARD_REFUSAL = 2
EXIT_UNLICENSED = 4
EXIT_CONFIG_MISSING_EXTRA = 78
AUTO_STREAM_FILE_BYTES = 64 * 1024 * 1024


def _require_extra(module_name: str, extra_name: str) -> Any | None:
    try:
        return importlib.import_module(module_name)
    except ImportError:
        print(
            f"Missing optional dependency '{module_name}'. "
            f'Install with: pip install "silentdrift[{extra_name}]"',
            file=sys.stderr,
        )
        return None


def _parse_storage_options(raw: str | None) -> dict[str, Any] | None:
    """Load optional object-store credentials/settings from a JSON file path or JSON literal."""
    if raw is None:
        return None
    cand = Path(raw)
    text = cand.read_text(encoding="utf-8") if cand.is_file() else raw
    loaded = json.loads(text)
    if not isinstance(loaded, dict):
        raise ValueError("--storage-options must decode to a JSON object.")
    return loaded


def _explain_read_failure(target: Path | str, exc: BaseException, args: argparse.Namespace) -> DetectorFinding | None:
    """Turn a parse failure of a local file into an ``input_unreadable`` finding, or None."""
    if isinstance(exc, MemoryBudgetExceededError):
        return None
    from silentdrift.unreadable import classify_read_failure

    return classify_read_failure(
        target,
        exc,
        encoding=str(getattr(args, "encoding", "utf8") or "utf8"),
        delimiter=str(getattr(args, "delimiter", ",") or ","),
    )


def _is_parquet_target(target: str) -> bool:
    return target.lower().split("?")[0].endswith(".parquet")


def _load_dataset_frame(
    path: Path | str,
    *,
    delimiter: str = ",",
    encoding: str = "utf8",
    comment_prefix: str | None = None,
    storage_options: dict[str, Any] | None = None,
    max_cell_bytes: int | None = None,
    has_header: bool = True,
    column_names: Sequence[str] | None = None,
) -> pl.DataFrame:
    validate_column_names(column_names, has_header)
    target_str = str(path)
    if target_str.lower().split("?")[0].endswith(".parquet"):
        return pl.read_parquet(target_str, storage_options=storage_options)
    chunks = list(
        _iter_csv_byte_chunks(
            path,
            max_memory_mb=256,
            delimiter=delimiter,
            encoding=encoding,
            comment_prefix=comment_prefix,
            storage_options=storage_options,
            max_cell_bytes=max_cell_bytes,
            has_header=has_header,
            column_names=column_names,
        )
    )
    if chunks:
        return chunks[0] if len(chunks) == 1 else pl.concat(chunks, how="diagonal_relaxed")
    return pl.DataFrame()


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


def _add_header_flags(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--no-header",
        action="store_true",
        help="The CSV has no header row: read the first line as data (columns are named column_0.. "
        "unless --column-names is given)",
    )
    parser.add_argument(
        "--column-names",
        type=str,
        default=None,
        help="Comma-separated column names for a headerless CSV (requires --no-header)",
    )


def _parse_column_names(args: argparse.Namespace) -> list[str] | None:
    raw = getattr(args, "column_names", None)
    names = [c.strip() for c in raw.split(",")] if raw else None
    validate_column_names(names, has_header=not getattr(args, "no_header", False))
    return names


def _add_validation_flags(
    parser: argparse.ArgumentParser,
    *,
    default_max_memory_mb: int | None = None,
) -> None:
    parser.add_argument("--policy", type=Path, default=None)
    parser.add_argument("--baseline", type=Path, default=None)
    parser.add_argument("--sign-key", type=Path, default=None)
    parser.add_argument("--out-attestation", type=Path, default=None)
    parser.add_argument("--out-metadata", type=Path, default=None)
    parser.add_argument("--strict-taint", action="store_true")
    parser.add_argument("--taint-exit-code", type=int, default=0)
    parser.add_argument(
        "--max-memory-mb",
        type=int,
        default=default_max_memory_mb,
        help="Stream input under this RAM ceiling in MB (auto-enabled at 256 MB for files >=64 MB)",
    )
    parser.add_argument(
        "--max-cell-bytes",
        type=int,
        default=None,
        help="Maximum bytes allowed for a single multi-line quoted CSV record (default: min(2*budget, 64MB))",
    )
    parser.add_argument(
        "--ml-baseline",
        type=Path,
        default=None,
        help="Optional PII-scrubbed baseline_sample.parquet for silentdrift[ml] 3-fold C2ST & bivariate drift",
    )
    parser.add_argument("--delimiter", type=str, default=",", help="CSV field delimiter (default: ',')")
    parser.add_argument(
        "--encoding",
        type=str,
        default="utf8",
        help="CSV character encoding (e.g. utf8, latin1, cp1252, utf-16)",
    )
    parser.add_argument("--comment-prefix", type=str, default=None, help="Skip CSV lines starting with prefix")
    parser.add_argument(
        "--storage-options",
        type=str,
        default=None,
        help="JSON object or file path with object-store options for s3://, gs://, abfs://, memory:// URIs",
    )
    parser.add_argument(
        "--license-key",
        type=str,
        default=None,
        help="Commercial license key or SD1 offline token (prefer the SILENTDRIFT_LICENSE_KEY env variable)",
    )
    parser.add_argument(
        "--require-commercial",
        action="store_true",
        help=f"Exit {EXIT_UNLICENSED} before auditing unless a commercial license is verified",
    )
    parser.add_argument(
        "--license-offline",
        action="store_true",
        help="Never contact Polar; rely on a recent cached verification or an SD1 offline token",
    )


def _resolve_cli_license(args: argparse.Namespace) -> licensing.LicenseStatus | int:
    """Resolve the run's license, record it for attestations, or return the exit code to stop with."""
    key = args.license_key or os.getenv("SILENTDRIFT_LICENSE_KEY")
    try:
        status = licensing.resolve_license(key, offline=args.license_offline)
    except licensing.LicenseConfigError as exc:
        print(f"License error: {exc}", file=sys.stderr)
        return EXIT_CONFIG_MISSING_EXTRA if exc.missing_extra else EXIT_RUNTIME_ERROR
    licensing.set_current_license(status)
    if key:
        print(f"SilentDrift license: {status.mode} ({status.detail})", file=sys.stderr)
    if args.require_commercial and not status.commercial:
        print(
            f"A commercial license is required (--require-commercial) but this run is {status.mode}: "
            f"{status.detail}. Set SILENTDRIFT_LICENSE_KEY to your Polar license key; see COMMERCIAL-LICENSE.md.",
            file=sys.stderr,
        )
        return EXIT_UNLICENSED
    return status


def main(argv: list[str] | None = None) -> int:
    """Run the CLI. The run's license is cleared afterwards so later library calls never inherit it."""
    try:
        return _main(argv)
    finally:
        licensing.set_current_license(None)


def _main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="silentdrift",
        description="SilentDrift: Financial & ML Data-Integrity Firewall, DSSE Attestations & Chaos Benchmark",
    )
    parser.add_argument("--version", action="version", version=f"silentdrift {__version__}")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_ext = sub.add_parser("extract", help="Extract Decimal-exact golden ledger from SQL Server .bak")
    p_ext.add_argument("bak_path", type=Path)
    p_ext.add_argument("--out-parquet", type=Path, default=Path("data/golden_sales_2019.parquet"))
    p_ext.add_argument("--out-report", type=Path, default=Path("benchmarks/bak_forensic_report.json"))

    p_bench = sub.add_parser("benchmark", help="Run Cross-Engine Silent-Corruption Chaos Benchmark")
    p_bench.add_argument("--golden", type=Path, default=None, help="Optional golden Parquet path; uses built-in 25k ledger if omitted")
    p_bench.add_argument("--mutated-dir", type=Path, default=Path("data/mutated"))
    p_bench.add_argument("--out-scorecard", type=Path, default=Path("benchmarks/latest_scorecard.json"))
    p_bench.add_argument("--rows", type=int, default=25000)
    p_bench.add_argument(
        "--engine",
        type=str,
        default="legacy",
        choices=["legacy", "all", "duckdb", "polars", "pandas", "datafusion", "sqlite"],
        help="Target engine(s): legacy (duckdb,polars,pandas), all (5 engines), or single isolated engine",
    )

    p_val = sub.add_parser("validate", help="Evaluate any CSV or Parquet file (local or URI) through the O(N) Data-Forensics Firewall")
    p_val.add_argument("csv_path", type=str)
    p_val.add_argument("--name", type=str, default=None)
    p_val.add_argument("--id-col", type=str, default=None)
    p_val.add_argument("--price-col", type=str, default=None)
    p_val.add_argument("--date-col", type=str, default=None)
    p_val.add_argument("--address-col", type=str, default=None)
    p_val.add_argument("--registry", type=Path, default=None)
    p_val.add_argument("--fail-on-refusal", action="store_true")
    _add_validation_flags(p_val)
    _add_header_flags(p_val)

    p_ci = sub.add_parser("ci-gate", help="GitHub Actions PR gate emitting step summary & action outputs")
    p_ci.add_argument("csv_path", type=str)
    p_ci.add_argument("--name", type=str, default="ci-dataset")
    p_ci.add_argument("--id-col", type=str, default=None)
    p_ci.add_argument("--price-col", type=str, default=None)
    p_ci.add_argument("--date-col", type=str, default=None)
    p_ci.add_argument("--address-col", type=str, default=None)
    p_ci.add_argument("--registry", type=Path, default=None)
    p_ci.add_argument(
        "--fail-on-refusal",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Exit 2 on TIER_3_HARD_REFUSAL (default: enabled for ci-gate; pass --no-fail-on-refusal for advisory mode)",
    )
    _add_validation_flags(p_ci)
    _add_header_flags(p_ci)

    p_base = sub.add_parser("baseline", help="Create portable 1D statistical baseline bundles (baseline.json)")
    base_sub = p_base.add_subparsers(dest="baseline_cmd", required=True)
    p_base_create = base_sub.add_parser("create", help="Build a portable baseline.json from a CSV or Parquet dataset")
    p_base_create.add_argument("dataset_path", type=Path)
    p_base_create.add_argument("--out", type=Path, required=True)
    p_base_create.add_argument("--bins", type=int, default=256)
    p_base_create.add_argument("--top-k", type=int, default=128)
    p_base_create.add_argument(
        "--include-ml-sample",
        action="store_true",
        help="Also emit a bounded PII-scrubbed baseline_sample.parquet and bind ml_sample_sha256 in baseline.json",
    )

    p_ver = sub.add_parser("verify-attestation", help="Locally verify a DSSE v1.0 Ed25519 attestation or v0.4.0 receipt")
    p_ver.add_argument("attestation_path", type=Path)
    p_ver.add_argument("target_path", type=Path)
    p_ver.add_argument("--public-key", type=Path, default=None)
    p_ver.add_argument("--policy", type=Path, default=None)
    p_ver.add_argument("--require-signed", action="store_true")

    p_gate = sub.add_parser("gate", help="Lakehouse incremental pre-commit gates (Iceberg / Delta)")
    gate_sub = p_gate.add_subparsers(dest="gate_cmd", required=True)
    p_gate_ice = gate_sub.add_parser("iceberg", help="Audit staged Apache Iceberg snapshot added_data_files")
    p_gate_ice.add_argument("table_identifier", type=str)
    p_gate_ice.add_argument("--catalog-config", type=Path, required=True)
    p_gate_ice.add_argument("--snapshot-id", type=int, default=None)
    p_gate_ice.add_argument("--branch", type=str, default=None)
    _add_validation_flags(p_gate_ice, default_max_memory_mb=1024)

    p_gate_delta = gate_sub.add_parser("delta", help="Audit Delta Lake commit version Add actions")
    p_gate_delta.add_argument("table_uri", type=str)
    p_gate_delta.add_argument("--version", type=int, required=True)
    _add_validation_flags(p_gate_delta, default_max_memory_mb=1024)

    p_gate_lance = gate_sub.add_parser("lance", help="Audit Lance incremental version fragments")
    p_gate_lance.add_argument("table_uri", type=str)
    p_gate_lance.add_argument("--version", type=int, default=None)
    _add_validation_flags(p_gate_lance, default_max_memory_mb=1024)

    p_gate_hudi = gate_sub.add_parser("hudi", help="Audit Apache Hudi CoW/MoR incremental commits (zero-JVM hudi-rs)")
    p_gate_hudi.add_argument("table_uri", type=str)
    p_gate_hudi.add_argument("--start-timestamp", type=str, default=None)
    p_gate_hudi.add_argument("--end-timestamp", type=str, default=None)
    _add_validation_flags(p_gate_hudi, default_max_memory_mb=1024)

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
        return EXIT_OK

    if args.cmd == "benchmark":
        engine_arg = args.engine
        if engine_arg == "legacy":
            target_engines: tuple[str, ...] = ("duckdb", "polars", "pandas")
        elif engine_arg == "all":
            target_engines = ("duckdb", "polars", "pandas", "datafusion", "sqlite")
        else:
            target_engines = (engine_arg,)

        for eng in target_engines:
            if eng in ("duckdb", "pandas", "datafusion"):
                if _require_extra(eng, "benchmark") is None:
                    return EXIT_CONFIG_MISSING_EXTRA

        from silentdrift.chaos_benchmark import run_chaos_benchmark

        if args.golden is not None and args.golden.exists():
            df = pl.read_parquet(args.golden)
        else:
            df = _build_builtin_golden(rows=args.rows)
        mutated = generate_chaos_suite(df, args.mutated_dir, sample_rows=args.rows, seed=42)
        sc = run_chaos_benchmark(mutated, out_scorecard_json=args.out_scorecard, engines=target_engines)
        print(json.dumps(sc["engine_summary"], indent=2))
        return EXIT_OK

    if args.cmd == "baseline" and args.baseline_cmd == "create":
        from dataclasses import replace

        from silentdrift.baseline import create_ml_baseline_sample

        df = _load_dataset_frame(args.dataset_path)
        bundle = BaselineBundle.from_dataframe(df, bins=args.bins, top_k=args.top_k)
        ml_sample_path: Path | None = None
        if args.include_ml_sample:
            sample_out = args.out.with_name(f"{args.out.stem}_sample.parquet")
            ml_sample_path, sample_sha = create_ml_baseline_sample(df, sample_out)
            bundle = replace(bundle, ml_sample_sha256=sample_sha)
        bundle.to_json(args.out)
        out_info: dict[str, Any] = {
            "out": str(args.out),
            "schema_version": bundle.schema_version,
            "schema_hash": bundle.schema_hash,
            "baseline_sha256": bundle.sha256(),
            "row_count": bundle.row_count,
            "numeric_columns": len(bundle.numeric_columns),
            "categorical_columns": len(bundle.categorical_columns),
        }
        if ml_sample_path is not None:
            out_info["ml_sample_path"] = str(ml_sample_path)
            out_info["ml_sample_sha256"] = bundle.ml_sample_sha256
        print(json.dumps(out_info, indent=2))
        return EXIT_OK

    if args.cmd == "verify-attestation":
        if args.public_key is not None:
            if _require_extra("cryptography", "crypto") is None or _require_extra("rfc8785", "crypto") is None:
                return EXIT_CONFIG_MISSING_EXTRA
        from silentdrift.attestation import verify_attestation

        expected_policy = FirewallPolicy.from_json(args.policy) if args.policy is not None else None
        result = verify_attestation(
            args.attestation_path,
            args.target_path,
            public_key_pem=args.public_key,
            expected_policy=expected_policy,
            require_signed=args.require_signed,
        )
        print(json.dumps(result.to_dict(), indent=2))
        return EXIT_OK if result.ok else EXIT_HARD_REFUSAL

    if args.cmd == "gate":
        lic = _resolve_cli_license(args)
        if isinstance(lic, int):
            return lic
        policy = FirewallPolicy.from_json(args.policy) if args.policy is not None else FirewallPolicy()
        if args.strict_taint and not policy.strict_taint:
            policy = FirewallPolicy(
                enable_benford=policy.enable_benford,
                block_float32=policy.block_float32,
                strict_taint=True,
                wasserstein_threshold=policy.wasserstein_threshold,
                psi_threshold=policy.psi_threshold,
                tvd_threshold=policy.tvd_threshold,
                benford_mad_threshold=policy.benford_mad_threshold,
            )
        baseline = BaselineBundle.from_json(args.baseline) if args.baseline is not None else None
        sign_key = args.sign_key
        if sign_key is None and os.getenv("SILENTDRIFT_SIGNING_KEY_PATH"):
            sign_key = Path(os.environ["SILENTDRIFT_SIGNING_KEY_PATH"])
        sign_key_env = os.getenv("SILENTDRIFT_SIGNING_KEY_PEM")
        resolved_sign_key: Path | str | None = sign_key if sign_key is not None else sign_key_env
        if resolved_sign_key is not None:
            if _require_extra("cryptography", "crypto") is None or _require_extra("rfc8785", "crypto") is None:
                return EXIT_CONFIG_MISSING_EXTRA

        storage_opts = _parse_storage_options(args.storage_options)
        if args.gate_cmd == "iceberg":
            if _require_extra("pyiceberg", "iceberg") is None or _require_extra("pyarrow", "iceberg") is None:
                return EXIT_CONFIG_MISSING_EXTRA
            from silentdrift.lakehouse.iceberg_gate import audit_iceberg_snapshot

            catalog_cfg = json.loads(args.catalog_config.read_text(encoding="utf-8"))
            gate_res = audit_iceberg_snapshot(
                catalog_cfg,
                args.table_identifier,
                snapshot_id=args.snapshot_id,
                branch=args.branch,
                policy=policy,
                baseline=baseline,
                sign_key_pem=resolved_sign_key,
                max_memory_mb=args.max_memory_mb,
                storage_options=storage_opts,
            )
        elif args.gate_cmd == "delta":
            if _require_extra("deltalake", "delta") is None or _require_extra("pyarrow", "delta") is None:
                return EXIT_CONFIG_MISSING_EXTRA
            from silentdrift.lakehouse.delta_gate import audit_delta_version

            gate_res = audit_delta_version(
                args.table_uri,
                args.version,
                policy=policy,
                baseline=baseline,
                sign_key_pem=resolved_sign_key,
                max_memory_mb=args.max_memory_mb,
                storage_options=storage_opts,
            )
        elif args.gate_cmd == "lance":
            if resolved_sign_key is not None or args.out_attestation is not None:
                print(
                    "Configuration error: --sign-key / --out-attestation is not supported on 'gate lance' "
                    "(ephemeral batch streams cannot be bound to persistent file manifests).",
                    file=sys.stderr,
                )
                return EXIT_RUNTIME_ERROR
            if _require_extra("lance", "lance") is None or _require_extra("pyarrow", "lance") is None:
                return EXIT_CONFIG_MISSING_EXTRA
            from silentdrift.lakehouse.lance_gate import audit_lance_version

            gate_res = audit_lance_version(
                args.table_uri,
                version=args.version,
                policy=policy,
                baseline=baseline,
                max_memory_mb=args.max_memory_mb,
            )
        elif args.gate_cmd == "hudi":
            if resolved_sign_key is not None or args.out_attestation is not None:
                print(
                    "Configuration error: --sign-key / --out-attestation is not supported on 'gate hudi' "
                    "(ephemeral batch streams cannot be bound to persistent file manifests).",
                    file=sys.stderr,
                )
                return EXIT_RUNTIME_ERROR
            if _require_extra("hudi", "hudi") is None or _require_extra("pyarrow", "hudi") is None:
                return EXIT_CONFIG_MISSING_EXTRA
            from silentdrift.lakehouse.hudi_gate import audit_hudi_incremental

            gate_res = audit_hudi_incremental(
                args.table_uri,
                start_timestamp=args.start_timestamp,
                end_timestamp=args.end_timestamp,
                policy=policy,
                baseline=baseline,
                max_memory_mb=args.max_memory_mb,
            )
        else:
            return EXIT_RUNTIME_ERROR

        out_payload: dict[str, Any] = {
            "receipt": gate_res.receipt.to_dict(),
            "audited_files": gate_res.audited_files,
            "skipped_delete_files": gate_res.skipped_delete_files,
            "metadata": gate_res.metadata,
            "license": lic.to_evidence(),
        }
        if gate_res.attestation is not None:
            if args.out_attestation is not None:
                gate_res.attestation.to_json(args.out_attestation)
            out_payload["attestation"] = gate_res.attestation.to_dict()
        if args.out_metadata is not None:
            args.out_metadata.parent.mkdir(parents=True, exist_ok=True)
            gate_meta = {**gate_res.metadata, "license": lic.to_evidence()}
            args.out_metadata.write_text(json.dumps(gate_meta, indent=2), encoding="utf-8")

        print(json.dumps(out_payload, indent=2))
        if gate_res.receipt.adjudication_tier == TIER_3_HARD_REFUSAL:
            return EXIT_HARD_REFUSAL
        if args.taint_exit_code and gate_res.receipt.tainted:
            return int(args.taint_exit_code)
        return EXIT_OK

    if args.cmd in ("validate", "ci-gate"):
        lic = _resolve_cli_license(args)
        if isinstance(lic, int):
            return lic
        try:
            policy = FirewallPolicy.from_json(args.policy) if args.policy is not None else FirewallPolicy()
            if args.strict_taint and not policy.strict_taint:
                policy = FirewallPolicy(
                    enable_benford=policy.enable_benford,
                    block_float32=policy.block_float32,
                    strict_taint=True,
                    wasserstein_threshold=policy.wasserstein_threshold,
                    psi_threshold=policy.psi_threshold,
                    tvd_threshold=policy.tvd_threshold,
                    benford_mad_threshold=policy.benford_mad_threshold,
                )
            baseline = BaselineBundle.from_json(args.baseline) if args.baseline is not None else None
            reg = PathologyRegistry.from_json(args.registry) if args.registry is not None else None
            storage_opts = _parse_storage_options(args.storage_options)
            column_names = _parse_column_names(args)
        except Exception as exc:
            print(f"Configuration error: {exc}", file=sys.stderr)
            return EXIT_RUNTIME_ERROR

        raw_target = str(args.csv_path)
        remote = is_remote_uri(raw_target)
        target_obj: Path | str = raw_target if remote else Path(raw_target)

        try:
            manifest_sha256, audited_files = compute_file_manifest([target_obj], storage_options=storage_opts)
            file_sha = str(audited_files[0]["file_sha256"])
        except Exception as exc:
            print(f"Input read error: {exc}", file=sys.stderr)
            return EXIT_RUNTIME_ERROR

        mapping = ColumnMapping(
            id_col=args.id_col,
            price_col=args.price_col,
            date_col=args.date_col,
            address_col=args.address_col,
        )
        actor_prefix = "github-action" if args.cmd == "ci-gate" else "cli-local"
        dataset_label = args.name or (
            raw_target.rstrip("/").rsplit("/", 1)[-1].rsplit(".", 1)[0]
            if remote
            else Path(raw_target).stem
        )
        should_stream = (
            remote
            or args.max_memory_mb is not None
            or Path(raw_target).stat().st_size >= AUTO_STREAM_FILE_BYTES
        )

        ml_base_df: pl.DataFrame | None = None
        if args.ml_baseline is not None:
            if _require_extra("sklearn", "ml") is None or _require_extra("scipy", "ml") is None:
                return EXIT_CONFIG_MISSING_EXTRA
            import hashlib

            try:
                ml_bytes = args.ml_baseline.read_bytes()
                if baseline is not None and baseline.ml_sample_sha256:
                    actual_sha = hashlib.sha256(ml_bytes).hexdigest()
                    if actual_sha != baseline.ml_sample_sha256:
                        print(
                            "Configuration error: --ml-baseline SHA-256 mismatch with baseline.json.",
                            file=sys.stderr,
                        )
                        return EXIT_RUNTIME_ERROR
                ml_base_df = pl.read_parquet(args.ml_baseline)
            except (OSError, ValueError, pl.exceptions.PolarsError) as exc:
                print(f"Configuration error reading --ml-baseline: {exc}", file=sys.stderr)
                return EXIT_RUNTIME_ERROR

        unreadable: DetectorFinding | None = None
        if should_stream:
            budget_mb = int(args.max_memory_mb) if args.max_memory_mb is not None else 256
            stream_res: LakehouseGateResult | None = None
            try:
                stream_res = audit_files_streaming(
                    [target_obj],
                    engine="polars",
                    table_uri=raw_target,
                    snapshot_id_or_version="file",
                    policy=policy,
                    baseline=baseline,
                    sign_key_pem=None,
                    max_memory_mb=budget_mb,
                    column_mapping=mapping,
                    actor_key_prefix=actor_prefix,
                    content_sha256_override=file_sha,
                    dataset_name_override=dataset_label,
                    registry=reg,
                    storage_options=storage_opts,
                    delimiter=args.delimiter,
                    encoding=args.encoding,
                    comment_prefix=args.comment_prefix,
                    max_cell_bytes=args.max_cell_bytes,
                    ml_baseline_df=ml_base_df,
                    has_header=not args.no_header,
                    column_names=column_names,
                )
            except (MemoryBudgetExceededError, ValueError, pl.exceptions.PolarsError) as exc:
                unreadable = _explain_read_failure(target_obj, exc, args)
                if unreadable is None:
                    print(f"Validation/streaming error: {exc}", file=sys.stderr)
                    return EXIT_RUNTIME_ERROR
            if stream_res is not None:
                receipt = stream_res.receipt
                schema_hash = str(stream_res.metadata["schema_hash"])
                out_dict = receipt.to_dict()
                if "registry_findings" in stream_res.metadata:
                    out_dict["registry_findings"] = stream_res.metadata["registry_findings"]
                if "ml_findings" in stream_res.metadata:
                    out_dict["ml_findings"] = stream_res.metadata["ml_findings"]
        else:
            loaded = True
            try:
                df = _load_dataset_frame(
                    target_obj,
                    delimiter=args.delimiter,
                    encoding=args.encoding,
                    comment_prefix=args.comment_prefix,
                    storage_options=storage_opts,
                    max_cell_bytes=args.max_cell_bytes,
                    has_header=not args.no_header,
                    column_names=column_names,
                )
            except (MemoryBudgetExceededError, ValueError, pl.exceptions.PolarsError) as exc:
                unreadable = _explain_read_failure(target_obj, exc, args)
                if unreadable is None:
                    print(f"CSV/Parquet parse error: {exc}", file=sys.stderr)
                    return EXIT_RUNTIME_ERROR
                loaded = False
            if loaded:
                schema_hash = compute_schema_hash(df)
                fw = SilentDriftFirewall(
                    actor_key_prefix=actor_prefix,
                    column_mapping=mapping,
                )
                receipt = fw.evaluate_dataframe(
                    df,
                    dataset_name=dataset_label,
                    content_sha256=file_sha,
                    policy=policy,
                    baseline=baseline,
                    csv_header_inferred=not args.no_header and not _is_parquet_target(str(target_obj)),
                )
                registry_findings_dicts: list[dict[str, Any]] | None = None
                if reg is not None:
                    resolved = resolve_columns(df, mapping)
                    custom_findings = reg.evaluate_custom_rules(df, resolved)
                    registry_findings_dicts = [f.__dict__ for f in custom_findings]
                ml_findings_dicts: list[dict[str, Any]] | None = None
                if ml_base_df is not None:
                    from dataclasses import asdict, replace

                    from silentdrift.firewall import TIER_1_DETERMINISTIC, TIER_2_PROBABILISTIC, _compute_receipt_hash
                    from silentdrift.ml_drift import evaluate_ml_drift

                    ml_findings = evaluate_ml_drift(ml_base_df, df, column_mapping=mapping)
                    ml_findings_dicts = [f.__dict__ for f in ml_findings]
                    ml_triggered = [f for f in ml_findings if f.triggered]
                    if ml_triggered:
                        new_findings = [*receipt.findings, *ml_findings]
                        new_taint_reasons = [
                            *receipt.taint_reasons,
                            *(f"{f.detector}: {f.summary}" for f in ml_triggered),
                        ]
                        new_tier = receipt.adjudication_tier
                        if policy.strict_taint:
                            new_tier = TIER_3_HARD_REFUSAL
                        elif new_tier == TIER_1_DETERMINISTIC:
                            new_tier = TIER_2_PROBABILISTIC
                        new_synth_hits = receipt.synthetic_signal_hits + len(ml_triggered)
                        new_score = round(max(0.0, receipt.authenticity_score - (len(ml_triggered) * 0.10)), 4)
                        payload_for_hash: dict[str, Any] = {
                            "schema_version": receipt.schema_version,
                            "receipt_id": receipt.receipt_id,
                            "created_at_utc": receipt.created_at_utc,
                            "actor_key_prefix": receipt.actor_key_prefix,
                            "dataset_name": receipt.dataset_name,
                            "input_sha256": receipt.input_sha256,
                            "row_count": receipt.row_count,
                            "adjudication_tier": new_tier,
                            "authenticity_score": new_score,
                            "structural_hard_hits": receipt.structural_hard_hits,
                            "synthetic_signal_hits": new_synth_hits,
                            "tainted": True,
                            "taint_reasons": new_taint_reasons,
                            "resolved_columns": receipt.resolved_columns,
                            "findings": [asdict(f) for f in new_findings],
                        }
                        receipt = replace(
                            receipt,
                            adjudication_tier=new_tier,
                            authenticity_score=new_score,
                            synthetic_signal_hits=new_synth_hits,
                            findings=new_findings,
                            tainted=True,
                            taint_reasons=new_taint_reasons,
                            receipt_sha256=_compute_receipt_hash(payload_for_hash),
                        )
                out_dict = receipt.to_dict()
                if registry_findings_dicts is not None:
                    out_dict["registry_findings"] = registry_findings_dicts
                if ml_findings_dicts is not None:
                    out_dict["ml_findings"] = ml_findings_dicts

        if unreadable is not None:
            from silentdrift.unreadable import build_unreadable_receipt

            receipt = build_unreadable_receipt(
                unreadable,
                dataset_name=dataset_label,
                content_sha256=file_sha,
                target=target_obj,
                actor_key_prefix=actor_prefix,
            )
            schema_hash = compute_schema_hash(pl.DataFrame())
            out_dict = receipt.to_dict()

        sign_key = args.sign_key
        if sign_key is None and os.getenv("SILENTDRIFT_SIGNING_KEY_PATH"):
            sign_key = Path(os.environ["SILENTDRIFT_SIGNING_KEY_PATH"])
        sign_key_pem_env = os.getenv("SILENTDRIFT_SIGNING_KEY_PEM")

        if sign_key is not None or sign_key_pem_env:
            if _require_extra("cryptography", "crypto") is None or _require_extra("rfc8785", "crypto") is None:
                return EXIT_CONFIG_MISSING_EXTRA
            from silentdrift.attestation import sign_receipt_dsse

            try:
                attestation = sign_receipt_dsse(
                    receipt,
                    private_key_pem=sign_key if sign_key is not None else str(sign_key_pem_env),
                    audited_paths=[target_obj],
                    schema_hash=schema_hash,
                    policy=policy,
                    engine="polars",
                    table_uri=raw_target,
                    snapshot_id_or_version="file",
                    baseline_sha256=baseline.sha256() if baseline is not None else "",
                    storage_options=storage_opts,
                    precomputed_manifest=(manifest_sha256, audited_files),
                )
            except Exception as exc:
                print(f"Signing error: {exc}", file=sys.stderr)
                return EXIT_RUNTIME_ERROR
            if args.out_attestation is not None:
                attestation.to_json(args.out_attestation)
            out_dict["attestation"] = attestation.to_dict()

        if args.out_metadata is not None:
            meta = {
                "adjudication_tier": receipt.adjudication_tier,
                "tainted": receipt.tainted,
                "taint_reasons": receipt.taint_reasons,
                "manifest_sha256": manifest_sha256,
                "snapshot_properties": {
                    "silentdrift.tainted": "true" if receipt.tainted else "false",
                    "silentdrift.receipt_id": receipt.receipt_id,
                    "silentdrift.license_mode": lic.mode,
                },
                "license": lic.to_evidence(),
            }
            args.out_metadata.parent.mkdir(parents=True, exist_ok=True)
            args.out_metadata.write_text(json.dumps(meta, indent=2), encoding="utf-8")

        if args.cmd == "ci-gate":
            gh_out = os.getenv("GITHUB_OUTPUT")
            if gh_out:
                with Path(gh_out).open("a", encoding="utf-8") as fh:
                    fh.write(f"tier={receipt.adjudication_tier}\n")
                    fh.write(f"authenticity_score={receipt.authenticity_score}\n")
                    fh.write(f"receipt_sha256={receipt.receipt_sha256}\n")
                    fh.write(f"tainted={'true' if receipt.tainted else 'false'}\n")
                    fh.write(f"license_mode={lic.mode}\n")
            gh_sum = os.getenv("GITHUB_STEP_SUMMARY")
            if gh_sum:
                safe_name = receipt.dataset_name.replace("`", "'").replace("\r", " ").replace("\n", " ")
                md = (
                    f"## SilentDrift CI Gate — `{safe_name}`\n\n"
                    f"- **Tier:** `{receipt.adjudication_tier}`\n"
                    f"- **Tainted:** `{receipt.tainted}`\n"
                    f"- **Authenticity Score:** `{receipt.authenticity_score}`\n"
                    f"- **Rows:** `{receipt.row_count:,d}`\n"
                    f"- **Receipt SHA-256:** `{receipt.receipt_sha256}`\n"
                    f"- **License:** `{lic.mode}`\n"
                )
                with Path(gh_sum).open("a", encoding="utf-8") as fh:
                    fh.write(md)

        out_dict["license"] = lic.to_evidence()
        print(json.dumps(out_dict, indent=2))
        if args.fail_on_refusal and receipt.adjudication_tier == TIER_3_HARD_REFUSAL:
            return EXIT_HARD_REFUSAL
        if args.taint_exit_code and receipt.tainted:
            return int(args.taint_exit_code)
        return EXIT_OK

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
        return EXIT_OK

    if args.cmd == "registry":
        reg = PathologyRegistry()
        if args.export is not None:
            reg.to_json(args.export)
            print(f"Exported {len(reg.signatures)} signatures to {args.export}")
        else:
            print(json.dumps(reg.list_summary(), indent=2))
        return EXIT_OK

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
        return EXIT_OK

    if args.cmd == "serve":
        uvicorn = _require_extra("uvicorn", "server")
        if uvicorn is None or _require_extra("fastapi", "server") is None:
            return EXIT_CONFIG_MISSING_EXTRA
        uvicorn.run("silentdrift.api.app:create_app", factory=True, host=args.host, port=args.port, reload=False)
        return EXIT_OK

    return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    sys.exit(main())
