"""Delta Lake pre-write refusal gate and incremental commit-log diff gate (silentdrift[delta])."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import polars as pl

from silentdrift.baseline import BaselineBundle
from silentdrift.firewall import (
    ColumnMapping,
    FirewallPolicy,
    FirewallReceipt,
    SilentDriftFirewall,
)
from silentdrift.lakehouse._streaming import LakehouseGateResult, audit_parquet_files


def gate_delta_write(
    data: Any,
    *,
    dataset_name: str = "delta-prewrite",
    policy: FirewallPolicy | None = None,
    baseline: BaselineBundle | None = None,
    raise_on_refusal: bool = True,
    column_mapping: ColumnMapping | None = None,
) -> FirewallReceipt:
    """Synchronous pre-write refusal gate run before write_deltalake() (returns FirewallReceipt only)."""
    if isinstance(data, pl.DataFrame):
        df = data
    else:
        converted = pl.from_arrow(data)
        if not isinstance(converted, pl.DataFrame):
            raise TypeError(f"Expected Polars DataFrame or PyArrow Table, got {type(data).__name__}.")
        df = converted

    fw = SilentDriftFirewall(actor_key_prefix="delta-prewrite", column_mapping=column_mapping)
    return fw.evaluate_dataframe(
        df,
        dataset_name=dataset_name,
        raw_bytes=None,
        raise_on_refusal=raise_on_refusal,
        policy=policy,
        baseline=baseline,
    )


def audit_delta_version(
    table_uri: str | Path,
    version: int,
    *,
    policy: FirewallPolicy | None = None,
    baseline: BaselineBundle | None = None,
    sign_key_pem: Path | str | bytes | None = None,
    max_memory_mb: int = 1024,
    column_mapping: ColumnMapping | None = None,
) -> LakehouseGateResult:
    """Audit only incremental Add actions in _delta_log/{version:020d}.json (never full-table snapshot)."""
    try:
        import deltalake  # noqa: F401
    except ImportError as exc:
        raise ImportError(
            "Missing optional dependency 'deltalake'. "
            'Install with: pip install "silentdrift[delta]"'
        ) from exc

    table_dir = Path(table_uri)
    commit_log = table_dir / "_delta_log" / f"{int(version):020d}.json"
    if not commit_log.is_file():
        raise FileNotFoundError(f"Delta commit log not found for version {version}: '{commit_log}'.")

    added_paths: list[Path] = []
    skipped_delete_files = 0
    for line in commit_log.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        action = json.loads(line)
        if "add" in action and isinstance(action["add"], dict):
            rel_path = str(action["add"]["path"])
            added_paths.append(table_dir / rel_path)
        elif "remove" in action:
            skipped_delete_files += 1

    return audit_parquet_files(
        added_paths,
        engine="delta",
        table_uri=str(table_uri),
        snapshot_id_or_version=str(int(version)),
        policy=policy,
        baseline=baseline,
        sign_key_pem=sign_key_pem,
        max_memory_mb=max_memory_mb,
        skipped_delete_files=skipped_delete_files,
        base_dir=table_dir,
        column_mapping=column_mapping,
    )
