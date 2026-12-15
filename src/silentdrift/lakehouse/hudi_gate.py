"""Read-only Apache Hudi incremental commit diff gate (silentdrift[hudi], zero-JVM hudi-rs)."""

from __future__ import annotations

import importlib
from typing import Any, Iterator

import polars as pl

from silentdrift.baseline import BaselineBundle
from silentdrift.firewall import ColumnMapping, FirewallPolicy
from silentdrift.lakehouse._streaming import LakehouseGateResult, audit_batch_stream


def _iter_arrow_batches(raw_batches: Any) -> Iterator[pl.DataFrame]:
    for rb in raw_batches:
        df = rb if isinstance(rb, pl.DataFrame) else pl.from_arrow(rb)
        if isinstance(df, pl.DataFrame) and len(df) > 0:
            yield df


def audit_hudi_incremental(
    table_uri: str,
    *,
    start_timestamp: str | None = None,
    end_timestamp: str | None = None,
    policy: FirewallPolicy | None = None,
    baseline: BaselineBundle | None = None,
    max_memory_mb: int = 1024,
    column_mapping: ColumnMapping | None = None,
    hudi_module: Any | None = None,
) -> LakehouseGateResult:
    """Audit incremental Arrow RecordBatches from an Apache Hudi CoW/MoR table via hudi-rs."""
    if start_timestamp is None and end_timestamp is not None:
        raise ValueError("end_timestamp requires start_timestamp.")
    hudi_mod = hudi_module
    if hudi_mod is None:
        try:
            hudi_mod = importlib.import_module("hudi")
        except ImportError as exc:
            raise ImportError(
                "Missing optional dependency 'hudi'. Install with: pip install \"silentdrift[hudi]\""
            ) from exc

    table = hudi_mod.HudiTable(table_uri)
    if start_timestamp is not None:
        raw_batches = table.read_incremental_records(start_timestamp, end_timestamp)
        ver_label = f"{start_timestamp}..{end_timestamp or 'latest'}"
    else:
        raw_batches = table.read_snapshot()
        ver_label = "snapshot"

    return audit_batch_stream(
        _iter_arrow_batches(raw_batches),
        engine="hudi",
        table_uri=table_uri,
        snapshot_id_or_version=ver_label,
        policy=policy,
        baseline=baseline,
        max_memory_mb=max_memory_mb,
        column_mapping=column_mapping,
        extra_metadata={
            "hudi_start_timestamp": start_timestamp,
            "hudi_end_timestamp": end_timestamp,
        },
    )
