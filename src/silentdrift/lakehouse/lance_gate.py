"""Read-only Lance incremental fragment diff gate (silentdrift[lance])."""

from __future__ import annotations

import importlib
from typing import Any, Iterator

import polars as pl

from silentdrift.baseline import BaselineBundle
from silentdrift.firewall import ColumnMapping, FirewallPolicy
from silentdrift.lakehouse._streaming import LakehouseGateResult, audit_batch_stream


def _iter_fragment_batches(fragments: list[Any], batch_size: int) -> Iterator[pl.DataFrame]:
    for frag in fragments:
        for rb in frag.to_batches(batch_size=batch_size):
            df = pl.from_arrow(rb)
            if isinstance(df, pl.DataFrame) and len(df) > 0:
                yield df


def audit_lance_version(
    table_uri: str,
    *,
    version: int | None = None,
    policy: FirewallPolicy | None = None,
    baseline: BaselineBundle | None = None,
    max_memory_mb: int = 1024,
    column_mapping: ColumnMapping | None = None,
    lance_module: Any | None = None,
) -> LakehouseGateResult:
    """Audit only newly added Lance fragments for ``version`` (vs ``version - 1``) without re-scanning old commits."""
    lance_mod = lance_module
    if lance_mod is None:
        try:
            lance_mod = importlib.import_module("lance")
        except ImportError as exc:
            raise ImportError(
                "Missing optional dependency 'pylance'. Install with: pip install \"silentdrift[lance]\""
            ) from exc

    ds = lance_mod.dataset(table_uri, version=version) if version is not None else lance_mod.dataset(table_uri)
    target_v = int(ds.version)
    cur_frags = list(ds.get_fragments())

    prev_ids: set[int] = set()
    if target_v > 1:
        try:
            prev_ds = lance_mod.dataset(table_uri, version=target_v - 1)
            prev_ids = {int(f.fragment_id) for f in prev_ds.get_fragments()}
        except Exception:
            prev_ids = set()

    added_frags = [f for f in cur_frags if int(f.fragment_id) not in prev_ids]
    batch_size = max(1_000, min(65_536, max(max_memory_mb, 1) * 512))
    return audit_batch_stream(
        _iter_fragment_batches(added_frags, batch_size=batch_size),
        engine="lance",
        table_uri=table_uri,
        snapshot_id_or_version=str(target_v),
        policy=policy,
        baseline=baseline,
        column_mapping=column_mapping,
        extra_metadata={
            "lance_version": target_v,
            "lance_added_fragments": len(added_frags),
            "lance_total_fragments": len(cur_frags),
        },
    )
