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


def _fragment_signature(frag: Any) -> tuple[tuple[str, ...], str | None] | None:
    """Extract a stable signature of a Lance fragment's data files and deletion file (if exposed)."""
    files_list: Any = None
    if hasattr(frag, "data_files") and callable(frag.data_files):
        try:
            files_list = frag.data_files()
        except Exception:
            files_list = None
    meta = getattr(frag, "metadata", None)
    if files_list is None and meta is not None:
        if hasattr(meta, "data_files") and callable(meta.data_files):
            try:
                files_list = meta.data_files()
            except Exception:
                files_list = None
        elif hasattr(meta, "files"):
            files_list = getattr(meta, "files", None)
    del_file = getattr(meta, "deletion_file", None) if meta is not None else None
    del_sig = repr(del_file) if del_file is not None else None
    if files_list is None and del_sig is None:
        return None
    paths = tuple(sorted(str(getattr(df, "path", df)) for df in (files_list or [])))
    return (paths, del_sig)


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
    """Audit newly added or in-place updated Lance fragments for ``version`` (vs ``version - 1``)."""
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

    prev_sigs: dict[int, tuple[tuple[str, ...], str | None] | None] = {}
    if target_v > 1:
        try:
            prev_ds = lance_mod.dataset(table_uri, version=target_v - 1)
            prev_sigs = {int(f.fragment_id): _fragment_signature(f) for f in prev_ds.get_fragments()}
        except Exception:
            prev_sigs = {}

    added_frags = [
        f
        for f in cur_frags
        if int(f.fragment_id) not in prev_sigs
        or (
            _fragment_signature(f) is not None
            and _fragment_signature(f) != prev_sigs[int(f.fragment_id)]
        )
    ]
    batch_size = max(1_000, min(65_536, max(max_memory_mb, 1) * 512))
    return audit_batch_stream(
        _iter_fragment_batches(added_frags, batch_size=batch_size),
        engine="lance",
        table_uri=table_uri,
        snapshot_id_or_version=str(target_v),
        policy=policy,
        baseline=baseline,
        max_memory_mb=max_memory_mb,
        column_mapping=column_mapping,
        extra_metadata={
            "lance_version": target_v,
            "lance_added_fragments": len(added_frags),
            "lance_total_fragments": len(cur_frags),
        },
    )
