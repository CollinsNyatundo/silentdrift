"""Delta Lake pre-write refusal gate and incremental commit-log diff gate (silentdrift[delta])."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from urllib.parse import unquote

import polars as pl

from silentdrift.baseline import BaselineBundle
from silentdrift.firewall import (
    ColumnMapping,
    FirewallPolicy,
    FirewallReceipt,
    SilentDriftFirewall,
)
from silentdrift.lakehouse._deletion_vectors import decode_delta_deletion_vector
from silentdrift.lakehouse._streaming import LakehouseGateResult, audit_parquet_files
from silentdrift.lakehouse._uris import is_remote_uri, join_uri, normalize_target, read_uri_bytes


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
    storage_options: dict[str, Any] | None = None,
) -> LakehouseGateResult:
    """Audit incremental Add actions & Delta Deletion Vectors in _delta_log/{version:020d}.json."""
    table_norm = normalize_target(table_uri)
    commit_target = normalize_target(join_uri(table_uri, f"_delta_log/{int(version):020d}.json"))
    if isinstance(commit_target, Path) and not commit_target.is_file():
        raise FileNotFoundError(f"Delta commit log not found for version {version}: '{commit_target}'.")

    try:
        commit_text = read_uri_bytes(commit_target, storage_options=storage_options).decode("utf-8")
    except FileNotFoundError as exc:
        raise FileNotFoundError(f"Delta commit log not found for version {version}: '{commit_target}'.") from exc

    active_adds: dict[str, Path | str] = {}
    deleted_positions_by_file: dict[str, set[int]] = {}
    active_dv_counts: dict[str, int] = {}
    skipped_delete_files = 0
    local_root = table_norm.resolve() if isinstance(table_norm, Path) else None

    def _resolve_commit_path(raw_p: str) -> Path | str:
        rel_p = unquote(raw_p)
        if local_root is not None:
            if is_remote_uri(rel_p) or "://" in rel_p:
                raise ValueError(
                    f"Delta commit log references remote URI '{rel_p}' inside local table '{table_uri}'."
                )
            cand = normalize_target(join_uri(table_uri, rel_p))
            assert isinstance(cand, Path)
            resolved_cand = cand.resolve()
            if not resolved_cand.is_relative_to(local_root):
                raise ValueError(
                    f"Delta commit log path '{rel_p}' escapes local table root '{local_root}'."
                )
            return resolved_cand
        return rel_p if is_remote_uri(rel_p) else normalize_target(join_uri(table_uri, rel_p))

    for line in commit_text.splitlines():
        line = line.strip()
        if not line:
            continue
        action = json.loads(line)
        if "add" in action and isinstance(action["add"], dict):
            add_obj = action["add"]
            full_target = _resolve_commit_path(str(add_obj["path"]))
            key = str(full_target)
            active_adds[key] = full_target
            dv_desc = add_obj.get("deletionVector")
            if isinstance(dv_desc, dict):
                dv_rows = decode_delta_deletion_vector(
                    dv_desc,
                    table_uri=table_uri,
                    storage_options=storage_options,
                )
                active_dv_counts[key] = len(dv_rows)
                if dv_rows:
                    deleted_positions_by_file[key] = dv_rows
                else:
                    deleted_positions_by_file.pop(key, None)
            else:
                active_dv_counts.pop(key, None)
                deleted_positions_by_file.pop(key, None)
        elif "remove" in action and isinstance(action["remove"], dict):
            skipped_delete_files += 1
            raw_rem = str(action["remove"].get("path", ""))
            if raw_rem:
                rem_target = _resolve_commit_path(raw_rem)
                rem_key = str(rem_target)
                active_adds.pop(rem_key, None)
                active_dv_counts.pop(rem_key, None)
                deleted_positions_by_file.pop(rem_key, None)
        elif "remove" in action:
            skipped_delete_files += 1

    dv_count = len(active_dv_counts)
    dv_rows_requested = sum(active_dv_counts.values())
    added_paths: list[Path | str] = list(active_adds.values())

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
        base_dir=table_norm,
        column_mapping=column_mapping,
        storage_options=storage_options,
        deleted_positions_by_file=deleted_positions_by_file or None,
        extra_metadata={
            "deletion_vectors_detected": dv_count,
            "deletion_vector_rows_requested": dv_rows_requested,
        },
    )
