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
    dv_count = 0
    dv_rows_requested = 0
    skipped_delete_files = 0
    for line in commit_text.splitlines():
        line = line.strip()
        if not line:
            continue
        action = json.loads(line)
        if "add" in action and isinstance(action["add"], dict):
            add_obj = action["add"]
            raw_rel = str(add_obj["path"])
            rel_path = unquote(raw_rel)
            full_target = (
                rel_path
                if is_remote_uri(rel_path)
                else normalize_target(join_uri(table_uri, rel_path))
            )
            key = str(full_target)
            active_adds[key] = full_target
            dv_desc = add_obj.get("deletionVector")
            if isinstance(dv_desc, dict):
                dv_count += 1
                dv_rows = decode_delta_deletion_vector(
                    dv_desc,
                    table_uri=table_uri,
                    storage_options=storage_options,
                )
                dv_rows_requested += len(dv_rows)
                if dv_rows:
                    deleted_positions_by_file[key] = dv_rows
            else:
                deleted_positions_by_file.pop(key, None)
        elif "remove" in action and isinstance(action["remove"], dict):
            skipped_delete_files += 1
            rem_rel = unquote(str(action["remove"].get("path", "")))
            if rem_rel:
                rem_target = (
                    rem_rel
                    if is_remote_uri(rem_rel)
                    else normalize_target(join_uri(table_uri, rem_rel))
                )
                rem_key = str(rem_target)
                active_adds.pop(rem_key, None)
                deleted_positions_by_file.pop(rem_key, None)
        elif "remove" in action:
            skipped_delete_files += 1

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
