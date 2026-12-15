"""Read-only Apache Iceberg incremental snapshot diff gate (silentdrift[iceberg])."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import polars as pl

from silentdrift.baseline import BaselineBundle
from silentdrift.firewall import ColumnMapping, FirewallPolicy
from silentdrift.lakehouse._streaming import LakehouseGateResult, MemoryBudgetExceededError, audit_parquet_files
from silentdrift.lakehouse._uris import normalize_object_uri, normalize_target, open_pyarrow_parquet


def _normalize_partition(raw_part: Any) -> tuple[tuple[str, Any], ...]:
    """Canonicalize an Iceberg manifest partition struct/dict; empty tuple means unpartitioned (global)."""
    if not raw_part or not isinstance(raw_part, dict):
        return ()
    return tuple(sorted((str(k), v) for k, v in raw_part.items()))


def _extract_entry_sequence_numbers(entries: Any, count: int, default_seq: int) -> list[int]:
    """Extract per-entry sequence_number from a PyArrow Table or dict mock, falling back to default_seq."""
    has_col = (
        ("sequence_number" in entries)
        if isinstance(entries, dict)
        else ("sequence_number" in getattr(entries, "column_names", ()))
    )
    if not has_col:
        return [default_seq] * count
    raw = entries["sequence_number"].to_pylist()
    return [int(v) if v is not None else default_seq for v in raw]


def _read_iceberg_equality_deletes_scoped(
    delete_specs: list[tuple[Path | str, list[int] | None, int, tuple[tuple[str, Any], ...]]],
    data_files: list[tuple[Path | str, int, tuple[tuple[str, Any], ...]]],
    table_schema: Any,
    storage_options: dict[str, Any] | None = None,
    *,
    max_memory_mb: int = 1024,
) -> tuple[dict[str, list[tuple[list[str], pl.DataFrame]]], int]:
    """Read Iceberg v2/v3 equality deletes and scope them per data file per Apache Iceberg Table Spec.

    An equality delete file applies to a data file ONLY when:
      1. ``data_file.data_sequence_number < delete_file.data_sequence_number`` (strictly less than), AND
      2. ``delete_file.partition`` is empty (unpartitioned/global) OR ``data_file.partition == delete_file.partition``.
    """
    max_entries = max(max_memory_mb, 1) * 10_000
    total_entries = 0
    unresolved_files = 0
    loaded_deletes: list[tuple[list[str], pl.DataFrame, int, tuple[tuple[str, Any], ...]]] = []

    for target, eq_ids, del_seq, del_part in delete_specs:
        if not eq_ids or table_schema is None:
            unresolved_files += 1
            continue
        col_names: list[str] = []
        resolved_ok = True
        for fid in eq_ids:
            try:
                field = table_schema.find_field(int(fid))
                col_names.append(str(field.name))
            except Exception:
                resolved_ok = False
                break
        if not resolved_ok or not col_names:
            unresolved_files += 1
            continue

        pf = open_pyarrow_parquet(target, storage_options=storage_options)
        try:
            avail_cols = set(pf.schema_arrow.names)
            if not all(c in avail_cols for c in col_names):
                unresolved_files += 1
                continue

            frames: list[pl.DataFrame] = []
            for rb in pf.iter_batches(batch_size=65_536, columns=col_names, use_threads=False):
                df_raw = pl.from_arrow(rb)
                df_batch = df_raw if isinstance(df_raw, pl.DataFrame) else df_raw.to_frame()
                df_uniq = df_batch.unique()
                total_entries += len(df_uniq)
                if total_entries > max_entries:
                    raise MemoryBudgetExceededError(
                        f"Iceberg equality-delete index exceeded bounded ceiling ({max_entries:,d} keys for max_memory_mb={max_memory_mb})."
                    )
                frames.append(df_uniq)
            if frames:
                combined = pl.concat(frames, how="vertical_relaxed").unique()
                loaded_deletes.append((col_names, combined, del_seq, del_part))
        finally:
            close_fn = getattr(pf, "close", None)
            if callable(close_fn):
                close_fn()

    filters_by_file: dict[str, list[tuple[list[str], pl.DataFrame]]] = {}
    for data_target, data_seq, data_part in data_files:
        norm_key = normalize_object_uri(str(data_target))
        grouped_for_file: dict[tuple[str, ...], list[pl.DataFrame]] = {}
        for col_names, del_df, del_seq, del_part in loaded_deletes:
            # Apache Iceberg Spec: equality delete applies strictly when data_seq < del_seq
            if not (data_seq < del_seq):
                continue
            # Same partition OR unpartitioned (global) equality delete
            if del_part and data_part != del_part:
                continue
            grouped_for_file.setdefault(tuple(col_names), []).append(del_df)
        if grouped_for_file:
            filters_by_file[norm_key] = [
                (list(cols), pl.concat(dfs, how="vertical_relaxed").unique())
                for cols, dfs in grouped_for_file.items()
            ]
    return filters_by_file, unresolved_files


def _read_iceberg_equality_deletes(
    delete_specs: list[tuple[Path | str, list[int] | None]],
    table_schema: Any,
    storage_options: dict[str, Any] | None = None,
    *,
    max_memory_mb: int = 1024,
) -> tuple[list[tuple[list[str], pl.DataFrame]], int]:
    """Read Iceberg v2/v3 equality-delete Parquet files into bounded deduplicated Polars key frames.

    Returns ``(filters, unresolved_file_count)`` where each filter is ``(key_cols, key_df)``.
    Any delete file with missing/unresolvable ``equality_ids`` increments ``unresolved_file_count``
    so callers can fail-safe by tainting the receipt.
    """
    max_entries = max(max_memory_mb, 1) * 10_000
    total_entries = 0
    unresolved_files = 0
    grouped: dict[tuple[str, ...], list[pl.DataFrame]] = {}

    for target, eq_ids in delete_specs:
        if not eq_ids or table_schema is None:
            unresolved_files += 1
            continue
        col_names: list[str] = []
        resolved_ok = True
        for fid in eq_ids:
            try:
                field = table_schema.find_field(int(fid))
                col_names.append(str(field.name))
            except Exception:
                resolved_ok = False
                break
        if not resolved_ok or not col_names:
            unresolved_files += 1
            continue

        pf = open_pyarrow_parquet(target, storage_options=storage_options)
        try:
            avail_cols = set(pf.schema_arrow.names)
            if not all(c in avail_cols for c in col_names):
                unresolved_files += 1
                continue

            key_tuple = tuple(col_names)
            bucket = grouped.setdefault(key_tuple, [])
            for rb in pf.iter_batches(batch_size=65_536, columns=col_names, use_threads=False):
                df_raw = pl.from_arrow(rb)
                df_batch = df_raw if isinstance(df_raw, pl.DataFrame) else df_raw.to_frame()
                df_uniq = df_batch.unique()
                total_entries += len(df_uniq)
                if total_entries > max_entries:
                    raise MemoryBudgetExceededError(
                        f"Iceberg equality-delete index exceeded bounded ceiling ({max_entries:,d} keys for max_memory_mb={max_memory_mb})."
                    )
                bucket.append(df_uniq)
        finally:
            close_fn = getattr(pf, "close", None)
            if callable(close_fn):
                close_fn()

    filters: list[tuple[list[str], pl.DataFrame]] = []
    for key_tuple, frames in grouped.items():
        if frames:
            combined = pl.concat(frames, how="vertical_relaxed").unique()
            filters.append((list(key_tuple), combined))
    return filters, unresolved_files


def _read_iceberg_position_deletes(
    delete_targets: list[Path | str],
    storage_options: dict[str, Any] | None = None,
    *,
    max_memory_mb: int = 1024,
    allowed_file_keys: set[str] | None = None,
    max_entries_override: int | None = None,
) -> dict[str, set[int]]:
    """Read Iceberg v2/v3 position-delete Parquet files (file_path, pos) into a bounded lookup map."""
    deleted_by_file: dict[str, set[int]] = {}
    max_entries = max_entries_override if max_entries_override is not None else max(max_memory_mb, 1) * 10_000
    total_entries = 0
    for target in delete_targets:
        pf = open_pyarrow_parquet(target, storage_options=storage_options)
        try:
            for rb in pf.iter_batches(batch_size=65_536, columns=["file_path", "pos"], use_threads=False):
                file_col = rb.column("file_path").to_pylist()
                pos_col = rb.column("pos").to_pylist()
                for fp, pos in zip(file_col, pos_col):
                    if fp is None or pos is None:
                        continue
                    norm_key = normalize_object_uri(str(normalize_target(str(fp))))
                    if allowed_file_keys is not None and norm_key not in allowed_file_keys:
                        continue
                    bucket = deleted_by_file.setdefault(norm_key, set())
                    pos_int = int(pos)
                    if pos_int not in bucket:
                        bucket.add(pos_int)
                        total_entries += 1
                        if total_entries > max_entries:
                            raise MemoryBudgetExceededError(
                                f"Iceberg position-delete index exceeded bounded ceiling ({max_entries:,d} rows for max_memory_mb={max_memory_mb})."
                            )
        finally:
            close_fn = getattr(pf, "close", None)
            if callable(close_fn):
                close_fn()
    return deleted_by_file


def audit_iceberg_snapshot(
    catalog_config: dict[str, Any],
    table_identifier: str,
    *,
    snapshot_id: int | None = None,
    branch: str | None = None,
    policy: FirewallPolicy | None = None,
    baseline: BaselineBundle | None = None,
    sign_key_pem: Path | str | bytes | None = None,
    max_memory_mb: int = 1024,
    column_mapping: ColumnMapping | None = None,
    storage_options: dict[str, Any] | None = None,
) -> LakehouseGateResult:
    """Audit only added_data_files for an Apache Iceberg snapshot or staged branch without mutating refs."""
    try:
        from pyiceberg.catalog import load_catalog
    except ImportError as exc:
        raise ImportError(
            "Missing optional dependency 'pyiceberg'. "
            'Install with: pip install "silentdrift[iceberg]"'
        ) from exc

    cfg = dict(catalog_config)
    catalog_name = str(cfg.pop("name", "default"))
    catalog = load_catalog(catalog_name, **cfg)
    table = catalog.load_table(table_identifier)

    # Precedence: explicit snapshot_id > branch > current main snapshot
    target_snap = None
    if snapshot_id is not None:
        target_snap = table.snapshot_by_id(int(snapshot_id))
    elif branch is not None:
        target_snap = table.snapshot_by_name(branch)
    else:
        target_snap = table.current_snapshot()

    if target_snap is None:
        raise ValueError(
            f"No Iceberg snapshot found for table '{table_identifier}' "
            f"(snapshot_id={snapshot_id}, branch={branch})."
        )

    target_sid = int(target_snap.snapshot_id)
    entries = table.inspect.entries(snapshot_id=target_sid)

    added_data_entries: list[tuple[Path | str, int, tuple[tuple[str, Any], ...]]] = []
    pos_delete_entries: list[tuple[Path | str, int, tuple[tuple[str, Any], ...]]] = []
    eq_delete_specs: list[tuple[Path | str, list[int] | None, int, tuple[tuple[str, Any], ...]]] = []
    mor_position_delete_files = 0
    mor_equality_delete_files = 0
    skipped_delete_files = 0

    statuses = entries["status"].to_pylist()
    snap_ids = entries["snapshot_id"].to_pylist()
    data_files = entries["data_file"].to_pylist()
    default_seq = int(getattr(target_snap, "sequence_number", 0) or 0)
    seq_numbers = _extract_entry_sequence_numbers(entries, len(statuses), default_seq)

    for status_code, entry_sid, entry_seq, df_struct in zip(statuses, snap_ids, seq_numbers, data_files):
        # status == 1 is ADDED; filter to entries introduced by target_sid
        if int(status_code) != 1 or int(entry_sid) != target_sid:
            continue
        content_type = int(df_struct.get("content", 0))
        norm_target = normalize_target(str(df_struct["file_path"]))
        norm_part = _normalize_partition(df_struct.get("partition"))
        if content_type == 0:
            added_data_entries.append((norm_target, entry_seq, norm_part))
        elif content_type == 1:
            skipped_delete_files += 1
            mor_position_delete_files += 1
            pos_delete_entries.append((norm_target, entry_seq, norm_part))
        else:
            skipped_delete_files += 1
            if content_type == 2:
                mor_equality_delete_files += 1
                raw_eq_ids = df_struct.get("equality_ids")
                eq_ids_list = [int(x) for x in raw_eq_ids] if raw_eq_ids else None
                eq_delete_specs.append((norm_target, eq_ids_list, entry_seq, norm_part))

    added_data_paths = [t for t, _, _ in added_data_entries]
    data_meta_by_key = {
        normalize_object_uri(str(t)): (seq, part) for t, seq, part in added_data_entries
    }

    # Position deletes apply when data_seq <= del_seq and matching partition (or global delete)
    deleted_positions_by_file: dict[str, set[int]] | None = None
    if pos_delete_entries:
        scoped_pos: dict[str, set[int]] = {}
        max_pos_entries = max(max_memory_mb, 1) * 10_000
        agg_pos_entries = 0
        allowed_keys = set(data_meta_by_key.keys()) if data_meta_by_key else None
        for pos_path, del_seq, del_part in pos_delete_entries:
            remaining = max(0, max_pos_entries - agg_pos_entries)
            raw_pos = _read_iceberg_position_deletes(
                [pos_path],
                storage_options=storage_options,
                max_memory_mb=max_memory_mb,
                allowed_file_keys=allowed_keys,
                max_entries_override=remaining,
            )
            for fk, pos_set in raw_pos.items():
                dm = data_meta_by_key.get(fk)
                if dm is not None:
                    d_seq, d_part = dm
                    if not (d_seq <= del_seq):
                        continue
                    if del_part and d_part != del_part:
                        continue
                bucket = scoped_pos.setdefault(fk, set())
                before_sz = len(bucket)
                bucket.update(pos_set)
                agg_pos_entries += len(bucket) - before_sz
                if agg_pos_entries > max_pos_entries:
                    raise MemoryBudgetExceededError(
                        f"Iceberg position-delete index exceeded bounded ceiling ({max_pos_entries:,d} rows for max_memory_mb={max_memory_mb})."
                    )
        deleted_positions_by_file = scoped_pos or None

    equality_delete_filters_by_file: dict[str, list[tuple[list[str], pl.DataFrame]]] | None = None
    mor_unresolved_equality_delete_files = 0
    if eq_delete_specs:
        table_schema = table.schema() if hasattr(table, "schema") and callable(table.schema) else None
        equality_delete_filters_by_file, mor_unresolved_equality_delete_files = _read_iceberg_equality_deletes_scoped(
            eq_delete_specs,
            added_data_entries,
            table_schema,
            storage_options=storage_options,
            max_memory_mb=max_memory_mb,
        )

    table_location = normalize_target(str(table.location()))
    base_dir: Path | str | None = (
        table_location if (isinstance(table_location, str) or table_location.exists()) else None
    )
    return audit_parquet_files(
        added_data_paths,
        engine="iceberg",
        table_uri=table_identifier,
        snapshot_id_or_version=str(target_sid),
        policy=policy,
        baseline=baseline,
        sign_key_pem=sign_key_pem,
        max_memory_mb=max_memory_mb,
        skipped_delete_files=skipped_delete_files,
        base_dir=base_dir,
        column_mapping=column_mapping,
        storage_options=storage_options,
        deleted_positions_by_file=deleted_positions_by_file,
        equality_delete_filters_by_file=equality_delete_filters_by_file,
        extra_metadata={
            "mor_position_delete_files": mor_position_delete_files,
            "mor_equality_delete_files": mor_equality_delete_files,
            "mor_equality_deletes_applied": bool(
                mor_equality_delete_files > 0 and mor_unresolved_equality_delete_files == 0
            ),
            "mor_unresolved_equality_delete_files": mor_unresolved_equality_delete_files,
        },
    )
