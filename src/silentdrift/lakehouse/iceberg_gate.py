"""Read-only Apache Iceberg incremental snapshot diff gate (silentdrift[iceberg])."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from silentdrift.baseline import BaselineBundle
from silentdrift.firewall import ColumnMapping, FirewallPolicy
from silentdrift.lakehouse._streaming import LakehouseGateResult, MemoryBudgetExceededError, audit_parquet_files
from silentdrift.lakehouse._uris import normalize_object_uri, normalize_target, open_pyarrow_parquet


def _read_iceberg_position_deletes(
    delete_targets: list[Path | str],
    storage_options: dict[str, Any] | None = None,
    *,
    max_memory_mb: int = 1024,
) -> dict[str, set[int]]:
    """Read Iceberg v2/v3 position-delete Parquet files (file_path, pos) into a bounded lookup map."""
    deleted_by_file: dict[str, set[int]] = {}
    max_entries = max(max_memory_mb, 1) * 10_000
    total_entries = 0
    for target in delete_targets:
        pf = open_pyarrow_parquet(target, storage_options=storage_options)
        for rb in pf.iter_batches(batch_size=65_536, columns=["file_path", "pos"], use_threads=False):
            file_col = rb.column("file_path").to_pylist()
            pos_col = rb.column("pos").to_pylist()
            for fp, pos in zip(file_col, pos_col):
                if fp is None or pos is None:
                    continue
                norm_key = normalize_object_uri(str(normalize_target(str(fp))))
                bucket = deleted_by_file.setdefault(norm_key, set())
                pos_int = int(pos)
                if pos_int not in bucket:
                    bucket.add(pos_int)
                    total_entries += 1
                    if total_entries > max_entries:
                        raise MemoryBudgetExceededError(
                            f"Iceberg position-delete index exceeded bounded ceiling ({max_entries:,d} rows for max_memory_mb={max_memory_mb})."
                        )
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

    added_data_paths: list[Path | str] = []
    pos_delete_paths: list[Path | str] = []
    mor_position_delete_files = 0
    mor_equality_delete_files = 0
    skipped_delete_files = 0

    statuses = entries["status"].to_pylist()
    snap_ids = entries["snapshot_id"].to_pylist()
    data_files = entries["data_file"].to_pylist()

    for status_code, entry_sid, df_struct in zip(statuses, snap_ids, data_files):
        # status == 1 is ADDED; filter to entries introduced by target_sid
        if int(status_code) != 1 or int(entry_sid) != target_sid:
            continue
        content_type = int(df_struct.get("content", 0))
        norm_target = normalize_target(str(df_struct["file_path"]))
        if content_type == 0:
            added_data_paths.append(norm_target)
        elif content_type == 1:
            skipped_delete_files += 1
            mor_position_delete_files += 1
            pos_delete_paths.append(norm_target)
        else:
            skipped_delete_files += 1
            if content_type == 2:
                mor_equality_delete_files += 1

    deleted_positions_by_file = (
        _read_iceberg_position_deletes(
            pos_delete_paths,
            storage_options=storage_options,
            max_memory_mb=max_memory_mb,
        )
        if pos_delete_paths
        else None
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
        extra_metadata={
            "mor_position_delete_files": mor_position_delete_files,
            "mor_equality_delete_files": mor_equality_delete_files,
        },
    )
