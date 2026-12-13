"""Read-only Apache Iceberg incremental snapshot diff gate (silentdrift[iceberg])."""

from __future__ import annotations

from pathlib import Path
from typing import Any
from urllib.parse import urlparse
from urllib.request import url2pathname

from silentdrift.baseline import BaselineBundle
from silentdrift.firewall import ColumnMapping, FirewallPolicy
from silentdrift.lakehouse._streaming import LakehouseGateResult, audit_parquet_files


def _uri_to_local_path(uri: str) -> Path:
    parsed = urlparse(uri)
    if parsed.scheme == "file":
        return Path(url2pathname(parsed.path))
    return Path(uri)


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

    added_data_paths: list[Path] = []
    skipped_delete_files = 0

    statuses = entries["status"].to_pylist()
    snap_ids = entries["snapshot_id"].to_pylist()
    data_files = entries["data_file"].to_pylist()

    for status_code, entry_sid, df_struct in zip(statuses, snap_ids, data_files):
        # status == 1 is ADDED; filter to entries introduced by target_sid
        if int(status_code) != 1 or int(entry_sid) != target_sid:
            continue
        content_type = int(df_struct.get("content", 0))
        if content_type == 0:
            added_data_paths.append(_uri_to_local_path(str(df_struct["file_path"])))
        else:
            skipped_delete_files += 1

    table_location = _uri_to_local_path(str(table.location()))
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
        base_dir=table_location if table_location.exists() else None,
        column_mapping=column_mapping,
    )
