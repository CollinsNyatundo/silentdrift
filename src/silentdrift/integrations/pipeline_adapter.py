"""Drop-in validator adapters for dlt resources and Apache Airflow tasks."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Iterable, Iterator

from silentdrift._records import records_to_frame
from silentdrift.baseline import BaselineBundle
from silentdrift.firewall import (
    TIER_3_HARD_REFUSAL,
    BatchQuarantinedError,
    ColumnMapping,
    FirewallPolicy,
    FirewallReceipt,
    SilentDriftFirewall,
)


def dlt_validate_resource(
    records: Iterable[dict[str, Any]],
    dataset_name: str,
    raise_on_refusal: bool = True,
    *,
    policy: FirewallPolicy | None = None,
    baseline: BaselineBundle | None = None,
    column_mapping: ColumnMapping | None = None,
) -> Iterator[dict[str, Any]]:
    """Buffer and validate a dlt resource batch before warehouse load (including 0-row batches).

    Raises ``LossyRecordsError`` (a ``ValueError``), whatever ``raise_on_refusal`` says, when the records cannot
    become a frame without values being nulled or rewritten: the firewall must audit the rows that will be loaded.
    """
    batch = list(records)
    df = records_to_frame(batch)
    fw = SilentDriftFirewall(actor_key_prefix="dlt-adapter", column_mapping=column_mapping)
    fw.evaluate_dataframe(
        df,
        dataset_name=dataset_name,
        raise_on_refusal=raise_on_refusal,
        policy=policy,
        baseline=baseline,
    )
    yield from batch


def airflow_validate_csv_task(
    csv_path: str | Path,
    dataset_name: str,
    raise_on_refusal: bool = True,
    *,
    max_memory_mb: int | None = None,
    policy: FirewallPolicy | None = None,
    baseline: BaselineBundle | None = None,
    column_mapping: ColumnMapping | None = None,
    compact_xcom: bool = False,
) -> dict[str, Any]:
    """Airflow PythonOperator-compatible callable with bounded streaming for large files."""
    path = Path(csv_path)
    use_streaming = max_memory_mb is not None or (path.is_file() and path.stat().st_size >= 64 * 1024 * 1024)
    if use_streaming:
        from silentdrift.lakehouse._streaming import audit_files_streaming

        res = audit_files_streaming(
            [path],
            engine="polars",
            table_uri=str(path),
            snapshot_id_or_version="airflow",
            policy=policy,
            baseline=baseline,
            max_memory_mb=max_memory_mb or 256,
            column_mapping=column_mapping,
            actor_key_prefix="airflow-task",
            dataset_name_override=dataset_name,
        )
        receipt: FirewallReceipt = res.receipt
        if raise_on_refusal and receipt.adjudication_tier == TIER_3_HARD_REFUSAL:
            raise BatchQuarantinedError(receipt)
    else:
        raw = path.read_bytes()
        fw = SilentDriftFirewall(actor_key_prefix="airflow-task", column_mapping=column_mapping)
        receipt = fw.evaluate_csv_bytes(
            raw,
            dataset_name=dataset_name,
            raise_on_refusal=raise_on_refusal,
            policy=policy,
            baseline=baseline,
        )
    if compact_xcom:
        return {
            "receipt_id": receipt.receipt_id,
            "dataset_name": receipt.dataset_name,
            "row_count": receipt.row_count,
            "adjudication_tier": receipt.adjudication_tier,
            "authenticity_score": receipt.authenticity_score,
            "tainted": receipt.tainted,
            "receipt_sha256": receipt.receipt_sha256,
        }
    return receipt.to_dict()
