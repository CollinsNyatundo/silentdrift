"""Drop-in validator adapters for dlt resources and Apache Airflow tasks."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Iterable, Iterator

import polars as pl

from silentdrift.firewall import FirewallReceipt, SilentDriftFirewall


def dlt_validate_resource(
    records: Iterable[dict[str, Any]],
    dataset_name: str,
    raise_on_refusal: bool = True,
) -> Iterator[dict[str, Any]]:
    """Buffer and validate a dlt resource batch before warehouse load."""
    batch = list(records)
    if not batch:
        return
    df = pl.DataFrame(batch)
    fw = SilentDriftFirewall(actor_key_prefix="dlt-adapter")
    fw.evaluate_dataframe(df, dataset_name=dataset_name, raise_on_refusal=raise_on_refusal)
    yield from batch


def airflow_validate_csv_task(
    csv_path: str | Path,
    dataset_name: str,
    raise_on_refusal: bool = True,
) -> dict[str, Any]:
    """Airflow PythonOperator-compatible callable returning XCom-safe receipt dict."""
    raw = Path(csv_path).read_bytes()
    fw = SilentDriftFirewall(actor_key_prefix="airflow-task")
    receipt: FirewallReceipt = fw.evaluate_csv_bytes(
        raw, dataset_name=dataset_name, raise_on_refusal=raise_on_refusal
    )
    return receipt.to_dict()
