"""MLflow pre-training data-authenticity gate."""

from __future__ import annotations

from typing import Any

import polars as pl

from silentdrift.firewall import (
    TIER_3_HARD_REFUSAL,
    BatchQuarantinedError,
    FirewallReceipt,
    SilentDriftFirewall,
)


def validate_mlflow_training_data(
    df: pl.DataFrame,
    dataset_name: str,
    block_on_tier3: bool = True,
    mlflow_module: Any | None = None,
) -> FirewallReceipt:
    """Evaluate training data and log authenticity telemetry to the active MLflow run."""
    fw = SilentDriftFirewall(actor_key_prefix="mlflow-gate")
    receipt = fw.evaluate_dataframe(df, dataset_name=dataset_name, raise_on_refusal=False)

    if mlflow_module is None:
        try:
            import mlflow as _mlflow
            mlflow_module = _mlflow
        except ImportError:
            mlflow_module = None

    if mlflow_module is not None and mlflow_module.active_run() is not None:
        mlflow_module.log_metric("silentdrift_authenticity_score", receipt.authenticity_score)
        mlflow_module.log_metric("silentdrift_structural_hits", float(receipt.structural_hard_hits))
        mlflow_module.log_metric("silentdrift_synthetic_hits", float(receipt.synthetic_signal_hits))
        mlflow_module.set_tag("silentdrift.adjudication_tier", receipt.adjudication_tier)
        mlflow_module.set_tag("silentdrift.receipt_id", receipt.receipt_id)
        mlflow_module.set_tag("silentdrift.receipt_sha256", receipt.receipt_sha256)

    if block_on_tier3 and receipt.adjudication_tier == TIER_3_HARD_REFUSAL:
        raise BatchQuarantinedError(receipt)

    return receipt
