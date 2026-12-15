"""MLflow pre-training data-authenticity gate with optional DSSE v1.0 attestation logging."""

from __future__ import annotations

import warnings
from pathlib import Path
from typing import Any

import polars as pl

from silentdrift.attestation import compute_file_manifest
from silentdrift.baseline import BaselineBundle, compute_schema_hash
from silentdrift.firewall import (
    TIER_3_HARD_REFUSAL,
    BatchQuarantinedError,
    FirewallPolicy,
    FirewallReceipt,
    SilentDriftFirewall,
)


def validate_mlflow_training_data(
    df: pl.DataFrame,
    dataset_name: str,
    block_on_tier3: bool = True,
    mlflow_module: Any | None = None,
    policy: FirewallPolicy | None = None,
    baseline: BaselineBundle | None = None,
    sign_key_pem: Path | str | bytes | None = None,
    source_path: Path | str | None = None,
) -> FirewallReceipt:
    """Evaluate training data, log authenticity telemetry and optional DSSE attestation to MLflow."""
    content_sha256: str | None = None
    precomputed_manifest: tuple[str, list[dict[str, Any]]] | None = None
    if source_path is not None:
        manifest_sha, audited_files = compute_file_manifest([source_path])
        precomputed_manifest = (manifest_sha, audited_files)
        content_sha256 = str(audited_files[0]["file_sha256"])

    fw = SilentDriftFirewall(actor_key_prefix="mlflow-gate")
    receipt = fw.evaluate_dataframe(
        df,
        dataset_name=dataset_name,
        raise_on_refusal=False,
        policy=policy,
        baseline=baseline,
        content_sha256=content_sha256,
    )

    attestation_dict: dict[str, Any] | None = None
    if sign_key_pem is not None:
        if source_path is None:
            raise ValueError("source_path is required when sign_key_pem is provided to prevent metadata-only signing.")
        from silentdrift.attestation import sign_receipt_dsse

        attestation = sign_receipt_dsse(
            receipt,
            private_key_pem=sign_key_pem,
            audited_paths=[source_path],
            schema_hash=compute_schema_hash(df),
            policy=policy,
            engine="polars",
            table_uri=str(source_path),
            snapshot_id_or_version="file",
            baseline_sha256=baseline.sha256() if baseline is not None else "",
            precomputed_manifest=precomputed_manifest,
        )
        attestation_dict = attestation.to_dict()

    if mlflow_module is None:
        try:
            import mlflow as _mlflow

            mlflow_module = _mlflow
        except ImportError:
            mlflow_module = None

    if mlflow_module is not None:
        try:
            active = mlflow_module.active_run()
            if active is not None:
                mlflow_module.log_metric("silentdrift_authenticity_score", receipt.authenticity_score)
                mlflow_module.log_metric("silentdrift_structural_hits", float(receipt.structural_hard_hits))
                mlflow_module.log_metric("silentdrift_synthetic_hits", float(receipt.synthetic_signal_hits))
                mlflow_module.set_tag("silentdrift.adjudication_tier", receipt.adjudication_tier)
                mlflow_module.set_tag("silentdrift.receipt_id", receipt.receipt_id)
                mlflow_module.set_tag("silentdrift.receipt_sha256", receipt.receipt_sha256)
                mlflow_module.set_tag("silentdrift.schema_version", receipt.schema_version)
                mlflow_module.set_tag("silentdrift.tainted", "true" if receipt.tainted else "false")
                if baseline is not None:
                    mlflow_module.set_tag("silentdrift.baseline_sha256", baseline.sha256())
                if attestation_dict is not None and hasattr(mlflow_module, "log_dict"):
                    mlflow_module.log_dict(attestation_dict, "silentdrift_attestation.dsse.json")
            else:
                warnings.warn(
                    "MLflow logging skipped (mlflow not installed or no active MLflow run).",
                    RuntimeWarning,
                    stacklevel=2,
                )
        except Exception as exc:
            warnings.warn(
                f"SilentDrift failed to log telemetry to MLflow ({type(exc).__name__}: {exc}); "
                "continuing firewall adjudication.",
                RuntimeWarning,
                stacklevel=2,
            )
    else:
        warnings.warn(
            "MLflow logging skipped (mlflow not installed or no active MLflow run).",
            RuntimeWarning,
            stacklevel=2,
        )

    if block_on_tier3 and receipt.adjudication_tier == TIER_3_HARD_REFUSAL:
        raise BatchQuarantinedError(receipt)

    return receipt
