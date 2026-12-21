"""SemVer v1.0.0 public API, CLI exit-code, policy-hash, and schema contract freeze tests."""

from __future__ import annotations

from dataclasses import fields

import silentdrift
from silentdrift.attestation import DSSE_PAYLOAD_TYPE, VerificationStatus
from silentdrift.baseline import BaselineBundle
from silentdrift.cli import (
    EXIT_CONFIG_MISSING_EXTRA,
    EXIT_HARD_REFUSAL,
    EXIT_OK,
    EXIT_RUNTIME_ERROR,
    EXIT_UNLICENSED,
)
from silentdrift.firewall import FirewallPolicy, FirewallReceipt
from silentdrift.lakehouse import LakehouseGateResult


def test_v10_public_exports_and_version_frozen() -> None:
    assert silentdrift.__version__.startswith("2.")
    required_exports = {
        "__version__",
        "TIER_1_DETERMINISTIC",
        "TIER_2_PROBABILISTIC",
        "TIER_3_HARD_REFUSAL",
        "BatchQuarantinedError",
        "ColumnMapping",
        "DetectorFinding",
        "FirewallPolicy",
        "FirewallReceipt",
        "SilentDriftFirewall",
        "BaselineBundle",
        "compute_schema_hash",
        "DSSEAttestation",
        "VerificationResult",
        "VerificationStatus",
        "compute_file_manifest",
        "sign_receipt_dsse",
        "verify_attestation",
    }
    assert required_exports.issubset(set(silentdrift.__all__))
    for sym in required_exports:
        assert hasattr(silentdrift, sym)


def test_v10_cli_exit_codes_and_policy_hash_frozen() -> None:
    assert EXIT_OK == 0
    assert EXIT_RUNTIME_ERROR == 1
    assert EXIT_HARD_REFUSAL == 2
    assert EXIT_UNLICENSED == 4
    assert EXIT_CONFIG_MISSING_EXTRA == 78

    default_policy = FirewallPolicy()
    # Deterministic canonical JSON SHA-256 must remain stable across v1.x releases
    h1 = default_policy.policy_hash()
    h2 = FirewallPolicy(
        enable_benford=False,
        block_float32=False,
        strict_taint=False,
        wasserstein_threshold=0.25,
        psi_threshold=0.20,
        tvd_threshold=0.15,
        benford_mad_threshold=0.015,
    ).policy_hash()
    assert h1 == h2 and len(h1) == 64
    assert h1 == "6a2eae4618329461e9c37d529cf9f51322aecfb24996e4e47c1b8b79c3ae4156"


def test_v10_schemas_and_enums_frozen() -> None:
    assert DSSE_PAYLOAD_TYPE == "application/vnd.silentdrift.attestation+json;v=1"
    assert {s.value for s in VerificationStatus} == {
        "VERIFIED",
        "LEGACY_UNSIGNED_SHA256_VALID",
        "SIGNATURE_INVALID",
        "CERTIFICATE_REVOKED",
        "CONTENT_MISMATCH",
        "SCHEMA_MISMATCH",
        "POLICY_MISMATCH",
        "MALFORMED_ENVELOPE",
    }

    receipt_fields = {f.name for f in fields(FirewallReceipt)}
    assert {
        "schema_version",
        "input_hash_source",
        "tainted",
        "taint_reasons",
        "receipt_sha256",
        "adjudication_tier",
    }.issubset(receipt_fields)

    baseline_fields = {f.name for f in fields(BaselineBundle)}
    assert {
        "schema_version",
        "schema_hash",
        "row_count",
        "numeric_columns",
        "categorical_columns",
    }.issubset(baseline_fields)

    lakehouse_fields = {f.name for f in fields(LakehouseGateResult)}
    assert lakehouse_fields == {
        "receipt",
        "attestation",
        "audited_files",
        "skipped_delete_files",
        "metadata",
    }


# Core detectors every receipt carries, with their category. Adding, removing or recategorising
# one changes what consumers see in receipts, so it must be a deliberate edit here.
# header_row_looks_like_data / INPUT_CONFIG was added in 2.7.0.
FROZEN_CORE_DETECTORS = {
    "inline_headers_and_nulls": "STRUCTURAL_HARD",
    "header_row_looks_like_data": "INPUT_CONFIG",
    "year_day_swap": "STRUCTURAL_HARD",
    "ddmmyy_key_wipe": "STRUCTURAL_HARD",
    "float32_quantization": "FINANCIAL_PRECISION",
    "geo_entropy_birthday_paradox": "STATISTICAL_SYNTHETIC",
    "weekday_uniformity": "STATISTICAL_SYNTHETIC",
}


def test_v10_core_detectors_and_categories_frozen(tmp_path) -> None:  # type: ignore[no-untyped-def]
    import polars as pl

    from silentdrift import SilentDriftFirewall
    from silentdrift.lakehouse import audit_files_streaming

    df = pl.DataFrame(
        {
            "txn_id": [str(i) for i in range(1, 201)],
            "amount": [f"{i}.25" for i in range(200)],
            "created_at": ["2024-01-%02d" % (i % 28 + 1) for i in range(200)],
        }
    )
    eager = SilentDriftFirewall().evaluate_dataframe(df, dataset_name="contract", csv_header_inferred=True)
    path = tmp_path / "contract.csv"
    df.write_csv(path)
    streamed = audit_files_streaming(
        [path], engine="polars", table_uri=str(path), snapshot_id_or_version="contract"
    ).receipt
    schema_only = SilentDriftFirewall().evaluate_dataframe(df, dataset_name="contract")  # JSON/Parquet path
    for receipt in (eager, streamed, schema_only):
        assert {f.detector: f.category for f in receipt.findings} == FROZEN_CORE_DETECTORS
        assert len(receipt.findings) == len(FROZEN_CORE_DETECTORS)
