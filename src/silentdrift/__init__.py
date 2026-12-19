"""SilentDrift: Pre-ingestion Financial & ML Data-Integrity Firewall."""

from __future__ import annotations

from typing import Any

from silentdrift.baseline import BaselineBundle, compute_schema_hash
from silentdrift.firewall import (
    TIER_1_DETERMINISTIC,
    TIER_2_PROBABILISTIC,
    TIER_3_HARD_REFUSAL,
    BatchQuarantinedError,
    ColumnMapping,
    DetectorFinding,
    FirewallPolicy,
    FirewallReceipt,
    SilentDriftFirewall,
)

__version__ = "2.5.1"

_LAZY_CRYPTO_EXPORTS = frozenset(
    {
        "DSSEAttestation",
        "VerificationResult",
        "VerificationStatus",
        "compute_file_manifest",
        "sign_receipt_dsse",
        "verify_attestation",
    }
)

__all__ = [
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
]


def __getattr__(name: str) -> Any:
    if name in _LAZY_CRYPTO_EXPORTS:
        from silentdrift import attestation

        return getattr(attestation, name)
    raise AttributeError(f"module 'silentdrift' has no attribute {name!r}")
