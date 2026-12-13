"""Bounded-memory append-only lakehouse pre-commit gates (Apache Iceberg & Delta Lake)."""

from __future__ import annotations

from typing import Any

from silentdrift.lakehouse._streaming import (
    LakehouseGateResult,
    MemoryBudgetExceededError,
    audit_files_streaming,
)

__all__ = [
    "LakehouseGateResult",
    "MemoryBudgetExceededError",
    "audit_files_streaming",
    "audit_iceberg_snapshot",
    "audit_delta_version",
    "gate_delta_write",
]


def __getattr__(name: str) -> Any:
    if name == "audit_iceberg_snapshot":
        from silentdrift.lakehouse.iceberg_gate import audit_iceberg_snapshot

        return audit_iceberg_snapshot
    if name in ("audit_delta_version", "gate_delta_write"):
        from silentdrift.lakehouse import delta_gate

        return getattr(delta_gate, name)
    raise AttributeError(f"module 'silentdrift.lakehouse' has no attribute {name!r}")
