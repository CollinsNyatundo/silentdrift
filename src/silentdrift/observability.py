"""OpenTelemetry OTLP native telemetry & Prometheus exposition metrics (v0.4.0)."""

from __future__ import annotations

import os
import threading
from collections import Counter
from typing import Any

from silentdrift.firewall import TIER_3_HARD_REFUSAL, FirewallReceipt


class SilentDriftMetrics:
    """Thread-safe Prometheus text-format metrics collector for SilentDrift."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._validations_by_tier: Counter[str] = Counter()
        self._detector_hits: Counter[str] = Counter()
        self._quarantines_total: int = 0
        self._duration_ms_sum: float = 0.0
        self._duration_ms_count: int = 0

    def record(self, receipt: FirewallReceipt) -> None:
        with self._lock:
            self._validations_by_tier[receipt.adjudication_tier] += 1
            if receipt.adjudication_tier == TIER_3_HARD_REFUSAL:
                self._quarantines_total += 1
            for f in receipt.findings:
                if f.triggered:
                    self._detector_hits[f.detector] += 1
            self._duration_ms_sum += float(receipt.elapsed_ms)
            self._duration_ms_count += 1
        emit_otel_span(receipt)

    def render_prometheus_text(self) -> str:
        lines: list[str] = [
            "# HELP silentdrift_validations_total Total batches evaluated by SilentDrift firewall.",
            "# TYPE silentdrift_validations_total counter",
        ]
        with self._lock:
            for tier, cnt in sorted(self._validations_by_tier.items()):
                lines.append(f'silentdrift_validations_total{{tier="{tier}"}} {cnt}')
            lines.extend(
                [
                    "# HELP silentdrift_quarantines_total Total batches hard-refused (TIER_3_HARD_REFUSAL).",
                    "# TYPE silentdrift_quarantines_total counter",
                    f"silentdrift_quarantines_total {self._quarantines_total}",
                    "# HELP silentdrift_detector_hits_total Triggered forensic detector counts.",
                    "# TYPE silentdrift_detector_hits_total counter",
                ]
            )
            for det, cnt in sorted(self._detector_hits.items()):
                lines.append(f'silentdrift_detector_hits_total{{detector="{det}"}} {cnt}')
            lines.extend(
                [
                    "# HELP silentdrift_validation_duration_ms_sum Cumulative validation latency in ms.",
                    "# TYPE silentdrift_validation_duration_ms_sum counter",
                    f"silentdrift_validation_duration_ms_sum {self._duration_ms_sum:.3f}",
                    "# HELP silentdrift_validation_duration_ms_count Total latency observations.",
                    "# TYPE silentdrift_validation_duration_ms_count counter",
                    f"silentdrift_validation_duration_ms_count {self._duration_ms_count}",
                ]
            )
        return "\n".join(lines) + "\n"


def emit_otel_span(receipt: FirewallReceipt) -> bool:
    """Emit a native OpenTelemetry span when opentelemetry-sdk is installed."""
    try:
        from opentelemetry import trace
        from opentelemetry.sdk.trace import TracerProvider

        provider = trace.get_tracer_provider()
        if not isinstance(provider, TracerProvider):
            # Only initialize an SDK provider if OTEL_EXPORTER_OTLP_ENDPOINT is explicitly configured
            if os.getenv("OTEL_EXPORTER_OTLP_ENDPOINT"):
                trace.set_tracer_provider(TracerProvider())
        tracer = trace.get_tracer("silentdrift.firewall")
        with tracer.start_as_current_span("silentdrift.validate") as span:
            span.set_attribute("silentdrift.dataset_name", receipt.dataset_name)
            span.set_attribute("silentdrift.adjudication_tier", receipt.adjudication_tier)
            span.set_attribute("silentdrift.authenticity_score", receipt.authenticity_score)
            span.set_attribute("silentdrift.row_count", receipt.row_count)
            span.set_attribute("silentdrift.receipt_id", receipt.receipt_id)
            span.set_attribute("silentdrift.receipt_sha256", receipt.receipt_sha256)
        return True
    except Exception:
        return False


def get_otel_status() -> dict[str, Any]:
    try:
        import opentelemetry  # noqa: F401
        available = True
    except ImportError:
        available = False
    return {
        "opentelemetry_available": available,
        "otlp_endpoint_configured": bool(os.getenv("OTEL_EXPORTER_OTLP_ENDPOINT")),
    }
