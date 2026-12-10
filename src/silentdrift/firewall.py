"""O(N) Streaming Data-Forensics Refusal Firewall & 3-Tier Evidential Adjudicator."""

from __future__ import annotations

import datetime
import hashlib
import json
import math
import re
import time
import uuid
from collections import Counter
from dataclasses import asdict, dataclass, field
from typing import Any

import numpy as np
import polars as pl
from scipy import stats


TIER_1_DETERMINISTIC = "TIER_1_DETERMINISTIC"
TIER_2_PROBABILISTIC = "TIER_2_PROBABILISTIC"
TIER_3_HARD_REFUSAL = "TIER_3_HARD_REFUSAL"


class BatchQuarantinedError(RuntimeError):
    """Raised when a batch is adjudicated as TIER_3_HARD_REFUSAL."""

    def __init__(self, receipt: FirewallReceipt) -> None:
        self.receipt = receipt
        super().__init__(
            f"Batch '{receipt.dataset_name}' quarantined ({receipt.adjudication_tier}, "
            f"authenticity_score={receipt.authenticity_score:.3f}, receipt_id={receipt.receipt_id})"
        )


@dataclass(frozen=True)
class DetectorFinding:
    detector: str
    category: str  # STRUCTURAL_HARD | STATISTICAL_SYNTHETIC | FINANCIAL_PRECISION
    severity: str  # CRITICAL | HIGH | MEDIUM | PASS
    triggered: bool
    metric_value: float
    threshold: float
    summary: str
    affected_rows: int = 0


@dataclass(frozen=True)
class FirewallReceipt:
    receipt_id: str
    created_at_utc: str
    actor_key_prefix: str
    dataset_name: str
    input_sha256: str
    row_count: int
    adjudication_tier: str
    authenticity_score: float
    structural_hard_hits: int
    synthetic_signal_hits: int
    elapsed_ms: float
    findings: list[DetectorFinding] = field(default_factory=list)
    receipt_sha256: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _compute_receipt_hash(payload: dict[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def _detect_inline_headers_and_null_bursts(df: pl.DataFrame) -> DetectorFinding:
    """Detect repeated CSV header rows or all-NULL blank rows inside data."""
    n = len(df)
    if n == 0:
        return DetectorFinding(
            detector="inline_headers_and_nulls",
            category="STRUCTURAL_HARD",
            severity="CRITICAL",
            triggered=True,
            metric_value=1.0,
            threshold=0.0,
            summary="Batch is empty (0 rows).",
            affected_rows=0,
        )

    inline_hdrs = 0
    for col in ("Product", "Order_ID", "Purchase_Address"):
        if col in df.columns:
            c_hits = int((df[col].cast(pl.String) == col).sum())
            inline_hdrs = max(inline_hdrs, c_hits)

    # All-null rows
    all_null_mask = pl.all_horizontal([pl.col(c).is_null() | (pl.col(c).cast(pl.String).str.strip_chars() == "") for c in df.columns])
    all_null_cnt = int(df.select(all_null_mask.sum()).item())

    affected = inline_hdrs + all_null_cnt
    triggered = affected > 0
    return DetectorFinding(
        detector="inline_headers_and_nulls",
        category="STRUCTURAL_HARD",
        severity="CRITICAL" if triggered else "PASS",
        triggered=triggered,
        metric_value=round(affected / max(n, 1), 6),
        threshold=0.0,
        summary=(
            f"Detected {inline_hdrs} embedded CSV header rows and {all_null_cnt} all-NULL blank rows."
            if triggered
            else "Zero embedded CSV headers or all-NULL rows detected."
        ),
        affected_rows=affected,
    )


def _detect_year_day_swap(df: pl.DataFrame) -> DetectorFinding:
    """Detect MM/DD/YY -> YY-MM-DD swaps (years spanning 15..31 while day-of-month collapses to 1..2 values)."""
    if "Order_Date" not in df.columns or len(df) < 50:
        return DetectorFinding(
            detector="year_day_swap",
            category="STRUCTURAL_HARD",
            severity="PASS",
            triggered=False,
            metric_value=0.0,
            threshold=0.90,
            summary="Order_Date column absent or batch too small.",
        )

    s = df["Order_Date"].cast(pl.String).drop_nulls()
    # Extract YYYY and DD from ISO-like YYYY-MM-DD
    valid = s.filter(s.str.contains(r"^\d{4}-\d{2}-\d{2}"))
    if len(valid) < 50:
        return DetectorFinding(
            detector="year_day_swap",
            category="STRUCTURAL_HARD",
            severity="PASS",
            triggered=False,
            metric_value=0.0,
            threshold=0.90,
            summary="Insufficient ISO timestamps to evaluate Year/Day swap.",
        )

    years = valid.str.slice(0, 4).cast(pl.Int32)
    days = valid.str.slice(8, 2).cast(pl.Int32)
    n_years = int(years.n_unique())
    day_counts = days.value_counts().sort("count", descending=True)
    top2_day_share = float(day_counts["count"].head(2).sum()) / float(len(valid))

    triggered = n_years >= 15 and top2_day_share >= 0.90
    return DetectorFinding(
        detector="year_day_swap",
        category="STRUCTURAL_HARD",
        severity="CRITICAL" if triggered else "PASS",
        triggered=triggered,
        metric_value=round(top2_day_share, 4),
        threshold=0.90,
        summary=(
            f"Year/Day swap detected: {n_years} distinct years while {top2_day_share*100:.1f}% of rows collapse onto <=2 day-of-month values (partition-explosion DoS risk)."
            if triggered
            else f"Temporal span healthy ({n_years} distinct years, top-2 day share {top2_day_share*100:.1f}%)."
        ),
        affected_rows=len(valid) if triggered else 0,
    )


def _detect_ddmmyy_key_wipe(df: pl.DataFrame) -> DetectorFinding:
    """Detect primary key column corrupted by date-cast coercion (high NULL rate + ISO date strings in Order_ID)."""
    if "Order_ID" not in df.columns or len(df) == 0:
        return DetectorFinding(
            detector="ddmmyy_key_wipe",
            category="STRUCTURAL_HARD",
            severity="PASS",
            triggered=False,
            metric_value=0.0,
            threshold=0.05,
            summary="Order_ID column absent.",
        )

    n = len(df)
    s = df["Order_ID"].cast(pl.String)
    null_or_empty = int((s.is_null() | (s.str.strip_chars() == "")).sum())
    date_like = int(s.drop_nulls().str.contains(r"^\d{4}-\d{2}-\d{2}$").sum())
    corrupt_rate = (null_or_empty + date_like) / max(n, 1)
    triggered = (null_or_empty / max(n, 1) >= 0.05) or (date_like > 0)
    return DetectorFinding(
        detector="ddmmyy_key_wipe",
        category="STRUCTURAL_HARD",
        severity="CRITICAL" if triggered else "PASS",
        triggered=triggered,
        metric_value=round(corrupt_rate, 4),
        threshold=0.05,
        summary=(
            f"Primary key corruption detected: {null_or_empty:,d} NULL/empty Order_IDs and {date_like:,d} date-coerced Order_IDs ({corrupt_rate*100:.1f}% affected)."
            if triggered
            else "Order_ID integrity verified (no key wipe or date coercion)."
        ),
        affected_rows=null_or_empty + date_like,
    )


def _detect_float32_quantization(df: pl.DataFrame) -> DetectorFinding:
    """Detect IEEE-754 float32 quantization artifacts in Price_Each (e.g. 999.989990234375)."""
    if "Price_Each" not in df.columns or len(df) == 0:
        return DetectorFinding(
            detector="float32_quantization",
            category="FINANCIAL_PRECISION",
            severity="PASS",
            triggered=False,
            metric_value=0.0,
            threshold=0.05,
            summary="Price_Each column absent.",
        )

    s = df["Price_Each"].cast(pl.String).drop_nulls()
    # Strings with >6 decimal places whose float value matches float32(round(x, 2)) != round(x, 2)
    long_dec = s.filter(s.str.contains(r"\.\d{6,}$"))
    n_valid = max(len(s), 1)
    noisy_cnt = 0
    if len(long_dec) > 0:
        vals = long_dec.cast(pl.Float64, strict=False).drop_nulls().to_numpy()
        if len(vals) > 0:
            rounded = np.round(vals, 2)
            f32_roundtrip = np.float32(rounded).astype(np.float64)
            is_f32_noise = (np.abs(vals - rounded) > 1e-8) & (np.abs(vals - f32_roundtrip) < 1e-10)
            noisy_cnt = int(np.sum(is_f32_noise))

    ratio = noisy_cnt / n_valid
    triggered = ratio >= 0.05
    return DetectorFinding(
        detector="float32_quantization",
        category="FINANCIAL_PRECISION",
        severity="HIGH" if triggered else "PASS",
        triggered=triggered,
        metric_value=round(ratio, 4),
        threshold=0.05,
        summary=(
            f"IEEE-754 float32 quantization noise detected in {noisy_cnt:,d}/{n_valid:,d} prices ({ratio*100:.1f}%) — sub-cent monetary drift risk."
            if triggered
            else "No IEEE-754 float32 quantization artifacts detected in Price_Each."
        ),
        affected_rows=noisy_cnt,
    )


def _detect_weekday_uniformity(df: pl.DataFrame) -> DetectorFinding:
    """Chi-squared test for artificially flat Mon-Sun order distribution (synthetic generator signature)."""
    if "Order_Date" not in df.columns or len(df) < 500:
        return DetectorFinding(
            detector="weekday_uniformity",
            category="STATISTICAL_SYNTHETIC",
            severity="PASS",
            triggered=False,
            metric_value=0.0,
            threshold=0.05,
            summary="Batch too small (<500 rows) for weekday uniformity test.",
        )

    s = df["Order_Date"].cast(pl.String).drop_nulls()
    parsed = s.str.to_datetime("%Y-%m-%d %H:%M:%S", strict=False).drop_nulls()
    if len(parsed) < 500:
        return DetectorFinding(
            detector="weekday_uniformity",
            category="STATISTICAL_SYNTHETIC",
            severity="PASS",
            triggered=False,
            metric_value=0.0,
            threshold=0.05,
            summary="Insufficient valid timestamps for weekday uniformity test.",
        )

    dow = parsed.dt.weekday().to_numpy()  # 1..7
    counts = np.array([np.sum(dow == d) for d in range(1, 8)], dtype=np.float64)
    # Coefficient of variation across 7 days; real retail typically > 0.05..0.25, synthetic uniform < 0.025
    cv = float(np.std(counts) / max(np.mean(counts), 1.0))
    _, p_val = stats.chisquare(counts)
    # Trigger if distribution is suspiciously uniform (very low CV and chi-square fails to reject uniform, or CV < 0.022)
    triggered = (cv < 0.022) or (cv < 0.03 and float(p_val) > 0.05)
    return DetectorFinding(
        detector="weekday_uniformity",
        category="STATISTICAL_SYNTHETIC",
        severity="MEDIUM" if triggered else "PASS",
        triggered=triggered,
        metric_value=round(cv, 5),
        threshold=0.022,
        summary=(
            f"Suspiciously flat Mon-Sun distribution (CV={cv:.4f}, chi2 p={float(p_val):.3f}) consistent with uniform synthetic generation."
            if triggered
            else f"Natural day-of-week variance observed (CV={cv:.4f})."
        ),
    )


def _detect_zip_city_entropy_and_birthday_collisions(df: pl.DataFrame) -> DetectorFinding:
    """Detect synthetic geo-cardinality (H(ZIP|City) ~ 0 across >=5 cities) & uniform street pools."""
    if "Purchase_Address" not in df.columns or len(df) < 500:
        return DetectorFinding(
            detector="geo_entropy_birthday_paradox",
            category="STATISTICAL_SYNTHETIC",
            severity="PASS",
            triggered=False,
            metric_value=1.0,
            threshold=0.10,
            summary="Purchase_Address absent or batch too small.",
        )

    addrs = df["Purchase_Address"].cast(pl.String).drop_nulls().to_list()
    city_zips: dict[str, Counter[str]] = {}
    streets: Counter[str] = Counter()
    for a in addrs:
        parts = [p.strip() for p in a.split(",")]
        if len(parts) >= 3:
            st_tok = parts[0].split(" ", 1)
            if len(st_tok) == 2:
                streets[st_tok[1]] += 1
            city = f"{parts[1]}, {parts[2].split()[0]}" if parts[2].split() else parts[1]
            z = parts[2].split()[-1] if parts[2].split() else ""
            if z:
                city_zips.setdefault(city, Counter())[z] += 1

    if len(city_zips) < 3:
        return DetectorFinding(
            detector="geo_entropy_birthday_paradox",
            category="STATISTICAL_SYNTHETIC",
            severity="PASS",
            triggered=False,
            metric_value=1.0,
            threshold=0.10,
            summary="Single/regional merchant (<3 cities) — skipped to prevent false positive.",
        )

    # Conditional entropy H(ZIP | City) in bits
    total_geo = sum(sum(c.values()) for c in city_zips.values())
    cond_entropy = 0.0
    for c_counter in city_zips.values():
        c_total = sum(c_counter.values())
        p_city = c_total / max(total_geo, 1)
        h_city = -sum((cnt / c_total) * math.log2(cnt / c_total) for cnt in c_counter.values() if cnt > 0)
        cond_entropy += p_city * h_city

    # Low street diversity across many cities + zero ZIP entropy
    n_streets = len(streets)
    triggered = (len(city_zips) >= 5 and cond_entropy < 0.10) or (
        len(city_zips) >= 5 and n_streets <= 60 and cond_entropy < 0.50
    )
    return DetectorFinding(
        detector="geo_entropy_birthday_paradox",
        category="STATISTICAL_SYNTHETIC",
        severity="HIGH" if triggered else "PASS",
        triggered=triggered,
        metric_value=round(cond_entropy, 4),
        threshold=0.10,
        summary=(
            f"Synthetic geo fingerprint: H(ZIP|City)={cond_entropy:.4f} bits across {len(city_zips)} cities and only {n_streets} distinct street names (Birthday-Paradox address collisions)."
            if triggered
            else f"Realistic geo entropy: H(ZIP|City)={cond_entropy:.3f} bits across {len(city_zips)} cities ({n_streets} streets)."
        ),
    )


class SilentDriftFirewall:
    """Streaming O(N) Pre-Ingestion Data-Forensics Refusal Firewall."""

    def __init__(self, actor_key_prefix: str = "cli-local") -> None:
        self.actor_key_prefix = actor_key_prefix

    def evaluate_dataframe(
        self,
        df: pl.DataFrame,
        dataset_name: str,
        raw_bytes: bytes | None = None,
        raise_on_refusal: bool = False,
    ) -> FirewallReceipt:
        t0 = time.perf_counter()
        if raw_bytes is not None:
            input_sha256 = hashlib.sha256(raw_bytes).hexdigest()
        else:
            input_sha256 = hashlib.sha256(
                f"{dataset_name}:{len(df)}:{df.columns}".encode("utf-8")
            ).hexdigest()

        findings = [
            _detect_inline_headers_and_null_bursts(df),
            _detect_year_day_swap(df),
            _detect_ddmmyy_key_wipe(df),
            _detect_float32_quantization(df),
            _detect_weekday_uniformity(df),
            _detect_zip_city_entropy_and_birthday_collisions(df),
        ]

        structural_hits = sum(
            1 for f in findings if f.category == "STRUCTURAL_HARD" and f.triggered
        )
        synthetic_hits = sum(
            1 for f in findings if f.category == "STATISTICAL_SYNTHETIC" and f.triggered
        )
        precision_hits = sum(
            1 for f in findings if f.category == "FINANCIAL_PRECISION" and f.triggered
        )

        # ADR-002 & ADR-003: Multi-Signal Joint Adjudication
        if structural_hits >= 1 or synthetic_hits >= 2:
            tier = TIER_3_HARD_REFUSAL
        elif synthetic_hits == 1 or precision_hits >= 1:
            tier = TIER_2_PROBABILISTIC
        else:
            tier = TIER_1_DETERMINISTIC

        # Authenticity score in [0.0, 1.0]
        penalty = (structural_hits * 0.40) + (synthetic_hits * 0.30) + (precision_hits * 0.15)
        authenticity_score = round(max(0.0, 1.0 - penalty), 4)

        elapsed_ms = round((time.perf_counter() - t0) * 1000, 2)
        receipt_id = str(uuid.uuid4())
        created_at = datetime.datetime.now(datetime.timezone.utc).isoformat()

        base_payload = {
            "receipt_id": receipt_id,
            "created_at_utc": created_at,
            "actor_key_prefix": self.actor_key_prefix,
            "dataset_name": dataset_name,
            "input_sha256": input_sha256,
            "row_count": len(df),
            "adjudication_tier": tier,
            "authenticity_score": authenticity_score,
            "structural_hard_hits": structural_hits,
            "synthetic_signal_hits": synthetic_hits,
            "findings": [asdict(f) for f in findings],
        }
        receipt_sha = _compute_receipt_hash(base_payload)

        receipt = FirewallReceipt(
            receipt_id=receipt_id,
            created_at_utc=created_at,
            actor_key_prefix=self.actor_key_prefix,
            dataset_name=dataset_name,
            input_sha256=input_sha256,
            row_count=len(df),
            adjudication_tier=tier,
            authenticity_score=authenticity_score,
            structural_hard_hits=structural_hits,
            synthetic_signal_hits=synthetic_hits,
            elapsed_ms=elapsed_ms,
            findings=findings,
            receipt_sha256=receipt_sha,
        )

        if raise_on_refusal and tier == TIER_3_HARD_REFUSAL:
            raise BatchQuarantinedError(receipt)

        return receipt

    def evaluate_csv_bytes(
        self,
        raw_bytes: bytes,
        dataset_name: str,
        raise_on_refusal: bool = False,
    ) -> FirewallReceipt:
        """Read CSV strictly as strings (infer_schema=False) so zero silent coercion hides defects."""
        df = pl.read_csv(
            raw_bytes,
            infer_schema=False,
            ignore_errors=False,
            null_values=["", "NULL", "null", "NaN"],
        )
        return self.evaluate_dataframe(
            df=df,
            dataset_name=dataset_name,
            raw_bytes=raw_bytes,
            raise_on_refusal=raise_on_refusal,
        )
