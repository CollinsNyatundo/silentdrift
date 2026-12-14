"""Community Pathology Registry for real-world financial & healthcare ETL failure signatures (v0.4.0)."""

from __future__ import annotations

import datetime
import json
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

import polars as pl

from silentdrift.firewall import ColumnMapping, DetectorFinding


@dataclass(frozen=True)
class PathologySignature:
    id: str
    domain: str  # fintech | healthcare | ecommerce | general
    name: str
    severity: str  # CRITICAL | HIGH | MEDIUM
    rule_type: str  # builtin | negative_amount | future_date | duplicate_key
    description: str
    threshold: float = 0.0


DEFAULT_SIGNATURES: list[PathologySignature] = [
    PathologySignature(
        id="FIN-001",
        domain="fintech",
        name="year_day_swap",
        severity="CRITICAL",
        rule_type="builtin",
        description="MM/DD/YY timestamps misparsed into 15..31 distinct years with day collapsed onto <=2 values (31x partition explosion).",
        threshold=0.90,
    ),
    PathologySignature(
        id="FIN-002",
        domain="fintech",
        name="ddmmyy_key_wipe",
        severity="CRITICAL",
        rule_type="builtin",
        description="Integer primary keys coerced to DATE type, wiping >5% to NULL and mangling remaining keys into DDMMYY date strings.",
        threshold=0.05,
    ),
    PathologySignature(
        id="FIN-003",
        domain="fintech",
        name="float32_quantization",
        severity="HIGH",
        rule_type="builtin",
        description="IEEE-754 float32 quantization noise on monetary columns causing sub-cent reconciliation drift.",
        threshold=0.05,
    ),
    PathologySignature(
        id="FIN-004",
        domain="fintech",
        name="negative_monetary_amount",
        severity="HIGH",
        rule_type="negative_amount",
        description="Unexpected negative monetary values in positive-only sales/payout/claims columns (sign-flip or unflagged refund bug).",
        threshold=0.0,
    ),
    PathologySignature(
        id="FIN-005",
        domain="fintech",
        name="future_dated_settlement",
        severity="HIGH",
        rule_type="future_date",
        description="Settlement or claim timestamps dated >1 year in the future (timezone/clock or year-typo corruption).",
        threshold=0.0,
    ),
    PathologySignature(
        id="HLT-001",
        domain="healthcare",
        name="duplicate_idempotency_key",
        severity="CRITICAL",
        rule_type="duplicate_key",
        description="Duplicate claim/encounter/payment idempotency keys exceeding threshold (non-idempotent batch retry / double billing).",
        threshold=0.01,
    ),
    PathologySignature(
        id="ETL-001",
        domain="general",
        name="inline_headers_and_nulls",
        severity="CRITICAL",
        rule_type="builtin",
        description="Embedded CSV header rows or all-NULL blank lines left inside data files.",
        threshold=0.0,
    ),
    PathologySignature(
        id="ML-001",
        domain="ecommerce",
        name="geo_entropy_birthday_paradox",
        severity="HIGH",
        rule_type="builtin",
        description="Synthetic Faker/generator geo fingerprint (H(ZIP|City) ~ 0 across >=5 cities + Birthday-Paradox address collisions).",
        threshold=0.10,
    ),
]


class PathologyRegistry:
    """Declarative registry executing community financial & healthcare pathology signatures."""

    def __init__(self, signatures: list[PathologySignature] | None = None) -> None:
        self.signatures = signatures if signatures is not None else list(DEFAULT_SIGNATURES)

    @classmethod
    def from_json(cls, path: Path | str) -> PathologyRegistry:
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
        sigs = [PathologySignature(**item) for item in raw["signatures"]]
        return cls(sigs)

    def to_json(self, path: Path | str) -> None:
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "registry_version": "0.4.0",
            "count": len(self.signatures),
            "signatures": [asdict(s) for s in self.signatures],
        }
        p.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    def evaluate_custom_rules(
        self, df: pl.DataFrame, resolved: ColumnMapping
    ) -> list[DetectorFinding]:
        """Run non-builtin community rules (negative_amount, future_date, duplicate_key)."""
        from silentdrift.firewall import is_nested_or_binary_dtype

        findings: list[DetectorFinding] = []
        max_valid_year = datetime.date.today().year + 1

        for sig in self.signatures:
            if (
                sig.rule_type == "negative_amount"
                and resolved.price_col
                and resolved.price_col in df.columns
                and not is_nested_or_binary_dtype(df[resolved.price_col].dtype)
            ):
                nums = df[resolved.price_col].cast(pl.Float64, strict=False).drop_nulls()
                neg_cnt = int((nums < 0).sum())
                ratio = neg_cnt / max(len(nums), 1)
                triggered = ratio > sig.threshold
                findings.append(
                    DetectorFinding(
                        detector=sig.name,
                        category="FINANCIAL_PRECISION",
                        severity=sig.severity if triggered else "PASS",
                        triggered=triggered,
                        metric_value=round(ratio, 6),
                        threshold=sig.threshold,
                        summary=(
                            f"[{sig.id}] Detected {neg_cnt:,d} negative monetary values on '{resolved.price_col}'."
                            if triggered
                            else f"[{sig.id}] Zero negative monetary values on '{resolved.price_col}'."
                        ),
                        affected_rows=neg_cnt,
                    )
                )
            elif (
                sig.rule_type == "future_date"
                and resolved.date_col
                and resolved.date_col in df.columns
                and not is_nested_or_binary_dtype(df[resolved.date_col].dtype)
            ):
                years = (
                    df[resolved.date_col]
                    .cast(pl.String)
                    .str.slice(0, 4)
                    .cast(pl.Int32, strict=False)
                    .drop_nulls()
                )
                fut_cnt = int((years > max_valid_year).sum())
                ratio = fut_cnt / max(len(years), 1)
                triggered = ratio > sig.threshold
                findings.append(
                    DetectorFinding(
                        detector=sig.name,
                        category="STRUCTURAL_HARD",
                        severity=sig.severity if triggered else "PASS",
                        triggered=triggered,
                        metric_value=round(ratio, 6),
                        threshold=sig.threshold,
                        summary=(
                            f"[{sig.id}] Detected {fut_cnt:,d} future-dated records (year > {max_valid_year}) on '{resolved.date_col}'."
                            if triggered
                            else f"[{sig.id}] No future-dated records on '{resolved.date_col}'."
                        ),
                        affected_rows=fut_cnt,
                    )
                )
            elif (
                sig.rule_type == "duplicate_key"
                and resolved.id_col
                and resolved.id_col in df.columns
                and not is_nested_or_binary_dtype(df[resolved.id_col].dtype)
            ):
                ids = df[resolved.id_col].cast(pl.String).drop_nulls()
                dup_cnt = int(len(ids) - ids.n_unique())
                ratio = dup_cnt / max(len(ids), 1)
                triggered = ratio > sig.threshold
                findings.append(
                    DetectorFinding(
                        detector=sig.name,
                        category="FINANCIAL_PRECISION",
                        severity=sig.severity if triggered else "PASS",
                        triggered=triggered,
                        metric_value=round(ratio, 6),
                        threshold=sig.threshold,
                        summary=(
                            f"[{sig.id}] Duplicate idempotency keys on '{resolved.id_col}': {dup_cnt:,d} duplicates ({ratio*100:.2f}%)."
                            if triggered
                            else f"[{sig.id}] Idempotency key uniqueness healthy on '{resolved.id_col}' ({ratio*100:.2f}%)."
                        ),
                        affected_rows=dup_cnt,
                    )
                )
        return findings

    def list_summary(self) -> list[dict[str, Any]]:
        return [asdict(s) for s in self.signatures]
