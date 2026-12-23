"""O(N) Vectorized Streaming Data-Forensics Refusal Firewall & 3-Tier Evidential Adjudicator."""

from __future__ import annotations

import datetime
import hashlib
import json
import math
import re
import time
import uuid
from collections.abc import Sequence
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any

import numpy as np
import polars as pl

if TYPE_CHECKING:
    from silentdrift.baseline import BaselineBundle


TIER_1_DETERMINISTIC = "TIER_1_DETERMINISTIC"
TIER_2_PROBABILISTIC = "TIER_2_PROBABILISTIC"
TIER_3_HARD_REFUSAL = "TIER_3_HARD_REFUSAL"


def is_nested_or_binary_dtype(dtype: pl.DataType) -> bool:
    """Return True for Parquet nested/binary dtypes (Binary, List, Array, Struct, Object)."""
    return dtype in (pl.Binary, pl.Object) or isinstance(dtype, (pl.List, pl.Array, pl.Struct))


def is_scalar_string_dtype(dtype: pl.DataType) -> bool:
    """Return True when dtype stores character string values natively."""
    return dtype in (pl.String, pl.Utf8, pl.Categorical) or isinstance(dtype, pl.Enum)


class BatchQuarantinedError(RuntimeError):
    """Raised when a batch is adjudicated as TIER_3_HARD_REFUSAL."""

    def __init__(self, receipt: FirewallReceipt) -> None:
        self.receipt = receipt
        super().__init__(
            f"Batch '{receipt.dataset_name}' quarantined ({receipt.adjudication_tier}, "
            f"authenticity_score={receipt.authenticity_score:.3f}, receipt_id={receipt.receipt_id})"
        )


@dataclass(frozen=True)
class ColumnMapping:
    """Optional explicit column mapping; omitted fields are auto-inferred from any schema."""

    id_col: str | None = None
    price_col: str | None = None
    date_col: str | None = None
    address_col: str | None = None
    city_col: str | None = None
    state_col: str | None = None
    zip_col: str | None = None
    street_col: str | None = None


@dataclass(frozen=True)
class DetectorFinding:
    detector: str
    category: str  # STRUCTURAL_HARD | STATISTICAL_SYNTHETIC | FINANCIAL_PRECISION | INPUT_CONFIG
    severity: str  # CRITICAL | HIGH | MEDIUM | PASS
    triggered: bool
    metric_value: float
    threshold: float
    summary: str
    affected_rows: int = 0


@dataclass(frozen=True)
class FirewallPolicy:
    """Canonical data-integrity policy configuration hashed into DSSE attestations."""

    enable_benford: bool = False
    block_float32: bool = False
    strict_taint: bool = False
    wasserstein_threshold: float = 0.25
    psi_threshold: float = 0.20
    tvd_threshold: float = 0.15
    benford_mad_threshold: float = 0.015

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def policy_hash(self) -> str:
        canonical = json.dumps(self.to_dict(), sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(canonical).hexdigest()

    @classmethod
    def from_json(cls, path: Path | str) -> FirewallPolicy:
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
        return cls(
            enable_benford=bool(raw.get("enable_benford", False)),
            block_float32=bool(raw.get("block_float32", False)),
            strict_taint=bool(raw.get("strict_taint", False)),
            wasserstein_threshold=float(raw.get("wasserstein_threshold", 0.25)),
            psi_threshold=float(raw.get("psi_threshold", 0.20)),
            tvd_threshold=float(raw.get("tvd_threshold", 0.15)),
            benford_mad_threshold=float(raw.get("benford_mad_threshold", 0.015)),
        )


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
    resolved_columns: dict[str, str | None] = field(default_factory=dict)
    findings: list[DetectorFinding] = field(default_factory=list)
    receipt_sha256: str = ""
    schema_version: str = "1.0"
    input_hash_source: str = "content"
    tainted: bool = False
    taint_reasons: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _compute_receipt_hash(payload: dict[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def resolve_columns(df: pl.DataFrame, mapping: ColumnMapping | None = None) -> ColumnMapping:
    """Schema-agnostic semantic column resolver supporting arbitrary fintech/retail CSVs."""
    cols = df.columns
    lower_map = {c.lower(): c for c in cols}
    sample = df.head(200)

    def _pick(
        explicit: str | None,
        name_hints: tuple[str, ...],
        value_regex: str | None = None,
        exclude_substrings: tuple[str, ...] = (),
    ) -> str | None:
        if explicit and explicit in cols:
            return explicit
        # 1. Exact semantic name match first (scalar columns only)
        for hint in name_hints:
            if hint in lower_map and not is_nested_or_binary_dtype(df[lower_map[hint]].dtype):
                return lower_map[hint]
        # 2. Token-boundary / semantic match (respecting exclusions, scalar columns only)
        for c in cols:
            if is_nested_or_binary_dtype(df[c].dtype):
                continue
            cl = c.lower()
            if exclude_substrings and any(ex in cl for ex in exclude_substrings):
                continue
            tokens = set(re.split(r"[_\-\s]+", cl))
            for hint in name_hints:
                if len(hint) <= 4:
                    if hint in tokens or cl.endswith(f"_{hint}") or cl.startswith(f"{hint}_"):
                        return c
                elif hint in cl:
                    return c
        # 3. Content-pattern fallback on 200-row sample (respecting exclusions)
        if value_regex and len(sample) > 0:
            for c in cols:
                cl = c.lower()
                if exclude_substrings and any(ex in cl for ex in exclude_substrings):
                    continue
                col_dt = sample[c].dtype
                if is_nested_or_binary_dtype(col_dt):
                    continue
                if col_dt in (pl.Date, pl.Datetime) and r"\d{4}" in value_regex:
                    return c
                if not is_scalar_string_dtype(col_dt):
                    continue
                s = sample[c].cast(pl.String).drop_nulls()
                if len(s) > 0:
                    mean_val = s.str.contains(value_regex).mean()
                    match_rate = float(mean_val) if isinstance(mean_val, (int, float)) else 0.0
                    if match_rate >= 0.50:
                        return c
        return None

    m = mapping or ColumnMapping()
    id_col = _pick(
        m.id_col,
        ("order_id", "transaction_id", "txn_id", "trans_num", "txn_num", "invoice_id", "invoice_no", "payment_id", "ref_num", "reference", "_id", "id"),
        exclude_substrings=("unnamed",),
    )
    date_col = _pick(
        m.date_col,
        ("order_date", "trans_date_trans_time", "created_at", "timestamp", "txn_date", "invoice_date", "date"),
        value_regex=r"^\d{4}-\d{2}-\d{2}",
        exclude_substrings=("dob", "birth", "unix_time"),
    )
    price_col = _pick(
        m.price_col,
        ("price_each", "unit_price", "amount_usd", "amt", "amount", "price", "total", "fare", "revenue", "charge", "fee", "balance", "cost"),
        value_regex=r"^\d+\.\d+$",
        exclude_substrings=("cc_num", "card", "lat", "long", "lng", "zip", "postal", "phone", "unix_time", "unnamed", "pop", "score"),
    )
    address_col = _pick(
        m.address_col,
        ("purchase_address", "billing_addr", "shipping_address", "address", "addr"),
        value_regex=r"^[^,]+,\s*[^,]+,\s*[A-Z]{2}\s+\d{5}",
    )
    city_col = _pick(m.city_col, ("city", "town"), exclude_substrings=("city_pop",))
    state_col = _pick(m.state_col, ("state", "province", "region"))
    zip_col = _pick(m.zip_col, ("zip", "zip_code", "zipcode", "postal_code", "postcode"))
    street_col = _pick(m.street_col, ("street", "street_address", "address_line_1"))
    return ColumnMapping(
        id_col=id_col,
        price_col=price_col,
        date_col=date_col,
        address_col=address_col,
        city_col=city_col,
        state_col=state_col,
        zip_col=zip_col,
        street_col=street_col,
    )


_NUMERIC_CELL_RE = re.compile(r"^[+-]?(\d+(\.\d*)?|\.\d+)([eE][+-]?\d+)?$")
_ISO_DATE_CELL_RE = re.compile(r"^\d{4}-\d{2}-\d{2}([T ]\d{2}:\d{2}(:\d{2}(\.\d+)?)?)?Z?$")


def _header_cell_is_year(cell: str) -> bool:
    return cell.isdigit() and len(cell) == 4 and 1900 <= int(cell) <= 2100


def header_row_looks_like_data(columns: Sequence[str]) -> bool:
    """True when the column names read like a data record rather than a header.

    At least 2 names, and at least a quarter of them, must be numbers or ISO dates. Headers
    whose only numeric names are years (pivot tables such as ``country,2019,2020``) are
    treated as real headers.
    """
    cells = [str(c).strip() for c in columns]
    numeric = [c for c in cells if _NUMERIC_CELL_RE.match(c) or _ISO_DATE_CELL_RE.match(c)]
    if len(numeric) < 2 or len(numeric) * 4 < len(cells):
        return False
    return not all(_header_cell_is_year(c) for c in numeric)


def _detect_header_row_looks_like_data(columns: Sequence[str], *, csv_header_inferred: bool = True) -> DetectorFinding:
    """Flag a headerless CSV whose first record was taken as the column names.

    Only meaningful when the names came from a CSV file's first line. For Parquet, JSON or a
    DataFrame built in code, the names are a schema, so the finding is recorded but never triggers.
    """
    if not csv_header_inferred:
        return DetectorFinding(
            detector="header_row_looks_like_data",
            category="INPUT_CONFIG",
            severity="PASS",
            triggered=False,
            metric_value=0.0,
            threshold=0.0,
            summary="Column names come from a schema, not a CSV header line; not checked.",
            affected_rows=0,
        )
    looks = header_row_looks_like_data(columns)
    return DetectorFinding(
        detector="header_row_looks_like_data",
        category="INPUT_CONFIG",
        severity="WARN" if looks else "PASS",
        triggered=looks,
        metric_value=1.0 if looks else 0.0,
        threshold=0.0,
        summary=(
            "Header row looks like a data record (numeric or date column names). "
            "The file probably has no header: re-run with --no-header (and --column-names)."
            if looks
            else "Header row reads as column names."
        ),
        affected_rows=1 if looks else 0,
    )


def _id_col_declared(mapping: ColumnMapping | None, resolved: ColumnMapping) -> bool:
    """True when the caller named the ID column (e.g. --id-col) and it was found."""
    return bool(mapping and mapping.id_col and mapping.id_col == resolved.id_col)


_POLARS_DUPLICATE_RE = re.compile(r"_duplicated_\d+$")


def _repeated_header_mask(str_cols: Sequence[str]) -> pl.Expr | None:
    """Rows where at least 2 text cells, and more than half of them, equal their column names.

    Two equal cells alone prove little: a membership column ``APEC`` holds the value ``APEC``.
    Columns without a name are ignored, and Polars' suffix for duplicate names is removed.
    """
    named = [(c, base) for c in str_cols if (base := _POLARS_DUPLICATE_RE.sub("", c)).strip()]
    if len(named) < 2:
        return None
    hits = pl.sum_horizontal([(pl.col(c).cast(pl.String) == base).fill_null(False).cast(pl.Int32) for c, base in named])
    return (hits >= 2) & (hits * 2 > len(named))


def _blank_row_mask(df: pl.DataFrame) -> pl.Expr:
    """Rows in which every cell is NULL or, for text columns, only whitespace."""
    return pl.all_horizontal(
        [
            (pl.col(c).is_null() | (pl.col(c).cast(pl.String).str.strip_chars() == ""))
            if is_scalar_string_dtype(df[c].dtype)
            else pl.col(c).is_null()
            for c in df.columns
        ]
    )


def build_empty_batch_finding(*, has_columns: bool) -> DetectorFinding:
    """No data rows: flagged when the file still has column names, refused when it has nothing."""
    return DetectorFinding(
        detector="inline_headers_and_nulls",
        category="STRUCTURAL_HARD",
        severity="MEDIUM" if has_columns else "CRITICAL",
        triggered=True,
        metric_value=1.0,
        threshold=0.0,
        summary=(
            "Input has column names but no data rows, so there was nothing to audit."
            if has_columns
            else "Batch is empty (0 rows)."
        ),
        affected_rows=0,
    )


def _detect_inline_headers_and_null_bursts(df: pl.DataFrame, *, csv_header_inferred: bool = False) -> DetectorFinding:
    """Detect repeated CSV header rows (across ANY column) or all-NULL blank rows inside data."""
    n = len(df)
    if n == 0:
        return build_empty_batch_finding(has_columns=bool(df.columns))

    str_cols = [c for c in df.columns if is_scalar_string_dtype(df[c].dtype)]

    # When the "header" is itself a data record (headerless file), rows that repeat its
    # values are ordinary data, not embedded headers; header_row_looks_like_data reports it.
    if csv_header_inferred and header_row_looks_like_data(df.columns):
        inline_hdrs = 0
    elif len(str_cols) >= 2:
        header_mask = _repeated_header_mask(str_cols)
        inline_hdrs = 0 if header_mask is None else int(df.select(header_mask.sum()).item())
    elif len(df.columns) == 1 and len(str_cols) == 1:
        c0 = str_cols[0]
        inline_hdrs = int((df[c0].cast(pl.String) == c0).sum())
    else:
        inline_hdrs = 0

    all_null_cnt = int(df.select(_blank_row_mask(df).sum()).item())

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


def is_monthly_day1_cadence(min_year: int, max_year: int, day1_count: int, total_count: int) -> bool:
    """Return True when multi-year collapse onto day 01 reflects legitimate monthly reporting (YYYY-MM-01)."""
    if total_count <= 0 or (day1_count / float(total_count)) < 0.99:
        return False
    import datetime as _dt

    # Swapped MM/DD/YY calendar days (01..31 -> 2001..2031) can never yield year <= 2000
    # and span into future years (> today_year) when days 27..31 appear.
    return min_year <= 2000 or max_year <= _dt.date.today().year


PERIOD_BOUNDARY_SHARE = 0.90
PERIOD_MONTH_END_MIN_SHARE = 0.01


def period_boundary_by_year(years: pl.Series, months: pl.Series, days: pl.Series) -> pl.DataFrame:
    """Per year: rows, rows on the 1st or on their month's last day, and rows on the last day.

    Columns: y, boundary, month_end. Rows with an impossible month are not counted.
    """
    frame = pl.DataFrame({"y": years.cast(pl.Int32), "m": months.cast(pl.Int32), "d": days.cast(pl.Int32)}).filter(
        pl.col("m").is_between(1, 12) & pl.col("y").is_between(1, 9999)
    )
    last_day = pl.date(pl.col("y"), pl.col("m"), 1).dt.month_end().dt.day().cast(pl.Int32)
    return (
        frame.with_columns(me=(pl.col("d") == last_day))
        .with_columns(b=(pl.col("d") == 1) | pl.col("me"))
        .group_by("y")
        .agg(boundary=pl.col("b").sum(), month_end=pl.col("me").sum())
    )


def is_period_boundary_cadence(boundary_rows: int, month_end_rows: int, total_rows: int) -> bool:
    """Return True when dates sit on period starts and ends (the 1st and month ends), as grant,
    fiscal and billing periods do.

    A real MM/DD/YY -> YY-MM-DD swap puts the 2-digit year in the day field, so the same day
    value repeats in every month: it is a month end in at most 7 of 12 months. Some month-end
    mass is required, so a pure day-1 series is left to ``is_monthly_day1_cadence``.
    """
    if total_rows <= 0:
        return False
    return (
        boundary_rows / float(total_rows) >= PERIOD_BOUNDARY_SHARE
        and month_end_rows / float(total_rows) >= PERIOD_MONTH_END_MIN_SHARE
    )


SWAP_YEARS = (2001, 2031)
SWAP_YEAR_SHARE = 0.90


_CLOCK_TIME_RE = r"^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}"
_MIDNIGHT_RE = r"^\d{4}-\d{2}-\d{2}[T ]00:00(:00)?(\D|$)"


def count_clock_times(dates: pl.Series) -> int:
    """Rows whose date carries a time of day other than midnight."""
    if dates.dtype == pl.Date:
        return 0
    if isinstance(dates.dtype, pl.Datetime):
        return int((dates.dt.truncate("1d") != dates).sum())
    return int((dates.str.contains(_CLOCK_TIME_RE) & ~dates.str.contains(_MIDNIGHT_RE)).sum())


def grade_year_day_swap(max_year: int, swap_year_rows: int, total_rows: int, clock_time_rows: int) -> str:
    """Severity for dates that collapse onto one or two days of the month: PASS, MEDIUM or CRITICAL.

    A MM/DD/YY -> YY-MM-DD swap writes the day of the month as the year, so every year it writes
    is 2001..2031. A series with many rows outside those years is a fixed-day series (PASS).
    Years still in the future are the days 27..31 of a swapped file (CRITICAL). So are times of
    day on most rows: a series dated on a fixed day has no clock times. With neither sign, a monthly series dated on the 15th and a swapped file look the same (MEDIUM).
    """
    if total_rows <= 0 or swap_year_rows / float(total_rows) < SWAP_YEAR_SHARE:
        return "PASS"
    import datetime as _dt

    if max_year > _dt.date.today().year or clock_time_rows / float(total_rows) >= 0.5:
        return "CRITICAL"
    return "MEDIUM"


def _detect_year_day_swap(df: pl.DataFrame, date_col: str | None) -> DetectorFinding:
    """Detect MM/DD/YY -> YY-MM-DD swaps (years spanning 15..31 while day-of-month collapses to 1..2 values)."""
    if not date_col or date_col not in df.columns or len(df) < 50:
        return DetectorFinding(
            detector="year_day_swap",
            category="STRUCTURAL_HARD",
            severity="PASS",
            triggered=False,
            metric_value=0.0,
            threshold=0.90,
            summary="Timestamp column absent or batch too small.",
        )

    col_s = df[date_col]
    if is_nested_or_binary_dtype(col_s.dtype):
        return DetectorFinding(
            detector="year_day_swap",
            category="STRUCTURAL_HARD",
            severity="PASS",
            triggered=False,
            metric_value=0.0,
            threshold=0.90,
            summary="Timestamp column has non-scalar dtype.",
        )
    if col_s.dtype in (pl.Date, pl.Datetime) or isinstance(col_s.dtype, pl.Datetime):
        non_null_dt = col_s.drop_nulls()
        if len(non_null_dt) < 50:
            return DetectorFinding(
                detector="year_day_swap",
                category="STRUCTURAL_HARD",
                severity="PASS",
                triggered=False,
                metric_value=0.0,
                threshold=0.90,
                summary="Insufficient ISO timestamps to evaluate Year/Day swap.",
            )
        years = non_null_dt.dt.year().cast(pl.Int32)
        months = non_null_dt.dt.month().cast(pl.Int32)
        days = non_null_dt.dt.day().cast(pl.Int32)
        valid_len = len(non_null_dt)
        stamps = non_null_dt
    else:
        s = col_s.cast(pl.String).drop_nulls()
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
        months = valid.str.slice(5, 2).cast(pl.Int32)
        days = valid.str.slice(8, 2).cast(pl.Int32)
        valid_len = len(valid)
        stamps = valid
    n_years = int(years.n_unique())
    day_counts = days.alias("__day__").value_counts(name="__cnt__").sort("__cnt__", descending=True)
    top2_day_share = float(day_counts["__cnt__"].head(2).sum()) / float(valid_len)
    min_year = int(years.min())  # type: ignore[arg-type]
    max_year = int(years.max())  # type: ignore[arg-type]
    day1_count = int((days == 1).sum())
    monthly_cadence = is_monthly_day1_cadence(min_year, max_year, day1_count, valid_len)
    triggered = n_years >= 15 and top2_day_share >= 0.90 and not monthly_cadence
    if triggered:
        bounds = period_boundary_by_year(years, months, days)
        if is_period_boundary_cadence(int(bounds["boundary"].sum()), int(bounds["month_end"].sum()), valid_len):
            triggered = False
    severity = (
        grade_year_day_swap(max_year, int(years.is_between(*SWAP_YEARS).sum()), valid_len, count_clock_times(stamps))
        if triggered
        else "PASS"
    )
    triggered = severity != "PASS"
    return DetectorFinding(
        detector="year_day_swap",
        category="STRUCTURAL_HARD",
        severity=severity,
        triggered=triggered,
        metric_value=round(top2_day_share, 4),
        threshold=0.90,
        summary=(
            f"{'Year/Day swap detected' if severity == 'CRITICAL' else 'Possible Year/Day swap, or a series dated on a fixed day,'} on '{date_col}': {n_years} distinct years while {top2_day_share*100:.1f}% of rows collapse onto <=2 day-of-month values."
            if triggered
            else f"Temporal span on '{date_col}' healthy ({n_years} distinct years, top-2 day share {top2_day_share*100:.1f}%)."
        ),
        affected_rows=valid_len if triggered else 0,
    )


_ISO_DATE_ID_RE = r"^\d{4}-\d{2}-\d{2}$"
_ID_NAME_TOKENS = frozenset({"id", "oid", "fid", "pk", "key", "uuid", "guid", "objectid", "globalid", "rowid"})
_CAMEL_ID_RE = re.compile(r"[a-z0-9](?:ID|Id)(?![a-z])")


def looks_like_id_name(name: str) -> bool:
    """True for column names such as OBJECTID, OID_, GlobalID, id3dhp, OrderId, record_key.

    Only such columns count as an alternative key: a unique free-text column (an address, a
    timestamp, an amount) is unique by accident, not because it identifies rows.
    """
    tokens = [t for t in re.split(r"[^a-z0-9]+", name.lower()) if t]
    return bool(_CAMEL_ID_RE.search(name)) or any(
        t in _ID_NAME_TOKENS or t.endswith("key") or (t.startswith("id") and any(ch.isdigit() for ch in t))
        for t in tokens
    )


KEY_NULL_RATE_THRESHOLD = 0.05
KEY_UNIQUE_RATIO = 0.99


@dataclass
class KeyEvidence:
    """Counts and key-likeness for the resolved ID column, additive across streamed batches.

    ``unique_where_filled``: the filled IDs that are not ISO dates are (near-)unique. A wiped key
    keeps that property; a sparse text field or a code column usually does not.
    ``alternative_keys``: other ID-named columns that are fully filled and fully unique in every
    batch examined. If one exists, a partly empty guessed column is not the table's key.
    Blank rows are not counted: they hold no record, so they are not missing keys (they are
    reported by ``inline_headers_and_nulls``). Key-likeness is only measured in batches where the column looks corrupt, so clean files pay
    nothing for it.
    """

    rows: int = 0
    null_or_empty: int = 0
    date_like: int = 0
    unique_where_filled: bool = True
    alternative_keys: set[str] | None = None

    def add_batch(self, df: pl.DataFrame, id_col: str | None) -> None:
        if id_col and id_col in df.columns and len(df) > 0:
            key = df[id_col]
            has_gaps = key.null_count() > 0 or (
                is_scalar_string_dtype(key.dtype) and bool((key.cast(pl.String).str.strip_chars() == "").any())
            )
            if has_gaps:
                df = df.filter(~_blank_row_mask(df))
        n = len(df)
        self.rows += n
        if not id_col or id_col not in df.columns or n == 0:
            return
        col_s = df[id_col]
        if is_nested_or_binary_dtype(col_s.dtype):
            nulls, dates, filled = int(col_s.is_null().sum()), 0, None
        elif col_s.dtype.is_numeric():
            nulls, dates, filled = int(col_s.is_null().sum()), 0, col_s.drop_nulls()
        else:
            s = col_s.cast(pl.String)
            empty = s.is_null() | (s.str.strip_chars() == "")
            nulls = int(empty.sum())
            filled = s.filter(~empty)
            is_date = filled.str.contains(_ISO_DATE_ID_RE)
            dates = int(is_date.sum())
            filled = filled.filter(~is_date)
        self.null_or_empty += nulls
        self.date_like += dates
        if nulls / n < KEY_NULL_RATE_THRESHOLD and dates == 0:
            return
        if filled is not None and len(filled) > 1:
            if filled.n_unique() / len(filled) < KEY_UNIQUE_RATIO:
                self.unique_where_filled = False
        batch_alts: set[str] = set()
        for c in df.columns:
            if c == id_col or not looks_like_id_name(c):
                continue
            cs = df[c]
            if is_nested_or_binary_dtype(cs.dtype) or cs.null_count() > 0:
                continue
            if is_scalar_string_dtype(cs.dtype) and bool((cs.cast(pl.String).str.strip_chars() == "").any()):
                continue
            if n > 1 and cs.n_unique() == n:
                batch_alts.add(c)
        self.alternative_keys = batch_alts if self.alternative_keys is None else self.alternative_keys & batch_alts

    @property
    def key_like(self) -> bool:
        return self.unique_where_filled and not self.alternative_keys

    @property
    def no_value_survived(self) -> bool:
        """Every cell is empty or an ISO date, with at least one empty: the trace of a coercion wipe.

        An optional reference field keeps some real values, and a date-keyed column has no gaps,
        so neither matches. This holds even when another unique ID column sits beside it.
        """
        return self.null_or_empty > 0 and self.null_or_empty + self.date_like == self.rows


def build_key_wipe_finding(ev: KeyEvidence, id_col: str | None, *, declared: bool) -> DetectorFinding:
    """Grade a key-wipe signal by how sure we are that ``id_col`` is the key.

    A key the caller declared is refused (CRITICAL, TIER_3) on either signal. A guessed key is
    refused only when it holds ISO-date IDs, the trace of a DDMMYY coercion, and also looks like
    a key (its other values are unique and no fully filled, fully unique ID-named column sits
    beside it) or kept no original value (every cell empty or an ISO date). Otherwise the signal
    is flagged (MEDIUM, TIER_2): in published files, a guessed key with empty cells and no dates
    is an optional or unused field. The cost is that a wipe leaving only empty cells is flagged,
    not refused, unless the key is declared.
    """
    if not id_col or ev.rows == 0:
        return DetectorFinding(
            detector="ddmmyy_key_wipe",
            category="STRUCTURAL_HARD",
            severity="PASS",
            triggered=False,
            metric_value=0.0,
            threshold=KEY_NULL_RATE_THRESHOLD,
            summary="Primary key column absent.",
        )
    n = max(ev.rows, 1)
    null_hit = ev.null_or_empty / n >= KEY_NULL_RATE_THRESHOLD
    date_hit = ev.date_like > 0
    corrupt = ev.null_or_empty + ev.date_like
    rate = corrupt / n
    triggered = null_hit or date_hit
    # A gap-free column of ISO dates is a date-keyed column, not a wiped key: invalid day/month
    # values always leave empty cells behind.
    all_dates_no_gaps = ev.date_like == ev.rows and ev.null_or_empty == 0
    hard = triggered and (
        declared or (date_hit and (ev.key_like or ev.no_value_survived) and not all_dates_no_gaps)
    )
    counts = f"{ev.null_or_empty:,d} NULL/empty IDs and {ev.date_like:,d} date-coerced IDs ({rate*100:.1f}% affected)"
    if not triggered:
        summary = f"Primary key '{id_col}' integrity verified."
    elif hard:
        summary = f"Primary key corruption on '{id_col}': {counts}."
    else:
        why = (
            f"'{', '.join(sorted(ev.alternative_keys))}' is fully filled and unique"
            if ev.alternative_keys
            else "its filled values repeat"
            if not ev.unique_where_filled
            else "every ID is a date and none is missing"
            if all_dates_no_gaps
            else "it holds empty cells and no date-shaped IDs"
        )
        summary = (
            f"'{id_col}' was taken as the key from its name, but {why}, so it may not be the key: {counts}. "
            f"Re-run with --id-col <key column> to refuse on key corruption."
        )
    return DetectorFinding(
        detector="ddmmyy_key_wipe",
        category="STRUCTURAL_HARD",
        severity="CRITICAL" if hard else ("MEDIUM" if triggered else "PASS"),
        triggered=triggered,
        metric_value=round(rate, 4),
        threshold=KEY_NULL_RATE_THRESHOLD,
        summary=summary,
        affected_rows=corrupt if triggered else 0,
    )


def _detect_ddmmyy_key_wipe(df: pl.DataFrame, id_col: str | None, *, declared: bool = False) -> DetectorFinding:
    """Detect a primary key column corrupted by date-cast coercion (high NULL rate + ISO date strings in ID)."""
    ev = KeyEvidence()
    ev.add_batch(df, id_col if id_col in df.columns else None)
    return build_key_wipe_finding(ev, id_col if id_col in df.columns else None, declared=declared)


_MACRO_F32_MIN = 33_554_432.0  # 2**25: float32 ULP >= 4.0
_MACRO_F32_MAX = 4_503_599_627_370_496.0  # 2**52: below float64 integer precision ceiling


@dataclass(frozen=True)
class Float32QuantStats:
    """Bounded per-batch statistics covering both sub-cent and macro-ULP IEEE-754 float32 quantization."""

    n_valid: int = 0
    micro_noisy: int = 0
    macro_obs: int = 0
    macro_exp: float = 0.0
    macro_var: float = 0.0
    macro_unique_vals: tuple[float, ...] = ()


def count_float32_noise_values(vals: np.ndarray) -> int:
    """Count values exhibiting genuine IEEE-754 float32 quantization noise across 2- and 3-decimal currencies."""
    if len(vals) == 0:
        return 0
    finite = vals[np.isfinite(vals) & (np.abs(vals) < _MACRO_F32_MAX)]
    if len(finite) == 0:
        return 0
    r2 = np.round(finite, 2)
    r3 = np.round(finite, 3)
    # Exact clean 2-decimal (USD/EUR) or 3-decimal (KWD/BHD/OMR) numbers with trailing zeros are never noisy
    clean_mask = (np.abs(finite - r2) <= 1e-9) | (np.abs(finite - r3) <= 1e-9)
    f32_self = np.float32(finite).astype(np.float64)
    is_f32_exact = np.abs(finite - f32_self) < 1e-12
    f32_r2 = np.float32(r2).astype(np.float64)
    f32_r3 = np.float32(r3).astype(np.float64)
    matches_f32_quant = ((np.abs(finite - r2) > 1e-8) & (np.abs(finite - f32_r2) < 1e-10)) | (
        (np.abs(finite - r3) > 1e-8) & (np.abs(finite - f32_r3) < 1e-10)
    )
    return int(np.sum((~clean_mask) & is_f32_exact & matches_f32_quant))


def collect_float32_stats(df: pl.DataFrame, price_col: str | None) -> Float32QuantStats:
    """Collect micro sub-cent and macro-ULP float32 quantization statistics for one DataFrame batch."""
    if not price_col or price_col not in df.columns or len(df) == 0:
        return Float32QuantStats()

    col_s = df[price_col]
    if is_nested_or_binary_dtype(col_s.dtype):
        return Float32QuantStats()
    non_null_s = col_s.drop_nulls()
    n_valid = len(non_null_s)
    if n_valid == 0:
        return Float32QuantStats()

    is_native_float = col_s.dtype in (pl.Float32, pl.Float64)
    if is_native_float:
        vals_f64 = non_null_s.cast(pl.Float64).to_numpy()
        micro_noisy = count_float32_noise_values(vals_f64)
    else:
        s_str = non_null_s.cast(pl.String)
        long_dec = s_str.filter(s_str.str.contains(r"\.\d{6,}$"))
        micro_noisy = 0
        if len(long_dec) > 0:
            vals_micro = long_dec.cast(pl.Float64, strict=False).drop_nulls().to_numpy()
            micro_noisy = count_float32_noise_values(vals_micro)
        vals_f64 = s_str.cast(pl.Float64, strict=False).drop_nulls().to_numpy()

    if len(vals_f64) == 0:
        return Float32QuantStats(n_valid=n_valid, micro_noisy=micro_noisy)

    abs_v = np.abs(vals_f64)
    finite_macro = vals_f64[np.isfinite(vals_f64) & (abs_v >= _MACRO_F32_MIN) & (abs_v < _MACRO_F32_MAX)]
    if len(finite_macro) == 0:
        return Float32QuantStats(n_valid=n_valid, micro_noisy=micro_noisy)

    # Exclude clean base-10 round figures (mod 100 == 0) which naturally fit within 24 mantissa bits
    cand = finite_macro[np.abs(np.mod(np.abs(finite_macro), 100.0)) > 1e-6]
    if len(cand) == 0:
        return Float32QuantStats(n_valid=n_valid, micro_noisy=micro_noisy)

    is_f32 = cand == np.float32(cand).astype(np.float64)
    ulp = np.spacing(np.abs(cand).astype(np.float32)).astype(np.float64)
    p_null = np.clip(1.0 / np.maximum(ulp, 4.0), 0.0, 0.25)
    macro_obs = int(np.sum(is_f32))
    macro_exp = float(np.sum(p_null))
    macro_var = float(np.sum(p_null * (1.0 - p_null)))
    uniq_vals = tuple(float(v) for v in np.unique(cand[is_f32])[:64]) if macro_obs > 0 else ()
    return Float32QuantStats(
        n_valid=n_valid,
        micro_noisy=micro_noisy,
        macro_obs=macro_obs,
        macro_exp=macro_exp,
        macro_var=macro_var,
        macro_unique_vals=uniq_vals,
    )


def build_float32_finding(
    price_col: str | None,
    *,
    n_valid: int,
    micro_noisy: int,
    macro_obs: int,
    macro_exp: float,
    macro_var: float,
    macro_uniq_count: int,
    threshold: float = 0.05,
    precision_digits: int = 4,
) -> DetectorFinding:
    """Adjudicate combined micro-decimal and macro-ULP IEEE-754 float32 quantization findings."""
    if not price_col or n_valid == 0:
        return DetectorFinding(
            detector="float32_quantization",
            category="FINANCIAL_PRECISION",
            severity="PASS",
            triggered=False,
            metric_value=0.0,
            threshold=threshold,
            summary="Currency/price column absent.",
        )

    denom = max(n_valid, 1)
    macro_excess = max(0.0, float(macro_obs) - macro_exp)
    macro_z = (float(macro_obs) - macro_exp) / math.sqrt(max(macro_var, 1e-9))
    macro_trig = (
        macro_obs >= 10
        and macro_uniq_count >= 5
        and macro_z >= 6.0
        and (macro_excess / denom) >= threshold
    )
    macro_attributed = int(round(macro_excess)) if macro_trig else 0
    total_affected = min(denom, micro_noisy + macro_attributed)
    ratio = total_affected / denom
    triggered = (ratio >= threshold) or macro_trig

    if triggered and macro_trig and micro_noisy == 0:
        summary = (
            f"Macro-scale IEEE-754 float32 ULP quantization on '{price_col}' in {macro_obs:,d}/{denom:,d} "
            f"values (null expected={macro_exp:.2f}, z={macro_z:.1f}) — integer power-of-2 truncation risk."
        )
    elif triggered:
        summary = (
            f"IEEE-754 float32 quantization noise on '{price_col}' in {total_affected:,d}/{denom:,d} "
            f"values ({ratio * 100:.1f}%) — sub-cent/ULP monetary drift risk."
        )
    else:
        summary = f"No IEEE-754 float32 quantization artifacts detected on '{price_col}'."

    return DetectorFinding(
        detector="float32_quantization",
        category="FINANCIAL_PRECISION",
        severity="HIGH" if triggered else "PASS",
        triggered=triggered,
        metric_value=round(ratio, precision_digits),
        threshold=threshold,
        summary=summary,
        affected_rows=total_affected,
    )


def _detect_float32_quantization(df: pl.DataFrame, price_col: str | None) -> DetectorFinding:
    """Detect IEEE-754 float32 quantization artifacts across micro currencies and macro ULP integers."""
    if not price_col or price_col not in df.columns or len(df) == 0:
        return build_float32_finding(
            None,
            n_valid=0,
            micro_noisy=0,
            macro_obs=0,
            macro_exp=0.0,
            macro_var=0.0,
            macro_uniq_count=0,
        )
    stats = collect_float32_stats(df, price_col)
    return build_float32_finding(
        price_col,
        n_valid=stats.n_valid,
        micro_noisy=stats.micro_noisy,
        macro_obs=stats.macro_obs,
        macro_exp=stats.macro_exp,
        macro_var=stats.macro_var,
        macro_uniq_count=len(stats.macro_unique_vals),
        threshold=0.05,
        precision_digits=4,
    )


def _chisquare_df6_pvalue(counts: np.ndarray) -> float:
    """Exact upper-tail chi-squared survival function for df=6: exp(-x/2)*(1 + x/2 + (x/2)^2/2)."""
    expected = float(np.mean(counts))
    if expected <= 0.0:
        return 1.0
    stat = float(np.sum((counts - expected) ** 2 / expected))
    half = stat / 2.0
    return float(math.exp(-half) * (1.0 + half + (half * half) / 2.0))


def _detect_weekday_uniformity(df: pl.DataFrame, date_col: str | None) -> DetectorFinding:
    """Chi-squared test for artificially flat Mon-Sun order distribution."""
    if not date_col or date_col not in df.columns or len(df) < 500:
        return DetectorFinding(
            detector="weekday_uniformity",
            category="STATISTICAL_SYNTHETIC",
            severity="PASS",
            triggered=False,
            metric_value=0.0,
            threshold=0.022,
            summary="Batch too small (<500 rows) or timestamp column absent.",
        )

    col_s = df[date_col]
    if is_nested_or_binary_dtype(col_s.dtype):
        return DetectorFinding(
            detector="weekday_uniformity",
            category="STATISTICAL_SYNTHETIC",
            severity="PASS",
            triggered=False,
            metric_value=0.0,
            threshold=0.022,
            summary="Timestamp column has non-scalar dtype.",
        )
    if col_s.dtype in (pl.Date, pl.Datetime) or isinstance(col_s.dtype, pl.Datetime):
        parsed = col_s.drop_nulls()
    else:
        s = col_s.cast(pl.String).drop_nulls()
        parsed = s.str.slice(0, 10).str.to_date("%Y-%m-%d", strict=False).drop_nulls()
    if len(parsed) < 500:
        return DetectorFinding(
            detector="weekday_uniformity",
            category="STATISTICAL_SYNTHETIC",
            severity="PASS",
            triggered=False,
            metric_value=0.0,
            threshold=0.022,
            summary="Insufficient valid timestamps for weekday uniformity test.",
        )

    dow = parsed.dt.weekday().to_numpy()
    counts = np.bincount(dow, minlength=8)[1:8].astype(np.float64)
    cv = float(np.std(counts)) / max(float(np.mean(counts)), 1.0)
    p_val = _chisquare_df6_pvalue(counts)
    triggered = (cv < 0.022) or (cv < 0.03 and p_val > 0.05)
    return DetectorFinding(
        detector="weekday_uniformity",
        category="STATISTICAL_SYNTHETIC",
        severity="MEDIUM" if triggered else "PASS",
        triggered=triggered,
        metric_value=round(cv, 5),
        threshold=0.022,
        summary=(
            f"Suspiciously flat Mon-Sun distribution on '{date_col}' (CV={cv:.4f}, chi2 p={float(p_val):.3f})."
            if triggered
            else f"Natural day-of-week variance observed on '{date_col}' (CV={cv:.4f})."
        ),
    )


def extract_geo_components(
    df: pl.DataFrame,
    address_col: str | None,
    *,
    city_col: str | None = None,
    state_col: str | None = None,
    zip_col: str | None = None,
    street_col: str | None = None,
) -> tuple[str, pl.DataFrame] | None:
    """Extract normalized (street, city, state, zip) frame from concatenated or separated geo columns."""
    source_label = address_col or f"{city_col}/{zip_col}"
    if address_col and address_col in df.columns and not is_nested_or_binary_dtype(df[address_col].dtype):
        geo = (
            df.select(pl.col(address_col).cast(pl.String).alias("addr"))
            .drop_nulls()
            .select(pl.col("addr").str.split(",").alias("parts"))
            .filter(pl.col("parts").list.len() >= 3)
            .select(
                [
                    pl.col("parts").list.get(0).str.strip_chars().str.splitn(" ", 2).struct.field("field_1").alias("street"),
                    pl.col("parts").list.get(-2).str.strip_chars().alias("city"),
                    pl.col("parts").list.get(-1).str.strip_chars().str.splitn(" ", 2).struct.field("field_0").alias("state"),
                    pl.col("parts").list.get(-1).str.strip_chars().str.splitn(" ", 2).struct.field("field_1").alias("zip"),
                ]
            )
            .drop_nulls(subset=["city", "state", "zip"])
        )
        return source_label, geo
    if (
        city_col
        and zip_col
        and city_col in df.columns
        and zip_col in df.columns
        and not is_nested_or_binary_dtype(df[city_col].dtype)
        and not is_nested_or_binary_dtype(df[zip_col].dtype)
    ):
        select_exprs = [
            pl.col(city_col).cast(pl.String).str.strip_chars().alias("city"),
            (
                pl.col(state_col).cast(pl.String).str.strip_chars().fill_null("NA").alias("state")
                if state_col and state_col in df.columns and not is_nested_or_binary_dtype(df[state_col].dtype)
                else pl.lit("NA").alias("state")
            ),
            pl.col(zip_col).cast(pl.String).str.strip_chars().alias("zip"),
            (
                pl.col(street_col).cast(pl.String).str.strip_chars().alias("street")
                if street_col and street_col in df.columns and not is_nested_or_binary_dtype(df[street_col].dtype)
                else pl.lit(None, dtype=pl.String).alias("street")
            ),
        ]
        geo = df.select(select_exprs).drop_nulls(subset=["city", "zip"])
        return source_label, geo
    return None


def _detect_zip_city_entropy_and_birthday_collisions(
    df: pl.DataFrame,
    address_col: str | None,
    city_col: str | None = None,
    state_col: str | None = None,
    zip_col: str | None = None,
    street_col: str | None = None,
) -> DetectorFinding:
    """Vectorized Polars O(N) detector supporting BOTH concatenated addresses AND normalized (city, state, zip, street) columns."""
    if len(df) < 500:
        return DetectorFinding(
            detector="geo_entropy_birthday_paradox",
            category="STATISTICAL_SYNTHETIC",
            severity="PASS",
            triggered=False,
            metric_value=1.0,
            threshold=0.10,
            summary="Batch too small (<500 rows) for geo-entropy test.",
        )

    extracted = extract_geo_components(
        df,
        address_col,
        city_col=city_col,
        state_col=state_col,
        zip_col=zip_col,
        street_col=street_col,
    )
    if extracted is None:
        return DetectorFinding(
            detector="geo_entropy_birthday_paradox",
            category="STATISTICAL_SYNTHETIC",
            severity="PASS",
            triggered=False,
            metric_value=1.0,
            threshold=0.10,
            summary="Address or normalized city/zip columns absent.",
        )
    source_label, geo = extracted

    if len(geo) < 500:
        return DetectorFinding(
            detector="geo_entropy_birthday_paradox",
            category="STATISTICAL_SYNTHETIC",
            severity="PASS",
            triggered=False,
            metric_value=1.0,
            threshold=0.10,
            summary="Insufficient structured addresses for geo-entropy test.",
        )

    city_zip_counts = geo.group_by(["city", "state", "zip"]).len()
    city_totals = city_zip_counts.group_by(["city", "state"]).agg(pl.col("len").sum().alias("city_total"))
    n_cities = len(city_totals)
    if n_cities < 3:
        return DetectorFinding(
            detector="geo_entropy_birthday_paradox",
            category="STATISTICAL_SYNTHETIC",
            severity="PASS",
            triggered=False,
            metric_value=1.0,
            threshold=0.10,
            summary="Single/regional merchant (<3 cities) — skipped to prevent false positive.",
        )

    total_geo = float(len(geo))
    joined = city_zip_counts.join(city_totals, on=["city", "state"], nulls_equal=True)
    p_z_given_c = joined["len"].to_numpy() / joined["city_total"].to_numpy()
    p_cz = joined["len"].to_numpy() / total_geo
    cond_entropy = float(-np.sum(p_cz * np.log2(np.clip(p_z_given_c, 1e-12, 1.0))))

    n_streets = int(geo["street"].drop_nulls().n_unique())
    # Guard against small-town / rural normalized tables (where each tiny town naturally has 1 ZIP):
    # only trigger zero-ZIP-entropy on normalized tables if avg rows/city >= 50 (major-city concentration) or street pool is artificially tiny.
    avg_rows_per_city = total_geo / max(n_cities, 1)
    triggered = (
        (n_cities >= 5 and cond_entropy < 0.10 and avg_rows_per_city >= 50)
        or (n_cities >= 5 and n_streets > 0 and n_streets <= 60 and cond_entropy < 0.50)
    )
    return DetectorFinding(
        detector="geo_entropy_birthday_paradox",
        category="STATISTICAL_SYNTHETIC",
        severity="HIGH" if triggered else "PASS",
        triggered=triggered,
        metric_value=round(cond_entropy, 4),
        threshold=0.10,
        summary=(
            f"Synthetic geo fingerprint on '{source_label}': H(ZIP | city, state)={cond_entropy:.4f} bits across {n_cities} city/state pairs and {n_streets} distinct streets."
            if triggered
            else f"Realistic geo entropy on '{source_label}': H(ZIP | city, state)={cond_entropy:.3f} bits across {n_cities} city/state pairs ({n_streets} streets)."
        ),
    )


class SilentDriftFirewall:
    """Vectorized O(N) Schema-Agnostic Pre-Ingestion Data-Forensics Refusal Firewall."""

    def __init__(
        self,
        actor_key_prefix: str = "cli-local",
        column_mapping: ColumnMapping | None = None,
    ) -> None:
        self.actor_key_prefix = actor_key_prefix
        self.column_mapping = column_mapping

    def evaluate_dataframe(
        self,
        df: pl.DataFrame,
        dataset_name: str,
        raw_bytes: bytes | None = None,
        raise_on_refusal: bool = False,
        column_mapping: ColumnMapping | None = None,
        policy: FirewallPolicy | None = None,
        baseline: BaselineBundle | None = None,
        content_sha256: str | None = None,
        csv_header_inferred: bool = False,
    ) -> FirewallReceipt:
        """Audit one in-memory batch.

        Pass ``csv_header_inferred=True`` when the column names were read from a CSV file's first
        line; only then can ``header_row_looks_like_data`` trigger.
        """
        t0 = time.perf_counter()
        active_policy = policy or FirewallPolicy()

        if content_sha256 is not None:
            input_sha256 = content_sha256
            input_hash_source = "content"
        elif raw_bytes is not None:
            input_sha256 = hashlib.sha256(raw_bytes).hexdigest()
            input_hash_source = "content"
        else:
            input_sha256 = hashlib.sha256(
                f"{dataset_name}:{len(df)}:{df.columns}".encode("utf-8")
            ).hexdigest()
            input_hash_source = "metadata_only"

        resolved = resolve_columns(df, column_mapping or self.column_mapping)

        core_findings = [
            _detect_inline_headers_and_null_bursts(df, csv_header_inferred=csv_header_inferred),
            _detect_header_row_looks_like_data(df.columns, csv_header_inferred=csv_header_inferred),
            _detect_year_day_swap(df, resolved.date_col),
            _detect_ddmmyy_key_wipe(df, resolved.id_col, declared=_id_col_declared(column_mapping or self.column_mapping, resolved)),
            _detect_float32_quantization(df, resolved.price_col),
            _detect_weekday_uniformity(df, resolved.date_col),
            _detect_zip_city_entropy_and_birthday_collisions(
                df,
                resolved.address_col,
                city_col=resolved.city_col,
                state_col=resolved.state_col,
                zip_col=resolved.zip_col,
                street_col=resolved.street_col,
            ),
        ]

        probabilistic_drift_findings: list[DetectorFinding] = []
        if baseline is not None or active_policy.enable_benford:
            from silentdrift.drift import evaluate_baseline_drift, evaluate_benford

            if baseline is not None:
                probabilistic_drift_findings.extend(evaluate_baseline_drift(df, baseline, active_policy))
            if active_policy.enable_benford:
                probabilistic_drift_findings.extend(evaluate_benford(df, active_policy))

        findings = core_findings + probabilistic_drift_findings

        structural_hits = sum(
            1 for f in core_findings if f.category == "STRUCTURAL_HARD" and f.triggered and f.severity == "CRITICAL"
        )
        structural_soft_hits = sum(
            1 for f in core_findings if f.category == "STRUCTURAL_HARD" and f.triggered and f.severity != "CRITICAL"
        )
        builtin_synthetic_hits = sum(
            1 for f in core_findings if f.category == "STATISTICAL_SYNTHETIC" and f.triggered
        )
        precision_hits = sum(
            1 for f in core_findings if f.category == "FINANCIAL_PRECISION" and f.triggered
        )
        input_config_hits = sum(1 for f in core_findings if f.category == "INPUT_CONFIG" and f.triggered)
        drift_hits = [f for f in probabilistic_drift_findings if f.triggered]
        synthetic_hits = builtin_synthetic_hits + len(drift_hits)

        tainted = len(drift_hits) > 0
        taint_reasons = [f"{f.detector}: {f.summary}" for f in drift_hits]

        if (
            structural_hits >= 1
            or builtin_synthetic_hits >= 2
            or (active_policy.block_float32 and precision_hits >= 1)
            or (active_policy.strict_taint and tainted)
        ):
            tier = TIER_3_HARD_REFUSAL
        elif (
            builtin_synthetic_hits == 1
            or precision_hits >= 1
            or tainted
            or input_config_hits >= 1
            or structural_soft_hits >= 1
        ):
            tier = TIER_2_PROBABILISTIC
        else:
            tier = TIER_1_DETERMINISTIC

        penalty = (
            (structural_hits * 0.40)
            + (structural_soft_hits * 0.10)
            + (builtin_synthetic_hits * 0.30)
            + (precision_hits * 0.15)
            + (len(drift_hits) * 0.10)
            + (input_config_hits * 0.10)
        )
        authenticity_score = round(max(0.0, 1.0 - penalty), 4)

        elapsed_ms = round((time.perf_counter() - t0) * 1000, 2)
        receipt_id = str(uuid.uuid4())
        created_at = datetime.datetime.now(datetime.timezone.utc).isoformat()
        resolved_dict = asdict(resolved)

        base_payload = {
            "schema_version": "1.0",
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
            "tainted": tainted,
            "taint_reasons": taint_reasons,
            "resolved_columns": resolved_dict,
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
            resolved_columns=resolved_dict,
            findings=findings,
            receipt_sha256=receipt_sha,
            schema_version="1.0",
            input_hash_source=input_hash_source,
            tainted=tainted,
            taint_reasons=taint_reasons,
        )

        if raise_on_refusal and tier == TIER_3_HARD_REFUSAL:
            raise BatchQuarantinedError(receipt)

        return receipt

    def evaluate_csv_bytes(
        self,
        raw_bytes: bytes,
        dataset_name: str,
        raise_on_refusal: bool = False,
        column_mapping: ColumnMapping | None = None,
        policy: FirewallPolicy | None = None,
        baseline: BaselineBundle | None = None,
        has_header: bool = True,
        column_names: Sequence[str] | None = None,
    ) -> FirewallReceipt:
        """Read CSV strictly as strings (infer_schema=False) so zero silent coercion hides defects.

        Blank lines after the last record are dropped; blank rows between records are kept and
        refused. Pass ``has_header=False`` (optionally with ``column_names``) for headerless files.
        """
        from silentdrift.csv_io import read_csv_strict

        df = read_csv_strict(raw_bytes, has_header=has_header, column_names=column_names)
        return self.evaluate_dataframe(
            df=df,
            dataset_name=dataset_name,
            raw_bytes=raw_bytes,
            raise_on_refusal=raise_on_refusal,
            column_mapping=column_mapping,
            policy=policy,
            baseline=baseline,
            csv_header_inferred=has_header,
        )
