"""Portable 1D statistical baseline bundle (baseline.json v1.0) for SilentDrift."""

from __future__ import annotations

import datetime
import hashlib
import json
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

import numpy as np
import polars as pl

BASELINE_SCHEMA_VERSION = "1.0"


def compute_schema_hash(df: pl.DataFrame) -> str:
    """Compute canonical SHA-256 hash of ordered [column_name, dtype] pairs."""
    pairs = [[col, str(dtype)] for col, dtype in df.schema.items()]
    canonical = json.dumps(pairs, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def extract_numeric_array(series: pl.Series) -> np.ndarray | None:
    """Return finite float64 numpy array if series is numeric or >=90% numeric-parseable strings."""
    if series.dtype.is_numeric():
        cleaned = series.cast(pl.Float64).drop_nulls().drop_nans()
        arr = cleaned.to_numpy()
        return arr[np.isfinite(arr)] if len(arr) > 0 else np.array([], dtype=np.float64)

    if series.dtype in (pl.String, pl.Utf8, pl.Categorical):
        non_null = series.cast(pl.String).str.strip_chars().drop_nulls()
        non_null = non_null.filter(non_null != "")
        if len(non_null) == 0:
            return None
        parsed = non_null.str.replace_all(",", "").cast(pl.Float64, strict=False)
        valid = parsed.drop_nulls().drop_nans()
        if len(valid) / len(non_null) >= 0.90:
            arr = valid.to_numpy()
            return arr[np.isfinite(arr)] if len(arr) > 0 else np.array([], dtype=np.float64)
    return None


@dataclass(frozen=True)
class NumericColumnProfile:
    quantiles: list[float]
    min: float
    p001: float
    p999: float
    max: float
    iqr: float
    mad: float
    std: float
    null_rate: float
    n_unique: int
    is_constant: bool


@dataclass(frozen=True)
class CategoricalColumnProfile:
    top_k_freqs: dict[str, float]
    other_share: float
    n_unique: int
    null_rate: float


@dataclass(frozen=True)
class BaselineBundle:
    schema_version: str
    created_at_utc: str
    schema_hash: str
    row_count: int
    bins: int
    top_k: int
    numeric_columns: dict[str, NumericColumnProfile]
    categorical_columns: dict[str, CategoricalColumnProfile]
    ml_sample_sha256: str | None = None

    @classmethod
    def from_dataframe(
        cls,
        df: pl.DataFrame,
        *,
        bins: int = 256,
        top_k: int = 128,
    ) -> BaselineBundle:
        row_count = len(df)
        numeric_profiles: dict[str, NumericColumnProfile] = {}
        categorical_profiles: dict[str, CategoricalColumnProfile] = {}

        for col in df.columns:
            series = df[col]
            null_rate = float(series.null_count() / row_count) if row_count > 0 else 0.0
            arr = extract_numeric_array(series)

            if arr is not None and len(arr) > 0:
                uniques = np.unique(arr)
                n_unique = int(len(uniques))
                is_constant = n_unique <= 1
                probs = (np.arange(bins, dtype=np.float64) + 0.5) / float(bins)
                quantiles = [float(x) for x in np.quantile(arr, probs)]
                q25, q50, q75 = np.quantile(arr, [0.25, 0.50, 0.75])
                iqr = float(q75 - q25)
                mad = float(np.median(np.abs(arr - q50)))
                std = float(np.std(arr))
                p001 = float(np.quantile(arr, 0.001))
                p999 = float(np.quantile(arr, 0.999))
                numeric_profiles[col] = NumericColumnProfile(
                    quantiles=quantiles,
                    min=float(np.min(arr)),
                    p001=p001,
                    p999=p999,
                    max=float(np.max(arr)),
                    iqr=iqr,
                    mad=mad,
                    std=std,
                    null_rate=round(null_rate, 6),
                    n_unique=n_unique,
                    is_constant=is_constant,
                )
            else:
                from silentdrift.firewall import is_nested_or_binary_dtype

                if (
                    series.dtype.is_numeric()
                    or is_nested_or_binary_dtype(series.dtype)
                    or isinstance(series.dtype, pl.Duration)
                ):
                    continue
                non_null = series.cast(pl.String).drop_nulls()
                total_non_null = len(non_null)
                if total_non_null == 0:
                    categorical_profiles[col] = CategoricalColumnProfile(
                        top_k_freqs={},
                        other_share=0.0,
                        n_unique=0,
                        null_rate=round(null_rate, 6),
                    )
                    continue
                vc = non_null.alias("__val__").value_counts(sort=True, name="__cnt__")
                n_unique = len(vc)
                top_rows = vc.head(top_k)
                top_k_freqs: dict[str, float] = {}
                covered = 0
                for val, cnt in zip(top_rows["__val__"].to_list(), top_rows["__cnt__"].to_list()):
                    top_k_freqs[str(val)] = round(float(cnt) / total_non_null, 8)
                    covered += int(cnt)
                other_share = round(max(0.0, 1.0 - (covered / total_non_null)), 8)
                categorical_profiles[col] = CategoricalColumnProfile(
                    top_k_freqs=top_k_freqs,
                    other_share=other_share,
                    n_unique=n_unique,
                    null_rate=round(null_rate, 6),
                )

        return cls(
            schema_version=BASELINE_SCHEMA_VERSION,
            created_at_utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),
            schema_hash=compute_schema_hash(df),
            row_count=row_count,
            bins=bins,
            top_k=top_k,
            numeric_columns=numeric_profiles,
            categorical_columns=categorical_profiles,
        )

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        if d.get("ml_sample_sha256") is None:
            d.pop("ml_sample_sha256", None)
        return d

    def sha256(self) -> str:
        canonical = json.dumps(self.to_dict(), sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(canonical).hexdigest()

    def to_json(self, path: Path | str | None = None) -> str:
        rendered = json.dumps(self.to_dict(), indent=2, sort_keys=True)
        if path is not None:
            out = Path(path)
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(rendered, encoding="utf-8")
        return rendered

    @classmethod
    def from_json(cls, path: Path | str) -> BaselineBundle:
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
        numeric = {
            k: NumericColumnProfile(**v) for k, v in raw.get("numeric_columns", {}).items()
        }
        categorical = {
            k: CategoricalColumnProfile(**v) for k, v in raw.get("categorical_columns", {}).items()
        }
        return cls(
            schema_version=str(raw["schema_version"]),
            created_at_utc=str(raw["created_at_utc"]),
            schema_hash=str(raw["schema_hash"]),
            row_count=int(raw["row_count"]),
            bins=int(raw.get("bins", 256)),
            top_k=int(raw.get("top_k", 128)),
            numeric_columns=numeric,
            categorical_columns=categorical,
            ml_sample_sha256=str(raw["ml_sample_sha256"]) if raw.get("ml_sample_sha256") else None,
        )


_PII_TOKENS = (
    "email",
    "e_mail",
    "phone",
    "mobile",
    "tel",
    "ssn",
    "social_security",
    "passport",
    "cc_num",
    "card_number",
    "credit_card",
    "first_name",
    "last_name",
    "full_name",
    "customer_name",
    "address",
    "street",
)


def _is_pii_column_name(col_name: str) -> bool:
    norm = col_name.strip().lower().replace("-", "_").replace(" ", "_")
    return any(tok in norm for tok in _PII_TOKENS)


def create_ml_baseline_sample(
    df: pl.DataFrame,
    out_parquet: Path | str,
    *,
    max_rows: int = 10_000,
    seed: int = 42,
    column_mapping: Any | None = None,
) -> tuple[Path, str]:
    """Write a bounded, PII-scrubbed Parquet sample for silentdrift[ml] C2ST & bivariate drift."""
    from silentdrift.firewall import is_nested_or_binary_dtype, resolve_columns

    resolved = resolve_columns(df, column_mapping)
    drop_cols = {
        c
        for c in (resolved.id_col, resolved.date_col, resolved.address_col, resolved.street_col)
        if c is not None
    }
    keep_cols = [
        c
        for c in df.columns
        if c not in drop_cols
        and not _is_pii_column_name(c)
        and not is_nested_or_binary_dtype(df.schema[c])
        and not isinstance(df.schema[c], pl.Duration)
    ]
    scrubbed = df.select(keep_cols) if keep_cols else pl.DataFrame()
    if len(scrubbed) > max_rows:
        scrubbed = scrubbed.sample(n=max_rows, seed=seed, shuffle=True)

    out_path = Path(out_parquet)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    scrubbed.write_parquet(out_path)
    sha = hashlib.sha256(out_path.read_bytes()).hexdigest()
    return out_path, sha
