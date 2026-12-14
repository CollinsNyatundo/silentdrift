"""Tests for v2.2.0: silentdrift[ml] 3-fold C2ST + bivariate drift, PII-scrubbed ML baseline, and OversizedQuotedCellError."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import numpy as np
import polars as pl
import pytest

from silentdrift.baseline import BaselineBundle, create_ml_baseline_sample
from silentdrift.cli import main as cli_main
from silentdrift.drift import evaluate_baseline_drift
from silentdrift.firewall import FirewallPolicy
from silentdrift.lakehouse._streaming import (
    MemoryBudgetExceededError,
    OversizedQuotedCellError,
    _iter_csv_byte_chunks,
)
from silentdrift.ml_drift import evaluate_ml_drift


def test_ml_drift_catches_broken_joint_correlation_with_zero_1d_wasserstein() -> None:
    """Adversarial test: 1D marginals are 100% identical (Wasserstein=0), yet joint correlation is broken."""
    rng = np.random.default_rng(42)
    n = 1500
    x = rng.normal(loc=100.0, scale=15.0, size=n)
    # Strong positive correlation in baseline: y ~= 2*x + noise
    y = 2.0 * x + rng.normal(loc=0.0, scale=2.0, size=n)
    cat_a = np.where(x > 100.0, "HIGH", "LOW")
    cat_b = np.where(x > 100.0, "TIER_A", "TIER_B")

    base_df = pl.DataFrame({"x": x, "y": y, "cat_a": cat_a, "cat_b": cat_b})

    # Candidate has IDENTICAL 1D marginals (exact permutation of y and cat_b), breaking joint correlation
    perm_idx = rng.permutation(n)
    cand_broken = pl.DataFrame(
        {
            "x": x,
            "y": y[perm_idx],
            "cat_a": cat_a,
            "cat_b": cat_b[perm_idx],
        }
    )

    # Confirm 1D baseline drift misses it completely (Wasserstein == 0.0)
    bundle = BaselineBundle.from_dataframe(base_df)
    findings_1d = evaluate_baseline_drift(cand_broken, bundle, FirewallPolicy())
    assert all(not f.triggered for f in findings_1d), findings_1d

    # Confirm silentdrift[ml] catches BOTH 3-fold C2ST (AUC > 0.85) and bivariate drift
    ml_findings = evaluate_ml_drift(base_df, cand_broken, seed=42)
    by_name = {f.detector: f for f in ml_findings}
    assert by_name["ml_c2st_drift"].triggered is True
    assert by_name["ml_c2st_drift"].metric_value > 0.85
    assert "Top drivers:" in by_name["ml_c2st_drift"].summary
    assert by_name["ml_bivariate_drift"].triggered is True
    assert by_name["ml_bivariate_drift"].metric_value > 0.70

    # Confirm 0% false positive on i.i.d. split
    x2 = rng.normal(loc=100.0, scale=15.0, size=n)
    y2 = 2.0 * x2 + rng.normal(loc=0.0, scale=2.0, size=n)
    cand_iid = pl.DataFrame(
        {
            "x": x2,
            "y": y2,
            "cat_a": np.where(x2 > 100.0, "HIGH", "LOW"),
            "cat_b": np.where(x2 > 100.0, "TIER_A", "TIER_B"),
        }
    )
    iid_findings = evaluate_ml_drift(base_df, cand_iid, seed=42)
    assert all(not f.triggered for f in iid_findings), iid_findings


def test_ml_drift_handles_high_cardinality_categoricals_over_255() -> None:
    """Ensure cardinality > 255 is capped to <= 254 + __OTHER__ so HistGradientBoostingClassifier never crashes."""
    rng = np.random.default_rng(7)
    n = 600
    base_df = pl.DataFrame(
        {
            "Order_ID": [str(i) for i in range(n)],
            "merchant_code": [f"M_{i % 350}" for i in range(n)],
            "amount": rng.normal(50.0, 5.0, size=n),
        }
    )
    cand_df = pl.DataFrame(
        {
            "Order_ID": [str(10000 + i) for i in range(n)],
            "merchant_code": [f"M_{i % 350}" for i in range(n)],
            "amount": rng.normal(50.0, 5.0, size=n),
        }
    )
    findings = evaluate_ml_drift(base_df, cand_df, seed=7)
    assert len(findings) == 2
    assert all(not f.triggered for f in findings)


def test_baseline_create_include_ml_sample_scrubs_pii_and_hashes(tmp_path: Path) -> None:
    df = pl.DataFrame(
        {
            "Order_ID": [str(1000 + i) for i in range(50)],
            "Price_Each": [f"{10.0 + i:.2f}" for i in range(50)],
            "Order_Date": [f"2026-01-{(i % 28) + 1:02d} 10:00:00" for i in range(50)],
            "Purchase_Address": [f"{i} Main St, City_{i}, TX 73301" for i in range(50)],
            "Product": [f"SKU_{i % 5}" for i in range(50)],
        }
    )
    in_pq = tmp_path / "golden.parquet"
    out_json = tmp_path / "baseline.json"
    df.write_parquet(in_pq)

    rc = cli_main(["baseline", "create", str(in_pq), "--out", str(out_json), "--include-ml-sample"])
    assert rc == 0

    raw = json.loads(out_json.read_text(encoding="utf-8"))
    sample_pq = tmp_path / "baseline_sample.parquet"
    assert sample_pq.exists()
    assert raw["ml_sample_sha256"] == hashlib.sha256(sample_pq.read_bytes()).hexdigest()

    sample_df = pl.read_parquet(sample_pq)
    # ID, date, and address columns must be auto-scrubbed
    assert "Order_ID" not in sample_df.columns
    assert "Order_Date" not in sample_df.columns
    assert "Purchase_Address" not in sample_df.columns
    assert "Price_Each" in sample_df.columns
    assert "Product" in sample_df.columns

    # Direct helper check
    p2, sha2 = create_ml_baseline_sample(df, tmp_path / "s2.parquet", max_rows=20)
    assert len(pl.read_parquet(p2)) == 20
    assert len(sha2) == 64


def test_oversized_quoted_cell_error_distinguished_from_unclosed_quote(tmp_path: Path) -> None:
    csv_path = tmp_path / "giant_cell.csv"
    # Valid multi-line quoted cell with 5 newlines (~700 KB) exceeding max_cell_bytes=100_000
    blob = ("A" * 150_000 + "\n") * 5
    csv_path.write_text(f'id,notes\n1,"{blob}"\n2,"ok"\n', encoding="utf-8")

    with pytest.raises(OversizedQuotedCellError) as exc_info:
        list(_iter_csv_byte_chunks(csv_path, max_memory_mb=1, max_cell_bytes=100_000))
    assert isinstance(exc_info.value, MemoryBudgetExceededError)
    assert "max_cell_bytes" in str(exc_info.value)

    # Raising max_cell_bytes allows the valid giant multi-line cell to parse cleanly
    chunks = list(_iter_csv_byte_chunks(csv_path, max_memory_mb=8, max_cell_bytes=2_000_000))
    assert sum(len(c) for c in chunks) == 2
