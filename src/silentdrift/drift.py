"""1D statistical drift and scale-invariant Nigrini Benford forensics (pure Polars/NumPy)."""

from __future__ import annotations

import math
from typing import TYPE_CHECKING

import numpy as np
import polars as pl

from silentdrift.baseline import BaselineBundle, extract_numeric_array

if TYPE_CHECKING:
    from silentdrift.firewall import DetectorFinding, FirewallPolicy

_BENFORD_EXPECTED = np.array([math.log10(1.0 + 1.0 / d) for d in range(1, 10)], dtype=np.float64)


def evaluate_baseline_drift(
    df: pl.DataFrame,
    baseline: BaselineBundle,
    policy: FirewallPolicy,
) -> list[DetectorFinding]:
    """Compare incoming DataFrame against a portable 1D BaselineBundle (Wasserstein + Laplace PSI/TVD)."""
    from silentdrift.firewall import DetectorFinding

    findings: list[DetectorFinding] = []
    if len(df) == 0:
        return findings

    # 1. Numeric 1D Wasserstein normalized by safe scale max(IQR, 1.4826 * MAD, std, 1e-9)
    worst_w_col = ""
    worst_w_val = 0.0
    drifted_num_cols: list[str] = []

    for col, ref in baseline.numeric_columns.items():
        if col not in df.columns:
            continue
        arr = extract_numeric_array(df[col])
        if arr is None or len(arr) == 0:
            continue

        if ref.is_constant:
            diff_mask = np.abs(arr - ref.min) > 1e-9
            if np.any(diff_mask):
                norm_w = float(np.mean(np.abs(arr - ref.min))) / max(abs(ref.min), 1.0)
                norm_w = max(norm_w, policy.wasserstein_threshold)
            else:
                norm_w = 0.0
        else:
            ref_q = np.asarray(ref.quantiles, dtype=np.float64)
            probs = (np.arange(len(ref_q), dtype=np.float64) + 0.5) / float(len(ref_q))
            cand_q = np.quantile(arr, probs)
            raw_w = float(np.mean(np.abs(cand_q - ref_q)))
            scale = max(ref.iqr, 1.4826 * ref.mad, ref.std, 1e-9)
            norm_w = raw_w / scale

        if norm_w > worst_w_val:
            worst_w_val = norm_w
            worst_w_col = col
        if norm_w >= policy.wasserstein_threshold:
            drifted_num_cols.append(f"{col}={norm_w:.3f}")

    w_triggered = len(drifted_num_cols) > 0
    findings.append(
        DetectorFinding(
            detector="wasserstein_1d",
            category="STATISTICAL_SYNTHETIC",
            severity="MEDIUM" if w_triggered else "PASS",
            triggered=w_triggered,
            metric_value=round(worst_w_val, 4),
            threshold=policy.wasserstein_threshold,
            summary=(
                f"1D Wasserstein drift on {len(drifted_num_cols)} numeric column(s): {', '.join(drifted_num_cols[:5])}"
                if w_triggered
                else f"Numeric 1D Wasserstein within baseline (max={worst_w_val:.3f} on {worst_w_col or 'n/a'})."
            ),
            affected_rows=len(df) if w_triggered else 0,
        )
    )

    # 2. Categorical Laplace-smoothed PSI (eps=1e-6) + TVD (skipping high-cardinality other_mass > 0.50)
    eps = 1e-6
    worst_psi = 0.0
    worst_tvd = 0.0
    drifted_cat_cols: list[str] = []
    skipped_high_card = 0

    for col, ref_cat in baseline.categorical_columns.items():
        if col not in df.columns:
            continue
        from silentdrift.firewall import is_nested_or_binary_dtype

        if is_nested_or_binary_dtype(df[col].dtype):
            continue
        if ref_cat.other_share > 0.50:
            skipped_high_card += 1
            continue
        non_null = df[col].cast(pl.String).drop_nulls()
        total = len(non_null)
        if total == 0:
            continue

        vc = non_null.alias("__val__").value_counts(name="__cnt__")
        cand_counts = {
            str(k): int(v) for k, v in zip(vc["__val__"].to_list(), vc["__cnt__"].to_list())
        }
        known_keys = list(ref_cat.top_k_freqs.keys())
        known_covered = sum(cand_counts.get(k, 0) for k in known_keys)
        cand_other_share = max(0.0, 1.0 - (known_covered / total))

        psi = 0.0
        tvd_sum = 0.0
        for k in known_keys:
            p_ref = max(ref_cat.top_k_freqs[k], eps)
            p_cand = max(cand_counts.get(k, 0) / total, eps)
            psi += (p_cand - p_ref) * math.log(p_cand / p_ref)
            tvd_sum += abs((cand_counts.get(k, 0) / total) - ref_cat.top_k_freqs[k])

        if ref_cat.other_share > 0.0 or cand_other_share > 0.0:
            p_ref_o = max(ref_cat.other_share, eps)
            p_cand_o = max(cand_other_share, eps)
            psi += (p_cand_o - p_ref_o) * math.log(p_cand_o / p_ref_o)
            tvd_sum += abs(cand_other_share - ref_cat.other_share)

        tvd = 0.5 * tvd_sum
        worst_psi = max(worst_psi, psi)
        worst_tvd = max(worst_tvd, tvd)
        if psi >= policy.psi_threshold or tvd >= policy.tvd_threshold:
            drifted_cat_cols.append(f"{col}(PSI={psi:.3f},TVD={tvd:.3f})")

    cat_triggered = len(drifted_cat_cols) > 0
    findings.append(
        DetectorFinding(
            detector="categorical_psi_tvd",
            category="STATISTICAL_SYNTHETIC",
            severity="MEDIUM" if cat_triggered else "PASS",
            triggered=cat_triggered,
            metric_value=round(max(worst_psi, worst_tvd), 4),
            threshold=policy.psi_threshold,
            summary=(
                f"Categorical drift on {len(drifted_cat_cols)} column(s): {', '.join(drifted_cat_cols[:5])}"
                if cat_triggered
                else f"Categorical PSI/TVD within baseline (max PSI={worst_psi:.3f}, TVD={worst_tvd:.3f}, skipped_high_card={skipped_high_card})."
            ),
            affected_rows=len(df) if cat_triggered else 0,
        )
    )

    return findings


def evaluate_benford(
    df: pl.DataFrame,
    policy: FirewallPolicy,
) -> list[DetectorFinding]:
    """Opt-in scale-invariant Nigrini Benford first-digit conformity test."""
    from silentdrift.firewall import DetectorFinding

    if not policy.enable_benford or len(df) == 0:
        return []

    worst_mad = 0.0
    flagged_cols: list[str] = []
    eligible_cols = 0

    for col in df.columns:
        arr = extract_numeric_array(df[col])
        if arr is None or len(arr) == 0:
            continue
        pos = arr[arr > 0.0]
        if len(pos) < 500:
            continue

        # Scale-invariant Nigrini eligibility preconditions:
        # 1. N >= 500 (checked above)
        # 2. log10(P95 / P05) >= 2.0 (at least 2 orders of magnitude robust to single outliers)
        # 3. n_unique >= 50
        # 4. top5_share < 0.50 (rejects fixed-price SKU catalogs)
        p05, p95 = np.quantile(pos, [0.05, 0.95])
        if p05 <= 0.0 or math.log10(p95 / p05) < 2.0:
            continue

        uniques, counts = np.unique(pos, return_counts=True)
        if len(uniques) < 50:
            continue

        top5_share = float(np.sort(counts)[-5:].sum() / len(pos))
        if top5_share >= 0.50:
            continue

        eligible_cols += 1
        # Extract leading significant digit 1..9 via log10 mantissa with IEEE-754 rounding guard
        exponents = np.floor(np.log10(pos))
        leading = np.floor(pos / np.power(10.0, exponents) + 1e-12).astype(np.int64)
        leading = np.clip(leading, 1, 9)
        digit_counts = np.bincount(leading, minlength=10)[1:10]
        obs_freqs = digit_counts / float(len(pos))
        mad = float(np.mean(np.abs(obs_freqs - _BENFORD_EXPECTED)))
        if mad > worst_mad:
            worst_mad = mad
        if mad > policy.benford_mad_threshold:
            flagged_cols.append(f"{col}(MAD={mad:.4f})")

    triggered = len(flagged_cols) > 0
    return [
        DetectorFinding(
            detector="benford_nigrini",
            category="STATISTICAL_SYNTHETIC",
            severity="MEDIUM" if triggered else "PASS",
            triggered=triggered,
            metric_value=round(worst_mad, 5),
            threshold=policy.benford_mad_threshold,
            summary=(
                f"Benford Nigrini MAD nonconformity on {len(flagged_cols)} column(s): {', '.join(flagged_cols[:5])}"
                if triggered
                else (
                    f"Benford Nigrini conformity passed across {eligible_cols} eligible column(s) (max MAD={worst_mad:.4f})."
                    if eligible_cols > 0
                    else "Benford Nigrini skipped: no columns met scale-invariant eligibility preconditions."
                )
            ),
            affected_rows=len(df) if triggered else 0,
        )
    ]
