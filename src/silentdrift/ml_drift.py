"""Optional ML Statistical Forensics (silentdrift[ml]): 3-Fold C2ST & Bivariate Correlation Drift."""

from __future__ import annotations

import importlib
from typing import Any

import numpy as np
import polars as pl

from silentdrift.baseline import extract_numeric_array
from silentdrift.firewall import ColumnMapping, DetectorFinding, is_nested_or_binary_dtype, resolve_columns

MAX_CATEGORICAL_CARDINALITY = 254  # scikit-learn HistGradientBoosting max_bins=255 (1 reserved for missing)
MAX_ML_SAMPLE_ROWS = 10_000


def _import_ml_deps() -> tuple[Any, Any, Any, Any, Any, Any]:
    """Lazily import scikit-learn and scipy so base silentdrift stays pure polars + numpy."""
    try:
        ensemble = importlib.import_module("sklearn.ensemble")
        inspection = importlib.import_module("sklearn.inspection")
        metrics = importlib.import_module("sklearn.metrics")
        model_selection = importlib.import_module("sklearn.model_selection")
        preprocessing = importlib.import_module("sklearn.preprocessing")
        scipy_stats = importlib.import_module("scipy.stats")
    except ImportError as exc:
        raise ImportError(
            "Missing optional ML dependencies ('scikit-learn', 'scipy'). "
            'Install with: pip install "silentdrift[ml]"'
        ) from exc
    return ensemble, inspection, metrics, model_selection, preprocessing, scipy_stats


def _bias_corrected_cramers_v(x: np.ndarray, y: np.ndarray, chi2_contingency: Any) -> float:
    """Compute Bergsma (2013) bias-corrected Cramér's V between two 1D categorical arrays."""
    mask = (x != "__MISSING__") & (y != "__MISSING__")
    xv, yv = x[mask], y[mask]
    n = len(xv)
    if n < 20:
        return 0.0
    ux, ix = np.unique(xv, return_inverse=True)
    uy, iy = np.unique(yv, return_inverse=True)
    if len(ux) < 2 or len(uy) < 2 or len(ux) >= n or len(uy) >= n:
        return 0.0
    table = np.zeros((len(ux), len(uy)), dtype=np.int64)
    np.add.at(table, (ix, iy), 1)
    chi2 = float(chi2_contingency(table, correction=False)[0])
    phi2 = chi2 / float(n)
    r, k = table.shape
    phi2_corr = max(0.0, phi2 - ((k - 1) * (r - 1)) / max(float(n - 1), 1.0))
    r_corr = r - ((r - 1) ** 2) / max(float(n - 1), 1.0)
    k_corr = k - ((k - 1) ** 2) / max(float(n - 1), 1.0)
    denom = min(k_corr - 1.0, r_corr - 1.0)
    if denom <= 0.0:
        return 0.0
    return float(np.sqrt(phi2_corr / denom))


def evaluate_ml_drift(
    baseline_df: pl.DataFrame,
    candidate_df: pl.DataFrame,
    *,
    column_mapping: ColumnMapping | None = None,
    auc_threshold: float = 0.70,
    bivariate_threshold: float = 0.25,
    max_rows: int = MAX_ML_SAMPLE_ROWS,
    seed: int = 42,
) -> list[DetectorFinding]:
    """Run 3-fold HistGradientBoostingClassifier C2ST and bivariate Spearman/Cramér's V drift."""
    ensemble, inspection, metrics, model_selection, preprocessing, scipy_stats = _import_ml_deps()

    resolved_b = resolve_columns(baseline_df, column_mapping)
    resolved_c = resolve_columns(candidate_df, column_mapping)
    excluded = {
        col
        for col in (
            resolved_b.id_col,
            resolved_b.date_col,
            resolved_b.address_col,
            resolved_c.id_col,
            resolved_c.date_col,
            resolved_c.address_col,
        )
        if col is not None
    }

    shared_cols = [
        c
        for c in baseline_df.columns
        if c in candidate_df.columns
        and c not in excluded
        and not is_nested_or_binary_dtype(baseline_df.schema[c])
        and not is_nested_or_binary_dtype(candidate_df.schema[c])
        and not isinstance(baseline_df.schema[c], pl.Duration)
        and not isinstance(candidate_df.schema[c], pl.Duration)
    ]

    if not shared_cols or len(baseline_df) < 30 or len(candidate_df) < 30:
        return [
            DetectorFinding(
                detector="ml_c2st_drift",
                category="STATISTICAL_SYNTHETIC",
                severity="PASS",
                triggered=False,
                metric_value=0.5,
                threshold=auc_threshold,
                summary="Insufficient shared columns or rows (<30) for 3-fold C2ST.",
                affected_rows=0,
            ),
            DetectorFinding(
                detector="ml_bivariate_drift",
                category="STATISTICAL_SYNTHETIC",
                severity="PASS",
                triggered=False,
                metric_value=0.0,
                threshold=bivariate_threshold,
                summary="Insufficient shared columns or rows (<30) for bivariate drift.",
                affected_rows=0,
            ),
        ]

    eff_max_rows = max(int(max_rows), 30)
    b_sub = baseline_df.select(shared_cols)
    c_sub = candidate_df.select(shared_cols)
    if len(b_sub) > eff_max_rows:
        b_sub = b_sub.sample(n=eff_max_rows, seed=seed, shuffle=True)
    if len(c_sub) > eff_max_rows:
        c_sub = c_sub.sample(n=eff_max_rows, seed=seed, shuffle=True)

    num_cols: list[str] = []
    cat_cols: list[str] = []
    for col in shared_cols:
        b_arr = extract_numeric_array(b_sub[col])
        c_arr = extract_numeric_array(c_sub[col])
        if b_arr is not None and c_arr is not None and len(b_arr) >= 10 and len(c_arr) >= 10:
            num_cols.append(col)
        else:
            cat_cols.append(col)

    feature_names: list[str] = []
    feature_arrays: list[np.ndarray] = []
    cat_indices: list[int] = []
    n_b, n_c = len(b_sub), len(c_sub)

    for col in num_cols:
        b_vals = (
            b_sub[col]
            .cast(pl.String)
            .str.strip_chars()
            .str.replace_all(",", "")
            .cast(pl.Float64, strict=False)
            .to_numpy()
            if not b_sub[col].dtype.is_numeric()
            else b_sub[col].cast(pl.Float64).to_numpy()
        )
        c_vals = (
            c_sub[col]
            .cast(pl.String)
            .str.strip_chars()
            .str.replace_all(",", "")
            .cast(pl.Float64, strict=False)
            .to_numpy()
            if not c_sub[col].dtype.is_numeric()
            else c_sub[col].cast(pl.Float64).to_numpy()
        )
        combined = np.concatenate([b_vals, c_vals]).astype(np.float64)
        combined[~np.isfinite(combined)] = np.nan
        feature_names.append(col)
        feature_arrays.append(combined)

    for col in cat_cols:
        b_str = b_sub[col].cast(pl.String).fill_null("__MISSING__").to_list()
        c_str = c_sub[col].cast(pl.String).fill_null("__MISSING__").to_list()
        # Cap cardinality to <= 254 + __OTHER__ (< max_bins=255)
        vc = pl.Series("v", b_str).value_counts(sort=True)
        top_cats = set(vc["v"].head(MAX_CATEGORICAL_CARDINALITY - 1).to_list())
        all_str = [v if v in top_cats else "__OTHER__" for v in (b_str + c_str)]
        enc = preprocessing.OrdinalEncoder(
            handle_unknown="use_encoded_value",
            unknown_value=-1,
            encoded_missing_value=-1,
        )
        encoded = enc.fit_transform(np.array(all_str, dtype=object).reshape(-1, 1)).ravel().astype(np.float64)
        cat_indices.append(len(feature_names))
        feature_names.append(col)
        feature_arrays.append(encoded)

    # 1. 3-Fold Stratified HistGradientBoostingClassifier C2ST
    X = np.column_stack(feature_arrays)
    y = np.concatenate([np.zeros(n_b, dtype=np.int32), np.ones(n_c, dtype=np.int32)])
    skf = model_selection.StratifiedKFold(n_splits=3, shuffle=True, random_state=seed)
    oof_probs = np.zeros(len(y), dtype=np.float64)
    last_clf: Any = None
    last_val_idx: np.ndarray | None = None

    for train_idx, val_idx in skf.split(X, y):
        clf = ensemble.HistGradientBoostingClassifier(
            max_iter=80,
            max_bins=255,
            categorical_features=cat_indices if cat_indices else None,
            random_state=seed,
        )
        clf.fit(X[train_idx], y[train_idx])
        oof_probs[val_idx] = clf.predict_proba(X[val_idx])[:, 1]
        last_clf = clf
        last_val_idx = val_idx

    oof_auc = float(metrics.roc_auc_score(y, oof_probs))
    c2st_trig = oof_auc >= auc_threshold
    driver_note = ""
    if c2st_trig and last_clf is not None and last_val_idx is not None:
        max_perm_samples = min(2000, len(last_val_idx))
        perm = inspection.permutation_importance(
            last_clf,
            X[last_val_idx],
            y[last_val_idx],
            n_repeats=3,
            max_samples=max_perm_samples,
            random_state=seed,
        )
        order = np.argsort(perm.importances_mean)[::-1]
        top_drivers = [f"{feature_names[i]}({perm.importances_mean[i]:.3f})" for i in order[:3]]
        driver_note = f" Top drivers: {', '.join(top_drivers)}."

    c2st_finding = DetectorFinding(
        detector="ml_c2st_drift",
        category="STATISTICAL_SYNTHETIC",
        severity="MEDIUM" if c2st_trig else "PASS",
        triggered=c2st_trig,
        metric_value=round(oof_auc, 4),
        threshold=auc_threshold,
        summary=(
            f"3-fold C2ST detected joint-distribution shift (OOF ROC-AUC={oof_auc:.4f} >= {auc_threshold:.2f}).{driver_note}"
            if c2st_trig
            else f"3-fold C2ST joint distribution consistent with baseline (OOF ROC-AUC={oof_auc:.4f})."
        ),
        affected_rows=len(candidate_df) if c2st_trig else 0,
    )

    # 2. Bivariate Spearman (numeric pairs) + Bias-Corrected Cramér's V (categorical pairs)
    worst_delta = 0.0
    worst_pair = ""

    capped_num = num_cols[:32]
    if len(capped_num) >= 2:
        b_mat = np.column_stack([feature_arrays[feature_names.index(c)][:n_b] for c in capped_num])
        c_mat = np.column_stack([feature_arrays[feature_names.index(c)][n_b:] for c in capped_num])
        for i in range(len(capped_num)):
            for j in range(i + 1, len(capped_num)):
                mb = np.isfinite(b_mat[:, i]) & np.isfinite(b_mat[:, j])
                mc = np.isfinite(c_mat[:, i]) & np.isfinite(c_mat[:, j])
                if int(mb.sum()) < 20 or int(mc.sum()) < 20:
                    continue
                if float(np.ptp(b_mat[mb, i])) == 0.0 or float(np.ptp(b_mat[mb, j])) == 0.0:
                    continue
                if float(np.ptp(c_mat[mc, i])) == 0.0 or float(np.ptp(c_mat[mc, j])) == 0.0:
                    continue
                rb = float(scipy_stats.spearmanr(b_mat[mb, i], b_mat[mb, j]).statistic)
                rc = float(scipy_stats.spearmanr(c_mat[mc, i], c_mat[mc, j]).statistic)
                if np.isfinite(rb) and np.isfinite(rc):
                    delta = abs(rb - rc)
                    if delta > worst_delta:
                        worst_delta = delta
                        worst_pair = f"Spearman({capped_num[i]}, {capped_num[j]}): {rb:.3f}->{rc:.3f}"

    capped_cat = cat_cols[:16]
    if len(capped_cat) >= 2:
        b_cats: dict[str, np.ndarray] = {}
        c_cats: dict[str, np.ndarray] = {}
        for c in capped_cat:
            b_list = b_sub[c].cast(pl.String).fill_null("__MISSING__").to_list()
            c_list = c_sub[c].cast(pl.String).fill_null("__MISSING__").to_list()
            non_missing = [v for v in b_list if v != "__MISSING__"]
            top_set: set[str] = set()
            if non_missing:
                vc = pl.Series("__val__", non_missing).value_counts(sort=True, name="__cnt__")
                top_set = set(vc["__val__"].head(MAX_CATEGORICAL_CARDINALITY - 1).to_list())
            b_cats[c] = np.array(
                [v if (v == "__MISSING__" or v in top_set) else "__OTHER__" for v in b_list], dtype=object
            )
            c_cats[c] = np.array(
                [v if (v == "__MISSING__" or v in top_set) else "__OTHER__" for v in c_list], dtype=object
            )
        for i in range(len(capped_cat)):
            for j in range(i + 1, len(capped_cat)):
                vb = _bias_corrected_cramers_v(b_cats[capped_cat[i]], b_cats[capped_cat[j]], scipy_stats.chi2_contingency)
                vc_val = _bias_corrected_cramers_v(c_cats[capped_cat[i]], c_cats[capped_cat[j]], scipy_stats.chi2_contingency)
                delta = abs(vb - vc_val)
                if delta > worst_delta:
                    worst_delta = delta
                    worst_pair = f"CramersV({capped_cat[i]}, {capped_cat[j]}): {vb:.3f}->{vc_val:.3f}"

    biv_trig = worst_delta >= bivariate_threshold
    biv_finding = DetectorFinding(
        detector="ml_bivariate_drift",
        category="STATISTICAL_SYNTHETIC",
        severity="MEDIUM" if biv_trig else "PASS",
        triggered=biv_trig,
        metric_value=round(worst_delta, 4),
        threshold=bivariate_threshold,
        summary=(
            f"Bivariate correlation shift detected ({worst_pair}, |delta|={worst_delta:.4f} >= {bivariate_threshold:.2f})."
            if biv_trig
            else f"Pairwise Spearman/Cramér's V correlations within baseline (max |delta|={worst_delta:.4f})."
        ),
        affected_rows=len(candidate_df) if biv_trig else 0,
    )

    return [c2st_finding, biv_finding]
