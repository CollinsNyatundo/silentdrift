"""Byte-capped Parquet row-group streaming engine for lakehouse incremental diff gates."""

from __future__ import annotations

import datetime
import importlib
import math
import time
import uuid
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any, Iterator, Sequence

if TYPE_CHECKING:
    from silentdrift.registry import PathologyRegistry

import numpy as np
import polars as pl

from silentdrift.attestation import DSSEAttestation, compute_file_manifest
from silentdrift.baseline import BaselineBundle, compute_schema_hash
from silentdrift.firewall import (
    TIER_1_DETERMINISTIC,
    TIER_2_PROBABILISTIC,
    TIER_3_HARD_REFUSAL,
    ColumnMapping,
    DetectorFinding,
    FirewallPolicy,
    FirewallReceipt,
    _chisquare_df6_pvalue,
    _compute_receipt_hash,
    _detect_ddmmyy_key_wipe,
    _detect_float32_quantization,
    _detect_inline_headers_and_null_bursts,
    _detect_year_day_swap,
    _detect_zip_city_entropy_and_birthday_collisions,
    resolve_columns,
)

ARROW_EXPANSION_SAFETY_FACTOR = 0.25
RESERVOIR_MAX_ROWS = 10_000
RESERVOIR_SEED = 42


class MemoryBudgetExceededError(RuntimeError):
    """Raised when a Parquet file's estimated single-row footprint exceeds the configured memory budget."""


@dataclass(frozen=True)
class LakehouseGateResult:
    receipt: FirewallReceipt
    attestation: DSSEAttestation | None
    audited_files: list[dict[str, Any]]
    skipped_delete_files: int
    metadata: dict[str, Any]


def _derive_batch_size(pf: Any, max_memory_mb: int) -> int:
    """Compute byte-capped batch_size from Parquet footer metadata with 0.25x Arrow expansion headroom."""
    budget_bytes = int(max(max_memory_mb, 1) * 1024 * 1024 * ARROW_EXPANSION_SAFETY_FACTOR)
    meta = pf.metadata
    num_rows = int(meta.num_rows) if meta is not None else 0
    if num_rows <= 0:
        return 10_000

    total_uncompressed = 0
    for rg_idx in range(meta.num_row_groups):
        total_uncompressed += int(meta.row_group(rg_idx).total_byte_size)

    avg_row_bytes = max(total_uncompressed / max(num_rows, 1), 1.0)
    if avg_row_bytes > budget_bytes:
        raise MemoryBudgetExceededError(
            f"Estimated single-row size ({avg_row_bytes:,.0f} bytes) exceeds "
            f"safe batch budget ({budget_bytes:,d} bytes for max_memory_mb={max_memory_mb})."
        )
    return max(1, min(100_000, int(budget_bytes // avg_row_bytes)))


def _derive_batch_size_from_sample(sample_df: pl.DataFrame, max_memory_mb: int) -> int:
    """Compute byte-capped batch_size from a small Polars head sample without requiring PyArrow."""
    budget_bytes = int(max(max_memory_mb, 1) * 1024 * 1024 * ARROW_EXPANSION_SAFETY_FACTOR)
    if len(sample_df) == 0:
        return 10_000
    avg_row_bytes = max(float(sample_df.estimated_size("b")) / len(sample_df), 1.0)
    if avg_row_bytes > budget_bytes:
        raise MemoryBudgetExceededError(
            f"Estimated single-row size ({avg_row_bytes:,.0f} bytes) exceeds "
            f"safe batch budget ({budget_bytes:,d} bytes for max_memory_mb={max_memory_mb})."
        )
    return max(1, min(100_000, int(budget_bytes // avg_row_bytes)))


def _iter_lazy_batches(lf: pl.LazyFrame, batch_size: int) -> Iterator[pl.DataFrame]:
    """Iterate bounded Polars batches across Polars >=1.0.0 without full materialization."""
    if hasattr(lf, "collect_batches"):
        for batch in lf.collect_batches(chunk_size=batch_size, engine="streaming"):
            if len(batch) > 0:
                yield batch
        return
    total = int(lf.select(pl.len()).collect().item())
    for offset in range(0, total, batch_size):
        chunk = lf.slice(offset, batch_size).collect()
        if len(chunk) > 0:
            yield chunk


def _iter_csv_byte_chunks(file_path: Path, max_memory_mb: int) -> Iterator[pl.DataFrame]:
    """Stream arbitrary-size CSVs in bounded byte slices with O(1) RSS overhead."""
    budget_bytes = int(max(max_memory_mb, 1) * 1024 * 1024 * ARROW_EXPANSION_SAFETY_FACTOR)
    chunk_target = max(512 * 1024, min(4 * 1024 * 1024, budget_bytes))

    with file_path.open("rb") as fh:
        header_line = fh.readline()
        if not header_line:
            return
        header_norm = header_line.rstrip(b"\r\n") + b"\n"

        buf = b""
        while True:
            raw = fh.read(chunk_target)
            if not raw:
                if buf.strip():
                    df = pl.read_csv(
                        header_norm + buf,
                        infer_schema=False,
                        ignore_errors=False,
                        null_values=["", "NULL", "null", "NaN"],
                    )
                    if len(df) > 0:
                        yield df
                break

            buf += raw
            split_pos = -1
            search_end = len(buf)
            while search_end > 0:
                nl_idx = buf.rfind(b"\n", 0, search_end)
                if nl_idx == -1:
                    break
                if buf.count(b'"', 0, nl_idx) % 2 == 0:
                    split_pos = nl_idx + 1
                    break
                search_end = nl_idx

            if split_pos == -1:
                if len(buf) > budget_bytes * 2:
                    raise MemoryBudgetExceededError(
                        f"CSV record exceeds safe streaming chunk budget ({budget_bytes * 2:,d} bytes)."
                    )
                continue

            slice_bytes = buf[:split_pos]
            buf = buf[split_pos:]
            if slice_bytes.strip():
                df = pl.read_csv(
                    header_norm + slice_bytes,
                    infer_schema=False,
                    ignore_errors=False,
                    null_values=["", "NULL", "null", "NaN"],
                )
                if len(df) > 0:
                    yield df


def _iter_file_batches(
    file_path: Path,
    max_memory_mb: int,
) -> tuple[pl.DataFrame | None, Iterator[pl.DataFrame]]:
    """Return (header_schema_sample_or_none, lazy_batch_iterator) for Parquet or CSV."""
    if file_path.suffix.lower() == ".parquet":
        try:
            pq = importlib.import_module("pyarrow.parquet")
        except ImportError:
            lf_pq = pl.scan_parquet(
                str(file_path),
                low_memory=True,
                parallel="none",
                cache=False,
            )
            sample_df = lf_pq.head(1000).collect()
            batch_size = _derive_batch_size_from_sample(sample_df, max_memory_mb=max_memory_mb)
            return sample_df, _iter_lazy_batches(lf_pq, batch_size)

        pf = pq.ParquetFile(str(file_path))
        batch_size = _derive_batch_size(pf, max_memory_mb=max_memory_mb)

        def _pyarrow_iter() -> Iterator[pl.DataFrame]:
            for rb in pf.iter_batches(batch_size=batch_size):
                batch_df = pl.from_arrow(rb)
                if isinstance(batch_df, pl.DataFrame) and len(batch_df) > 0:
                    yield batch_df

        return None, _pyarrow_iter()

    sample_csv = pl.read_csv(
        str(file_path),
        n_rows=1000,
        infer_schema=False,
        ignore_errors=False,
        null_values=["", "NULL", "null", "NaN"],
    )
    _derive_batch_size_from_sample(sample_csv, max_memory_mb=max_memory_mb)
    return sample_csv, _iter_csv_byte_chunks(file_path, max_memory_mb=max_memory_mb)


def audit_parquet_files(
    file_paths: Sequence[Path],
    *,
    engine: str,
    table_uri: str,
    snapshot_id_or_version: str,
    policy: FirewallPolicy | None = None,
    baseline: BaselineBundle | None = None,
    sign_key_pem: Path | str | bytes | None = None,
    max_memory_mb: int = 1024,
    skipped_delete_files: int = 0,
    base_dir: Path | None = None,
    column_mapping: ColumnMapping | None = None,
) -> LakehouseGateResult:
    """Stream committed Parquet files in byte-capped batches using additive counters + bounded reservoir."""
    return audit_files_streaming(
        file_paths,
        engine=engine,
        table_uri=table_uri,
        snapshot_id_or_version=snapshot_id_or_version,
        policy=policy,
        baseline=baseline,
        sign_key_pem=sign_key_pem,
        max_memory_mb=max_memory_mb,
        skipped_delete_files=skipped_delete_files,
        base_dir=base_dir,
        column_mapping=column_mapping,
    )


def audit_files_streaming(
    file_paths: Sequence[Path],
    *,
    engine: str,
    table_uri: str,
    snapshot_id_or_version: str,
    policy: FirewallPolicy | None = None,
    baseline: BaselineBundle | None = None,
    sign_key_pem: Path | str | bytes | None = None,
    max_memory_mb: int = 1024,
    skipped_delete_files: int = 0,
    base_dir: Path | None = None,
    column_mapping: ColumnMapping | None = None,
    actor_key_prefix: str | None = None,
    content_sha256_override: str | None = None,
    dataset_name_override: str | None = None,
    registry: PathologyRegistry | None = None,
) -> LakehouseGateResult:
    """Stream Parquet or CSV files under a bounded memory cap using pure Polars (or PyArrow when installed)."""
    t0 = time.perf_counter()
    active_policy = policy or FirewallPolicy()
    resolved_paths = [Path(p) for p in file_paths]
    actor_prefix = actor_key_prefix or f"{engine}-gate"
    dataset_label = dataset_name_override or table_uri

    if not resolved_paths:
        empty_df = pl.DataFrame()
        schema_hash = compute_schema_hash(empty_df)
        created_at = datetime.datetime.now(datetime.timezone.utc).isoformat()
        receipt_id = str(uuid.uuid4())
        base_payload: dict[str, Any] = {
            "schema_version": "1.0",
            "receipt_id": receipt_id,
            "created_at_utc": created_at,
            "actor_key_prefix": actor_prefix,
            "dataset_name": table_uri,
            "input_sha256": "0" * 64,
            "row_count": 0,
            "adjudication_tier": TIER_1_DETERMINISTIC,
            "authenticity_score": 1.0,
            "structural_hard_hits": 0,
            "synthetic_signal_hits": 0,
            "tainted": False,
            "taint_reasons": [],
            "resolved_columns": {},
            "findings": [],
        }
        receipt = FirewallReceipt(
            receipt_id=receipt_id,
            created_at_utc=created_at,
            actor_key_prefix=actor_prefix,
            dataset_name=table_uri,
            input_sha256="0" * 64,
            row_count=0,
            adjudication_tier=TIER_1_DETERMINISTIC,
            authenticity_score=1.0,
            structural_hard_hits=0,
            synthetic_signal_hits=0,
            elapsed_ms=round((time.perf_counter() - t0) * 1000, 2),
            resolved_columns={},
            findings=[],
            receipt_sha256=_compute_receipt_hash(base_payload),
            schema_version="1.0",
            input_hash_source="content",
            tainted=False,
            taint_reasons=[],
        )
        return LakehouseGateResult(
            receipt=receipt,
            attestation=None,
            audited_files=[],
            skipped_delete_files=skipped_delete_files,
            metadata={
                "adjudication_tier": receipt.adjudication_tier,
                "tainted": False,
                "taint_reasons": [],
                "manifest_sha256": "",
                "skipped_delete_files": skipped_delete_files,
                "schema_hash": schema_hash,
            },
        )

    manifest_sha256, audited_files = compute_file_manifest(resolved_paths, base_dir=base_dir)
    input_sha256 = content_sha256_override or manifest_sha256

    # Exact additive streaming state
    total_rows = 0
    inline_affected = 0
    pk_corrupt_rows = 0
    float32_noisy_rows = 0
    weekday_counts = np.zeros(7, dtype=np.float64)

    # Strictly bounded categorical counts (<= 128 keys from baseline.json + __OTHER__)
    bounded_cat_counts: dict[str, dict[str, int]] = {}
    bounded_cat_other: dict[str, int] = {}
    bounded_cat_totals: dict[str, int] = {}
    if baseline is not None:
        for col, ref_cat in baseline.categorical_columns.items():
            if ref_cat.other_share <= 0.50:
                bounded_cat_counts[col] = {k: 0 for k in ref_cat.top_k_freqs}
                bounded_cat_other[col] = 0
                bounded_cat_totals[col] = 0

    # Deterministic bounded reservoir sample (K = 10,000, seed = 42)
    rng = np.random.default_rng(RESERVOIR_SEED)
    reservoir_frames: list[pl.DataFrame] = []
    reservoir_rows = 0

    resolved_cols: ColumnMapping | None = None
    schema_hash = ""

    for file_path in resolved_paths:
        schema_sample, batch_iter = _iter_file_batches(file_path, max_memory_mb=max_memory_mb)
        if schema_sample is not None and resolved_cols is None:
            resolved_cols = resolve_columns(schema_sample, column_mapping)
            schema_hash = compute_schema_hash(schema_sample)
        for batch_df in batch_iter:
            if resolved_cols is None:
                resolved_cols = resolve_columns(batch_df, column_mapping)
                schema_hash = compute_schema_hash(batch_df)

            b_len = len(batch_df)
            total_rows += b_len

            # Additive deterministic checks
            f_inline = _detect_inline_headers_and_null_bursts(batch_df)
            inline_affected += f_inline.affected_rows

            f_pk = _detect_ddmmyy_key_wipe(batch_df, resolved_cols.id_col)
            pk_corrupt_rows += f_pk.affected_rows

            f_f32 = _detect_float32_quantization(batch_df, resolved_cols.price_col)
            float32_noisy_rows += f_f32.affected_rows

            # Exact 7-bin weekday histogram
            if resolved_cols.date_col and resolved_cols.date_col in batch_df.columns:
                s_dt = batch_df[resolved_cols.date_col].cast(pl.String).drop_nulls()
                parsed_dt = s_dt.str.slice(0, 10).str.to_date("%Y-%m-%d", strict=False).drop_nulls()
                if len(parsed_dt) > 0:
                    dow = parsed_dt.dt.weekday().to_numpy()
                    weekday_counts += np.bincount(dow, minlength=8)[1:8].astype(np.float64)

            # Bounded O(128) categorical frequency counts
            for col, known_map in bounded_cat_counts.items():
                if col not in batch_df.columns:
                    continue
                non_null = batch_df[col].cast(pl.String).drop_nulls()
                if len(non_null) == 0:
                    continue
                bounded_cat_totals[col] += len(non_null)
                vc = non_null.value_counts()
                for val, cnt in zip(vc[col].to_list(), vc["count"].to_list()):
                    s_val = str(val)
                    if s_val in known_map:
                        known_map[s_val] += int(cnt)
                    else:
                        bounded_cat_other[col] += int(cnt)

            # Update bounded reservoir sample
            if reservoir_rows < RESERVOIR_MAX_ROWS:
                take = min(b_len, RESERVOIR_MAX_ROWS - reservoir_rows)
                if take == b_len:
                    reservoir_frames.append(batch_df)
                else:
                    idx = rng.choice(b_len, size=take, replace=False)
                    reservoir_frames.append(batch_df[idx.tolist()])
                reservoir_rows += take
            else:
                keep_prob = RESERVOIR_MAX_ROWS / float(total_rows)
                n_replace = int(rng.binomial(b_len, min(keep_prob, 1.0)))
                if n_replace > 0:
                    sample_idx = rng.choice(b_len, size=min(n_replace, b_len), replace=False)
                    reservoir_frames.append(batch_df[sample_idx.tolist()])
                    combined = pl.concat(reservoir_frames, how="vertical_relaxed")
                    if len(combined) > RESERVOIR_MAX_ROWS:
                        trim_idx = rng.choice(len(combined), size=RESERVOIR_MAX_ROWS, replace=False)
                        combined = combined[trim_idx.tolist()]
                    reservoir_frames = [combined]
                    reservoir_rows = len(combined)

    reservoir_df = (
        pl.concat(reservoir_frames, how="vertical_relaxed") if reservoir_frames else pl.DataFrame()
    )
    resolved_final = resolved_cols or ColumnMapping()

    # Assemble core findings from exact additive counters + bounded reservoir
    inline_finding = DetectorFinding(
        detector="inline_headers_and_nulls",
        category="STRUCTURAL_HARD",
        severity="CRITICAL" if inline_affected > 0 else "PASS",
        triggered=inline_affected > 0,
        metric_value=float(inline_affected),
        threshold=0.0,
        summary=(
            f"Detected {inline_affected:,d} embedded CSV header or all-NULL rows across streamed Parquet diff."
            if inline_affected > 0
            else "Zero embedded CSV headers or all-NULL rows detected."
        ),
        affected_rows=inline_affected,
    )

    pk_rate = pk_corrupt_rows / max(total_rows, 1)
    pk_finding = DetectorFinding(
        detector="ddmmyy_key_wipe",
        category="STRUCTURAL_HARD",
        severity="CRITICAL" if pk_rate >= 0.05 else "PASS",
        triggered=pk_rate >= 0.05,
        metric_value=round(pk_rate, 5),
        threshold=0.05,
        summary=(
            f"Primary key column '{resolved_final.id_col}' has {pk_rate * 100:.2f}% NULL/corrupted keys."
            if pk_rate >= 0.05
            else f"Primary key column '{resolved_final.id_col}' integrity verified ({pk_rate * 100:.2f}% null/corrupt)."
        ),
        affected_rows=pk_corrupt_rows,
    )

    f32_rate = float32_noisy_rows / max(total_rows, 1)
    f32_finding = DetectorFinding(
        detector="float32_quantization",
        category="FINANCIAL_PRECISION",
        severity="HIGH" if f32_rate >= 0.02 else "PASS",
        triggered=f32_rate >= 0.02,
        metric_value=round(f32_rate, 5),
        threshold=0.02,
        summary=(
            f"Detected {float32_noisy_rows:,d} rows ({f32_rate * 100:.2f}%) with IEEE-754 float32 quantization noise."
            if f32_rate >= 0.02
            else "No IEEE-754 float32 quantization artifacts detected."
        ),
        affected_rows=float32_noisy_rows,
    )

    if float(np.sum(weekday_counts)) >= 500:
        cv = float(np.std(weekday_counts)) / max(float(np.mean(weekday_counts)), 1.0)
        p_val = _chisquare_df6_pvalue(weekday_counts)
        wd_trig = (cv < 0.022) or (cv < 0.03 and p_val > 0.05)
        weekday_finding = DetectorFinding(
            detector="weekday_uniformity",
            category="STATISTICAL_SYNTHETIC",
            severity="MEDIUM" if wd_trig else "PASS",
            triggered=wd_trig,
            metric_value=round(cv, 5),
            threshold=0.022,
            summary=(
                f"Suspiciously flat Mon-Sun distribution (CV={cv:.4f}, chi2 p={p_val:.3f})."
                if wd_trig
                else f"Natural day-of-week variance observed (CV={cv:.4f})."
            ),
        )
    else:
        weekday_finding = DetectorFinding(
            detector="weekday_uniformity",
            category="STATISTICAL_SYNTHETIC",
            severity="PASS",
            triggered=False,
            metric_value=0.0,
            threshold=0.022,
            summary="Batch too small (<500 rows) or timestamp column absent.",
        )

    year_day_finding = _detect_year_day_swap(reservoir_df, resolved_final.date_col)
    geo_finding = _detect_zip_city_entropy_and_birthday_collisions(
        reservoir_df,
        resolved_final.address_col,
        city_col=resolved_final.city_col,
        state_col=resolved_final.state_col,
        zip_col=resolved_final.zip_col,
        street_col=resolved_final.street_col,
    )

    core_findings = [
        inline_finding,
        year_day_finding,
        pk_finding,
        f32_finding,
        weekday_finding,
        geo_finding,
    ]

    # Probabilistic drift findings (bounded categorical from full stream + Wasserstein/Benford from reservoir)
    probabilistic_drift_findings: list[DetectorFinding] = []
    if baseline is not None:
        from silentdrift.drift import evaluate_baseline_drift

        # Run numeric Wasserstein on bounded reservoir
        res_drift = evaluate_baseline_drift(reservoir_df, baseline, active_policy)
        w_finding = next((f for f in res_drift if f.detector == "wasserstein_1d"), None)
        if w_finding is not None:
            probabilistic_drift_findings.append(w_finding)

        # Compute full-stream bounded categorical PSI/TVD
        eps = 1e-6
        worst_psi = 0.0
        worst_tvd = 0.0
        drifted_cats: list[str] = []
        for col, known_map in bounded_cat_counts.items():
            tot = bounded_cat_totals.get(col, 0)
            if tot == 0:
                continue
            ref_cat = baseline.categorical_columns[col]
            psi = 0.0
            tvd_sum = 0.0
            for k, ref_p in ref_cat.top_k_freqs.items():
                cand_p = known_map[k] / float(tot)
                psi += (max(cand_p, eps) - max(ref_p, eps)) * math.log(max(cand_p, eps) / max(ref_p, eps))
                tvd_sum += abs(cand_p - ref_p)
            cand_o = bounded_cat_other[col] / float(tot)
            if ref_cat.other_share > 0.0 or cand_o > 0.0:
                psi += (max(cand_o, eps) - max(ref_cat.other_share, eps)) * math.log(
                    max(cand_o, eps) / max(ref_cat.other_share, eps)
                )
                tvd_sum += abs(cand_o - ref_cat.other_share)
            tvd = 0.5 * tvd_sum
            worst_psi = max(worst_psi, psi)
            worst_tvd = max(worst_tvd, tvd)
            if psi >= active_policy.psi_threshold or tvd >= active_policy.tvd_threshold:
                drifted_cats.append(f"{col}(PSI={psi:.3f},TVD={tvd:.3f})")

        cat_trig = len(drifted_cats) > 0
        probabilistic_drift_findings.append(
            DetectorFinding(
                detector="categorical_psi_tvd",
                category="STATISTICAL_SYNTHETIC",
                severity="MEDIUM" if cat_trig else "PASS",
                triggered=cat_trig,
                metric_value=round(max(worst_psi, worst_tvd), 4),
                threshold=active_policy.psi_threshold,
                summary=(
                    f"Categorical drift on {len(drifted_cats)} column(s): {', '.join(drifted_cats[:5])}"
                    if cat_trig
                    else f"Categorical PSI/TVD within baseline (max PSI={worst_psi:.3f}, TVD={worst_tvd:.3f})."
                ),
                affected_rows=total_rows if cat_trig else 0,
            )
        )

    if active_policy.enable_benford:
        from silentdrift.drift import evaluate_benford

        probabilistic_drift_findings.extend(evaluate_benford(reservoir_df, active_policy))

    findings = core_findings + probabilistic_drift_findings
    structural_hits = sum(1 for f in core_findings if f.category == "STRUCTURAL_HARD" and f.triggered)
    builtin_synthetic_hits = sum(
        1 for f in core_findings if f.category == "STATISTICAL_SYNTHETIC" and f.triggered
    )
    precision_hits = sum(1 for f in core_findings if f.category == "FINANCIAL_PRECISION" and f.triggered)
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
    elif builtin_synthetic_hits == 1 or precision_hits >= 1 or tainted:
        tier = TIER_2_PROBABILISTIC
    else:
        tier = TIER_1_DETERMINISTIC

    penalty = (
        (structural_hits * 0.40)
        + (builtin_synthetic_hits * 0.30)
        + (precision_hits * 0.15)
        + (len(drift_hits) * 0.10)
    )
    authenticity_score = round(max(0.0, 1.0 - penalty), 4)
    elapsed_ms = round((time.perf_counter() - t0) * 1000, 2)
    receipt_id = str(uuid.uuid4())
    created_at = datetime.datetime.now(datetime.timezone.utc).isoformat()
    resolved_dict = asdict(resolved_final)

    if not schema_hash:
        schema_hash = compute_schema_hash(pl.DataFrame())

    payload_for_hash: dict[str, Any] = {
        "schema_version": "1.0",
        "receipt_id": receipt_id,
        "created_at_utc": created_at,
        "actor_key_prefix": actor_prefix,
        "dataset_name": dataset_label,
        "input_sha256": input_sha256,
        "row_count": total_rows,
        "adjudication_tier": tier,
        "authenticity_score": authenticity_score,
        "structural_hard_hits": structural_hits,
        "synthetic_signal_hits": synthetic_hits,
        "tainted": tainted,
        "taint_reasons": taint_reasons,
        "resolved_columns": resolved_dict,
        "findings": [asdict(f) for f in findings],
    }
    receipt = FirewallReceipt(
        receipt_id=receipt_id,
        created_at_utc=created_at,
        actor_key_prefix=actor_prefix,
        dataset_name=dataset_label,
        input_sha256=input_sha256,
        row_count=total_rows,
        adjudication_tier=tier,
        authenticity_score=authenticity_score,
        structural_hard_hits=structural_hits,
        synthetic_signal_hits=synthetic_hits,
        elapsed_ms=elapsed_ms,
        resolved_columns=resolved_dict,
        findings=findings,
        receipt_sha256=_compute_receipt_hash(payload_for_hash),
        schema_version="1.0",
        input_hash_source="content",
        tainted=tainted,
        taint_reasons=taint_reasons,
    )

    attestation: DSSEAttestation | None = None
    if sign_key_pem is not None:
        from silentdrift.attestation import sign_receipt_dsse

        attestation = sign_receipt_dsse(
            receipt,
            private_key_pem=sign_key_pem,
            audited_paths=resolved_paths,
            schema_hash=schema_hash,
            policy=active_policy,
            engine=engine,
            table_uri=table_uri,
            snapshot_id_or_version=snapshot_id_or_version,
            baseline_sha256=baseline.sha256() if baseline is not None else "",
            base_dir=base_dir,
        )

    metadata: dict[str, Any] = {
        "adjudication_tier": receipt.adjudication_tier,
        "tainted": receipt.tainted,
        "taint_reasons": receipt.taint_reasons,
        "manifest_sha256": manifest_sha256,
        "skipped_delete_files": skipped_delete_files,
        "schema_hash": schema_hash,
        "snapshot_properties": {
            "silentdrift.tainted": "true" if receipt.tainted else "false",
            "silentdrift.receipt_id": receipt.receipt_id,
        },
    }
    if registry is not None:
        custom_findings = registry.evaluate_custom_rules(reservoir_df, resolved_final)
        metadata["registry_findings"] = [asdict(f) for f in custom_findings]
    return LakehouseGateResult(
        receipt=receipt,
        attestation=attestation,
        audited_files=audited_files,
        skipped_delete_files=skipped_delete_files,
        metadata=metadata,
    )
