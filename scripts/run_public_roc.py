"""External Public-Dataset ROC Calibration Script (Outside Judge #2).

Evaluates SilentDrift streaming forensics against real public transaction datasets
placed in data/public_real/ (CSV or Parquet) vs. corrupted ledgers in data/mutated/,
reporting empirical TPR, FPR, and throughput without eager OOM loads.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from typing import Any

from silentdrift.firewall import TIER_1_DETERMINISTIC
from silentdrift.lakehouse._streaming import audit_files_streaming


def _discover_files(directory: Path, prefix: str = "") -> list[Path]:
    if not directory.exists():
        return []
    found: list[Path] = []
    for ext in ("*.csv", "*.parquet"):
        for fp in directory.glob(f"{prefix}{ext}"):
            if fp.is_file():
                found.append(fp)
    return sorted(found)


def _evaluate_file(fp: Path, max_memory_mb: int) -> dict[str, Any]:
    t0 = time.perf_counter()
    res = audit_files_streaming(
        [fp],
        engine="polars",
        table_uri=str(fp),
        snapshot_id_or_version="roc-eval",
        max_memory_mb=max_memory_mb,
        actor_key_prefix="public-roc",
        dataset_name_override=fp.stem,
    )
    elapsed = round(time.perf_counter() - t0, 4)
    r = res.receipt
    return {
        "file": fp.name,
        "format": fp.suffix.lstrip(".").lower(),
        "rows": r.row_count,
        "tier": r.adjudication_tier,
        "tainted": r.tainted,
        "score": r.authenticity_score,
        "elapsed_s": elapsed,
        "rows_per_sec": round(r.row_count / elapsed, 1) if elapsed > 0 else 0.0,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run SilentDrift streaming ROC calibration on local CSV/Parquet files.")
    parser.add_argument("--real-dir", type=Path, default=None)
    parser.add_argument("--bad-dir", type=Path, default=None)
    parser.add_argument("--max-memory-mb", type=int, default=64)
    args = parser.parse_args(argv)

    root = Path(__file__).resolve().parent.parent
    real_dir = args.real_dir or (root / "data/public_real")
    bad_dir = args.bad_dir or (root / "data/mutated")

    real_files = _discover_files(real_dir)
    bad_files = _discover_files(bad_dir, prefix="p")

    real_results = [_evaluate_file(fp, args.max_memory_mb) for fp in real_files]
    bad_results = [_evaluate_file(fp, args.max_memory_mb) for fp in bad_files]

    fp_count = sum(1 for item in real_results if item["tier"] != TIER_1_DETERMINISTIC)
    tp_count = sum(1 for item in bad_results if item["tier"] != TIER_1_DETERMINISTIC)
    total_rows = sum(item["rows"] for item in real_results) + sum(item["rows"] for item in bad_results)
    total_elapsed = round(
        sum(item["elapsed_s"] for item in real_results) + sum(item["elapsed_s"] for item in bad_results),
        4,
    )

    payload = {
        "real_datasets": real_results,
        "corrupted_datasets": bad_results,
        "summary": {
            "real_count": len(real_results),
            "corrupted_count": len(bad_results),
            "true_positives": tp_count,
            "false_positives": fp_count,
            "tpr": round(tp_count / len(bad_results), 4) if bad_results else None,
            "fpr": round(fp_count / len(real_results), 4) if real_results else None,
            "total_rows": total_rows,
            "total_elapsed_s": total_elapsed,
            "throughput_rows_per_sec": round(total_rows / total_elapsed, 1) if total_elapsed > 0 else 0.0,
        },
    }
    print(json.dumps(payload, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
