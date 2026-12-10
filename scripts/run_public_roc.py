"""External Public-Dataset ROC Calibration Script (Outside Judge #2).

Evaluates SilentDriftFirewall against real public transaction datasets placed in
data/public_real/ (e.g., UCI Online Retail, Olist Orders, NYC Taxi CSVs) vs.
synthetic/corrupted ledgers, reporting empirical TPR, FPR, and throughput.
"""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path

import polars as pl

from silentdrift.firewall import TIER_3_HARD_REFUSAL, SilentDriftFirewall


def main() -> int:
    root = Path(__file__).resolve().parent.parent
    real_dir = root / "data/public_real"
    bad_dir = root / "data/mutated"

    fw = SilentDriftFirewall(actor_key_prefix="public-roc")
    real_files = sorted(real_dir.glob("*.csv")) if real_dir.exists() else []
    bad_files = sorted(p for p in bad_dir.glob("p*.csv")) if bad_dir.exists() else []

    results = {"real_datasets": [], "corrupted_datasets": []}
    for fp in real_files:
        t0 = time.perf_counter()
        r = fw.evaluate_csv_bytes(fp.read_bytes(), dataset_name=fp.stem)
        results["real_datasets"].append(
            {
                "file": fp.name,
                "rows": r.row_count,
                "tier": r.adjudication_tier,
                "score": r.authenticity_score,
                "elapsed_s": round(time.perf_counter() - t0, 3),
            }
        )

    for fp in bad_files:
        t0 = time.perf_counter()
        r = fw.evaluate_csv_bytes(fp.read_bytes(), dataset_name=fp.stem)
        results["corrupted_datasets"].append(
            {
                "file": fp.name,
                "rows": r.row_count,
                "tier": r.adjudication_tier,
                "score": r.authenticity_score,
                "elapsed_s": round(time.perf_counter() - t0, 3),
            }
        )

    print(json.dumps(results, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
