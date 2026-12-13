"""Repository-internal CI aggregator for weekly isolated per-engine chaos scorecards."""

from __future__ import annotations

import argparse
import datetime
import json
import sys
from pathlib import Path
from typing import Any

ALLOWED_ENGINES = frozenset({"DuckDB", "Polars", "Pandas", "DataFusion", "SQLite"})
REQUIRED_MATRIX_KEYS = frozenset({"engine", "pathology", "outcome", "elapsed_ms"})


def validate_engine_artifact(raw: dict[str, Any], source_name: str) -> None:
    if not isinstance(raw, dict):
        raise ValueError(f"{source_name}: root must be a JSON object")
    for key in ("engine_versions", "ground_truth", "engine_summary", "matrix"):
        if key not in raw:
            raise ValueError(f"{source_name}: missing required key '{key}'")
    summary = raw["engine_summary"]
    if not isinstance(summary, dict) or not summary:
        raise ValueError(f"{source_name}: engine_summary must be a non-empty object")
    for eng_name, stats in summary.items():
        if eng_name not in ALLOWED_ENGINES:
            raise ValueError(f"{source_name}: unknown engine '{eng_name}'")
        for field in ("pathologies_tested", "silent_corruptions", "loud_refusals", "silent_failure_rate"):
            if field not in stats:
                raise ValueError(f"{source_name}: engine '{eng_name}' missing '{field}'")
    matrix = raw["matrix"]
    if not isinstance(matrix, list) or not matrix:
        raise ValueError(f"{source_name}: matrix must be a non-empty list")
    for row in matrix:
        missing = REQUIRED_MATRIX_KEYS - set(row.keys())
        if missing:
            raise ValueError(f"{source_name}: matrix row missing {sorted(missing)}")
        if row["engine"] not in ALLOWED_ENGINES:
            raise ValueError(f"{source_name}: invalid matrix engine '{row['engine']}'")


def aggregate_scorecards(
    input_dir: Path,
    out_json: Path,
    copy_to: Path | None = None,
) -> dict[str, Any]:
    files = sorted(input_dir.glob("*.json"))
    if not files:
        raise FileNotFoundError(f"No per-engine JSON artifacts found in '{input_dir}'.")

    merged_versions: dict[str, str] = {}
    merged_summary: dict[str, dict[str, Any]] = {}
    merged_matrix: list[dict[str, Any]] = []
    ground_truth: dict[str, Any] = {}

    for fp in files:
        raw = json.loads(fp.read_text(encoding="utf-8"))
        validate_engine_artifact(raw, fp.name)
        merged_versions.update(raw["engine_versions"])
        merged_summary.update(raw["engine_summary"])
        merged_matrix.extend(raw["matrix"])
        if not ground_truth:
            ground_truth = raw["ground_truth"]

    leaderboard: dict[str, Any] = {
        "generated_at_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "engine_versions": merged_versions,
        "ground_truth": ground_truth,
        "engine_summary": merged_summary,
        "matrix": merged_matrix,
    }

    rendered = json.dumps(leaderboard, indent=2)
    out_json.parent.mkdir(parents=True, exist_ok=True)
    out_json.write_text(rendered, encoding="utf-8")
    if copy_to is not None:
        copy_to.parent.mkdir(parents=True, exist_ok=True)
        copy_to.write_text(rendered, encoding="utf-8")
    return leaderboard


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Validate and aggregate per-engine SilentDrift chaos JSONs.")
    parser.add_argument("input_dir", type=Path)
    parser.add_argument("--out", type=Path, default=Path("benchmarks/leaderboard_latest.json"))
    parser.add_argument("--copy-to", type=Path, default=Path("web/data/leaderboard_latest.json"))
    args = parser.parse_args(argv)
    lb = aggregate_scorecards(args.input_dir, args.out, copy_to=args.copy_to)
    print(json.dumps({"engines": sorted(lb["engine_summary"].keys()), "out": str(args.out)}, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
