"""Outside-judge checks for the rung-2 held-out report.

The report is recomputed from the committed manifest and raw Colab result shards,
so a hand-edited number in report.json or the Markdown report fails this suite.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
HELD = ROOT / "benchmarks" / "heldout"
sys.path.insert(0, str(ROOT / "scripts" / "vv_rung2"))

import analyze  # noqa: E402


@pytest.mark.parametrize(
    ("x", "n", "lo", "hi"),
    [
        (0, 7, 0.0, 0.409616),  # README's old 0/7 claim
        (0, 736, 0.0, 0.004999),  # smallest n that meets the <=0.5% target
        (5, 100, 0.016432, 0.112835),  # matches scipy.stats.beta.ppf
    ],
)
def test_clopper_pearson_matches_reference(x: int, n: int, lo: float, hi: float) -> None:
    got_lo, got_hi = analyze.clopper_pearson(x, n)
    assert got_lo == pytest.approx(lo, abs=1e-6)
    assert got_hi == pytest.approx(hi, abs=1e-6)


def test_adjudication_rules() -> None:
    header = {"detector": "inline_headers_and_nulls", "category": "STRUCTURAL_HARD", "summary": ""}
    geo = {"detector": "geo_entropy_birthday_paradox", "category": "STATISTICAL_SYNTHETIC", "summary": ""}
    seen = {"header_equal_rows": 3, "interior_empty_rows": 0}
    unseen = {"header_equal_rows": 0, "interior_empty_rows": 0}
    assert analyze.adjudicate({"fired": [header], "independent_check": seen}) == "confirmed_defect"
    assert analyze.adjudicate({"fired": [header], "independent_check": unseen}) == "false_positive"
    assert analyze.adjudicate({"fired": [header, geo], "independent_check": seen}) == "false_positive"
    config = {"detector": "header_row_looks_like_data", "category": "INPUT_CONFIG", "summary": ""}
    assert analyze.adjudicate({"fired": [header, config], "independent_check": seen}) == "false_positive"


needs_results = pytest.mark.skipif(not (HELD / "report.json").exists(), reason="rung-2 results not committed")


@needs_results
def test_report_recomputes_from_raw_shards() -> None:
    committed = json.loads((HELD / "report.json").read_text(encoding="utf-8"))
    assert analyze.build_report() == committed
    assert (ROOT / "docs" / "validation" / "rung2-report.md").read_text(encoding="utf-8") == analyze.render_md(committed)


@needs_results
def test_every_result_was_frozen_first() -> None:
    manifest = json.loads((HELD / "manifest.json").read_text(encoding="utf-8"))
    frozen = {(f["source"], f["source_id"]): f["sha256"] for f in manifest["files"] if f.get("frozen")}
    assert manifest["silentdrift_installed"] is False
    _, shards, results = analyze.load()
    assert results, "no results"
    for r in results:
        assert frozen[(r["source"], r["source_id"])] == r["sha256"]
    manifest_sha = {s["manifest_sha256"] for s in shards}
    assert len(manifest_sha) == 1
