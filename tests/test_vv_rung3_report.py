"""Outside-judge checks for the rung 3b reports: recomputed from the committed manifests and raw Colab
shards, so a hand-edited number in a report, or one quoted wrongly in the README, fails here."""

from __future__ import annotations

import importlib.util
import json
import re
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[1]
R3 = ROOT / "benchmarks" / "heldout_r3"
DOCS = ROOT / "docs" / "validation"

_spec = importlib.util.spec_from_file_location("analyze_3b", ROOT / "scripts" / "vv_rung3" / "analyze_3b.py")
assert _spec is not None and _spec.loader is not None
analyze_3b: Any = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(analyze_3b)


def _json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def test_held_out_report_recomputes_from_raw_shards() -> None:
    committed = _json(R3 / "report.json")
    assert analyze_3b.build_report() == committed
    assert (DOCS / "rung3b-report.md").read_text(encoding="utf-8") == analyze_3b.render_md(committed)
    fr = committed["false_refusal_rate"]
    assert (fr["x"], fr["n"], len(committed["crashes"])) == (107, 2414, 17)


def test_replay_report_recomputes_from_raw_shards() -> None:
    committed = _json(R3 / "replay" / "report.json")
    assert analyze_3b.build_report(R3 / "replay") == committed
    assert (DOCS / "rung3b-replay-report.md").read_text(encoding="utf-8") == analyze_3b.render_replay_md(committed)


def test_readme_replay_numbers() -> None:
    rep = _json(R3 / "replay" / "report.json")
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert (rep["false_refusal_rate"]["x"], len(rep["crashes"])) == (19, 0)
    n_refused = rep["refusal_rate"]["x"]
    assert f"{rep['encoding_refusals']} of the {n_refused} refused files are not UTF-8" in readme
    assert rep["delimiter_refusals"] == 13
    assert f"{100 * rep['refusal_rate']['rate']:.2f}% in the replay" in readme
    det = {k: (v["after"]["x"], v["after"]["n"]) for k, v in rep["detection"].items()}
    quoted = {(int(a.replace(",", "")), int(b.replace(",", ""))) for a, b in re.findall(r"\(([\d,]+) of ([\d,]+)\)", readme)}
    assert set(det.values()) <= quoted
    p2 = rep["detection"]["p2"]["before"]
    assert (p2["x"], p2["n"]) in quoted


def test_results_quote_no_cell_text() -> None:
    """Polars quotes the field it could not parse; decode_files.py removes it."""
    paths = [*(ROOT / "benchmarks").rglob("*shard_*.json"), *R3.rglob("report.json"), *DOCS.glob("rung3*.md")]
    assert paths
    assert [p.name for p in paths if "not properly escaped.`" in p.read_text(encoding="utf-8")] == []


@pytest.mark.parametrize("results", ["results", "replay"])
def test_every_result_was_frozen_first(results: str) -> None:
    frozen = {
        (f["source"], f["source_id"]): f["sha256"]
        for name in ("manifest.json", "manifest_topup.json")
        for f in _json(R3 / name)["files"]
        if f["frozen"]
    }
    files = [f for p in (R3 / results).glob("*shard_*.json") for f in _json(p)["files"]]
    assert len(files) == len(frozen) == 2483
    for f in files:
        assert frozen[(f["source"], f["source_id"])] == f["sha256"]
