"""Rung-2 analysis: merge Colab result shards into the published report.

Reads benchmarks/heldout/manifest.json and benchmarks/heldout/results/shard_*.json.
Writes benchmarks/heldout/report.json and docs/validation/rung2-report.md.
Every rate carries an exact two-sided 95% Clopper-Pearson interval.

Run: python scripts/vv_rung2/analyze.py
"""

from __future__ import annotations

import json
import math
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
HELD = ROOT / "benchmarks" / "heldout"
REPORT_MD = ROOT / "docs" / "validation" / "rung2-report.md"
TIER1, TIER2, TIER3 = "TIER_1_DETERMINISTIC", "TIER_2_PROBABILISTIC", "TIER_3_HARD_REFUSAL"
CONFIRMABLE = "inline_headers_and_nulls"


def _binom_cdf(k: int, n: int, p: float) -> float:
    """P(X <= k) for X ~ Binomial(n, p), summed in log space."""
    if k < 0:
        return 0.0
    if k >= n or p <= 0.0:
        return 1.0
    if p >= 1.0:
        return 0.0
    lp, lq = math.log(p), math.log1p(-p)
    terms = [math.lgamma(n + 1) - math.lgamma(i + 1) - math.lgamma(n - i + 1) + i * lp + (n - i) * lq for i in range(k + 1)]
    m = max(terms)
    return min(1.0, math.exp(m) * sum(math.exp(t - m) for t in terms))


def clopper_pearson(x: int, n: int, alpha: float = 0.05) -> tuple[float, float]:
    """Exact two-sided (1 - alpha) interval for a binomial proportion x/n."""
    if n <= 0:
        return (0.0, 1.0)

    def solve(f: Any) -> float:
        lo, hi = 0.0, 1.0
        for _ in range(200):
            mid = (lo + hi) / 2
            lo, hi = (mid, hi) if f(mid) else (lo, mid)
        return (lo + hi) / 2

    lower = 0.0 if x == 0 else solve(lambda p: 1.0 - _binom_cdf(x - 1, n, p) < alpha / 2)
    upper = 1.0 if x == n else solve(lambda p: _binom_cdf(x, n, p) > alpha / 2)
    return (lower, upper)


def rate(x: int, n: int) -> dict[str, Any]:
    lo, hi = clopper_pearson(x, n)
    return {"x": x, "n": n, "rate": round(x / n, 6) if n else None, "ci95": [round(lo, 6), round(hi, 6)]}


def adjudicate(res: dict[str, Any]) -> str:
    """'confirmed_defect' or 'false_positive' for a TIER_3 held-out verdict (protocol rules)."""
    chk = res.get("independent_check") or {}
    for f in res.get("fired", []):
        if f["detector"] != CONFIRMABLE:  # includes INPUT_CONFIG findings: none is independently confirmable
            return "false_positive"
        if not (chk.get("header_equal_rows", 0) > 0 or chk.get("interior_empty_rows", 0) > 0):
            return "false_positive"
    return "confirmed_defect"


def _notes() -> dict[str, str]:
    path = HELD / "false_positive_notes.json"
    if not path.exists():
        return {}
    return {k: v for k, v in json.loads(path.read_text(encoding="utf-8")).items() if not k.startswith("_")}


def load() -> tuple[dict[str, Any], list[dict[str, Any]], list[dict[str, Any]]]:
    manifest = json.loads((HELD / "manifest.json").read_text(encoding="utf-8"))
    shards = [json.loads(p.read_text(encoding="utf-8")) for p in sorted((HELD / "results").glob("shard_*.json"))]
    results = [r for s in shards for r in s["results"]]
    return manifest, shards, results


def build_report() -> dict[str, Any]:
    manifest, shards, results = load()
    heldout = [r for r in results if r["source"] in ("datagov", "uci", "openml")]
    labelled = [r for r in results if r["source"] in ("raha", "rein")]
    outcomes = Counter(r["outcome"] for r in heldout)
    ev = [r for r in heldout if r["outcome"] in ("verdict", "read_error", "timeout")]
    verdicts = [r for r in ev if r["outcome"] == "verdict"]
    tier3 = [r for r in verdicts if r["tier"] == TIER3]
    for r in tier3:
        r["adjudication"] = adjudicate(r)
    fps = [r for r in tier3 if r["adjudication"] == "false_positive"]

    per_det: dict[str, Counter[str]] = defaultdict(Counter)
    for r in verdicts:
        for f in r.get("fired", []):
            per_det[f["detector"]]["fired"] += 1
            if r["tier"] == TIER3:
                verdict = "confirmed" if (f["detector"] == CONFIRMABLE and adjudicate({**r, "fired": [f]}) == "confirmed_defect") else "unconfirmed"
                per_det[f["detector"]][verdict] += 1
    n_v = len(verdicts)
    detectors = {
        d: {
            "fired": c["fired"],
            "fired_in_tier3_confirmed": c["confirmed"],
            "fired_in_tier3_unconfirmed": c["unconfirmed"],
            "fire_rate": rate(c["fired"], n_v),
        }
        for d, c in sorted(per_det.items())
    }

    # Third-party ground truth: dirty = positive, clean = negative.
    gt_rows = [r for r in labelled if r["outcome"] == "verdict"]
    all_dets = sorted({f["detector"] for r in results if r.get("outcome") == "verdict" for f in r.get("fired", [])})
    confusion: dict[str, dict[str, int]] = {}
    for d in ["any_flag (tier != TIER_1)", "refusal (TIER_3)", *all_dets]:
        cm = Counter[str]()
        for r in gt_rows:
            if d.startswith("any_flag"):
                hit = r["tier"] != TIER1
            elif d.startswith("refusal"):
                hit = r["tier"] == TIER3
            else:
                hit = any(f["detector"] == d for f in r.get("fired", []))
            pos = r.get("ground_truth") == "dirty"
            cm[("TP" if hit else "FN") if pos else ("FP" if hit else "TN")] += 1
        confusion[d] = {k: cm[k] for k in ("TP", "FN", "FP", "TN")}
    flagged_dirty = confusion["any_flag (tier != TIER_1)"]
    return {
        "manifest": {
            "frozen_at": manifest["frozen_at"],
            "files": len(manifest["files"]),
            "frozen": sum(1 for f in manifest["files"] if f.get("frozen")),
            "skipped": dict(Counter(f.get("skip_reason") for f in manifest["files"] if not f.get("frozen"))),
        },
        "run": {
            "git_sha": sorted({s["git_sha"] for s in shards}),
            "silentdrift_version": sorted({s["silentdrift_version"] for s in shards}),
            "python": sorted({s["python"] for s in shards}),
            "shards": len(shards),
        },
        "heldout_real": {
            "outcomes": dict(outcomes),
            "evaluated": len(ev),
            "by_source": dict(Counter(r["source"] for r in ev)),
            "headline_tier3_false_positive": rate(len(fps), len(ev)),
            "raw_tier3": rate(len(tier3), len(ev)),
            "tier2": rate(sum(1 for r in verdicts if r["tier"] == TIER2), len(ev)),
            "read_error": rate(outcomes["read_error"], len(ev)),
            "timeout": rate(outcomes["timeout"], len(ev)),
            "tier3_confirmed_defect": sum(1 for r in tier3 if r["adjudication"] == "confirmed_defect"),
            "detectors": detectors,
            "tier3_files": [
                {k: r.get(k) for k in ("source", "source_id", "sha256", "rows", "fired", "independent_check", "adjudication")}
                for r in tier3
            ],
            "read_error_causes": dict(
                Counter(
                    (r.get("stderr") or "").strip().splitlines()[-1][:90] if (r.get("stderr") or "").strip() else "no stderr"
                    for r in ev
                    if r["outcome"] == "read_error"
                )
            ),
            "false_positive_notes": _notes(),
            "read_errors": [
                {k: r.get(k) for k in ("source", "source_id", "exit_code", "stderr")} for r in ev if r["outcome"] == "read_error"
            ],
        },
        "third_party_ground_truth": {
            "evaluated": len(gt_rows),
            "pairs_by_source": dict(Counter(r["source"] for r in gt_rows if r.get("ground_truth") == "dirty")),
            "dirty_flag_rate": rate(flagged_dirty["TP"], flagged_dirty["TP"] + flagged_dirty["FN"]),
            "clean_flag_rate": rate(flagged_dirty["FP"], flagged_dirty["FP"] + flagged_dirty["TN"]),
            "confusion_by_detector": confusion,
            "files": [{k: r.get(k) for k in ("source", "source_id", "ground_truth", "tier", "fired")} for r in gt_rows],
        },
    }


def _pct(r: dict[str, Any]) -> str:
    lo, hi = r["ci95"]
    val = 0.0 if r["rate"] is None else r["rate"]
    return f"{r['x']}/{r['n']} = {val:.2%} (95% CI {lo:.2%} to {hi:.2%})"


def render_md(rep: dict[str, Any]) -> str:
    h, g = rep["heldout_real"], rep["third_party_ground_truth"]
    lines = [
        "# Rung 2 held-out evaluation: results",
        "",
        "Generated by `scripts/vv_rung2/analyze.py` from `benchmarks/heldout/report.json`. Do not edit by hand.",
        f"Protocol: [rung2-protocol.md](rung2-protocol.md). {', '.join(rep['run']['silentdrift_version'])}, "
        f"commit {', '.join(s[:7] for s in rep['run']['git_sha'])}, Python {', '.join(rep['run']['python'])} on a Colab CPU VM.",
        "",
        "## Held-out real files",
        "",
        f"- Manifest: {rep['manifest']['frozen']} of {rep['manifest']['files']} entries frozen on {rep['manifest']['frozen_at']}.",
        f"- Evaluated: {h['evaluated']} files ({', '.join(f'{k} {v}' for k, v in sorted(h['by_source'].items()))}).",
        f"- **Adjudicated `TIER_3` false positives: {_pct(h['headline_tier3_false_positive'])}**",
        f"- Raw `TIER_3` refusals: {_pct(h['raw_tier3'])}; {h['tier3_confirmed_defect']} confirmed as real defects by the independent check.",
        f"- `TIER_2` flags: {_pct(h['tier2'])}",
        f"- Read errors (no verdict): {_pct(h['read_error'])}",
        f"- Timeouts: {_pct(h['timeout'])}",
        f"- Other outcomes: {', '.join(f'{k} {v}' for k, v in sorted(h['outcomes'].items()))}",
        "",
        "### Per detector",
        "",
        "| Detector | Fired | In TIER_3, confirmed | In TIER_3, unconfirmed | Fire rate (95% CI) |",
        "|---|---|---|---|---|",
    ]
    for d, c in h["detectors"].items():
        lines.append(
            f"| `{d}` | {c['fired']} | {c['fired_in_tier3_confirmed']} | {c['fired_in_tier3_unconfirmed']} | {_pct(c['fire_rate'])} |"
        )
    lines += ["", "### Every TIER_3 refusal", "", "| Source | File | Detectors | Independent check | Adjudication |", "|---|---|---|---|---|"]
    for r in h["tier3_files"]:
        dets = "; ".join(f"`{f['detector']}`: {f['summary']}" for f in r["fired"] if f["category"] != "INPUT_CONFIG")
        lines.append(f"| {r['source']} | `{r['source_id']}` | {dets} | `{json.dumps(r['independent_check'])}` | {r['adjudication']} |")
    if not h["tier3_files"]:
        lines.append("| none | | | | |")
    lines += ["", "### Why each false positive happened", ""]
    lines += [f"- `{sid}`: {note}" for sid, note in h["false_positive_notes"].items()] or ["- none"]
    lines += [
        "",
        "Raw-file evidence for these notes: `benchmarks/heldout/false_positive_explanations.jsonl`.",
        "",
        "### Read errors",
        "",
        *[f"- {n} file(s): `{cause}`" for cause, n in sorted(h["read_error_causes"].items(), key=lambda kv: -kv[1])],
    ]
    lines += [
        "",
        "## Third-party ground truth (Raha, REIN)",
        "",
        f"- Files evaluated: {g['evaluated']}; dirty files by source: {g['pairs_by_source']}.",
        f"- Dirty files flagged (any tier other than TIER_1): {_pct(g['dirty_flag_rate'])}",
        f"- Clean files flagged: {_pct(g['clean_flag_rate'])}",
        "",
        "These benchmarks hold typos, missing values, rule violations and outliers, which SilentDrift does not claim to detect.",
        "The rates are published as measured.",
        "",
        "| Detector | TP | FN | FP | TN |",
        "|---|---|---|---|---|",
    ]
    for d, cm in g["confusion_by_detector"].items():
        lines.append(f"| `{d}` | {cm['TP']} | {cm['FN']} | {cm['FP']} | {cm['TN']} |")
    return "\n".join(lines) + "\n"


def main() -> int:
    rep = build_report()
    (HELD / "report.json").write_text(json.dumps(rep, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    REPORT_MD.write_text(render_md(rep), encoding="utf-8")
    print(json.dumps({k: rep["heldout_real"][k] for k in ("evaluated", "headline_tier3_false_positive", "raw_tier3", "tier2", "read_error")}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
