"""Rung 3a report: pathology detection on real backgrounds, 2.7.0 vs 2.8.0, plus the in-sample replay.

Reads benchmarks/heldout/rung3a/shard_*.json (decoded Colab output) and the rung-2 shards, and
writes benchmarks/heldout/rung3a/report.json and docs/validation/rung3a-report.md.
Rules: docs/validation/rung3-injection-protocol.md.
"""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
HELD = ROOT / "benchmarks" / "heldout"
R3A = HELD / "rung3a" / "run1"
REPORT_MD = ROOT / "docs" / "validation" / "rung3a-run1-report.md"

_spec = importlib.util.spec_from_file_location("rung2_analyze", ROOT / "scripts" / "vv_rung2" / "analyze.py")
assert _spec is not None and _spec.loader is not None
_rung2 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_rung2)
clopper_pearson = _rung2.clopper_pearson
rate = _rung2.rate
adjudicate_rung2 = _rung2.adjudicate

PATHOLOGIES = {
    "p1": ("year_day_swap", True),
    "p2": ("ddmmyy_key_wipe", True),
    "p3": ("float32_quantization", False),
    "p4": ("inline_headers_and_nulls", True),
}
NAMES = {"p1": "year/day swap", "p2": "key wipe", "p3": "float32", "p4": "inline headers and blank rows"}


def detected(res: dict[str, Any] | None, detector: str, need_critical: bool) -> bool:
    if not res or res.get("outcome") != "verdict":
        return False
    for name, _category, severity in res.get("fired", []):
        if name == detector and (severity == "CRITICAL" or not need_critical):
            return True
    return False


def load_shards() -> tuple[list[dict[str, Any]], dict[str, Any]]:
    shards = [json.loads(p.read_text(encoding="utf-8")) for p in sorted(R3A.glob("shard_*.json"))]
    files = [f for s in shards for f in s["files"]]
    meta = {k: shards[0][k] for k in ("before_sha", "after_sha", "before_version", "after_version", "manifest_sha256")}
    meta["shards_present"] = sorted(s["shard"] for s in shards)
    meta["shards_expected"] = shards[0]["shards"]
    return files, meta


def rung2_by_sha() -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    for p in sorted((HELD / "results").glob("shard_*.json")):
        for r in json.loads(p.read_text(encoding="utf-8"))["results"]:
            if r.get("sha256"):
                out[r["sha256"]] = r
    return out


def build_report() -> dict[str, Any]:
    files, meta = load_shards()
    r2 = rung2_by_sha()
    ran = [f for f in files if f["outcome"] == "prepared"]
    pathology: dict[str, Any] = {}
    for key, (det, crit) in PATHOLOGIES.items():
        applic = [f for f in ran if key in f["variants"]]
        before = [f for f in applic if detected(f["variants"][key]["before"], det, crit)]
        after = [f for f in applic if detected(f["variants"][key]["after"], det, crit)]
        b_ids = {f["sha256"] for f in before}
        a_ids = {f["sha256"] for f in after}
        lost = [f for f in applic if f["sha256"] in b_ids - a_ids]
        gained = [f for f in applic if f["sha256"] in a_ids - b_ids]
        pathology[key] = {
            "name": NAMES[key],
            "detector": det,
            "applicable": len(applic),
            "before": rate(len(before), len(applic)),
            "after": rate(len(after), len(applic)),
            "lost": [
                {
                    "source": f["source"],
                    "source_id": f["source_id"],
                    "column": f["variants"][key]["column"],
                    "before_fired": f["variants"][key]["before"].get("fired"),
                    "after_fired": f["variants"][key]["after"].get("fired"),
                    "after_id_col": f["variants"][key]["after"].get("id_col"),
                    # 2.7.0 already fired the target detector on the un-injected background: its
                    # "detection" was the rung-2 false refusal, not a catch of the injection.
                    "fired_on_background_2_7_0": any(
                        x[0] == det for x in ((f["variants"].get("background") or {}).get("before") or {}).get("fired", [])
                    ),
                }
                for f in lost
            ],
            "gained": len(gained),
        }

    replay: dict[str, Any] = {"files": len(ran), "tiers": {}, "agree_with_rung2": 0, "compared_with_rung2": 0}
    fp_after: list[dict[str, Any]] = []
    defects_after: list[dict[str, Any]] = []
    read_errors_after: list[dict[str, Any]] = []
    for f in ran:
        orig = f["variants"].get("original", {})
        b, a = orig.get("before") or {}, orig.get("after") or {}
        tb = b.get("tier", b.get("outcome", "missing"))
        ta = a.get("tier", a.get("outcome", "missing"))
        replay["tiers"][f"{tb} -> {ta}"] = replay["tiers"].get(f"{tb} -> {ta}", 0) + 1
        old = r2.get(f["sha256"])
        if old:
            replay["compared_with_rung2"] += 1
            old_t = old.get("tier", old.get("outcome"))
            replay["agree_with_rung2"] += int(old_t == tb)
            if old.get("tier") == "TIER_3_HARD_REFUSAL":
                verdict = adjudicate_rung2(old)
                row = {"source": f["source"], "source_id": f["source_id"], "after": ta,
                       "after_fired": [x[0] for x in a.get("fired", [])]}
                (fp_after if verdict == "false_positive" else defects_after).append(row)
            if old.get("outcome") == "read_error":
                read_errors_after.append({"source": f["source"], "source_id": f["source_id"], "after": ta,
                                          "after_fired": [x[0] for x in a.get("fired", [])]})
    replay["rung2_false_positives_after"] = fp_after
    replay["rung2_confirmed_defects_after"] = defects_after
    replay["rung2_read_errors_after"] = read_errors_after

    no_bg = [f for f in ran if not str(f.get("background", "")).startswith("ok")]
    total_lost = sum(1 for p in pathology.values() for x in p["lost"] if not x["fired_on_background_2_7_0"])
    lost_bg = sum(1 for p in pathology.values() for x in p["lost"] if x["fired_on_background_2_7_0"])
    defects_kept = all(d["after"] == "TIER_3_HARD_REFUSAL" for d in defects_after)
    return {
        "run": meta,
        "files_total": len(files),
        "outcomes": {o: sum(1 for f in files if f["outcome"] == o) for o in sorted({f["outcome"] for f in files})},
        "no_background": len(no_bg),
        "pathology": pathology,
        "replay_in_sample": replay,
        "pass": {"lost_detections": total_lost, "lost_where_2_7_0_fired_on_background": lost_bg,
                 "confirmed_defects_still_refused": defects_kept,
                 "passed": total_lost == 0 and defects_kept},
    }


def _pct(r: dict[str, Any]) -> str:
    if not r["n"]:
        return "n/a"
    return f"{r['x']}/{r['n']} = {100 * r['rate']:.1f}% (95% CI {100 * r['ci95'][0]:.1f}% to {100 * r['ci95'][1]:.1f}%)"


def render_md(rep: dict[str, Any]) -> str:
    run = rep["run"]
    lines = [
        f"# Rung 3a report ({rep.get('run_label', 'run1')}): pathology detection on real backgrounds, 2.7.0 vs 2.8.0",
        "",
        f"Generated by `scripts/vv_rung3/analyze_injection.py` from `benchmarks/heldout/rung3a/{rep.get('run_label', 'run1')}/`. "
        "Rules: `docs/validation/rung3-injection-protocol.md`. Do not edit by hand.",
        "",
        f"- Before: `{run['before_sha'][:7]}` (SilentDrift {run['before_version']}). After: `{run['after_sha'][:7]}` (SilentDrift {run['after_version']}).",
        f"- Shards: {len(run['shards_present'])} of {run['shards_expected']}. Files: {rep['files_total']} "
        f"({', '.join(f'{k} {v}' for k, v in rep['outcomes'].items())}); {rep['no_background']} could not be read as a background.",
        "",
        "## Detection of injected pathologies",
        "",
        "| Pathology | Files where it applies | 2.7.0 detected | 2.8.0 detected | Lost | Gained |",
        "|---|---|---|---|---|---|",
    ]
    for p in rep["pathology"].values():
        lines.append(
            f"| {p['name']} (`{p['detector']}`) | {p['applicable']} | {_pct(p['before'])} | {_pct(p['after'])} | "
            f"{len(p['lost'])} | {p['gained']} |"
        )
    lines += [
        "",
        f"**Pass rule (no lost detection, confirmed defects still refused): {'PASSED' if rep['pass']['passed'] else 'FAILED'}.** "
        f"Lost: {rep['pass']['lost_detections']}; not counted because 2.7.0 fired on the un-injected background: "
        f"{rep['pass']['lost_where_2_7_0_fired_on_background']} (protocol amendment of 2026-12-22).",
        "",
    ]
    for p in rep["pathology"].values():
        for x in p["lost"]:
            tag = " Not counted: 2.7.0 already fired it on the un-injected background." if x["fired_on_background_2_7_0"] else ""
            lines.append(f"- Lost ({p['name']}): {x['source']} `{x['source_id']}`, column `{x['column']}`; 2.8.0 fired {x['after_fired']}.{tag}")
    rp = rep["replay_in_sample"]
    lines += [
        "",
        "## Replay of the published files (in-sample)",
        "",
        "The fixes were designed from these files, so this shows they work on the cases they target. It is not a held-out result.",
        "",
        f"- 2.7.0 here agrees with the rung-2 verdict on {rp['agree_with_rung2']} of {rp['compared_with_rung2']} files.",
        "",
        "| 2.7.0 -> 2.8.0 | Files |",
        "|---|---|",
    ]
    lines += [f"| {k} | {v} |" for k, v in sorted(rp["tiers"].items())]
    lines += ["", "Rung-2 false refusals, under 2.8.0:", ""]
    lines += [f"- {x['source']} `{x['source_id']}`: {x['after']} {x['after_fired']}" for x in rp["rung2_false_positives_after"]]
    lines += ["", "Rung-2 confirmed defects, under 2.8.0:", ""]
    lines += [f"- {x['source']} `{x['source_id']}`: {x['after']}" for x in rp["rung2_confirmed_defects_after"]]
    lines += ["", f"Rung-2 read errors, under 2.8.0 ({len(rp['rung2_read_errors_after'])}):", ""]
    lines += [f"- {x['source']} `{x['source_id']}`: {x['after']} {x['after_fired']}" for x in rp["rung2_read_errors_after"]]
    return "\n".join(lines) + "\n"


def main(argv: list[str]) -> int:
    global R3A, REPORT_MD
    run = argv[1] if len(argv) > 1 else "run1"
    R3A = HELD / "rung3a" / run
    REPORT_MD = ROOT / "docs" / "validation" / f"rung3a-{run}-report.md"
    rep = build_report()
    rep["run_label"] = run
    rep["in_sample_for_detection"] = run != "run1"
    (R3A / "report.json").write_text(json.dumps(rep, indent=1) + "\n", encoding="utf-8")
    REPORT_MD.write_text(render_md(rep), encoding="utf-8")
    print(json.dumps({k: (v["after"], len(v["lost"])) for k, v in rep["pathology"].items()}, default=str))
    print(json.dumps(rep["pass"]))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
