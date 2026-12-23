"""Rung 3b report: fresh held-out false-refusal rate of 2.8.0, crashes, and detection on fresh backgrounds.

Reads benchmarks/heldout_r3/results/shard_*.json (decoded Colab output) and writes
benchmarks/heldout_r3/report.json and docs/validation/rung3b-report.md.
With the argument `replay` it reads benchmarks/heldout_r3/replay/ instead (the same files after the
fixes, in-sample) and writes replay/report.json and docs/validation/rung3b-replay-report.md.
Rules: docs/validation/rung3b-protocol.md (adjudication, NaN-row rule, targets, amendments).
"""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
R3 = ROOT / "benchmarks" / "heldout_r3"
REPORT_MD = ROOT / "docs" / "validation" / "rung3b-report.md"
TIER3 = "TIER_3_HARD_REFUSAL"


def _load(name: str, path: Path) -> Any:
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


_inj = _load("r3a_analyze", ROOT / "scripts" / "vv_rung3" / "analyze_injection.py")
rate = _inj.rate
detected = _inj.detected
PATHOLOGIES = _inj.PATHOLOGIES
NAMES = _inj.NAMES


def confirmed(finding: list[str], chk: dict[str, Any]) -> bool:
    """Protocol table: a finding is confirmed only by raw-file evidence."""
    name, category = finding[0], finding[1]
    if name == "inline_headers_and_nulls":
        return chk.get("header_equal_rows", 0) > 0 or chk.get("interior_missing_rows", 0) > 0
    if name == "input_unreadable" and category == "INPUT_CONFIG":
        return bool(chk.get("not_utf8"))
    if name == "input_unreadable" and category == "STRUCTURAL_HARD":
        return chk.get("ragged_rows", 0) > 0
    return False


def adjudicate(res: dict[str, Any], chk: dict[str, Any]) -> str:
    fired = res.get("fired", [])
    return "confirmed" if fired and all(confirmed(f, chk) for f in fired) else "false_refusal"


def build_report(results: Path = R3 / "results") -> dict[str, Any]:
    shards = [json.loads(p.read_text(encoding="utf-8")) for p in sorted(results.glob("*shard_*.json"))]
    files = [f for s in shards for f in s["files"]]
    manifests = [json.loads((R3 / n).read_text(encoding="utf-8")) for n in ("manifest.json", "manifest_topup.json")]
    frozen = [r for m in manifests for r in m["files"] if r.get("frozen") and r["format"] != "zip"]
    ran = [f for f in files if f["outcome"] == "prepared"]
    verdicts, crashes, refusals = [], [], []
    for f in ran:
        res = f["variants"]["original"]["after"] or {}
        if res.get("outcome") != "verdict":
            crashes.append({"source": f["source"], "source_id": f["source_id"], "outcome": res.get("outcome"), "detail": res.get("detail")})
            continue
        verdicts.append(f)
        if res["tier"] == TIER3:
            chk = f.get("raw_check") or {}
            refusals.append({
                "source": f["source"], "source_id": f["source_id"],
                "fired": res.get("fired", []), "raw_check": chk, "verdict": adjudicate(res, chk),
            })
    fr = [r for r in refusals if r["verdict"] == "false_refusal"]
    tier2: dict[str, int] = {}
    for f in verdicts:
        res = f["variants"]["original"]["after"]
        if res["tier"] == "TIER_2_PROBABILISTIC":
            for name, _c, _s in res.get("fired", []):
                tier2[name] = tier2.get(name, 0) + 1
    config = [r for r in refusals if any(x[0] == "input_unreadable" and x[1] == "INPUT_CONFIG" for x in r["fired"])]
    encoding = [r for r in config if r["raw_check"].get("not_utf8")]

    ragged = [r for r in refusals if any(x[0] == "input_unreadable" and x[1] == "STRUCTURAL_HARD" for x in r["fired"])]

    pathology: dict[str, Any] = {}
    for key, (det, crit) in PATHOLOGIES.items():
        applic = [f for f in ran if key in f["variants"]]
        b = {f["source_id"] for f in applic if detected(f["variants"][key]["before"], det, crit)}
        a = {f["source_id"] for f in applic if detected(f["variants"][key]["after"], det, crit)}
        lost, excused = [], []
        for f in applic:
            if f["source_id"] in b - a:
                bg = (f["variants"]["background"]["before"] or {}).get("fired", [])
                row = {"source": f["source"], "source_id": f["source_id"], "column": f["variants"][key]["column"],
                       "after_fired": f["variants"][key]["after"].get("fired")}
                (excused if any(x[0] == det for x in bg) else lost).append(row)
        pathology[key] = {"name": NAMES[key], "detector": det, "applicable": len(applic),
                          "before": rate(len(b), len(applic)), "after": rate(len(a), len(applic)),
                          "lost": lost, "lost_where_2_7_0_fired_on_background": excused, "gained": len(a - b)}
    n_lost = sum(len(p["lost"]) for p in pathology.values())
    fr_rate = rate(len(fr), len(verdicts))
    return {
        "run": {k: shards[0].get(k) for k in ("before_sha", "after_sha", "before_version", "after_version")} if shards else {},
        "shards_present": [f"{str(s['manifest_sha256'])[:8]}:{s['shard']}" for s in shards],
        "frozen_files": len(frozen),
        "files_reported": len(files),
        "outcomes": {o: sum(1 for f in files if f["outcome"] == o) for o in sorted({f["outcome"] for f in files})},
        "verdicts": len(verdicts),
        "crashes": crashes,
        "false_refusal_rate": fr_rate,
        "refusal_rate": rate(len(refusals), len(verdicts)),
        "false_refusals": fr,
        "confirmed_refusals": [r for r in refusals if r["verdict"] == "confirmed"],
        "encoding_refusals": len(encoding),
        "delimiter_refusals": len(config) - len(encoding),
        "ragged_refusals": len(ragged),
        "tier2_by_detector": tier2,
        "detection": pathology,
        "targets": {
            "zero_false_refusals_upper_le_0_25pct": len(fr) == 0 and fr_rate["ci95"][1] <= 0.0025,
            "zero_crashes": not crashes,
            "no_lost_detection": n_lost == 0,
        },
    }


def _pct(r: dict[str, Any]) -> str:
    if not r["n"]:
        return "n/a"
    return f"{r['x']}/{r['n']} = {100 * r['rate']:.2f}% (95% CI {100 * r['ci95'][0]:.2f}% to {100 * r['ci95'][1]:.2f}%)"


def render_md(rep: dict[str, Any]) -> str:
    run, t = rep["run"], rep["targets"]
    yes = {True: "met", False: "**missed**"}
    L = [
        "# Rung 3b report: fresh held-out evaluation of SilentDrift 2.8.0",
        "",
        "Generated by `scripts/vv_rung3/analyze_3b.py` from `benchmarks/heldout_r3/`. Rules: `docs/validation/rung3b-protocol.md`. Do not edit by hand.",
        "",
        f"- SilentDrift {run.get('after_version')} at `{str(run.get('after_sha'))[:7]}`; comparison version {run.get('before_version')} at `{str(run.get('before_sha'))[:7]}`.",
        f"- Frozen files: {rep['frozen_files']}, reported by the run: {rep['files_reported']}. Run outcomes: {', '.join(f'{k} {v}' for k, v in rep['outcomes'].items())}. Shards: {len(rep['shards_present'])}.",
        "",
        "## False refusals and crashes",
        "",
        f"- Files with a verdict: {rep['verdicts']}.",
        f"- False refusals: {_pct(rep['false_refusal_rate'])}. Target 0 with upper bound at most 0.25%: {yes[t['zero_false_refusals_upper_le_0_25pct']]}.",
        f"- Crashes (no verdict): {len(rep['crashes'])}. Target 0: {yes[t['zero_crashes']]}.",
        f"- Confirmed refusals: {len(rep['confirmed_refusals'])}, of which {rep['encoding_refusals']} are input that is not UTF-8 (refused because it could not be audited). Files refused for rows with extra fields or broken quoting: {rep['ragged_refusals']}; for using another delimiter than the comma tried: {rep['delimiter_refusals']}.",
        f"- All `TIER_3` refusals, confirmed or not: {_pct(rep['refusal_rate'])}.",
        f"- `TIER_2` flags by finding: {', '.join(f'{k} {v}' for k, v in sorted(rep['tier2_by_detector'].items())) or 'none'}.",
        "",
    ]
    if rep["false_refusals"]:
        L += ["False refusals (each needs an explanation from the raw file):", ""]
        L += [f"- {r['source']} `{r['source_id']}`: fired {[x[0] for x in r['fired']]}; raw check {r['raw_check']}" for r in rep["false_refusals"]]
        L.append("")
    if rep["crashes"]:
        L += ["Crashes:", ""] + [f"- {c['source']} `{c['source_id']}`: {c['outcome']} {c.get('detail') or ''}" for c in rep["crashes"]] + [""]
    L += [
        "## Detection of injected pathologies on fresh backgrounds",
        "",
        "| Pathology | Applies | 2.7.0 detected | 2.8.0 detected | Lost | Lost where 2.7.0 fired on the background | Gained |",
        "|---|---|---|---|---|---|---|",
    ]
    for p in rep["detection"].values():
        L.append(f"| {p['name']} (`{p['detector']}`) | {p['applicable']} | {_pct(p['before'])} | {_pct(p['after'])} | {len(p['lost'])} | {len(p['lost_where_2_7_0_fired_on_background'])} | {p['gained']} |")
    L += ["", f"No lost detection: {yes[t['no_lost_detection']]}.", ""]
    for p in rep["detection"].values():
        for x in p["lost"]:
            L.append(f"- Lost ({p['name']}): {x['source']} `{x['source_id']}`, column `{x['column']}`; 2.8.0 fired {x['after_fired']}.")
        for x in p["lost_where_2_7_0_fired_on_background"]:
            L.append(f"- Not counted ({p['name']}, 2.7.0 fired on the background): {x['source']} `{x['source_id']}`.")
    return "\n".join(L) + "\n"


def render_replay_md(rep: dict[str, Any]) -> str:
    head, rest = render_md(rep).split("\n", 1)
    return (
        head.replace("fresh held-out evaluation", "in-sample replay")
        + "\n\n**In-sample.** The fixes were made from these files, so this shows what they do on the known "
        "cases. It is not an accuracy result; the held-out result is `rung3b-report.md`.\n"
        + rest.replace("fresh backgrounds", "the same backgrounds")
    )


def main(argv: list[str]) -> int:
    replay = "replay" in argv[1:]
    rep = build_report(R3 / "replay" if replay else R3 / "results")
    md, out_json, out_md = render_md(rep), R3 / "report.json", REPORT_MD
    if replay:
        md = render_replay_md(rep)
        out_json, out_md = R3 / "replay" / "report.json", ROOT / "docs" / "validation" / "rung3b-replay-report.md"
    out_json.write_text(json.dumps(rep, indent=1) + "\n", encoding="utf-8")
    out_md.write_text(md, encoding="utf-8")
    print(json.dumps({"verdicts": rep["verdicts"], "false_refusals": rep["false_refusal_rate"], "crashes": len(rep["crashes"]), "targets": rep["targets"]}))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
