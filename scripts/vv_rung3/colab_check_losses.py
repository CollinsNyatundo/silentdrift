"""Why the replay lost detections, and what is left of the false refusals. Runs on a Colab VM.

Usage: python colab_check_losses.py <SHA holding the replay reports> <SilentDrift SHA under test>

For every detection listed as lost in benchmarks/heldout_r3/replay/report.json and
benchmarks/heldout/rung3a/run4/report.json, and every false refusal left in the replay: download the
file, check its SHA-256, rebuild the same injection (colab_inject.py) and print SilentDrift's
summaries, which hold column names and counts but no cell contents. The injected key column is
also counted here without SilentDrift: rows, empty cells and ISO dates.
"""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import re
import subprocess
import sys
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from typing import Any

BASE = "https://raw.githubusercontent.com/CollinsNyatundo/silentdrift"
ISO = r"^\d{4}-\d{2}-\d{2}$"


def get(url: str) -> bytes:
    with urllib.request.urlopen(url, timeout=120) as resp:
        return bytes(resp.read())


def main(argv: list[str]) -> int:
    sha, under_test = argv[1], argv[2]
    subprocess.run([sys.executable, "-m", "pip", "install", "-q", f"silentdrift @ git+https://github.com/CollinsNyatundo/silentdrift@{under_test}"], check=True)
    import polars as pl

    from silentdrift.cli import main as cli

    with open("/tmp/colab_inject.py", "wb") as fh:
        fh.write(get(f"{BASE}/{sha}/scripts/vv_rung3/colab_inject.py"))
    spec = importlib.util.spec_from_file_location("colab_inject", "/tmp/colab_inject.py")
    assert spec is not None and spec.loader is not None
    inj = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(inj)
    inj.WORK.mkdir(parents=True, exist_ok=True)

    todo: list[tuple[str, str, dict[str, Any]]] = []
    r3 = json.loads(get(f"{BASE}/{sha}/benchmarks/heldout_r3/replay/report.json"))
    r4 = json.loads(get(f"{BASE}/{sha}/benchmarks/heldout/rung3a/run4/report.json"))
    recs = {
        (r["source"], r["source_id"]): r
        for n in ("heldout/manifest.json", "heldout_r3/manifest.json", "heldout_r3/manifest_topup.json")
        for r in json.loads(get(f"{BASE}/{sha}/benchmarks/{n}"))["files"]
        if r.get("frozen")
    }
    for x in r3["false_refusals"]:
        todo.append(("false_refusal", "original", x))
    # Real files whose swap finding was only flagged: the one group the clock-time rule can change.
    for i in ("477a46ed-4c31-42e4-b591-a598f7ab5fe6", "ea67b5df-7163-45ff-8306-b901e6b0cc2a"):
        todo.append(("flagged_swap", "original", {"source": next(s for s, j in recs if j == i), "source_id": i}))
    for name, block in (("r3b", r3["detection"]), ("r3a", r4["pathology"])):
        for key, p in block.items():
            for x in p["lost"] + p.get("lost_where_2_7_0_fired_on_background", []):
                todo.append((f"lost_{name}", key, x))
    print(f"n={len(todo)}", flush=True)

    def prep(item: tuple[str, str, dict[str, Any]]) -> dict[str, Any]:
        return dict(inj.prepare(recs[(item[2]["source"], item[2]["source_id"])]))

    with ThreadPoolExecutor(max_workers=6) as pool:
        for (kind, variant, x), p in zip(todo, pool.map(prep, todo)):
            out: dict[str, Any] = {"kind": kind, "variant": variant, "source": x["source"], "source_id": x["source_id"], "outcome": p["outcome"]}
            job = p.get("jobs", {}).get(variant)
            if job:
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(io.StringIO()):
                    cli(["validate", job["path"]])
                text = buf.getvalue()
                rec = json.loads(text[text.index("{"):]) if "{" in text else {"adjudication_tier": None, "findings": []}
                out["tier"] = rec["adjudication_tier"]
                out["guessed_key"] = (rec.get("resolved_columns") or {}).get("id_col")
                out["fired"] = [[f["detector"], f["severity"], re.sub(r"\s+", " ", f["summary"])[:300]] for f in rec["findings"] if f["triggered"]]
                if variant == "p2":
                    col = pl.read_csv(job["path"], infer_schema=False, columns=[job["column"]])[job["column"]].fill_null("")
                    out["injected"] = {"column": job["column"], "rows": len(col), "empty": int((col.str.strip_chars() == "").sum()), "iso_dates": int(col.str.contains(ISO).sum())}
            print("LOSS " + json.dumps(out), flush=True)
    print("CHECK_END", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
