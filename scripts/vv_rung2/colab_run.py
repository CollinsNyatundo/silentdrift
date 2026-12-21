"""Rung-2 run: evaluate every frozen file with `silentdrift validate`. Runs on a fresh Colab VM.

Usage: python colab_run.py <git SHA> <shard index> <shard count>
The SHA must contain benchmarks/heldout/manifest.json. SilentDrift is installed from that SHA.
Prints results as gzip+base64 between RESULTS_BEGIN / RESULTS_END markers.

`independent_check` adjudicates TIER_3 verdicts without importing SilentDrift
(see docs/validation/rung2-protocol.md, "Adjudication").
"""

from __future__ import annotations

import base64
import csv
import gzip
import hashlib
import io
import json
import subprocess
import sys
import tempfile
import time
import urllib.request
import zipfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

REPO = "CollinsNyatundo/silentdrift"
UA = {"User-Agent": "silentdrift-heldout-run/1.0"}
TIMEOUT_S = 600
_ZIP_CACHE: dict[str, bytes] = {}


def fetch(url: str) -> bytes:
    with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=300) as resp:
        return bytes(resp.read())


def file_bytes(rec: dict[str, Any]) -> bytes:
    if rec.get("archive_member_of"):
        if rec["url"] not in _ZIP_CACHE:
            _ZIP_CACHE[rec["url"]] = fetch(rec["url"])
        with zipfile.ZipFile(io.BytesIO(_ZIP_CACHE[rec["url"]])) as zf:
            return zf.read(rec["source_id"])
    return fetch(rec["url"])


def _norm(row: list[str]) -> list[str]:
    return [c.strip().lower() for c in row]


def independent_check(path: Path, fmt: str) -> dict[str, int]:
    """Count header-equal data rows and interior all-empty rows in the raw file."""
    if fmt == "parquet":
        import polars as pl  # third-party reader only; SilentDrift code is not used

        df = pl.read_parquet(path)
        str_cols = [c for c, t in df.schema.items() if t == pl.Utf8]
        header_rows = 0
        if len(str_cols) >= 2:
            mask = pl.sum_horizontal([pl.col(c).str.strip_chars().str.to_lowercase() == c.strip().lower() for c in str_cols])
            header_rows = int(df.select((mask >= 2).sum()).item())
        empty_rows = int(df.select(pl.all_horizontal(pl.all().is_null()).sum()).item())
        return {"header_equal_rows": header_rows, "interior_empty_rows": empty_rows}
    text = path.read_bytes().decode("utf-8", errors="replace")
    rows = list(csv.reader(io.StringIO(text)))
    while rows and all(not c.strip() for c in rows[-1]):
        rows.pop()  # trailing blank lines are ignored by 2.7.0
    if not rows:
        return {"header_equal_rows": 0, "interior_empty_rows": 0}
    header = _norm(rows[0])
    header_rows = sum(1 for r in rows[1:] if _norm(r) == header)
    empty_rows = sum(1 for r in rows[1:] if all(not c.strip() for c in r))
    return {"header_equal_rows": header_rows, "interior_empty_rows": empty_rows}


def evaluate(rec: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {k: rec.get(k) for k in ("source", "source_id", "sha256", "format", "ground_truth")}
    try:
        body = file_bytes(rec)
    except Exception as exc:  # noqa: BLE001
        return {**out, "outcome": "download_failed", "detail": type(exc).__name__}
    if hashlib.sha256(body).hexdigest() != rec["sha256"]:
        return {**out, "outcome": "changed_since_freeze"}
    suffix = ".parquet" if rec["format"] == "parquet" else ".csv"
    with tempfile.TemporaryDirectory() as td:
        path = Path(td) / f"data{suffix}"
        path.write_bytes(body)
        t0 = time.perf_counter()
        try:
            proc = subprocess.run(
                ["silentdrift", "validate", str(path)], capture_output=True, text=True, timeout=TIMEOUT_S, check=False
            )
        except subprocess.TimeoutExpired:
            return {**out, "outcome": "timeout", "elapsed_s": TIMEOUT_S}
        elapsed = round(time.perf_counter() - t0, 3)
        try:
            verdict = json.loads(proc.stdout)
        except json.JSONDecodeError:
            return {**out, "outcome": "read_error", "exit_code": proc.returncode, "stderr": proc.stderr[-400:], "elapsed_s": elapsed}
        fired = [
            {"detector": f["detector"], "category": f["category"], "summary": f["summary"]}
            for f in verdict.get("findings", [])
            if f.get("triggered")
        ]
        res = {
            **out,
            "outcome": "verdict",
            "tier": verdict["adjudication_tier"],
            "rows": verdict.get("row_count"),
            "fired": fired,
            "elapsed_s": elapsed,
        }
        if res["tier"] == "TIER_3_HARD_REFUSAL":
            try:
                res["independent_check"] = independent_check(path, rec["format"])
            except Exception as exc:  # noqa: BLE001
                res["independent_check"] = {"error": type(exc).__name__}
        return res


def main(argv: list[str]) -> int:
    sha, shard, shards = argv[1], int(argv[2]), int(argv[3])
    subprocess.run(
        [sys.executable, "-m", "pip", "install", "-q", f"silentdrift @ git+https://github.com/{REPO}@{sha}"], check=True
    )
    version = subprocess.run(["silentdrift", "--version"], capture_output=True, text=True, check=False).stdout.strip()
    raw = fetch(f"https://raw.githubusercontent.com/{REPO}/{sha}/benchmarks/heldout/manifest.json")
    manifest = json.loads(raw)
    todo = [r for r in manifest["files"] if r.get("frozen") and r["format"] != "zip"]
    todo = [r for i, r in enumerate(todo) if i % shards == shard]
    print(f"silentdrift {version} manifest_sha256={hashlib.sha256(raw).hexdigest()} shard={shard}/{shards} n={len(todo)}", flush=True)
    results: list[dict[str, Any]] = []
    with ThreadPoolExecutor(max_workers=2) as pool:
        for i, res in enumerate(pool.map(evaluate, todo), 1):
            results.append(res)
            print(f"{i}/{len(todo)} {res['source']} {res['outcome']} {res.get('tier', '')}", flush=True)
    payload = {
        "git_sha": sha,
        "silentdrift_version": version,
        "manifest_sha256": hashlib.sha256(raw).hexdigest(),
        "shard": shard,
        "shards": shards,
        "python": sys.version.split()[0],
        "results": results,
    }
    blob = base64.b64encode(gzip.compress(json.dumps(payload).encode())).decode()
    print("RESULTS_BEGIN")
    for i in range(0, len(blob), 4000):
        print(blob[i : i + 4000])
    print("RESULTS_END", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
