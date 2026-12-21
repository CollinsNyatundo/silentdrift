"""Rung 3a: detection on real backgrounds before and after the 2.8.0 fixes. Runs on a fresh Colab VM.

Usage: python colab_inject.py <before SHA> <after SHA> <shard index> <shard count>

See docs/validation/rung3-injection-protocol.md. For each frozen rung-2 file: download and check
its SHA-256, build the background and the injected variants, then run every variant through
`silentdrift validate` under both versions (each installed from GitHub into its own folder and
run in its own worker process). Prints results as gzip+base64 between RESULTS_BEGIN / RESULTS_END.
"""

from __future__ import annotations

import base64
import datetime
import gzip
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

REPO = "CollinsNyatundo/silentdrift"
UA = {"User-Agent": "silentdrift-heldout-run/1.0"}
BACKGROUND_ROWS = 50_000
MIN_ROWS = 50
WORK = Path(tempfile.gettempdir()) / "sd_rung3a"

WORKER = r'''
import contextlib, io, json, sys, time
from silentdrift import __version__
from silentdrift.cli import main
jobs = json.load(open(sys.argv[1]))
out = {"version": __version__, "results": {}}
for key, path in jobs.items():
    buf = io.StringIO()
    t0 = time.perf_counter()
    try:
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(io.StringIO()) as err:
            code = main(["validate", path])
    except BaseException as exc:  # noqa: BLE001
        out["results"][key] = {"outcome": "crash", "detail": f"{type(exc).__name__}: {str(exc)[:200]}"}
        continue
    text = buf.getvalue()
    try:
        receipt = json.loads(text[text.index("{"):])
    except ValueError:
        out["results"][key] = {"outcome": "read_error", "exit_code": code, "detail": err.getvalue()[-300:]}
        continue
    out["results"][key] = {
        "outcome": "verdict",
        "tier": receipt["adjudication_tier"],
        "rows": receipt.get("row_count"),
        "id_col": (receipt.get("resolved_columns") or {}).get("id_col"),
        "date_col": (receipt.get("resolved_columns") or {}).get("date_col"),
        "price_col": (receipt.get("resolved_columns") or {}).get("price_col"),
        "fired": [[f["detector"], f["category"], f["severity"]] for f in receipt["findings"] if f.get("triggered")],
        "elapsed_s": round(time.perf_counter() - t0, 3),
    }
json.dump(out, open(sys.argv[2], "w"))
'''


def fetch(url: str) -> bytes:
    with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=300) as resp:
        return bytes(resp.read())


# --------------------------------------------------------------------------- injections (mutator rules)


def _int_to_ddmmyy_or_null(order_id: int) -> str:
    s = f"{order_id:06d}"[-6:]
    dd, mm, yy = int(s[0:2]), int(s[2:4]), int(s[4:6])
    year = 2000 + yy if yy <= 49 else 1900 + yy
    try:
        return datetime.date(year, mm, dd).isoformat()
    except ValueError:
        return ""


_DATE_RE = re.compile(r"^(\d{4})-(\d{2})-(\d{2})")
_FLOAT_RE = re.compile(r"^-?\d+\.\d+$")


def _swap(v: str | None) -> str | None:
    if v is None:
        return v
    m = _DATE_RE.match(v)
    if not m or not 2001 <= int(m.group(1)) <= 2031:
        return v
    y, mo, d = int(m.group(1)), m.group(2), int(m.group(3))
    return f"{2000 + d:04d}-{mo}-{y - 2000:02d}{v[10:]}"


def build_variants(df: Any, out_dir: Path) -> dict[str, Any]:
    """Write background and injected CSVs; return {name: {"path":..., "column":...}}."""
    import numpy as np
    import polars as pl

    cols = df.columns
    out: dict[str, Any] = {}

    def write(name: str, frame: Any, column: str | None) -> None:
        path = out_dir / f"{name}.csv"
        frame.write_csv(path)
        out[name] = {"path": str(path), "column": column}

    write("background", df, None)
    n = len(df)
    if n < 10:
        return out

    best_date, best_n = None, 0
    for c in cols:
        s = df[c].drop_nulls()
        hits = int(
            s.str.extract(r"^(\d{4})-\d{2}-\d{2}", 1).cast(pl.Int32, strict=False).is_between(2001, 2031).sum()
        )
        if hits > best_n:
            best_date, best_n = c, hits
    if best_date is not None and best_n >= MIN_ROWS:
        write("p1", df.with_columns(pl.col(best_date).map_elements(_swap, return_dtype=pl.String)), best_date)

    key_cols = [
        c
        for c in cols
        if n >= MIN_ROWS
        and df[c].null_count() == 0
        and bool(df[c].str.contains(r"^\d{1,18}$").all())
        and df[c].n_unique() == n
    ]
    key_cols.sort(key=lambda c: 0 if "id" in c.lower() else 1)
    if key_cols:
        k = key_cols[0]
        write(
            "p2",
            df.with_columns(pl.col(k).map_elements(lambda v: _int_to_ddmmyy_or_null(int(v)), return_dtype=pl.String)),
            k,
        )

    for c in cols:
        s = df[c].drop_nulls()
        hits = int(s.str.contains(_FLOAT_RE.pattern).sum())
        if hits >= MIN_ROWS and hits >= 0.9 * len(s):

            def f32(v: str | None) -> str | None:
                if v is None or not _FLOAT_RE.match(v):
                    return v
                return repr(float(np.float32(float(v))))

            write("p3", df.with_columns(pl.col(c).map_elements(f32, return_dtype=pl.String)), c)
            break

    rows = df.rows()
    header = tuple(cols)
    blank = tuple([None] * len(cols))
    injected: list[tuple[Any, ...]] = []
    if n >= 1052:
        for i, r in enumerate(rows):
            injected.append(r)
            if (i + 1) % 526 == 0:
                injected.append(header)
            if (i + 1) % 345 == 0:
                injected.append(blank)
    else:
        for i, r in enumerate(rows):
            injected.append(r)
            if i == n // 3:
                injected.append(header)
            if i == (2 * n) // 3:
                injected.append(blank)
    p4 = pl.DataFrame(injected, schema=[(c, pl.String) for c in cols], orient="row")
    write("p4", p4, None)
    return out


def load_background(path: Path, fmt: str) -> Any:
    import polars as pl

    if fmt == "parquet":
        df = pl.read_parquet(path, n_rows=BACKGROUND_ROWS)
        keep = [c for c, t in df.schema.items() if not isinstance(t, (pl.List, pl.Struct, pl.Array, pl.Binary))]
        return df.select([pl.col(c).cast(pl.String) for c in keep])
    return pl.read_csv(path, infer_schema=False, n_rows=BACKGROUND_ROWS, null_values=[""])


def prepare(rec: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {k: rec.get(k) for k in ("source", "source_id", "sha256", "format")}
    try:
        body = fetch(rec["url"])
    except Exception as exc:  # noqa: BLE001
        return {**out, "outcome": "download_failed", "detail": type(exc).__name__, "jobs": {}}
    if hashlib.sha256(body).hexdigest() != rec["sha256"]:
        return {**out, "outcome": "changed_since_freeze", "jobs": {}}
    d = WORK / rec["sha256"][:16]
    d.mkdir(parents=True, exist_ok=True)
    orig = d / ("original.parquet" if rec["format"] == "parquet" else "original.csv")
    orig.write_bytes(body)
    jobs = {"original": {"path": str(orig), "column": None}}
    try:
        jobs.update(build_variants(load_background(orig, rec["format"]), d))
        status = "ok"
    except Exception as exc:  # noqa: BLE001
        status = f"no_background: {type(exc).__name__}: {str(exc)[:120]}"
    return {**out, "outcome": "prepared", "background": status, "jobs": jobs}


def install(sha: str, target: Path) -> None:
    subprocess.run(
        [sys.executable, "-m", "pip", "install", "-q", "--no-deps", "--target", str(target),
         f"silentdrift @ git+https://github.com/{REPO}@{sha}"],
        check=True,
    )


def run_version(target: Path, jobs: dict[str, str], tag: str) -> dict[str, Any]:
    jobs_file = WORK / f"jobs_{tag}.json"
    out_file = WORK / f"out_{tag}.json"
    jobs_file.write_text(json.dumps(jobs))
    worker = WORK / "worker.py"
    worker.write_text(WORKER)
    env = {**os.environ, "PYTHONPATH": str(target)}
    subprocess.run([sys.executable, str(worker), str(jobs_file), str(out_file)], env=env, check=True)
    return dict(json.loads(out_file.read_text()))


def main(argv: list[str]) -> int:
    before, after, shard, shards = argv[1], argv[2], int(argv[3]), int(argv[4])
    shutil.rmtree(WORK, ignore_errors=True)
    WORK.mkdir(parents=True)
    # Dependencies once, from the after version; both versions then load from their own folders.
    subprocess.run([sys.executable, "-m", "pip", "install", "-q", f"silentdrift @ git+https://github.com/{REPO}@{after}"], check=True)
    sd_before, sd_after = WORK / "sd_before", WORK / "sd_after"
    install(before, sd_before)
    install(after, sd_after)
    raw = fetch(f"https://raw.githubusercontent.com/{REPO}/{before}/benchmarks/heldout/manifest.json")
    manifest = json.loads(raw)
    todo = [r for r in manifest["files"] if r.get("frozen") and r["format"] != "zip" and r["source"] in ("openml", "datagov", "uci")]
    todo = [r for i, r in enumerate(todo) if i % shards == shard]
    print(f"rung3a shard={shard}/{shards} n={len(todo)} manifest_sha256={hashlib.sha256(raw).hexdigest()}", flush=True)
    t0 = time.perf_counter()
    with ThreadPoolExecutor(max_workers=8) as pool:
        prepared = list(pool.map(prepare, todo))
    print(f"prepared in {time.perf_counter() - t0:.0f}s", flush=True)
    jobs = {f"{i}:{name}": v["path"] for i, p in enumerate(prepared) for name, v in p["jobs"].items()}
    res_before = run_version(sd_before, jobs, "before")
    res_after = run_version(sd_after, jobs, "after")
    files = []
    for i, p in enumerate(prepared):
        variants = {}
        for name, v in p.pop("jobs").items():
            variants[name] = {
                "column": v["column"],
                "before": res_before["results"].get(f"{i}:{name}"),
                "after": res_after["results"].get(f"{i}:{name}"),
            }
        files.append({**p, "variants": variants})
    payload = {
        "before_sha": before,
        "after_sha": after,
        "before_version": res_before["version"],
        "after_version": res_after["version"],
        "manifest_sha256": hashlib.sha256(raw).hexdigest(),
        "shard": shard,
        "shards": shards,
        "python": sys.version.split()[0],
        "files": files,
    }
    print(f"done in {time.perf_counter() - t0:.0f}s", flush=True)
    blob = base64.b64encode(gzip.compress(json.dumps(payload).encode())).decode()
    print("RESULTS_BEGIN")
    for k in range(0, len(blob), 4000):
        print(blob[k : k + 4000])
    print("RESULTS_END", flush=True)
    time.sleep(5)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
