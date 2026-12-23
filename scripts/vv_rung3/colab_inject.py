"""Rung 3a: detection on real backgrounds before and after the 2.8.0 fixes. Runs on a fresh Colab VM.

Usage: python colab_inject.py <before SHA> <after SHA> <shard index> <shard count> [<manifest SHA> <manifest path>]

Rung 3a reads benchmarks/heldout/manifest.json at the before SHA. Rung 3b passes the SHA and
path of its own manifest (benchmarks/heldout_r3/manifest.json); every frozen non-zip file
without ground truth is run. Each original also gets `raw_check`, the counts the rung-3b
protocol uses to confirm a refusal, computed without SilentDrift.

See docs/validation/rung3-injection-protocol.md. For each frozen rung-2 file: download and check
its SHA-256, build the background and the injected variants, then run every variant through
`silentdrift validate` under both versions (each installed from GitHub into its own folder and
run in its own worker process). Prints one `FILE <gzip+base64 JSON>` line per file as it finishes, then a `HEADER` line and `SHARD_END`,
so a run cut short still keeps the files it finished.
"""

from __future__ import annotations

import base64
import datetime
import gzip
import hashlib
import io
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
BACKGROUND_CELLS = 2_000_000
BATCH = 6
MIN_ROWS = 50
WORK = Path(tempfile.gettempdir()) / "sd_rung3a"
TIMEOUT_S = 600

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

    # Header copies after every 526th row and empty rows after every 345th, placed by sort key.
    if n >= 1052:
        hdr_at = [i + 0.25 for i in range(525, n, 526)]
        blank_at = [i + 0.5 for i in range(344, n, 345)]
    else:
        hdr_at = [n // 3 + 0.25]
        blank_at = [(2 * n) // 3 + 0.5]
    body = df.with_columns(pl.int_range(0, n).cast(pl.Float64).alias("__o"))
    headers = pl.DataFrame({c: [c] * len(hdr_at) for c in cols}, schema={c: pl.String for c in cols}).with_columns(
        pl.Series("__o", hdr_at, dtype=pl.Float64)
    )
    blanks = pl.DataFrame({c: [None] * len(blank_at) for c in cols}, schema={c: pl.String for c in cols}).with_columns(
        pl.Series("__o", blank_at, dtype=pl.Float64)
    )
    p4 = pl.concat([body, headers, blanks], how="vertical").sort("__o").drop("__o")
    write("p4", p4, None)
    return out


def load_background(path: Path, fmt: str) -> Any:
    import polars as pl

    if fmt == "parquet":
        schema = pl.read_parquet_schema(path)
        keep = [c for c, t in schema.items() if not isinstance(t, (pl.List, pl.Struct, pl.Array, pl.Binary))]
        rows = max(100, min(BACKGROUND_ROWS, BACKGROUND_CELLS // max(len(keep), 1)))
        df = pl.read_parquet(path, columns=keep, n_rows=rows)
        return df.select([pl.col(c).cast(pl.String) for c in keep])
    head = pl.read_csv(path, infer_schema=False, n_rows=1, null_values=[""])
    rows = max(100, min(BACKGROUND_ROWS, BACKGROUND_CELLS // max(len(head.columns), 1)))
    return pl.read_csv(path, infer_schema=False, n_rows=rows, null_values=[""])


MISSING_TOKENS = {"", "nan", "null"}


def raw_check(path: Path, fmt: str) -> dict[str, Any]:
    """Raw-file evidence for adjudication (rung-3b protocol), without SilentDrift.

    header_equal_rows: data rows equal to the header (case and spaces ignored).
    interior_missing_rows: rows between records whose cells are all empty or NaN/NULL/null.
    not_utf8: strict UTF-8 decode fails. ragged_rows: rows with more fields than the first row.
    """
    import csv

    if fmt == "parquet":
        return {"format": "parquet"}
    data = path.read_bytes()
    try:
        text = data.decode("utf-8")
        not_utf8 = False
    except UnicodeDecodeError:
        text = data.decode("utf-8", errors="replace")
        not_utf8 = True
    # Only real line ends split rows: str.splitlines() would also split on form feeds and U+2028.
    csv.field_size_limit(2**31 - 1)
    rows = list(csv.reader(io.StringIO(text, newline="")))
    while rows and all(c.strip() == "" for c in rows[-1]):
        rows.pop()
    header = [c.strip().lower() for c in rows[0]] if rows else []
    header_equal = missing = ragged = 0
    for r in rows[1:]:
        cells = [c.strip() for c in r]
        if [c.lower() for c in cells] == header:
            header_equal += 1
        elif all(c.lower() in MISSING_TOKENS for c in cells):
            missing += 1
        if len(r) > len(header):
            ragged += 1
    return {
        "header_equal_rows": header_equal,
        "interior_missing_rows": missing,
        "not_utf8": not_utf8,
        "ragged_rows": ragged,
    }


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
        out["raw_check"] = raw_check(orig, rec["format"])
    except Exception as exc:  # noqa: BLE001
        out["raw_check"] = {"error": type(exc).__name__}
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
    """Run a batch in one worker. If it dies or hangs, run each file alone, 600 s each."""
    try:
        return _run_worker(target, jobs, tag, TIMEOUT_S * 2)
    except (subprocess.TimeoutExpired, subprocess.CalledProcessError):
        pass
    merged: dict[str, Any] = {"version": None, "results": {}}
    for key, path in jobs.items():
        try:
            one = _run_worker(target, {key: path}, tag, TIMEOUT_S)
            merged["version"] = one["version"]
            merged["results"].update(one["results"])
        except subprocess.TimeoutExpired:
            merged["results"][key] = {"outcome": "timeout", "detail": f"over {TIMEOUT_S} s"}
        except subprocess.CalledProcessError as exc:
            merged["results"][key] = {"outcome": "crash", "detail": f"worker exit {exc.returncode}"}
    return merged


def _run_worker(target: Path, jobs: dict[str, str], tag: str, timeout: float) -> dict[str, Any]:
    jobs_file = WORK / f"jobs_{tag}.json"
    out_file = WORK / f"out_{tag}.json"
    jobs_file.write_text(json.dumps(jobs))
    worker = WORK / "worker.py"
    worker.write_text(WORKER)
    env = {**os.environ, "PYTHONPATH": str(target)}
    subprocess.run([sys.executable, str(worker), str(jobs_file), str(out_file)], env=env, check=True, timeout=timeout)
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
    man_sha = argv[5] if len(argv) > 6 else before
    man_path = argv[6] if len(argv) > 6 else "benchmarks/heldout/manifest.json"
    raw = fetch(f"https://raw.githubusercontent.com/{REPO}/{man_sha}/{man_path}")
    manifest = json.loads(raw)
    todo = [
        r
        for r in manifest["files"]
        if r.get("frozen") and r["format"] != "zip" and r["source"] not in ("raha", "rein") and not r.get("ground_truth")
    ]
    todo = [r for i, r in enumerate(todo) if i % shards == shard]
    print(f"rung3a shard={shard}/{shards} n={len(todo)} manifest_sha256={hashlib.sha256(raw).hexdigest()}", flush=True)
    t0 = time.perf_counter()
    header = {
        "before_sha": before,
        "after_sha": after,
        "manifest_sha256": hashlib.sha256(raw).hexdigest(),
        "shard": shard,
        "shards": shards,
        "python": sys.version.split()[0],
    }
    versions: dict[str, str] = {}
    for start in range(0, len(todo), BATCH):
        batch = todo[start : start + BATCH]
        with ThreadPoolExecutor(max_workers=BATCH) as pool:
            prepared = list(pool.map(prepare, batch))
        jobs = {f"{i}:{name}": v["path"] for i, p in enumerate(prepared) for name, v in p["jobs"].items()}
        res_before = run_version(sd_before, jobs, "before")
        res_after = run_version(sd_after, jobs, "after")
        versions = {
            "before_version": res_before["version"] or versions.get("before_version", ""),
            "after_version": res_after["version"] or versions.get("after_version", ""),
        }
        for i, p in enumerate(prepared):
            variants = {}
            for name, v in p.pop("jobs").items():
                variants[name] = {
                    "column": v["column"],
                    "before": res_before["results"].get(f"{i}:{name}"),
                    "after": res_after["results"].get(f"{i}:{name}"),
                }
            rec = {**p, "variants": variants, **versions}
            print("FILE " + base64.b64encode(gzip.compress(json.dumps(rec).encode())).decode(), flush=True)
        for d in WORK.iterdir():
            if d.is_dir() and not d.name.startswith("sd_"):
                shutil.rmtree(d, ignore_errors=True)
        print(f"progress {min(start + BATCH, len(todo))}/{len(todo)} {time.perf_counter() - t0:.0f}s", flush=True)
    print("HEADER " + json.dumps({**header, **versions}), flush=True)
    print(f"done in {time.perf_counter() - t0:.0f}s", flush=True)
    print("SHARD_END", flush=True)
    time.sleep(5)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
