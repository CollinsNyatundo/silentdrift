"""Rung 3b diagnosis: raw-file evidence for every false refusal and crash. Runs on a Colab VM.

Usage: python colab_explain_3b.py <SHA holding report.json and manifests> <SilentDrift SHA under test>

For each file listed in benchmarks/heldout_r3/report.json: download it, check its SHA-256, describe
the raw rows with the Python csv module only, then run SilentDrift once to record what it said.
Prints one `FILE <gzip+base64 JSON>` line per file. No rate changes here: this only explains causes.
"""

from __future__ import annotations

import base64
import contextlib
import csv
import gzip
import hashlib
import io
import json
import re
import subprocess
import sys
import tempfile
import urllib.request
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

REPO = "CollinsNyatundo/silentdrift"
UA = {"User-Agent": "silentdrift-heldout-run/1.0"}
MISSING = {"", "nan", "null"}
ISO = re.compile(r"^\d{4}-\d{2}-\d{2}")


def fetch(url: str) -> bytes:
    with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=300) as resp:
        return bytes(resp.read())


def cut(cells: list[str], n: int = 10) -> list[str]:
    return [c.strip()[:40] for c in cells[:n]]


def describe(body: bytes, id_col: str | None, date_col: str | None) -> dict[str, Any]:
    enc = "utf-16" if body[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig"
    text = body.decode(enc, errors="replace")
    csv.field_size_limit(2**31 - 1)
    rows = list(csv.reader(io.StringIO(text, newline="")))
    out: dict[str, Any] = {"encoding": enc, "bytes": len(body), "head": text[:300], "tail": text[-160:], "odd_quotes": text.count('"') % 2 == 1}
    out["widths"] = Counter(len(r) for r in rows).most_common(4)
    while rows and not rows[-1]:
        rows.pop()
    header, data = (rows[0], rows[1:]) if rows else ([], [])
    names = [h.strip() for h in header]
    missing = [i for i, r in enumerate(data) if all(c.strip().lower() in MISSING for c in r)]
    trailing = 0
    while trailing < len(missing) and missing[-1 - trailing] == len(data) - 1 - trailing:
        trailing += 1
    partial = []
    for i, r in enumerate(data):
        hits = [names[j] for j, c in enumerate(r[: len(names)]) if c.strip() and c.strip() == names[j]]
        if len(hits) >= 2 or (len(names) == 1 and hits):
            partial.append((i, hits))
    out |= {
        "n_cols": len(names),
        "header": cut(names),
        "empty_names": sum(1 for h in names if not h),
        "n_data_rows": len(data),
        "trailing_missing_rows": trailing,
        "interior_missing_rows": len(missing) - trailing,
        "interior_missing_at": missing[: min(5, len(missing) - trailing)],
        "partial_header_rows": len(partial),
        "partial_header_examples": [{"row": i, "cells": cut(h)} for i, h in partial[:3]],
        "first_rows": [cut(r) for r in data[:2]],
    }
    core = data[: len(data) - trailing]

    def column(name: str | None) -> list[str] | None:
        if name is None:
            return None
        idx = next((j for j, h in enumerate(header) if h == name or h.strip() == name.strip()), None)
        return None if idx is None else [r[idx].strip() if idx < len(r) else "" for r in core]

    ids = column(id_col)
    if ids is not None:
        filled = [v for v in ids if v.lower() not in MISSING]
        plain = [v for v in filled if not ISO.match(v)]
        unique_cols = []
        for j, h in enumerate(names):
            vals = [r[j].strip() if j < len(r) else "" for r in core]
            if vals and all(vals) and len(set(vals)) == len(vals):
                unique_cols.append(h[:40])
        out["key"] = {
            "column": id_col, "rows": len(ids), "empty": len(ids) - len(filled), "iso_dates": len(filled) - len(plain),
            "filled": len(plain), "distinct_filled": len(set(plain)), "sample": sorted(set(plain))[:5],
            "unique_full_columns": unique_cols[:6],
        }
    dates = column(date_col)
    if dates is not None:
        iso = [v for v in dates if ISO.match(v)]
        out["date"] = {
            "column": date_col, "iso": len(iso), "years": sorted({v[:4] for v in iso})[:3] + sorted({v[:4] for v in iso})[-2:],
            "n_years": len({v[:4] for v in iso}), "days": Counter(v[8:10] for v in iso).most_common(4),
            "months": Counter(v[5:7] for v in iso).most_common(3), "sample": iso[:4],
        }
    return out


def main(argv: list[str]) -> int:
    sha, under_test = argv[1], argv[2]
    base = f"https://raw.githubusercontent.com/{REPO}/{sha}/benchmarks/heldout_r3"
    report = json.loads(fetch(f"{base}/report.json"))
    recs = {
        (r["source"], r["source_id"]): r
        for n in ("manifest.json", "manifest_topup.json")
        for r in json.loads(fetch(f"{base}/{n}"))["files"]
        if r["frozen"]
    }
    todo = [("false_refusal", r) for r in report["false_refusals"]] + [("crash", r) for r in report["crashes"]]
    subprocess.run([sys.executable, "-m", "pip", "install", "-q", f"silentdrift @ git+https://github.com/{REPO}@{under_test}"], check=True)
    from silentdrift.cli import main as cli

    tmp = Path(tempfile.mkdtemp())

    def get(item: tuple[str, dict[str, Any]]) -> tuple[str, dict[str, Any], bytes | None]:
        kind, r = item
        rec = recs[(r["source"], r["source_id"])]
        try:
            body = fetch(rec["url"])
        except Exception:  # noqa: BLE001
            return kind, rec, None
        return kind, rec, body if hashlib.sha256(body).hexdigest() == rec["sha256"] else None

    print(f"n={len(todo)}", flush=True)
    with ThreadPoolExecutor(max_workers=8) as pool:
        for kind, rec, body in pool.map(get, todo):
            out: dict[str, Any] = {"kind": kind, **{k: rec[k] for k in ("source", "source_id", "title", "sha256")}}
            if body is None:
                out["outcome"] = "not_available_or_changed"
            else:
                path = tmp / "f.csv"
                path.write_bytes(body)
                buf, err = io.StringIO(), io.StringIO()
                with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(err):
                    cli(["validate", str(path)])
                text = buf.getvalue()
                cols: dict[str, Any] = {}
                if "{" in text:
                    receipt = json.loads(text[text.index("{"):])
                    cols = receipt.get("resolved_columns") or {}
                    out["tier"] = receipt["adjudication_tier"]
                    out["rows"] = receipt.get("row_count")
                    out["fired"] = [{"detector": f["detector"], "severity": f["severity"], "summary": f["summary"][:400]} for f in receipt["findings"] if f.get("triggered")]
                else:
                    out["error"] = err.getvalue()[-300:]
                try:
                    out["raw"] = describe(body, cols.get("id_col"), cols.get("date_col"))
                    out["outcome"] = "described"
                except Exception as exc:  # noqa: BLE001
                    out["outcome"] = f"describe_failed: {type(exc).__name__}: {str(exc)[:150]}"
            print("FILE " + base64.b64encode(gzip.compress(json.dumps(out).encode())).decode(), flush=True)
    print("EXPLAIN_END", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
