"""Decode a rung-3a Colab log into benchmarks/heldout/rung3a/shard_NN.json.

Usage: python decode_files.py <log file> <shard index> <shard count> <before sha> <after sha> <run label: run1 | run2 | run3 | run4 | r3b | r3btop | rp | rptop>
Keeps every `FILE` line, so a run cut short still contributes the files it finished.
"""

from __future__ import annotations

import base64
import gzip
import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]


REDACTED = "CSV/Parquet parse error: a field is not properly escaped (cell text removed)"


def redact(record: dict[str, Any]) -> dict[str, Any]:
    """Remove cell text that parser errors quote: some published files hold data about people."""
    for variant in (record.get("variants") or {}).values():
        for side in ("before", "after"):
            res = variant.get(side)
            if res and "not properly escaped" in (res.get("detail") or ""):
                res["detail"] = REDACTED
    if "not properly escaped" in (record.get("background") or ""):
        record["background"] = f"no_background: {REDACTED}"
    return record


def main(argv: list[str]) -> int:
    log, shard, shards, before, after, run = Path(argv[1]), int(argv[2]), int(argv[3]), argv[4], argv[5], argv[6]
    files, header = [], {}
    for line in log.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if line.startswith("FILE "):
            try:
                files.append(redact(json.loads(gzip.decompress(base64.b64decode(line[5:])))))
            except Exception:  # noqa: BLE001 - a line cut by the Colab CLI is skipped and counted
                header["undecodable_lines"] = header.get("undecodable_lines", 0) + 1
        elif line.startswith("HEADER "):
            header.update(json.loads(line[7:]))
    first = files[0] if files else {}
    out = {
        "before_sha": header.get("before_sha", before),
        "after_sha": header.get("after_sha", after),
        "before_version": header.get("before_version", first.get("before_version")),
        "after_version": header.get("after_version", first.get("after_version")),
        "manifest_sha256": header.get("manifest_sha256"),
        "shard": shard,
        "shards": shards,
        "complete": "HEADER" in log.read_text(encoding="utf-8", errors="replace"),
        "undecodable_lines": header.get("undecodable_lines", 0),
        "files": files,
    }
    if run.startswith("r3b"):
        base = ROOT / "benchmarks" / "heldout_r3" / "results"
    elif run.startswith("rp"):  # in-sample replay after the fixes; never mixed with the held-out results
        base = ROOT / "benchmarks" / "heldout_r3" / "replay"
    else:
        base = ROOT / "benchmarks" / "heldout" / "rung3a" / run
    prefix = "topup_" if run.endswith("top") else ""
    dest = base / f"{prefix}shard_{shard:02d}.json"
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(json.dumps(out, indent=1) + "\n", encoding="utf-8")
    print(f"{dest.name}: {len(files)} files, complete={out['complete']}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
