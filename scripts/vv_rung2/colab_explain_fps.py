"""Describe the raw data behind each rung-2 false positive. Runs on a fresh Colab VM.

Does not import SilentDrift. For each file in the JSON list given as argv[1] (base64 JSON):
row count, and for every column named by a fired detector: NULL/empty count, distinct
non-empty values, whether non-empty values are unique, and the day-of-month spread when
the column parses as dates. Also lists rows whose every cell is empty or a NULL token.
"""

from __future__ import annotations

import base64
import csv
import hashlib
import io
import json
import sys
import time
import urllib.request
from collections import Counter
from datetime import datetime

NULLS = {"", "null", "nan"}
FORMATS = ("%Y-%m-%d", "%m/%d/%Y", "%Y-%m-%dT%H:%M:%S", "%m/%d/%Y %H:%M:%S", "%m/%d/%Y %I:%M:%S %p", "%Y-%m-%d %H:%M:%S")


def day_of(value: str) -> int | None:
    for fmt in FORMATS:
        try:
            return datetime.strptime(value.strip(), fmt).day
        except ValueError:
            continue
    return None


def main() -> int:
    items = json.loads(base64.b64decode(sys.argv[1]))
    for it in items:
        body = urllib.request.urlopen(urllib.request.Request(it["url"], headers={"User-Agent": "x"}), timeout=300).read()
        out: dict[str, object] = {"source_id": it["source_id"], "sha256_match": hashlib.sha256(body).hexdigest() == it["sha256"]}
        rows = list(csv.reader(io.StringIO(body.decode("utf-8", errors="replace"))))
        header, data = rows[0], rows[1:]
        out["rows"] = len(data)
        out["columns"] = len(header)
        null_rows = [i + 2 for i, r in enumerate(data) if r and all(c.strip().lower() in NULLS for c in r)]
        empty_rows = [i + 2 for i, r in enumerate(data) if not r or all(not c.strip() for c in r)]
        out["all_null_token_rows(line numbers)"] = null_rows[:10]
        out["all_empty_rows(line numbers)"] = empty_rows[:10]
        if null_rows:
            out["first_all_null_row"] = data[null_rows[0] - 2][:12]
        for col in it["cols"]:
            if col not in header:
                out[col] = "column not found"
                continue
            j = header.index(col)
            vals = [r[j] if j < len(r) else "" for r in data]
            nonempty = [v for v in vals if v.strip().lower() not in NULLS]
            days = Counter(d for d in (day_of(v) for v in nonempty) if d is not None)
            out[col] = {
                "null_or_empty": len(vals) - len(nonempty),
                "distinct_nonempty": len(set(nonempty)),
                "nonempty_unique": len(set(nonempty)) == len(nonempty),
                "sample": nonempty[:5],
                "day_of_month_top": days.most_common(4),
                "parsed_dates": sum(days.values()),
            }
        unique_cols = [h for k, h in enumerate(header) if len({r[k] for r in data if k < len(r)}) == len(data)]
        out["fully_unique_columns"] = unique_cols[:8]
        print(json.dumps(out, ensure_ascii=False), flush=True)
    time.sleep(5)  # let the Colab CLI drain stdout before it prints its own shutdown lines
    return 0


if __name__ == "__main__":
    sys.exit(main())
