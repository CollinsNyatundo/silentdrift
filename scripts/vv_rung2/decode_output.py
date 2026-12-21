"""Decode a gzip+base64 block printed by colab_freeze.py or colab_run.py.

Usage: python decode_output.py <colab stdout file> <MANIFEST|RESULTS> <out.json>
"""

from __future__ import annotations

import base64
import gzip
import json
import sys
from pathlib import Path


def main(argv: list[str]) -> int:
    lines = Path(argv[1]).read_text(encoding="utf-8", errors="replace").splitlines()
    tag = argv[2]
    start = lines.index(f"{tag}_BEGIN")
    end = lines.index(f"{tag}_END", start)
    blob = "".join(line.strip() for line in lines[start + 1 : end])
    data = json.loads(gzip.decompress(base64.b64decode(blob)))
    Path(argv[3]).write_text(json.dumps(data, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"wrote {argv[3]}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
