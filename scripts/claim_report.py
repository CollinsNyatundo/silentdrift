"""Print docs/claims/register.yaml as a Markdown table (for PR descriptions and release notes)."""

from __future__ import annotations

import sys
from collections import Counter
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent


def _cell(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")


def main() -> int:
    claims = yaml.safe_load((ROOT / "docs" / "claims" / "register.yaml").read_text(encoding="utf-8"))["claims"]
    counts = Counter(c["status"] for c in claims)
    print(", ".join(f"{n} {s}" for s, n in sorted(counts.items())) + f" ({len(claims)} claims)\n")
    print("| Claim | File | Status | Evidence | Note |")
    print("| :--- | :--- | :--- | :--- | :--- |")
    for c in claims:
        evidence = "<br>".join(f"`{e}`" for e in c["evidence"]) or "none"
        print(f"| {_cell(c['id'])} | {c['file']} | {c['status']} | {evidence} | {_cell(c.get('note', ''))} |")
    return 0


if __name__ == "__main__":
    sys.exit(main())
