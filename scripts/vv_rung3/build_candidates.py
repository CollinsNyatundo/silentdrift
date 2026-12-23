"""Rung-3b candidate list: real CSV files from three publishers SilentDrift has never been run on.

Metadata only: this reads the catalogues' search APIs and downloads no dataset. SilentDrift is
not imported. Sources (CKAN): data.gov.uk, open.canada.ca and data.gov.au. Every dataset with a
CSV resource is listed, screened by the rung-2 rules (generated data, previously seen data), and
dropped if its URL appears in the rung-2 manifest. The pick is ordered by a hash of source and id,
not by popularity, with at most 8 datasets per publishing organisation.

Usage: python scripts/vv_rung3/build_candidates.py [topup]
Writes benchmarks/heldout_r3/candidates.json (read by scripts/vv_rung2/colab_freeze.py).
`topup` reads three more catalogues with the same rules and writes candidates_topup.json
(rung-3b protocol, amendment of 2026-12-22 after the first freeze).
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

_spec = importlib.util.spec_from_file_location(
    "rung2_build_candidates", Path(__file__).resolve().parents[1] / "vv_rung2" / "build_candidates.py"
)
assert _spec is not None and _spec.loader is not None
_rung2 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_rung2)
SYNTHETIC_RE = _rung2.SYNTHETIC_RE  # same screening rules as rung 2
SEEN_RE = _rung2.SEEN_RE

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "benchmarks" / "heldout_r3" / "candidates.json"
RUNG2_MANIFEST = ROOT / "benchmarks" / "heldout" / "manifest.json"

PORTALS = {
    "datagovuk": "https://data.gov.uk/api/action/package_search",
    "opencanada": "https://open.canada.ca/data/api/action/package_search",
    "datagovau": "https://data.gov.au/data/api/3/action/package_search",
}
TOPUP_PORTALS = {
    "datagovie": "https://data.gov.ie/api/3/action/package_search",
    "hdx": "https://data.humdata.org/api/3/action/package_search",
    "qld": "https://www.data.qld.gov.au/api/3/action/package_search",
}
TARGET_PER_PORTAL = 700
PER_ORG_CAP = 8
PAGE = 500
UA = {"User-Agent": "silentdrift-heldout-builder/1.0"}


def _get_json(url: str, attempts: int = 6) -> Any:
    """GET JSON, retrying transient failures (HTTP 429/5xx, timeouts) with backoff."""
    for attempt in range(attempts):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=120) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            if exc.code not in (429, 500, 502, 503, 504) or attempt == attempts - 1:
                raise
        except (urllib.error.URLError, TimeoutError):
            if attempt == attempts - 1:
                raise
        time.sleep(min(60, 5 * 2**attempt))
    raise RuntimeError("unreachable")


def _order_key(source: str, ident: str) -> str:
    return hashlib.sha256(f"{source}:{ident}".encode()).hexdigest()


def _screen(text: str) -> str | None:
    if SYNTHETIC_RE.search(text):
        return "synthetic_or_generated_keyword"
    if SEEN_RE.search(text):
        return "previously_seen_or_tuned"
    return None


def _text(v: Any) -> str:
    """CKAN fields can be plain strings or {lang: text} dicts (open.canada.ca)."""
    if isinstance(v, dict):
        return str(v.get("en") or next(iter(v.values()), ""))
    return str(v or "")


def collect(source: str, base: str, seen_urls: set[str]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    kept: list[dict[str, Any]] = []
    dropped: list[dict[str, Any]] = []
    start = 0
    while True:
        q = {"fq": "res_format:CSV", "rows": str(PAGE), "start": str(start), "sort": "id asc"}
        res = _get_json(base + "?" + urllib.parse.urlencode(q))["result"]
        page = res.get("results", [])
        for p in page:
            ident = str(p.get("id") or p.get("name"))
            title = _text(p.get("title_translated") or p.get("title"))
            org = (p.get("organization") or {}).get("name") or "unknown"
            csv_res = next(
                (r for r in p.get("resources", []) if str(r.get("format", "")).strip().upper() == "CSV" and r.get("url")),
                None,
            )
            entry = {
                "source": source,
                "source_id": ident,
                "title": title,
                "url": csv_res.get("url") if csv_res else None,
                "format": "csv",
                "origin": "real",
                "origin_evidence": {
                    "publisher": org,
                    "landing_page": f"{base.split('/api/')[0]}/dataset/{p.get('name')}",
                    "catalog": base.split("/api/")[0],
                    "resource_id": csv_res.get("id") if csv_res else None,
                },
            }
            reason = None if csv_res else "no_csv_resource_url"
            if not reason and entry["url"] in seen_urls:
                reason = "url_already_listed"
            reason = reason or _screen(f"{title} {_text(p.get('notes_translated') or p.get('notes'))[:2000]}")
            (dropped if reason else kept).append({**entry, "excluded_reason": reason} if reason else entry)
        start += len(page)
        print(f"  {source}: {start}/{res.get('count')}", flush=True)
        if not page or start >= int(res.get("count", 0)):
            break
    return kept, dropped


def cap(entries: list[dict[str, Any]], source: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    per_org: dict[str, int] = {}
    for e in sorted(entries, key=lambda e: _order_key(source, e["source_id"])):
        org = str(e["origin_evidence"]["publisher"])
        if per_org.get(org, 0) >= PER_ORG_CAP:
            continue
        per_org[org] = per_org.get(org, 0) + 1
        out.append(e)
        if len(out) >= TARGET_PER_PORTAL:
            break
    return out


def main() -> int:
    topup = "topup" in sys.argv[1:]
    portals = TOPUP_PORTALS if topup else PORTALS
    out_path = OUT.with_name("candidates_topup.json") if topup else OUT
    seen_urls = {r.get("url") for r in json.loads(RUNG2_MANIFEST.read_text(encoding="utf-8"))["files"]}
    if topup:
        seen_urls |= {e["url"] for e in json.loads(OUT.read_text(encoding="utf-8"))["heldout_real"]}
    heldout: list[dict[str, Any]] = []
    excluded: list[dict[str, Any]] = []
    pools: dict[str, int] = {}
    with ThreadPoolExecutor(max_workers=len(portals)) as pool:
        futs = {s: pool.submit(collect, s, base, seen_urls) for s, base in portals.items()}
    for source, fut in futs.items():
        kept, dropped = fut.result()
        pools[source] = len(kept)
        heldout += cap(kept, source)
        excluded += dropped
        print(f"{source}: pool {len(kept)}, excluded {len(dropped)}", flush=True)
    payload = {
        "built_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "rules": "docs/validation/rung3b-protocol.md",
        "target_per_portal": TARGET_PER_PORTAL,
        "per_org_cap": PER_ORG_CAP,
        "heldout_real": heldout,
        "labelled_benchmarks": [],
        "excluded": excluded,
        "counts": {
            "heldout_real": len(heldout),
            "pool_after_screening": pools,
            "by_source": {s: sum(1 for e in heldout if e["source"] == s) for s in portals},
            "excluded": len(excluded),
        },
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(payload, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps(payload["counts"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
