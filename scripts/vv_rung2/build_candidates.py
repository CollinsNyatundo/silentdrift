"""Build the rung-2 held-out candidate list from publisher metadata only.

No data file is downloaded here and SilentDrift is never imported. The output,
``benchmarks/heldout/candidates.json``, lists every candidate with its source,
download URL and origin label, and the reason each excluded entry was dropped.
The selection rules are fixed in ``docs/validation/rung2-protocol.md``.

Run: python scripts/vv_rung2/build_candidates.py
"""

from __future__ import annotations

import hashlib
import json
import re
import sys
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "benchmarks" / "heldout" / "candidates.json"

TARGETS = {"datagov": 400, "uci": 250, "openml": 400}
PER_PUBLISHER_CAP = 8

# Generated or simulated data: excluded from the real-world set by name, abstract or tag.
SYNTHETIC_RE = re.compile(
    r"synthetic|simulat|artificial|generated|generator|\bbng\b|bng\(|fri_c|friedman|"
    r"\bfake\b|\bmock\b|\bdummy\b|\btoy\b|sparkov|faker",
    re.IGNORECASE,
)
# Datasets SilentDrift was already run or tuned on (README leaderboard, rung 1, earlier chats).
SEEN_RE = re.compile(
    r"\badult\b|census.?income|credit.?card|creditcard|\btaxis?\b|diamonds|fraud|churn|"
    r"remote.?worker|sales.?2019|keith.?galli|ledger",
    re.IGNORECASE,
)
UA = {"User-Agent": "silentdrift-heldout-builder/1.0"}


def _get_json(url: str) -> Any:
    req = urllib.request.Request(url, headers=UA)
    with urllib.request.urlopen(req, timeout=60) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _order_key(source: str, ident: str) -> str:
    """Deterministic, content-independent order: hash of source and id."""
    return hashlib.sha256(f"{source}:{ident}".encode()).hexdigest()


def _screen(text: str) -> str | None:
    if SYNTHETIC_RE.search(text):
        return "synthetic_or_generated_keyword"
    if SEEN_RE.search(text):
        return "previously_seen_or_tuned"
    return None


def collect_datagov(pages: int = 60) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    kept: list[dict[str, Any]] = []
    dropped: list[dict[str, Any]] = []
    after: str | None = None
    seen: set[str] = set()
    for _ in range(pages):
        params = {"q": "csv", "per_page": "100"}
        if after:
            params["after"] = after
        data = _get_json("https://catalog.data.gov/search?" + urllib.parse.urlencode(params))
        for res in data.get("results", []):
            dcat = res.get("dcat") or {}
            ident = str(dcat.get("identifier") or res.get("identifier") or "")
            if not ident or ident in seen:
                continue
            seen.add(ident)
            title = str(dcat.get("title") or "")
            publisher = str((dcat.get("publisher") or {}).get("name") or "unknown")
            dist = next(
                (
                    d
                    for d in dcat.get("distribution") or []
                    if str(d.get("downloadURL", "")).lower().split("?")[0].endswith(".csv")
                    or (str(d.get("mediaType", "")).lower() == "text/csv" and d.get("downloadURL"))
                ),
                None,
            )
            entry = {
                "source": "datagov",
                "source_id": ident,
                "title": title,
                "url": dist.get("downloadURL") if dist else None,
                "format": "csv",
                "origin": "real",
                "origin_evidence": {
                    "publisher": publisher,
                    "landing_page": dcat.get("landingPage"),
                    "catalog": "https://catalog.data.gov",
                },
            }
            reason = None if dist else "no_csv_download_url"
            reason = reason or _screen(f"{title} {dcat.get('description', '')}")
            (dropped if reason else kept).append({**entry, "excluded_reason": reason} if reason else entry)
        after = data.get("after")
        if not after:
            break
    return kept, dropped


def _uci_detail(uci_id: int) -> dict[str, Any] | None:
    try:
        return dict(_get_json(f"https://archive.ics.uci.edu/api/dataset?id={uci_id}")["data"])
    except Exception:  # noqa: BLE001 - a dead id is recorded as dropped by the caller
        return None


def collect_uci() -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    listing = _get_json("https://archive.ics.uci.edu/api/datasets/list")["data"]
    ids = [int(x["id"]) for x in listing]
    with ThreadPoolExecutor(max_workers=8) as pool:
        details = list(pool.map(_uci_detail, ids))
    kept: list[dict[str, Any]] = []
    dropped: list[dict[str, Any]] = []
    for uci_id, d in zip(ids, details, strict=True):
        name = str(d.get("name", "")) if d else ""
        entry = {
            "source": "uci",
            "source_id": str(uci_id),
            "title": name,
            "url": d.get("data_url") if d else None,
            "format": "csv",
            "origin": "real",
            "origin_evidence": {
                "repository_url": d.get("repository_url") if d else None,
                "year_of_dataset_creation": d.get("year_of_dataset_creation") if d else None,
                "doi": d.get("dataset_doi") if d else None,
            },
        }
        reason = None if d else "metadata_unavailable"
        reason = reason or (None if entry["url"] else "no_data_url")
        abstract = str(d.get("abstract", "")) if d else ""
        reason = reason or _screen(f"{name} {abstract}")
        (dropped if reason else kept).append({**entry, "excluded_reason": reason} if reason else entry)
    return kept, dropped


def collect_openml(limit: int) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    listing = _get_json("https://www.openml.org/api/v1/json/data/list/status/active/limit/10000")["data"]["dataset"]
    # One version per name, newest wins; order by hash so the pick is not by popularity.
    by_name: dict[str, dict[str, Any]] = {}
    for x in listing:
        if x["name"] not in by_name or int(x["version"]) > int(by_name[x["name"]]["version"]):
            by_name[x["name"]] = x
    pool_ids = sorted(by_name.values(), key=lambda x: _order_key("openml", str(x["did"])))
    kept: list[dict[str, Any]] = []
    dropped: list[dict[str, Any]] = []
    for x in pool_ids:
        if len(kept) >= limit:
            break
        name = str(x["name"])
        pre = _screen(name)
        if pre:
            dropped.append({"source": "openml", "source_id": str(x["did"]), "title": name, "excluded_reason": pre})
            continue
        try:
            d = _get_json(f"https://www.openml.org/api/v1/json/data/{x['did']}")["data_set_description"]
        except Exception:  # noqa: BLE001
            dropped.append({"source": "openml", "source_id": str(x["did"]), "title": name, "excluded_reason": "metadata_unavailable"})
            continue
        tags = " ".join(d.get("tag") or []) if isinstance(d.get("tag"), list) else str(d.get("tag") or "")
        orig = str(d.get("original_data_url") or "")
        entry = {
            "source": "openml",
            "source_id": str(x["did"]),
            "title": name,
            "url": d.get("parquet_url"),
            "format": "parquet",
            "origin": "real",
            "origin_evidence": {
                "openml_url": f"https://www.openml.org/d/{x['did']}",
                "original_data_url": orig or None,
                "collection_date": d.get("collection_date"),
            },
        }
        reason = None if entry["url"] else "no_parquet_url"
        reason = reason or _screen(f"{name} {tags} {str(d.get('description', ''))[:2000]}")
        if not reason and "archive.ics.uci.edu" in orig:
            reason = "duplicate_of_uci_source"
        if not reason and not (orig or d.get("citation") or d.get("collection_date")):
            reason = "no_provenance_metadata"
        (dropped if reason else kept).append({**entry, "excluded_reason": reason} if reason else entry)
    return kept, dropped


def _cap(entries: list[dict[str, Any]], source: str, target: int, publisher_key: str | None) -> list[dict[str, Any]]:
    ordered = sorted(entries, key=lambda e: _order_key(source, e["source_id"]))
    out: list[dict[str, Any]] = []
    per_pub: dict[str, int] = {}
    for e in ordered:
        if publisher_key:
            pub = str(e["origin_evidence"].get(publisher_key))
            if per_pub.get(pub, 0) >= PER_PUBLISHER_CAP:
                continue
            per_pub[pub] = per_pub.get(pub, 0) + 1
        out.append(e)
        if len(out) >= target:
            break
    return out


def labelled_benchmarks() -> list[dict[str, Any]]:
    raha = "https://raw.githubusercontent.com/BigDaMa/raha/master/datasets"
    out = [
        {
            "source": "raha",
            "source_id": f"{name}/{kind}",
            "title": f"Raha {name} {kind}",
            "url": f"{raha}/{name}/{kind}.csv",
            "format": "csv",
            "origin": "real",
            "ground_truth": "dirty" if kind == "dirty" else "clean",
            "origin_evidence": {"paper": "Mahdavi et al., Raha, SIGMOD 2019", "repo": "https://github.com/BigDaMa/raha"},
        }
        for name in ("hospital", "flights", "beers", "rayyan")
        for kind in ("clean", "dirty")
    ]
    out.append(
        {
            "source": "rein",
            "source_id": "rein_data.zip",
            "title": "REIN benchmark data (all clean/dirty pairs in the archive)",
            "url": "https://github.com/mohamedyd/data_cleaning_with_latent_operators/raw/HEAD/rein_data.zip",
            "format": "zip",
            "origin": "real",
            "ground_truth": "pairs_in_archive",
            "origin_evidence": {"paper": "Abdelaal et al., REIN, EDBT 2023", "repo": "https://github.com/mohamedyd/rein-benchmark"},
        }
    )
    return out


def main() -> int:
    dg_keep, dg_drop = collect_datagov()
    uci_keep, uci_drop = collect_uci()
    om_keep, om_drop = collect_openml(TARGETS["openml"])
    heldout = (
        _cap(dg_keep, "datagov", TARGETS["datagov"], "publisher")
        + _cap(uci_keep, "uci", TARGETS["uci"], None)
        + _cap(om_keep, "openml", TARGETS["openml"], None)
    )
    payload = {
        "built_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "rules": "docs/validation/rung2-protocol.md",
        "targets": TARGETS,
        "heldout_real": heldout,
        "labelled_benchmarks": labelled_benchmarks(),
        "excluded": dg_drop + uci_drop + om_drop,
        "counts": {
            "heldout_real": len(heldout),
            "by_source": {s: sum(1 for e in heldout if e["source"] == s) for s in TARGETS},
            "excluded": len(dg_drop) + len(uci_drop) + len(om_drop),
        },
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(payload, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps(payload["counts"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
