"""Rung-2 freeze: download every candidate and record its SHA-256. Runs on a fresh Colab VM.

SilentDrift is deliberately not installed here, so no verdict can influence the manifest.
Usage: python colab_freeze.py <raw URL of candidates.json> [<raw URL of an earlier manifest> ...]
With earlier manifests (rung 3b), a payload that is not CSV text (HTML, ZIP, PDF, XML, JSON, old
Excel), a byte-for-byte duplicate, and a file already in an earlier manifest are recorded, not frozen.
Prints the manifest as gzip+base64 between MANIFEST_BEGIN / MANIFEST_END markers.
"""

from __future__ import annotations

import base64
import gzip
import hashlib
import importlib.util
import io
import json
import re
import sys
import time
import urllib.request
import zipfile
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import UTC, datetime
from typing import Any

MAX_BYTES = 200 * 1024 * 1024
STRICT = False
REIN_MEMBER = re.compile(r"clean\.csv|dirty\d*\.csv")
UA = {"User-Agent": "silentdrift-heldout-freeze/1.0"}


def fetch(url: str, timeout: float = 120.0) -> tuple[int, bytes | None, str | None]:
    """Return (http_status, body or None, skip_reason or None), aborting past MAX_BYTES."""
    try:
        req = urllib.request.Request(url, headers=UA)
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            status = int(resp.status)
            buf = io.BytesIO()
            deadline = time.monotonic() + 600
            while chunk := resp.read(1 << 20):
                buf.write(chunk)
                if buf.tell() > MAX_BYTES:
                    return status, None, "over_200mb"
                if time.monotonic() > deadline:
                    return status, None, "download_timeout"
            body = buf.getvalue()
            return status, body, None if body else "empty_file"
    except urllib.error.HTTPError as exc:
        return int(exc.code), None, f"http_{exc.code}"
    except Exception as exc:  # noqa: BLE001 - every failure is recorded, none aborts the freeze
        return 0, None, f"fetch_error:{type(exc).__name__}"


def freeze_entry(entry: dict[str, Any]) -> list[dict[str, Any]]:
    status, body, reason = fetch(str(entry["url"]))
    base = {k: entry[k] for k in ("source", "source_id", "title", "url", "format", "origin", "origin_evidence")}
    if "ground_truth" in entry:
        base["ground_truth"] = entry["ground_truth"]
    if reason or body is None:
        return [{**base, "http_status": status, "frozen": False, "skip_reason": reason}]
    if STRICT and (kind := not_csv(body)):
        return [{**base, "http_status": status, "frozen": False, "skip_reason": f"not_csv:{kind}", "bytes": len(body)}]
    rec = {**base, "http_status": status, "frozen": True, "sha256": hashlib.sha256(body).hexdigest(), "bytes": len(body)}
    if entry["format"] != "zip":
        return [rec]
    # REIN archive: hash the archive, then list every clean/dirty CSV inside it.
    out = [rec]
    with zipfile.ZipFile(io.BytesIO(body)) as zf:
        for info in sorted(zf.infolist(), key=lambda i: i.filename):
            name = info.filename
            leaf = name.rsplit("/", 1)[-1].lower()
            # Layout: DATASETS_REIN/<dataset>/clean.csv and dirtyNN.csv. Adult is left out:
            # SilentDrift was already tuned on UCI adult (protocol, previously seen data).
            if not REIN_MEMBER.fullmatch(leaf) or "__macosx" in name.lower() or "/adult/" in name.lower():
                continue
            data = zf.read(info)
            out.append(
                {
                    **base,
                    "source_id": name,
                    "title": f"REIN {name}",
                    "format": "csv",
                    "archive_member_of": rec["sha256"],
                    "ground_truth": "clean" if leaf == "clean.csv" else "dirty",
                    "frozen": True,
                    "sha256": hashlib.sha256(data).hexdigest(),
                    "bytes": len(data),
                }
            )
    return out


def not_csv(body: bytes) -> str | None:
    """Name the format when the payload is plainly not CSV text; decided on its first bytes only."""
    for magic, name in ((b"PK\x03\x04", "zip"), (b"%PDF", "pdf"), (b"\xd0\xcf\x11\xe0", "ole"), (b"\x1f\x8b", "gzip")):
        if body.startswith(magic):
            return name
    head = body[:2048].removeprefix(b"\xef\xbb\xbf").lstrip().lower()
    if head.startswith((b"<!doctype html", b"<html", b"<head", b"<!--")):
        return "html"
    if head.startswith((b"<?xml", b"<rdf", b"<kml")):
        return "xml"
    if head.startswith((b"{", b"[{")):
        return "json"
    return None


def drop_duplicates(results: list[dict[str, Any]], seen_before: set[str]) -> None:
    """Keep the first file (by source and id) for each SHA-256; drop files an earlier rung used."""
    seen: set[str] = set()
    for r in results:
        if not r.get("frozen"):
            continue
        if r["sha256"] in seen_before:
            r.update(frozen=False, skip_reason="in_earlier_manifest")
        elif r["sha256"] in seen:
            r.update(frozen=False, skip_reason="duplicate_bytes")
        seen.add(r["sha256"])


def main(argv: list[str]) -> int:
    global STRICT
    STRICT = len(argv) > 2
    with urllib.request.urlopen(urllib.request.Request(argv[1], headers=UA), timeout=120) as resp:
        raw = resp.read()
    cand = json.loads(raw)
    entries = cand["heldout_real"] + cand["labelled_benchmarks"]
    print(f"candidates sha256={hashlib.sha256(raw).hexdigest()} n={len(entries)}", flush=True)
    results: list[dict[str, Any]] = []
    with ThreadPoolExecutor(max_workers=16) as pool:
        futs = {pool.submit(freeze_entry, e): e for e in entries}
        for i, fut in enumerate(as_completed(futs), 1):
            results.extend(fut.result())
            if i % 25 == 0:
                print(f"progress {i}/{len(entries)}", flush=True)
    results.sort(key=lambda r: (r["source"], r["source_id"]))
    if STRICT:
        seen_before: set[str] = set()
        for url in argv[2:]:
            with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=120) as resp:
                seen_before |= {r["sha256"] for r in json.loads(resp.read())["files"] if r.get("sha256")}
        drop_duplicates(results, seen_before)
    manifest = {
        "frozen_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "candidates_url": argv[1],
        "candidates_sha256": hashlib.sha256(raw).hexdigest(),
        "max_bytes": MAX_BYTES,
        "silentdrift_installed": importlib.util.find_spec("silentdrift") is not None,
        "files": results,
    }
    blob = base64.b64encode(gzip.compress(json.dumps(manifest).encode())).decode()
    print("MANIFEST_BEGIN")
    for i in range(0, len(blob), 4000):
        print(blob[i : i + 4000])
    print("MANIFEST_END", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
