"""Verdicts for inputs that cannot be read.

A firewall that stops with a parse error gives the caller nothing to act on, and a pipeline that
treats "error" as "not refused" lets unaudited data through. When a local file fails to parse,
this module finds out why from the raw bytes and turns it into one finding:

* not valid in the requested encoding (``INPUT_CONFIG``): the line of the first bad byte and a
  suggested ``--encoding``;
* a first line without the requested delimiter but with another one (``INPUT_CONFIG``): a
  suggested ``--delimiter``;
* rows with more fields than the first row (``STRUCTURAL_HARD``): the line numbers;
* quotes that are not closed or not escaped (``STRUCTURAL_HARD``): the line number;
* a Parquet file that cannot be decoded (``STRUCTURAL_HARD``): whether its PAR1 markers are present.

Nothing in the file was audited, so every such receipt is a hard refusal (fail closed), whatever
the finding's category. A failure it cannot explain returns ``None`` and stays an error.
"""

from __future__ import annotations

import codecs
import csv
import datetime
import hashlib
import uuid
from dataclasses import asdict
from pathlib import Path
from typing import Any

from silentdrift.firewall import (
    TIER_3_HARD_REFUSAL,
    DetectorFinding,
    FirewallReceipt,
    _compute_receipt_hash,
)

DETECTOR = "input_unreadable"
_CHUNK = 1 << 20
_MAX_LISTED_LINES = 5
_OTHER_DELIMITERS = ("\t", ";", "|", ",")
_UTF8_NAMES = {"utf8", "utf-8", "utf8-lossy"}


def _finding(category: str, summary: str, affected: int = 0) -> DetectorFinding:
    return DetectorFinding(
        detector=DETECTOR,
        category=category,
        severity="CRITICAL",
        triggered=True,
        metric_value=1.0,
        threshold=0.0,
        summary=summary,
        affected_rows=affected,
    )


def _first_invalid_utf8(path: Path) -> tuple[int, int] | None:
    """Return (byte offset, 1-based line) of the first byte that is not valid UTF-8, or None."""
    decoder = codecs.getincrementaldecoder("utf-8")()
    offset = 0
    lines_before = 0
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(_CHUNK)
            final = not chunk
            try:
                decoder.decode(chunk, final=final)
            except UnicodeDecodeError as exc:
                start = max(0, min(exc.start, len(chunk)))
                return offset + start, lines_before + chunk[:start].count(b"\n") + 1
            if final:
                return None
            lines_before += chunk.count(b"\n")
            offset += len(chunk)


def _decodes_as(path: Path, encoding: str) -> bool:
    decoder = codecs.getincrementaldecoder(encoding)()
    try:
        with path.open("rb") as fh:
            while chunk := fh.read(_CHUNK):
                decoder.decode(chunk)
            decoder.decode(b"", final=True)
    except UnicodeDecodeError:
        return False
    return True


def _guess_encoding(path: Path) -> str:
    with path.open("rb") as fh:
        head = fh.read(4)
    if head.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        return "utf-16"
    return "cp1252" if _decodes_as(path, "cp1252") else "latin1"


def _encoding_finding(path: Path, encoding: str) -> DetectorFinding | None:
    if encoding.lower() not in _UTF8_NAMES:
        return None
    bad = _first_invalid_utf8(path)
    if bad is None:
        return None
    offset, line = bad
    guess = _guess_encoding(path)
    return _finding(
        "INPUT_CONFIG",
        f"Input is not valid UTF-8: first invalid byte at offset {offset:,d} (line {line:,d}). "
        f"Nothing was audited. It decodes as {guess}; re-run with --encoding {guess} if that is its encoding.",
    )


def _py_encoding(encoding: str) -> str:
    return "utf-8-sig" if encoding.lower() in _UTF8_NAMES else encoding


def _delimiter_finding(path: Path, encoding: str, delimiter: str) -> DetectorFinding | None:
    with path.open("r", encoding=_py_encoding(encoding), errors="replace") as fh:
        first = next((line for line in iter(lambda: fh.readline(_CHUNK), "") if line.strip()), "")
    if not first or delimiter in first:
        return None
    found = max(_OTHER_DELIMITERS, key=first.count)
    if not first.count(found):
        return None
    shown = "a tab ($'\\t' in bash, \"`t\" in PowerShell)" if found == "\t" else f"'{found}'"
    return _finding(
        "INPUT_CONFIG",
        f"The first line has no '{delimiter}' but {first.count(found):,d} of another delimiter. Nothing was "
        f"audited. Re-run with --delimiter set to {shown}.",
    )


def _quoting_finding(path: Path, encoding: str, delimiter: str) -> DetectorFinding | None:
    line = 1
    with path.open("r", encoding=_py_encoding(encoding), errors="replace", newline="") as fh:
        reader = csv.reader(fh, delimiter=delimiter, strict=True)
        try:
            for _ in reader:
                line = reader.line_num + 1
            return None
        except csv.Error:
            pass
    # The parser's own message can quote cell contents, so only the position is reported.
    return _finding(
        "STRUCTURAL_HARD",
        f"Broken quoting in the record that starts on line {line:,d}: a quote is not closed, or a quote inside "
        f"a field is not doubled. Nothing was audited.",
        affected=1,
    )


def _ragged_finding(path: Path, encoding: str, delimiter: str) -> DetectorFinding | None:
    expected: int | None = None
    bad_lines: list[int] = []
    bad_total = 0
    widest = 0
    with path.open("r", encoding=_py_encoding(encoding), errors="replace", newline="") as fh:
        reader = csv.reader(fh, delimiter=delimiter)
        try:
            for row in reader:
                if not row or all(not cell.strip() for cell in row):
                    continue
                if expected is None:
                    expected = len(row)
                    continue
                if len(row) > expected:
                    bad_total += 1
                    widest = max(widest, len(row))
                    if len(bad_lines) < _MAX_LISTED_LINES:
                        bad_lines.append(reader.line_num)
        except csv.Error:
            return None
    if not bad_total or expected is None:
        return None
    listed = ", ".join(f"line {n:,d}" for n in bad_lines)
    more = f" and {bad_total - len(bad_lines):,d} more" if bad_total > len(bad_lines) else ""
    return _finding(
        "STRUCTURAL_HARD",
        f"{bad_total:,d} rows have more fields than the {expected} in the first row (up to {widest}): "
        f"{listed}{more}. Nothing was audited.",
        affected=bad_total,
    )


def _parquet_finding(path: Path, exc: BaseException) -> DetectorFinding:
    size = path.stat().st_size
    with path.open("rb") as fh:
        head = fh.read(4)
        fh.seek(max(0, size - 4))
        tail = fh.read(4)
    if head != b"PAR1" or tail != b"PAR1":
        where = "start" if head != b"PAR1" else "end"
        summary = (
            f"Parquet file is damaged: its {where} lacks the PAR1 marker ({size:,d} bytes), "
            f"so it is cut short or not Parquet. Nothing was audited."
        )
    else:
        summary = f"Parquet file could not be decoded: {str(exc).splitlines()[0][:200]}. Nothing was audited."
    return _finding("STRUCTURAL_HARD", summary)


def classify_read_failure(
    target: Path | str,
    exc: BaseException,
    *,
    encoding: str = "utf8",
    delimiter: str = ",",
) -> DetectorFinding | None:
    """Explain why a local file failed to parse, or return None if it cannot be explained."""
    path = Path(str(target))
    if "://" in str(target) or not path.is_file():
        return None
    try:
        if str(target).lower().split("?")[0].endswith(".parquet"):
            return _parquet_finding(path, exc)
        return (
            _encoding_finding(path, encoding)
            or _delimiter_finding(path, encoding, delimiter)
            or _ragged_finding(path, encoding, delimiter)
            or _quoting_finding(path, encoding, delimiter)
        )
    except (OSError, LookupError):
        return None


def build_unreadable_receipt(
    finding: DetectorFinding,
    *,
    dataset_name: str,
    content_sha256: str | None,
    target: Path | str,
    actor_key_prefix: str,
) -> FirewallReceipt:
    """A hard-refusal receipt carrying only the ``input_unreadable`` finding."""
    if content_sha256 is None:
        digest = hashlib.sha256()
        with Path(str(target)).open("rb") as fh:
            while chunk := fh.read(_CHUNK):
                digest.update(chunk)
        content_sha256 = digest.hexdigest()
    structural = 1 if finding.category == "STRUCTURAL_HARD" else 0
    payload: dict[str, Any] = {
        "schema_version": "1.0",
        "receipt_id": str(uuid.uuid4()),
        "created_at_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "actor_key_prefix": actor_key_prefix,
        "dataset_name": dataset_name,
        "input_sha256": content_sha256,
        "row_count": 0,
        "adjudication_tier": TIER_3_HARD_REFUSAL,
        "authenticity_score": 0.0,
        "structural_hard_hits": structural,
        "synthetic_signal_hits": 0,
        "tainted": False,
        "taint_reasons": [],
        "resolved_columns": {},
        "findings": [asdict(finding)],
    }
    return FirewallReceipt(
        receipt_id=payload["receipt_id"],
        created_at_utc=payload["created_at_utc"],
        actor_key_prefix=actor_key_prefix,
        dataset_name=dataset_name,
        input_sha256=content_sha256,
        row_count=0,
        adjudication_tier=TIER_3_HARD_REFUSAL,
        authenticity_score=0.0,
        structural_hard_hits=structural,
        synthetic_signal_hits=0,
        elapsed_ms=0.0,
        resolved_columns={},
        findings=[finding],
        receipt_sha256=_compute_receipt_hash(payload),
        input_hash_source="content",
    )
