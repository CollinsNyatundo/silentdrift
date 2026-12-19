"""Build a Polars frame from row dicts only when it holds exactly the values that were passed in.

Polars row construction (``pl.DataFrame(list_of_dicts)``) unifies each column's type and can change values while
doing so, even with ``strict=True``: a value that does not fit becomes null, a struct field is nulled by a later
object, a list of ints becomes a list of structs, and an integer above 2**53 loses precision when the column turns
``Float64`` (pola-rs/polars#31383, #23152, #23190). A firewall that audits a changed frame, then loads or signs
the original records, would vouch for data it never saw, so every such change is refused here.
"""

from __future__ import annotations

import math
from typing import Any

import polars as pl

MAX_RECORD_NESTING_DEPTH = 32  # deeper input overflows Polars' native stack; tabular records stay far below


class LossyRecordsError(ValueError):
    """The records cannot be turned into a frame without losing or changing values."""


class RecordNestingError(LossyRecordsError):
    """A record holds containers nested deeper than ``MAX_RECORD_NESTING_DEPTH``."""


def records_to_frame(records: list[dict[str, Any]], max_depth: int = MAX_RECORD_NESTING_DEPTH) -> pl.DataFrame:
    """Return a frame with one column per key seen in any record, or raise ``LossyRecordsError``.

    Every record is scanned for the schema (``infer_schema_length=None``), so keys that first appear late are kept.
    """
    if not records:
        return pl.DataFrame()
    if records_nesting_exceeds(records, max_depth):
        raise RecordNestingError(f"records nest deeper than {max_depth} levels")
    try:
        df = pl.DataFrame(records, infer_schema_length=None, strict=True)
    except Exception as exc:
        raise LossyRecordsError("records have incompatible value types") from exc
    if not frame_is_lossless(records, df):
        raise LossyRecordsError("building the frame would change record values")
    return df


def records_nesting_exceeds(records: list[dict[str, Any]], limit: int) -> bool:
    """True when any record holds containers nested more than ``limit`` levels deep.

    Iterative on purpose: very deep input overflows Polars' native stack (killing the process) and Python's
    recursion limit, so the depth is measured before either sees it.
    """
    stack: list[tuple[Any, int]] = [(rec, 0) for rec in records]
    while stack:
        value, depth = stack.pop()
        if isinstance(value, dict):
            children: Any = value.values()
        elif isinstance(value, list):
            children = value
        else:
            continue
        if depth >= limit:
            return True
        stack.extend((child, depth + 1) for child in children)
    return False


def frame_is_lossless(records: list[dict[str, Any]], df: pl.DataFrame) -> bool:
    """True when ``df`` has every input key and still carries every input value."""
    explicit_nulls: dict[str, int] = {}
    present: dict[str, int] = {}
    mixed_text: set[str] = set()
    for rec in records:
        for k, v in rec.items():
            present[k] = present.get(k, 0) + 1
            if v is None:
                explicit_nulls[k] = explicit_nulls.get(k, 0) + 1
            elif not isinstance(v, str):
                mixed_text.add(k)
    if set(present) != set(df.columns):
        return False
    n = len(records)
    for col in df.columns:
        # A missing key and an explicit null both become null; anything beyond that was lost in coercion.
        if df[col].null_count() != explicit_nulls.get(col, 0) + (n - present[col]):
            return False
    # Null counts cannot see values that were rewritten, so compare the columns where Polars can rewrite them:
    # nested columns, float columns (integer precision) and text columns built from non-text values.
    for col in df.columns:
        dtype = df[col].dtype
        if dtype.is_nested() or dtype.is_float() or (dtype == pl.String and col in mixed_text):
            for orig, out in zip((rec.get(col) for rec in records), df[col].to_list(), strict=True):
                if not value_kept(orig, out):
                    return False
    return True


def value_kept(orig: Any, out: Any) -> bool:
    """True when ``out`` (read back from Polars) still carries the JSON value ``orig``."""
    if orig is None:
        return out is None
    if isinstance(orig, dict):
        if not isinstance(out, dict):
            return False
        if not all(value_kept(v, out.get(k)) for k, v in orig.items()):
            return False
        # Struct fields added from other rows must stay null for this row.
        return all(v is None for k, v in out.items() if k not in orig)
    if isinstance(orig, list):
        if not isinstance(out, list) or len(out) != len(orig):
            return False
        return all(value_kept(o, v) for o, v in zip(orig, out, strict=True))
    if out is None or isinstance(out, (dict, list)):
        return False
    if isinstance(orig, float) and isinstance(out, float) and math.isnan(orig) and math.isnan(out):
        return True
    if isinstance(out, str) and not isinstance(orig, str):
        return _text_carries(orig, out)
    return bool(out == orig)


def _text_carries(orig: Any, out: str) -> bool:
    """True when a scalar that Polars turned into text still reads back as the same value."""
    if isinstance(orig, bool):
        return out == ("true" if orig else "false")
    if isinstance(orig, int):
        return out == str(orig)
    if isinstance(orig, float):
        try:
            back = float(out)
        except ValueError:
            return False
        return back == orig or (math.isnan(back) and math.isnan(orig))
    return False
