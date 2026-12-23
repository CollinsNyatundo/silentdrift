"""Strict CSV reading shared by every SilentDrift entry point.

Two input conventions must not be mistaken for corruption:

* Empty lines after the last record: whitespace only (UCI's ``adult.data`` ends
  ``>50K\\n\\n``) or bare delimiters (``,,,,`` or ``"",""``, the padding spreadsheets export). Only lines at the very end of the input are dropped. Blank rows between records are
  still read, so ``inline_headers_and_nulls`` keeps refusing interior NULL bursts.
* Files without a header row. ``has_header=False`` plus optional ``column_names`` reads
  them without treating the first record as column names.
"""

from __future__ import annotations

from collections.abc import Sequence

import polars as pl

NULL_VALUES = ["", "NULL", "null", "NaN"]


def records_end(payload: bytes, separator: bytes = b"") -> int:
    """Offset just after the last record's line break; 0 when no line holds a record.

    Lines after it are empty: whitespace only or, if ``separator`` is given, delimiters with
    nothing or an empty quoted string (``"",""``) between them. An input whose quote count is odd
    is never cut: the parser reports malformed or truncated quoting.
    """
    if not payload or payload.count(b'"') % 2 != 0:
        return len(payload)
    last = len(payload.rstrip(b" \t\r\n" + separator))
    if last == 0:
        return 0
    # The last record ends at the first line break after its last non-blank byte. Bytes
    # between them (trailing spaces or empty fields in the last record) belong to the record and stay.
    end = len(payload)
    breaks = [i for i in (payload.find(b"\n", last), payload.find(b"\r", last)) if i != -1]
    if breaks:
        term = min(breaks)
        end = term + 2 if payload[term : term + 2] == b"\r\n" else term + 1
    while separator and end > 0:
        # The quotes so far are balanced, so a line with balanced quotes is not inside a field.
        start = payload.rfind(b"\n", 0, end - 1) + 1
        if any(cell.strip() not in (b"", b'""') for cell in payload[start:end].split(separator)):
            break
        end = start
    return end


def strip_trailing_blank_lines(payload: bytes, separator: bytes = b"") -> bytes:
    """Drop empty lines after the last record (see ``records_end``), keeping one final line break.

    Whitespace inside the last record, including a quoted multi-line field, is never touched.
    An input with no record at all is left unchanged.
    """
    return payload[: records_end(payload, separator) or len(payload)]


def validate_column_names(column_names: Sequence[str] | None, has_header: bool) -> list[str] | None:
    if column_names is None:
        return None
    if has_header:
        raise ValueError("column_names requires has_header=False (pass --no-header with --column-names).")
    names = [str(c).strip() for c in column_names]
    if not names or any(not n for n in names):
        raise ValueError("column_names must be a non-empty list of non-empty names.")
    if len(set(names)) != len(names):
        raise ValueError("column_names must not contain duplicates.")
    return names


def synthetic_header(width: int, column_names: Sequence[str] | None) -> list[str]:
    """Column names for a headerless file: the given names, or Polars' ``column_0..`` default."""
    if column_names is None:
        return [f"column_{i}" for i in range(width)]
    if len(column_names) != width:
        raise ValueError(
            f"column_names has {len(column_names)} names but the file has {width} columns."
        )
    return list(column_names)


def read_csv_strict(
    payload: bytes,
    *,
    separator: str = ",",
    encoding: str = "utf8",
    comment_prefix: str | None = None,
    has_header: bool = True,
    column_names: Sequence[str] | None = None,
    strip_trailing: bool = True,
) -> pl.DataFrame:
    """Read CSV bytes as strings (``infer_schema=False``) so no silent coercion hides defects."""
    names = validate_column_names(column_names, has_header)
    data = strip_trailing_blank_lines(payload, separator.encode()) if strip_trailing else payload
    df = pl.read_csv(
        data,
        separator=separator,
        encoding=encoding,
        comment_prefix=comment_prefix,
        has_header=has_header,
        infer_schema=False,
        ignore_errors=False,
        null_values=NULL_VALUES,
    )
    if not has_header:
        df.columns = synthetic_header(df.width, names)
    return df
