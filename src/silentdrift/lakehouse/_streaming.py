"""Byte-capped Parquet row-group streaming engine for lakehouse incremental diff gates."""

from __future__ import annotations

import csv
import datetime
import importlib
import io
import math
import time
import uuid
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any, Iterator, Mapping, Sequence

if TYPE_CHECKING:
    from silentdrift.registry import PathologyRegistry

import numpy as np
import polars as pl

from silentdrift.attestation import DSSEAttestation, compute_file_manifest
from silentdrift.baseline import BaselineBundle, compute_schema_hash
from silentdrift.csv_io import NULL_VALUES, records_end, synthetic_header, validate_column_names
from silentdrift.firewall import (
    SWAP_YEARS,
    TIER_1_DETERMINISTIC,
    TIER_2_PROBABILISTIC,
    TIER_3_HARD_REFUSAL,
    ColumnMapping,
    DetectorFinding,
    FirewallPolicy,
    FirewallReceipt,
    KeyEvidence,
    _chisquare_df6_pvalue,
    _compute_receipt_hash,
    _detect_header_row_looks_like_data,
    _detect_inline_headers_and_null_bursts,
    _detect_year_day_swap,
    _id_col_declared,
    build_empty_batch_finding,
    build_float32_finding,
    build_key_wipe_finding,
    collect_float32_stats,
    count_clock_times,
    extract_geo_components,
    grade_year_day_swap,
    is_monthly_day1_cadence,
    is_nested_or_binary_dtype,
    is_period_boundary_cadence,
    period_boundary_by_year,
    resolve_columns,
)
from silentdrift.lakehouse._uris import (
    is_remote_uri,
    normalize_object_uri,
    normalize_target,
    open_binary_stream,
    open_pyarrow_parquet,
)


def _arrow_is_nested_or_binary(arrow_type: Any) -> bool:
    """Return True for Arrow List/LargeList/FixedSizeList/Struct/Map/Binary/LargeBinary/FixedSizeBinary."""
    import pyarrow.types as pat

    return bool(
        pat.is_nested(arrow_type)
        or pat.is_binary(arrow_type)
        or pat.is_large_binary(arrow_type)
        or pat.is_fixed_size_binary(arrow_type)
    )

MAX_TRACKED_YEARS = 256
MAX_GEO_KEYS = 16_384
MAX_TRACKED_STREETS = 1_024
UNCLOSED_QUOTE_LINE_LIMIT = 50

ARROW_EXPANSION_SAFETY_FACTOR = 0.25
RESERVOIR_MAX_ROWS = 10_000
RESERVOIR_SEED = 42


class MemoryBudgetExceededError(RuntimeError):
    """Raised when a Parquet file's estimated single-row footprint exceeds the configured memory budget."""


class OversizedQuotedCellError(MemoryBudgetExceededError):
    """Raised when a single RFC 4180 multi-line quoted CSV record exceeds --max-cell-bytes."""


@dataclass(frozen=True)
class LakehouseGateResult:
    receipt: FirewallReceipt
    attestation: DSSEAttestation | None
    audited_files: list[dict[str, Any]]
    skipped_delete_files: int
    metadata: dict[str, Any]


def _derive_batch_size(pf: Any, max_memory_mb: int) -> int:
    """Compute byte-capped batch_size from Parquet footer metadata with 0.25x Arrow expansion headroom."""
    budget_bytes = int(max(max_memory_mb, 1) * 1024 * 1024 * ARROW_EXPANSION_SAFETY_FACTOR)
    meta = pf.metadata
    num_rows = int(meta.num_rows) if meta is not None else 0
    if num_rows <= 0:
        return 10_000

    total_uncompressed = 0
    for rg_idx in range(meta.num_row_groups):
        total_uncompressed += int(meta.row_group(rg_idx).total_byte_size)

    avg_row_bytes = max(total_uncompressed / max(num_rows, 1), 1.0)
    if avg_row_bytes > budget_bytes:
        raise MemoryBudgetExceededError(
            f"Estimated single-row size ({avg_row_bytes:,.0f} bytes) exceeds "
            f"safe batch budget ({budget_bytes:,d} bytes for max_memory_mb={max_memory_mb})."
        )
    return max(1, min(100_000, int(budget_bytes // avg_row_bytes)))


def _derive_batch_size_from_sample(sample_df: pl.DataFrame, max_memory_mb: int) -> int:
    """Compute byte-capped batch_size from a small Polars head sample without requiring PyArrow."""
    budget_bytes = int(max(max_memory_mb, 1) * 1024 * 1024 * ARROW_EXPANSION_SAFETY_FACTOR)
    if len(sample_df) == 0:
        return 10_000
    avg_row_bytes = max(float(sample_df.estimated_size("b")) / len(sample_df), 1.0)
    if avg_row_bytes > budget_bytes:
        raise MemoryBudgetExceededError(
            f"Estimated single-row size ({avg_row_bytes:,.0f} bytes) exceeds "
            f"safe batch budget ({budget_bytes:,d} bytes for max_memory_mb={max_memory_mb})."
        )
    return max(1, min(100_000, int(budget_bytes // avg_row_bytes)))


def _iter_lazy_batches(
    lf: pl.LazyFrame, batch_size: int, *, budget_bytes: int | None = None
) -> Iterator[pl.DataFrame]:
    """Iterate bounded Polars batches across Polars >=1.0.0 without full materialization."""
    if hasattr(lf, "collect_batches"):
        for batch in lf.collect_batches(chunk_size=batch_size, engine="streaming"):
            if len(batch) > 0:
                if budget_bytes is not None:
                    avg_b = float(batch.estimated_size("b")) / max(len(batch), 1)
                    if avg_b > budget_bytes:
                        raise MemoryBudgetExceededError(
                            f"Streamed Parquet batch single-row size ({avg_b:,.0f} bytes) exceeds "
                            f"safe batch budget ({budget_bytes:,d} bytes)."
                        )
                yield batch
        return
    total = int(lf.select(pl.len()).collect().item())
    for offset in range(0, total, batch_size):
        chunk = lf.slice(offset, batch_size).collect()
        if len(chunk) > 0:
            if budget_bytes is not None:
                avg_b = float(chunk.estimated_size("b")) / max(len(chunk), 1)
                if avg_b > budget_bytes:
                    raise MemoryBudgetExceededError(
                        f"Streamed Parquet batch single-row size ({avg_b:,.0f} bytes) exceeds "
                        f"safe batch budget ({budget_bytes:,d} bytes)."
                    )
            yield chunk


def _synthetic_header_line(
    first_record: str,
    *,
    delimiter: str,
    column_names: Sequence[str] | None,
) -> str:
    """Header line for a headerless CSV, sized from its first record."""
    width = pl.read_csv(
        first_record.encode("utf-8"),
        separator=delimiter,
        has_header=False,
        infer_schema=False,
        null_values=NULL_VALUES,
    ).width
    names = synthetic_header(width, column_names)
    buf = io.StringIO()
    csv.writer(buf, delimiter=delimiter, lineterminator="\n").writerow(names)
    return buf.getvalue()


def _split_trailing_empty_lines(slice_bytes: bytes, separator: bytes) -> tuple[bytes, int]:
    """Split a slice of whole lines into its records and the number of empty lines after them.

    Those lines are blank rows inside the data if more records follow, and padding if none do.
    The reader only keeps their count until it knows, so any amount of padding fits in memory.
    """
    kept = slice_bytes[: records_end(slice_bytes, separator)]
    return kept, slice_bytes.count(b"\n", len(kept))


def _blank_frames(columns: pl.DataFrame, rows: int) -> Iterator[pl.DataFrame]:
    """Yield ``rows`` all-NULL rows with the given columns, in bounded frames."""
    while rows > 0:
        take = min(rows, 100_000)
        yield columns.clear(take)
        rows -= take


def _first_record_end(buf: bytes) -> int:
    """Index of the line break that ends the first record (quotes balanced), or -1."""
    start = 0
    quotes = 0
    while (nl := buf.find(b"\n", start)) != -1:
        quotes += buf.count(b'"', start, nl)
        if quotes % 2 == 0:
            return nl
        start = nl + 1
    return -1


def _check_multiline_header(header: str, delimiter: str) -> None:
    """Refuse a header that only looks closed because a stray quote paired with one in the data."""
    if "\n" not in header.rstrip("\r\n"):
        return
    try:
        list(csv.reader(io.StringIO(header, newline=""), delimiter=delimiter, strict=True))
    except csv.Error as exc:
        raise ValueError(f"Malformed CSV: unclosed quote in CSV header row ({exc}).") from exc


def _parse_csv_bytes_to_df(
    header_bytes: bytes,
    body_bytes: bytes,
    *,
    delimiter: str,
    encoding: str,
    comment_prefix: str | None,
) -> pl.DataFrame:
    """Parse complete CSV header + record slice in O(chunk) memory with encoding normalization."""
    enc_norm = encoding.lower().replace("_", "-")
    if enc_norm in ("utf8", "utf-8", "utf8-lossy", "utf-8-sig"):
        pl_enc = "utf8-lossy" if enc_norm == "utf8-lossy" else "utf8"
        payload = header_bytes + body_bytes
    else:
        decoded_text = (header_bytes + body_bytes).decode(encoding)
        payload = decoded_text.encode("utf-8")
        pl_enc = "utf8"

    return pl.read_csv(
        payload,
        separator=delimiter,
        encoding=pl_enc,
        comment_prefix=comment_prefix,
        infer_schema=False,
        ignore_errors=False,
        null_values=["", "NULL", "null", "NaN"],
    )


def _iter_csv_utf16_chunks(
    fh: Any,
    *,
    budget_bytes: int,
    chunk_target: int,
    delimiter: str,
    encoding: str,
    comment_prefix: str | None,
    cell_limit: int | None = None,
    explicit_max_cell: bool = False,
    has_header: bool = True,
    column_names: Sequence[str] | None = None,
) -> Iterator[pl.DataFrame]:
    """Stream UTF-16 / UTF-32 text CSVs safely with quote-parity record splitting."""
    eff_cell_limit = cell_limit if cell_limit is not None else min(budget_bytes * 2, 64 * 1024 * 1024)
    text_fh = io.TextIOWrapper(fh, encoding=encoding, newline=None)
    header_line: str | None = None
    first_data_line: str | None = None
    for idx, line in enumerate(text_fh):
        cleaned = line.lstrip("\ufeff") if idx == 0 else line
        if not cleaned.strip():
            continue
        if comment_prefix and cleaned.lstrip().startswith(comment_prefix):
            continue
        if has_header:
            header = cleaned
            while header.count('"') % 2 != 0:
                nxt = next(text_fh, None)
                if nxt is None or len(header) * 2 > budget_bytes:
                    raise ValueError("Malformed CSV: unclosed quote in CSV header row.")
                header += nxt
            header_line = header.rstrip("\r\n") + "\n"
            _check_multiline_header(header_line, delimiter)
        else:
            # A quoted field may span lines: take the whole first record before sizing the header.
            record = cleaned
            while record.count('"') % 2 != 0:
                nxt = next(text_fh, None)
                if nxt is None:
                    raise ValueError("Malformed CSV: unclosed quote in first CSV record.")
                record += nxt
                if len(record) * 2 > budget_bytes * 2:
                    raise MemoryBudgetExceededError(
                        f"First CSV record exceeds safe streaming chunk budget ({budget_bytes * 2:,d} bytes)."
                    )
            first_data_line = record
            header_line = _synthetic_header_line(
                record.rstrip("\r\n"), delimiter=delimiter, column_names=column_names
            )
        break

    if header_line is None:
        return

    header_bytes = header_line.encode("utf-8")
    columns = _parse_csv_bytes_to_df(
        header_bytes, b"", delimiter=delimiter, encoding="utf8", comment_prefix=comment_prefix
    )
    filler = " \t\r\n" + delimiter
    empty_lines = 0  # read since the last record; blank rows if another record follows
    yielded = False
    buf_lines: list[str] = []
    buf_bytes = 0
    quote_parity = 0
    if first_data_line is not None:
        quote_parity = first_data_line.count('"') % 2
        buf_lines.append(first_data_line)
        buf_bytes += len(first_data_line) * 2

    for line in text_fh:
        if quote_parity == 0 and not buf_lines:
            if not line.strip(filler):
                empty_lines += 1 if yielded or line.strip() else 0
                continue
            if comment_prefix and line.lstrip().startswith(comment_prefix):
                continue
        quote_parity = (quote_parity + line.count('"')) % 2
        buf_lines.append(line)
        buf_bytes += len(line) * 2
        if quote_parity == 0 and buf_bytes >= chunk_target:
            tail_empty = 0
            while buf_lines and not buf_lines[-1].strip(filler):
                buf_lines.pop()
                tail_empty += 1
            if buf_lines:
                yield from _blank_frames(columns, empty_lines)
                empty_lines = 0
                body_bytes = "".join(buf_lines).encode("utf-8")
                df = _parse_csv_bytes_to_df(
                    header_bytes,
                    body_bytes,
                    delimiter=delimiter,
                    encoding="utf8",
                    comment_prefix=comment_prefix,
                )
                if len(df) > 0:
                    yielded = True
                    yield df
            empty_lines += tail_empty
            buf_lines = []
            buf_bytes = 0
        elif buf_bytes > eff_cell_limit:
            if quote_parity == 1 and len(buf_lines) >= 2:
                raise OversizedQuotedCellError(
                    f"CSV multi-line quoted record ({buf_bytes:,d} bytes across {len(buf_lines):,d} lines) "
                    f"exceeds max_cell_bytes ({eff_cell_limit:,d} bytes). Pass a higher --max-cell-bytes if valid."
                )
            raise MemoryBudgetExceededError(
                f"CSV record exceeds safe streaming chunk budget ({eff_cell_limit:,d} bytes)."
            )
        elif (
            not explicit_max_cell
            and quote_parity == 1
            and len(buf_lines) >= UNCLOSED_QUOTE_LINE_LIMIT
            and buf_bytes >= chunk_target
        ):
            raise ValueError(
                f"Malformed CSV: unclosed quote spanning {buf_bytes:,d} bytes across {len(buf_lines):,d} lines."
            )

    if quote_parity != 0:
        raise ValueError("Malformed CSV: unclosed quote detected at end of CSV stream.")
    if buf_lines:
        body_bytes, _ = _split_trailing_empty_lines("".join(buf_lines).encode("utf-8"), delimiter.encode("utf-8"))
        if body_bytes:
            yield from _blank_frames(columns, empty_lines)
            df = _parse_csv_bytes_to_df(
                header_bytes,
                body_bytes,
                delimiter=delimiter,
                encoding="utf8",
                comment_prefix=comment_prefix,
            )
            if len(df) > 0:
                yielded = True
                yield df
    if not yielded:
        yield columns


def _find_safe_csv_split(buf: bytes) -> int:
    """Return index right after the last record boundary newline with balanced quotes in O(N)."""
    total_quotes = buf.count(b'"')
    target_tail_parity = total_quotes % 2
    quotes_after = 0
    prev_idx = len(buf)
    while prev_idx > 0:
        nl_idx = buf.rfind(b"\n", 0, prev_idx)
        if nl_idx == -1:
            break
        quotes_after += buf.count(b'"', nl_idx + 1, prev_idx)
        if quotes_after % 2 == target_tail_parity:
            return nl_idx + 1
        prev_idx = nl_idx
    return -1


def _iter_csv_byte_chunks(
    file_path: Path | str,
    max_memory_mb: int,
    *,
    delimiter: str = ",",
    encoding: str = "utf8",
    comment_prefix: str | None = None,
    storage_options: dict[str, Any] | None = None,
    max_cell_bytes: int | None = None,
    has_header: bool = True,
    column_names: Sequence[str] | None = None,
) -> Iterator[pl.DataFrame]:
    """Stream arbitrary-size CSVs in bounded byte slices with O(1) RSS overhead and fail-fast quote guards.

    A file with a header and no records yields one frame with its columns and no rows. A file with
    neither yields nothing.
    """
    validate_column_names(column_names, has_header)
    budget_bytes = int(max(max_memory_mb, 1) * 1024 * 1024 * ARROW_EXPANSION_SAFETY_FACTOR)
    cell_limit = (
        int(max_cell_bytes)
        if max_cell_bytes is not None
        else min(budget_bytes * 2, 64 * 1024 * 1024)
    )
    chunk_target = max(512 * 1024, min(4 * 1024 * 1024, budget_bytes))
    enc_norm = encoding.lower().replace("_", "-")
    comment_bytes = comment_prefix.encode(encoding, errors="replace") if comment_prefix else None

    with open_binary_stream(file_path, storage_options=storage_options) as fh:
        if enc_norm.startswith(("utf-16", "utf16", "utf-32", "utf32")):
            yield from _iter_csv_utf16_chunks(
                fh,
                budget_bytes=budget_bytes,
                chunk_target=chunk_target,
                delimiter=delimiter,
                encoding=encoding,
                comment_prefix=comment_prefix,
                cell_limit=cell_limit,
                explicit_max_cell=(max_cell_bytes is not None),
                has_header=has_header,
                column_names=column_names,
            )
            return

        buf = b""
        header_norm: bytes | None = None
        columns: pl.DataFrame | None = None
        separator = delimiter.encode(encoding, errors="replace")
        empty_lines = 0  # read since the last record; blank rows if another record follows
        yielded = False
        first_read = True
        cr_only_mode = False
        eof_reached = False

        while not eof_reached:
            raw = fh.read(chunk_target)
            if not raw:
                eof_reached = True
            else:
                if first_read:
                    first_read = False
                    if raw.startswith(b"\xef\xbb\xbf"):
                        raw = raw[3:]
                    first_cr = raw.find(b"\r")
                    first_nl = raw.find(b"\n")
                    # A line feed before the first CR (inside a quoted name) means LF or CRLF lines.
                    if first_cr != -1 and (first_nl == -1 or first_nl > first_cr + 1):
                        cr_only_mode = True
                if cr_only_mode:
                    raw = raw.replace(b"\r", b"\n")
                buf += raw

            while header_norm is None:
                nl_idx = buf.find(b"\n")
                if nl_idx == -1:
                    if not eof_reached:
                        if buf.count(b'"') % 2 == 1 and len(buf) > budget_bytes:
                            raise ValueError("Malformed CSV: unclosed quote in CSV header row.")
                        if len(buf) > budget_bytes * 2:
                            raise MemoryBudgetExceededError(
                                f"CSV header exceeds safe streaming chunk budget ({budget_bytes * 2:,d} bytes)."
                            )
                        break
                    cand = buf
                    buf = b""
                else:
                    cand = buf[:nl_idx]
                    buf = buf[nl_idx + 1 :]

                stripped = cand.strip()
                if not stripped:
                    if eof_reached and not buf:
                        return
                    continue
                if comment_bytes and cand.lstrip().startswith(comment_bytes):
                    if eof_reached and not buf:
                        return
                    continue
                if not has_header:
                    # A quoted field may span lines: extend to the end of the whole first record.
                    record, rest = cand, buf
                    while record.count(b'"') % 2 != 0:
                        nl = rest.find(b"\n")
                        if nl == -1:
                            if eof_reached and rest:
                                record, rest = record + b"\n" + rest, b""
                            break
                        record, rest = record + b"\n" + rest[:nl], rest[nl + 1 :]
                    if record.count(b'"') % 2 != 0:
                        if eof_reached:
                            raise ValueError("Malformed CSV: unclosed quote in first CSV record.")
                        if len(cand) + len(buf) > budget_bytes * 2:
                            raise MemoryBudgetExceededError(
                                f"First CSV record exceeds safe streaming chunk budget ({budget_bytes * 2:,d} bytes)."
                            )
                        buf = cand + b"\n" + buf  # wait for the rest of the record
                        break
                    codec = "utf-8" if enc_norm in ("utf8", "utf-8", "utf8-lossy", "utf-8-sig") else encoding
                    first_record = record.rstrip(b"\r").decode(codec, errors="replace")
                    header_norm = _synthetic_header_line(
                        first_record, delimiter=delimiter, column_names=column_names
                    ).encode(codec)
                    buf = cand + b"\n" + buf
                    break
                if cand.count(b'"') % 2 != 0:
                    # A quoted column name may contain line breaks: take the whole record.
                    whole = cand + b"\n" + buf if nl_idx != -1 else cand
                    end = _first_record_end(whole)
                    if end == -1 and eof_reached and whole.count(b'"') % 2 == 0:
                        end = len(whole)
                    if end == -1:
                        if eof_reached or len(whole) > budget_bytes:
                            raise ValueError("Malformed CSV: unclosed quote in CSV header row.")
                        buf = whole  # wait for the rest of the header
                        break
                    cand, buf = whole[:end], whole[end + 1 :]
                    codec = "utf-8" if enc_norm in ("utf8", "utf-8", "utf8-lossy", "utf-8-sig") else encoding
                    _check_multiline_header(cand.decode(codec, errors="replace"), delimiter)
                header_norm = cand.rstrip(b"\r") + b"\n"

            if header_norm is None:
                continue

            if columns is None:
                columns = _parse_csv_bytes_to_df(
                    header_norm, b"", delimiter=delimiter, encoding=encoding, comment_prefix=comment_prefix
                )

            if eof_reached:
                buf, _ = _split_trailing_empty_lines(buf, separator)
                if buf:
                    if buf.count(b'"') % 2 == 1:
                        raise ValueError("Malformed CSV: unclosed quote detected at end of CSV stream.")
                    yield from _blank_frames(columns, empty_lines)
                    df = _parse_csv_bytes_to_df(
                        header_norm,
                        buf,
                        delimiter=delimiter,
                        encoding=encoding,
                        comment_prefix=comment_prefix,
                    )
                    if len(df) > 0:
                        yielded = True
                        yield df
                if not yielded:
                    yield columns
                break

            split_pos = _find_safe_csv_split(buf)
            if split_pos == -1:
                last_nl = buf.rfind(b"\n")
                complete_prefix = buf[: last_nl + 1] if last_nl != -1 else buf
                odd_quotes = complete_prefix.count(b'"') % 2 == 1
                nl_count = complete_prefix.count(b"\n")
                if len(buf) > cell_limit:
                    if odd_quotes and nl_count >= 1:
                        raise OversizedQuotedCellError(
                            f"CSV multi-line quoted record ({len(buf):,d} bytes across {nl_count:,d} lines) "
                            f"exceeds max_cell_bytes ({cell_limit:,d} bytes). Pass a higher --max-cell-bytes if valid."
                        )
                    raise MemoryBudgetExceededError(
                        f"CSV record exceeds safe streaming chunk budget ({cell_limit:,d} bytes)."
                    )
                if (
                    max_cell_bytes is None
                    and odd_quotes
                    and nl_count >= UNCLOSED_QUOTE_LINE_LIMIT
                    and len(buf) >= chunk_target
                ):
                    raise ValueError(
                        f"Malformed CSV: unclosed quote spanning {len(buf):,d} bytes across {nl_count:,d} lines."
                    )
                continue

            slice_bytes, tail_empty = _split_trailing_empty_lines(buf[:split_pos], separator)
            buf = buf[split_pos:]
            if slice_bytes:
                yield from _blank_frames(columns, empty_lines)
                empty_lines = 0
                df = _parse_csv_bytes_to_df(
                    header_norm,
                    slice_bytes,
                    delimiter=delimiter,
                    encoding=encoding,
                    comment_prefix=comment_prefix,
                )
                if len(df) > 0:
                    yielded = True
                    yield df
            empty_lines += tail_empty


def _iter_file_batches(
    file_path: Path | str,
    max_memory_mb: int,
    *,
    delimiter: str = ",",
    encoding: str = "utf8",
    comment_prefix: str | None = None,
    storage_options: dict[str, Any] | None = None,
    max_cell_bytes: int | None = None,
    required_columns: set[str] | None = None,
    has_header: bool = True,
    column_names: Sequence[str] | None = None,
) -> tuple[pl.DataFrame | None, Iterator[pl.DataFrame]]:
    """Return (header_schema_sample_or_none, lazy_batch_iterator) for Parquet or CSV (local or cloud URI)."""
    budget_bytes = int(max(max_memory_mb, 1) * 1024 * 1024 * ARROW_EXPANSION_SAFETY_FACTOR)
    target_str = str(file_path)
    is_parquet = target_str.lower().split("?")[0].endswith(".parquet")

    if is_parquet:
        try:
            importlib.import_module("pyarrow.parquet")
        except ImportError:
            try:
                lf_pq = pl.scan_parquet(
                    target_str,
                    storage_options=storage_options,
                    low_memory=True,
                    parallel="none",
                    cache=False,
                )
                sample_df = lf_pq.head(1000).collect()
            except Exception as exc:
                if not is_remote_uri(file_path):
                    raise
                raise ImportError(
                    f"Remote Parquet streaming for '{file_path}' failed without PyArrow: {exc}. "
                    'Install pyarrow (e.g. pip install "silentdrift[iceberg]") to stream remote Parquet safely.'
                ) from exc
            batch_size = _derive_batch_size_from_sample(sample_df, max_memory_mb=max_memory_mb)
            return sample_df, _iter_lazy_batches(lf_pq, batch_size, budget_bytes=budget_bytes)

        import pyarrow as pa

        pf = open_pyarrow_parquet(file_path, storage_options=storage_options)
        batch_size = _derive_batch_size(pf, max_memory_mb=max_memory_mb)
        arrow_schema = pf.schema_arrow
        full_empty_df = pl.from_arrow(arrow_schema.empty_table())
        schema_sample_df = full_empty_df if isinstance(full_empty_df, pl.DataFrame) else None
        req = required_columns or set()
        scalar_cols = [
            f.name for f in arrow_schema if (not _arrow_is_nested_or_binary(f.type)) or (f.name in req)
        ]
        proj_cols = scalar_cols if scalar_cols and len(scalar_cols) < len(arrow_schema) else None

        def _pyarrow_iter() -> Iterator[pl.DataFrame]:
            try:
                for rb in pf.iter_batches(batch_size=batch_size, columns=proj_cols, use_threads=False):
                    batch_df = pl.from_arrow(rb)
                    del rb
                    if isinstance(batch_df, pl.DataFrame) and len(batch_df) > 0:
                        yield batch_df
                    del batch_df
            finally:
                close_fn = getattr(pf, "close", None)
                if callable(close_fn):
                    close_fn()
                pa.default_memory_pool().release_unused()

        return schema_sample_df, _pyarrow_iter()

    chunk_iter = _iter_csv_byte_chunks(
        file_path,
        max_memory_mb=max_memory_mb,
        delimiter=delimiter,
        encoding=encoding,
        comment_prefix=comment_prefix,
        storage_options=storage_options,
        max_cell_bytes=max_cell_bytes,
        has_header=has_header,
        column_names=column_names,
    )
    first_chunk = next(chunk_iter, None)
    if first_chunk is None:
        return None, iter(())
    sample_csv = first_chunk.head(1000)
    _derive_batch_size_from_sample(sample_csv, max_memory_mb=max_memory_mb)

    def _chained_csv() -> Iterator[pl.DataFrame]:
        yield first_chunk
        yield from chunk_iter

    return sample_csv, _chained_csv()


def _lookup_deleted_positions(
    file_path: Path | str,
    deleted_positions_by_file: dict[str, set[int]] | None,
) -> list[int] | None:
    """Resolve sorted row-position deletions for a given local path or remote URI."""
    if not deleted_positions_by_file:
        return None
    raw_key = str(file_path)
    candidates = [raw_key, normalize_object_uri(raw_key)]
    if not is_remote_uri(file_path):
        try:
            candidates.append(str(Path(file_path).resolve()))
            candidates.append(Path(file_path).resolve().as_posix())
        except OSError:
            pass
    for key in candidates:
        pos_set = deleted_positions_by_file.get(key)
        if pos_set:
            return sorted(pos_set)
    return None


def _lookup_equality_filters(
    file_path: Path | str,
    filters_by_file: Mapping[str, Sequence[tuple[list[str], pl.DataFrame]]] | None,
) -> list[tuple[list[str], pl.DataFrame]]:
    """Resolve per-file equality-delete filters using normalized URI/path keys."""
    if not filters_by_file:
        return []
    candidates = [str(file_path), normalize_object_uri(str(file_path))]
    if not is_remote_uri(str(file_path)):
        try:
            candidates.append(str(Path(file_path).resolve()))
            candidates.append(Path(file_path).resolve().as_posix())
        except OSError:
            pass
    for key in candidates:
        found = filters_by_file.get(key)
        if found:
            return list(found)
    return []


def audit_parquet_files(
    file_paths: Sequence[Path | str],
    *,
    engine: str,
    table_uri: str,
    snapshot_id_or_version: str,
    policy: FirewallPolicy | None = None,
    baseline: BaselineBundle | None = None,
    sign_key_pem: Path | str | bytes | None = None,
    max_memory_mb: int = 1024,
    skipped_delete_files: int = 0,
    base_dir: Path | str | None = None,
    column_mapping: ColumnMapping | None = None,
    storage_options: dict[str, Any] | None = None,
    deleted_positions_by_file: dict[str, set[int]] | None = None,
    equality_delete_filters: Sequence[tuple[list[str], pl.DataFrame]] | None = None,
    equality_delete_filters_by_file: Mapping[str, Sequence[tuple[list[str], pl.DataFrame]]] | None = None,
    extra_metadata: dict[str, Any] | None = None,
    ml_baseline_df: pl.DataFrame | None = None,
) -> LakehouseGateResult:
    """Stream committed Parquet files in byte-capped batches using additive counters + bounded reservoir."""
    return audit_files_streaming(
        file_paths,
        engine=engine,
        table_uri=table_uri,
        snapshot_id_or_version=snapshot_id_or_version,
        policy=policy,
        baseline=baseline,
        sign_key_pem=sign_key_pem,
        max_memory_mb=max_memory_mb,
        skipped_delete_files=skipped_delete_files,
        base_dir=base_dir,
        column_mapping=column_mapping,
        storage_options=storage_options,
        deleted_positions_by_file=deleted_positions_by_file,
        equality_delete_filters=equality_delete_filters,
        equality_delete_filters_by_file=equality_delete_filters_by_file,
        extra_metadata=extra_metadata,
        ml_baseline_df=ml_baseline_df,
    )


def audit_files_streaming(
    file_paths: Sequence[Path | str],
    *,
    engine: str,
    table_uri: str,
    snapshot_id_or_version: str,
    policy: FirewallPolicy | None = None,
    baseline: BaselineBundle | None = None,
    sign_key_pem: Path | str | bytes | None = None,
    max_memory_mb: int = 1024,
    skipped_delete_files: int = 0,
    base_dir: Path | str | None = None,
    column_mapping: ColumnMapping | None = None,
    actor_key_prefix: str | None = None,
    content_sha256_override: str | None = None,
    dataset_name_override: str | None = None,
    registry: PathologyRegistry | None = None,
    storage_options: dict[str, Any] | None = None,
    delimiter: str = ",",
    encoding: str = "utf8",
    comment_prefix: str | None = None,
    max_cell_bytes: int | None = None,
    deleted_positions_by_file: dict[str, set[int]] | None = None,
    equality_delete_filters: Sequence[tuple[list[str], pl.DataFrame]] | None = None,
    equality_delete_filters_by_file: Mapping[str, Sequence[tuple[list[str], pl.DataFrame]]] | None = None,
    extra_metadata: dict[str, Any] | None = None,
    ml_baseline_df: pl.DataFrame | None = None,
    has_header: bool = True,
    column_names: Sequence[str] | None = None,
) -> LakehouseGateResult:
    """Stream Parquet or CSV files under a bounded memory cap using pure Polars (or PyArrow when installed)."""
    validate_column_names(column_names, has_header)
    t0 = time.perf_counter()
    active_policy = policy or FirewallPolicy()
    resolved_paths = [normalize_target(p) for p in file_paths]
    actor_prefix = actor_key_prefix or f"{engine}-gate"
    dataset_label = dataset_name_override or table_uri

    if not resolved_paths:
        empty_df = pl.DataFrame()
        schema_hash = compute_schema_hash(empty_df)
        created_at = datetime.datetime.now(datetime.timezone.utc).isoformat()
        receipt_id = str(uuid.uuid4())
        empty_tainted = False
        empty_taint_reasons: list[str] = []
        if extra_metadata:
            eq_cnt = int(extra_metadata.get("mor_equality_delete_files", 0))
            unresolved_eq = int(extra_metadata.get("mor_unresolved_equality_delete_files", 0))
            eq_applied = bool(extra_metadata.get("mor_equality_deletes_applied", False))
            if unresolved_eq > 0:
                empty_tainted = True
                empty_taint_reasons.append(
                    f"iceberg_mor_equality_deletes: {unresolved_eq} equality-delete file(s) could not be resolved against table schema."
                )
            elif eq_cnt > 0 and not eq_applied:
                empty_tainted = True
                empty_taint_reasons.append(
                    f"iceberg_mor_equality_deletes: {eq_cnt} equality-delete file(s) present (not anti-joined)."
                )
        empty_tier = (
            TIER_3_HARD_REFUSAL
            if (active_policy.strict_taint and empty_tainted)
            else (TIER_2_PROBABILISTIC if empty_tainted else TIER_1_DETERMINISTIC)
        )
        base_payload: dict[str, Any] = {
            "schema_version": "1.0",
            "receipt_id": receipt_id,
            "created_at_utc": created_at,
            "actor_key_prefix": actor_prefix,
            "dataset_name": dataset_label,
            "input_sha256": "0" * 64,
            "row_count": 0,
            "adjudication_tier": empty_tier,
            "authenticity_score": 1.0,
            "structural_hard_hits": 0,
            "synthetic_signal_hits": 0,
            "tainted": empty_tainted,
            "taint_reasons": empty_taint_reasons,
            "resolved_columns": {},
            "findings": [],
        }
        receipt = FirewallReceipt(
            receipt_id=receipt_id,
            created_at_utc=created_at,
            actor_key_prefix=actor_prefix,
            dataset_name=dataset_label,
            input_sha256="0" * 64,
            row_count=0,
            adjudication_tier=empty_tier,
            authenticity_score=1.0,
            structural_hard_hits=0,
            synthetic_signal_hits=0,
            elapsed_ms=round((time.perf_counter() - t0) * 1000, 2),
            resolved_columns={},
            findings=[],
            receipt_sha256=_compute_receipt_hash(base_payload),
            schema_version="1.0",
            input_hash_source="content",
            tainted=empty_tainted,
            taint_reasons=empty_taint_reasons,
        )
        empty_meta: dict[str, Any] = {
            "adjudication_tier": receipt.adjudication_tier,
            "tainted": empty_tainted,
            "taint_reasons": empty_taint_reasons,
            "manifest_sha256": "",
            "skipped_delete_files": skipped_delete_files,
            "schema_hash": schema_hash,
            "mor_deleted_rows_filtered": 0,
        }
        if extra_metadata:
            empty_meta.update(extra_metadata)
        return LakehouseGateResult(
            receipt=receipt,
            attestation=None,
            audited_files=[],
            skipped_delete_files=skipped_delete_files,
            metadata=empty_meta,
        )

    manifest_sha256, audited_files = compute_file_manifest(
        resolved_paths, base_dir=base_dir, storage_options=storage_options
    )
    input_sha256 = content_sha256_override or manifest_sha256

    # Exact additive streaming state
    total_rows = 0
    mor_deleted_rows_filtered = 0
    mor_equality_deleted_rows_filtered = 0
    inline_affected = 0
    header_columns: list[str] | None = None
    # header_row_looks_like_data only applies to names read from a CSV file's first line.
    csv_header_inferred = has_header and any(
        not str(p).lower().split("?")[0].endswith(".parquet") for p in resolved_paths
    )
    has_csv = any(not str(p).lower().split("?")[0].endswith(".parquet") for p in resolved_paths)
    key_evidence = KeyEvidence()
    f32_n_valid = 0
    f32_micro_noisy = 0
    f32_macro_obs = 0
    f32_macro_exp = 0.0
    f32_macro_var = 0.0
    f32_macro_uniq: set[float] = set()
    weekday_counts = np.zeros(7, dtype=np.float64)

    # Full-stream bounded Year/Day swap accumulators (<= 256 years x 32 days = 64 KB)
    year_day_counts: dict[int, np.ndarray] = {}
    year_boundary_counts: dict[int, list[int]] = {}
    global_day_counts = np.zeros(32, dtype=np.int64)
    valid_ts_total = 0
    clock_time_rows = 0
    localized_year_day_finding: DetectorFinding | None = None

    # Full-stream bounded Geo-entropy accumulators (<= 16,384 city-zip pairs + <= 1,024 streets)
    geo_city_zip_counts: dict[tuple[str, str, str], int] = {}
    geo_city_totals: dict[tuple[str, str], int] = {}
    geo_streets: set[str] = set()
    geo_total_rows = 0
    geo_source_label = ""
    localized_geo_finding: DetectorFinding | None = None

    # Strictly bounded categorical counts (<= 128 keys from baseline.json + __OTHER__)
    bounded_cat_counts: dict[str, dict[str, int]] = {}
    bounded_cat_other: dict[str, int] = {}
    bounded_cat_totals: dict[str, int] = {}
    if baseline is not None:
        for col, ref_cat in baseline.categorical_columns.items():
            if ref_cat.other_share <= 0.50:
                bounded_cat_counts[col] = {k: 0 for k in ref_cat.top_k_freqs}
                bounded_cat_other[col] = 0
                bounded_cat_totals[col] = 0

    # Deterministic bounded reservoir sample (K = 10,000, seed = 42) — skipped when unused
    need_reservoir = (
        (baseline is not None)
        or active_policy.enable_benford
        or (registry is not None)
        or (ml_baseline_df is not None)
    )
    rng = np.random.default_rng(RESERVOIR_SEED)
    reservoir_frames: list[pl.DataFrame] = []
    reservoir_rows = 0

    resolved_cols: ColumnMapping | None = None
    schema_hash = ""
    missing_eq_key_cols: set[str] = set()

    for file_path in resolved_paths:
        deleted_sorted = _lookup_deleted_positions(file_path, deleted_positions_by_file)
        file_eq_filters: list[tuple[list[str], pl.DataFrame]] = []
        if equality_delete_filters:
            file_eq_filters.extend(equality_delete_filters)
        file_eq_filters.extend(_lookup_equality_filters(file_path, equality_delete_filters_by_file))
        req_eq_cols: set[str] = set()
        for eq_cols, _ in file_eq_filters:
            req_eq_cols.update(eq_cols)

        schema_sample, batch_iter = _iter_file_batches(
            file_path,
            max_memory_mb=max_memory_mb,
            delimiter=delimiter,
            encoding=encoding,
            comment_prefix=comment_prefix,
            storage_options=storage_options,
            max_cell_bytes=max_cell_bytes,
            required_columns=req_eq_cols or None,
            has_header=has_header,
            column_names=column_names,
        )
        if schema_sample is not None and header_columns is None:
            header_columns = list(schema_sample.columns)
        if schema_sample is not None and not schema_hash:
            schema_hash = compute_schema_hash(schema_sample)
            if len(schema_sample) > 0 and resolved_cols is None:
                resolved_cols = resolve_columns(schema_sample, column_mapping)

        del_ptr = 0
        file_row_offset = 0

        for batch_df in batch_iter:
            if resolved_cols is None:
                resolved_cols = resolve_columns(batch_df, column_mapping)
                if not schema_hash:
                    schema_hash = compute_schema_hash(batch_df)

            raw_len = len(batch_df)
            if deleted_sorted is not None and del_ptr < len(deleted_sorted):
                batch_end = file_row_offset + raw_len
                while del_ptr < len(deleted_sorted) and deleted_sorted[del_ptr] < file_row_offset:
                    del_ptr += 1
                batch_drop: list[int] = []
                while del_ptr < len(deleted_sorted) and deleted_sorted[del_ptr] < batch_end:
                    batch_drop.append(deleted_sorted[del_ptr] - file_row_offset)
                    del_ptr += 1
                if batch_drop:
                    keep_mask = np.ones(raw_len, dtype=bool)
                    keep_mask[batch_drop] = False
                    batch_df = batch_df.filter(pl.Series(keep_mask))
                    mor_deleted_rows_filtered += len(batch_drop)
            file_row_offset += raw_len

            if file_eq_filters and len(batch_df) > 0:
                for eq_cols, eq_df in file_eq_filters:
                    if not eq_cols or len(eq_df) == 0:
                        continue
                    if not all(c in batch_df.columns for c in eq_cols):
                        missing_eq_key_cols.update(c for c in eq_cols if c not in batch_df.columns)
                        continue
                    before_eq = len(batch_df)
                    cast_exprs = [
                        pl.col(c).cast(batch_df.schema[c], strict=False)
                        for c in eq_cols
                    ]
                    eq_cast = eq_df.select(cast_exprs)
                    batch_df = batch_df.join(eq_cast, on=eq_cols, how="anti", nulls_equal=True)
                    dropped_eq = before_eq - len(batch_df)
                    if dropped_eq > 0:
                        mor_equality_deleted_rows_filtered += dropped_eq
                        mor_deleted_rows_filtered += dropped_eq
                        if len(batch_df) == 0:
                            break

            b_len = len(batch_df)
            if b_len == 0:
                continue
            total_rows += b_len

            # Additive deterministic checks
            f_inline = _detect_inline_headers_and_null_bursts(batch_df, csv_header_inferred=csv_header_inferred)
            inline_affected += f_inline.affected_rows

            key_evidence.add_batch(
                batch_df,
                resolved_cols.id_col if resolved_cols.id_col and resolved_cols.id_col in batch_df.columns else None,
            )

            f32_stats = collect_float32_stats(batch_df, resolved_cols.price_col)
            f32_n_valid += f32_stats.n_valid
            f32_micro_noisy += f32_stats.micro_noisy
            f32_macro_obs += f32_stats.macro_obs
            f32_macro_exp += f32_stats.macro_exp
            f32_macro_var += f32_stats.macro_var
            if len(f32_macro_uniq) < 64 and f32_stats.macro_unique_vals:
                for u_val in f32_stats.macro_unique_vals:
                    f32_macro_uniq.add(u_val)
                    if len(f32_macro_uniq) >= 64:
                        break

            # Exact 7-bin weekday histogram + full-stream bounded Year/Day swap accumulators
            if resolved_cols.date_col and resolved_cols.date_col in batch_df.columns:
                col_dt = batch_df[resolved_cols.date_col]
                if not is_nested_or_binary_dtype(col_dt.dtype):
                    is_native_dt = col_dt.dtype in (pl.Date, pl.Datetime) or isinstance(col_dt.dtype, pl.Datetime)
                    if is_native_dt:
                        parsed_dt = col_dt.drop_nulls()
                        if len(parsed_dt) > 0:
                            dow = parsed_dt.dt.weekday().to_numpy()
                            weekday_counts += np.bincount(dow, minlength=8)[1:8].astype(np.float64)
                            valid_ts_total += len(parsed_dt)
                            clock_time_rows += count_clock_times(parsed_dt)
                            yb_df = period_boundary_by_year(
                                parsed_dt.dt.year(), parsed_dt.dt.month(), parsed_dt.dt.day()
                            )
                            yd_counts_df = (
                                pl.DataFrame(
                                    {
                                        "y": parsed_dt.dt.year().cast(pl.Int32),
                                        "d": parsed_dt.dt.day().cast(pl.Int32),
                                    }
                                )
                                .filter((pl.col("d") >= 1) & (pl.col("d") <= 31))
                                .group_by(["y", "d"])
                                .len()
                            )
                        else:
                            yd_counts_df = None
                    else:
                        s_dt = col_dt.cast(pl.String).drop_nulls()
                        parsed_dt = s_dt.str.slice(0, 10).str.to_date("%Y-%m-%d", strict=False).drop_nulls()
                        if len(parsed_dt) > 0:
                            dow = parsed_dt.dt.weekday().to_numpy()
                            weekday_counts += np.bincount(dow, minlength=8)[1:8].astype(np.float64)
                        iso_s = s_dt.filter(s_dt.str.contains(r"^\d{4}-\d{2}-\d{2}"))
                        if len(iso_s) > 0:
                            valid_ts_total += len(iso_s)
                            clock_time_rows += count_clock_times(iso_s)
                            yb_df = period_boundary_by_year(
                                iso_s.str.slice(0, 4), iso_s.str.slice(5, 2), iso_s.str.slice(8, 2)
                            )
                            yd_counts_df = (
                                pl.DataFrame(
                                    {
                                        "y": iso_s.str.slice(0, 4).cast(pl.Int32),
                                        "d": iso_s.str.slice(8, 2).cast(pl.Int32),
                                    }
                                )
                                .filter((pl.col("d") >= 1) & (pl.col("d") <= 31))
                                .group_by(["y", "d"])
                                .len()
                            )
                        else:
                            yd_counts_df = None

                    if yd_counts_df is not None:
                        for yb_y, yb_b, yb_me in yb_df.iter_rows():
                            acc = year_boundary_counts.setdefault(int(yb_y), [0, 0])
                            acc[0] += int(yb_b)
                            acc[1] += int(yb_me)
                        for y_val, d_val, cnt_val in yd_counts_df.iter_rows():
                            y_int = int(y_val)
                            d_int = int(d_val)
                            c_int = int(cnt_val)
                            global_day_counts[d_int] += c_int
                            arr = year_day_counts.get(y_int)
                            if arr is None and len(year_day_counts) < MAX_TRACKED_YEARS:
                                arr = np.zeros(32, dtype=np.int64)
                                year_day_counts[y_int] = arr
                            if arr is not None:
                                arr[d_int] += c_int

                        if localized_year_day_finding is None:
                            b_yd = _detect_year_day_swap(batch_df, resolved_cols.date_col)
                            # A batch sees only part of the years: only a certain swap counts here.
                            if b_yd.severity == "CRITICAL":
                                localized_year_day_finding = b_yd

            # Full-stream bounded Geo-entropy accumulators
            extracted_geo = extract_geo_components(
                batch_df,
                resolved_cols.address_col,
                city_col=resolved_cols.city_col,
                state_col=resolved_cols.state_col,
                zip_col=resolved_cols.zip_col,
                street_col=resolved_cols.street_col,
            )
            if extracted_geo is not None:
                src_lbl, geo_df = extracted_geo
                if not geo_source_label:
                    geo_source_label = src_lbl
                if len(geo_df) > 0:
                    geo_total_rows += len(geo_df)
                    cz_df = geo_df.group_by(["city", "state", "zip"]).len()
                    for city_v, state_v, zip_v, cnt_v in cz_df.iter_rows():
                        c_key = (str(city_v), str(state_v))
                        cz_key = (str(city_v), str(state_v), str(zip_v))
                        cnt_int = int(cnt_v)
                        if cz_key in geo_city_zip_counts or len(geo_city_zip_counts) < MAX_GEO_KEYS:
                            geo_city_zip_counts[cz_key] = geo_city_zip_counts.get(cz_key, 0) + cnt_int
                            geo_city_totals[c_key] = geo_city_totals.get(c_key, 0) + cnt_int
                    if len(geo_streets) < MAX_TRACKED_STREETS:
                        for st_val in geo_df["street"].drop_nulls().unique().to_list():
                            geo_streets.add(str(st_val))
                            if len(geo_streets) >= MAX_TRACKED_STREETS:
                                break
                    if localized_geo_finding is None and len(geo_df) >= 500:
                        b_cities = len(cz_df.select(["city", "state"]).unique())
                        if b_cities >= 5:
                            b_streets = int(geo_df["street"].drop_nulls().n_unique())
                            if 0 < b_streets <= 60:
                                b_ctot = cz_df.group_by(["city", "state"]).agg(pl.col("len").sum().alias("ct"))
                                b_join = cz_df.join(b_ctot, on=["city", "state"])
                                b_pz = b_join["len"].to_numpy() / b_join["ct"].to_numpy()
                                b_pcz = b_join["len"].to_numpy() / float(len(geo_df))
                                b_ent = float(-np.sum(b_pcz * np.log2(np.clip(b_pz, 1e-12, 1.0))))
                                avg_rc = float(len(geo_df)) / max(b_cities, 1)
                                if b_ent < 0.10 and avg_rc >= 50:
                                    localized_geo_finding = DetectorFinding(
                                        detector="geo_entropy_birthday_paradox",
                                        category="STATISTICAL_SYNTHETIC",
                                        severity="HIGH",
                                        triggered=True,
                                        metric_value=round(b_ent, 4),
                                        threshold=0.10,
                                        summary=(
                                            f"Localized synthetic geo fingerprint on '{src_lbl}': "
                                            f"H(ZIP | city, state)={b_ent:.4f} bits across {b_cities} city/state pairs and {b_streets} distinct streets."
                                        ),
                                        affected_rows=len(geo_df),
                                    )

            # Bounded O(128) categorical frequency counts
            for col, known_map in bounded_cat_counts.items():
                if col not in batch_df.columns or is_nested_or_binary_dtype(batch_df[col].dtype):
                    continue
                non_null = batch_df[col].cast(pl.String).drop_nulls()
                if len(non_null) == 0:
                    continue
                bounded_cat_totals[col] += len(non_null)
                vc = non_null.value_counts()
                for val, cnt in zip(vc[col].to_list(), vc["count"].to_list()):
                    s_val = str(val)
                    if s_val in known_map:
                        known_map[s_val] += int(cnt)
                    else:
                        bounded_cat_other[col] += int(cnt)

            # Update bounded reservoir sample only when baseline/Benford/registry needs it (exact Algorithm R)
            if need_reservoir:
                if reservoir_rows < RESERVOIR_MAX_ROWS:
                    take = min(b_len, RESERVOIR_MAX_ROWS - reservoir_rows)
                    if take == b_len:
                        reservoir_frames.append(batch_df)
                    else:
                        idx = rng.choice(b_len, size=take, replace=False)
                        reservoir_frames.append(batch_df[idx.tolist()])
                    reservoir_rows += take
                else:
                    keep_prob = RESERVOIR_MAX_ROWS / float(total_rows)
                    n_replace = min(int(rng.binomial(b_len, min(keep_prob, 1.0))), RESERVOIR_MAX_ROWS, b_len)
                    if n_replace > 0:
                        existing = (
                            reservoir_frames[0]
                            if len(reservoir_frames) == 1
                            else pl.concat(reservoir_frames, how="diagonal_relaxed")
                        )
                        keep_existing_idx = rng.choice(
                            len(existing), size=max(0, RESERVOIR_MAX_ROWS - n_replace), replace=False
                        )
                        sample_idx = rng.choice(b_len, size=n_replace, replace=False)
                        combined = pl.concat(
                            [existing[keep_existing_idx.tolist()], batch_df[sample_idx.tolist()]],
                            how="diagonal_relaxed",
                        )
                        reservoir_frames = [combined]
                        reservoir_rows = len(combined)

    reservoir_df = (
        pl.concat(reservoir_frames, how="diagonal_relaxed") if reservoir_frames else pl.DataFrame()
    )
    resolved_final = resolved_cols or ColumnMapping()

    # Assemble core findings from exact additive counters + bounded reservoir
    inline_finding = DetectorFinding(
        detector="inline_headers_and_nulls",
        category="STRUCTURAL_HARD",
        severity="CRITICAL" if inline_affected > 0 else "PASS",
        triggered=inline_affected > 0,
        metric_value=float(inline_affected),
        threshold=0.0,
        summary=(
            f"Detected {inline_affected:,d} embedded CSV header or all-NULL rows across streamed Parquet diff."
            if inline_affected > 0
            else "Zero embedded CSV headers or all-NULL rows detected."
        ),
        affected_rows=inline_affected,
    )
    if total_rows == 0 and has_csv:
        inline_finding = build_empty_batch_finding(has_columns=bool(header_columns))

    pk_finding = build_key_wipe_finding(
        key_evidence,
        resolved_final.id_col,
        declared=_id_col_declared(column_mapping, resolved_final),
    )

    f32_finding = build_float32_finding(
        resolved_final.price_col,
        n_valid=f32_n_valid if resolved_final.price_col else 0,
        micro_noisy=f32_micro_noisy,
        macro_obs=f32_macro_obs,
        macro_exp=f32_macro_exp,
        macro_var=f32_macro_var,
        macro_uniq_count=len(f32_macro_uniq),
        threshold=0.05,
        precision_digits=4,
    )

    if float(np.sum(weekday_counts)) >= 500:
        cv = float(np.std(weekday_counts)) / max(float(np.mean(weekday_counts)), 1.0)
        p_val = _chisquare_df6_pvalue(weekday_counts)
        wd_trig = (cv < 0.022) or (cv < 0.03 and p_val > 0.05)
        weekday_finding = DetectorFinding(
            detector="weekday_uniformity",
            category="STATISTICAL_SYNTHETIC",
            severity="MEDIUM" if wd_trig else "PASS",
            triggered=wd_trig,
            metric_value=round(cv, 5),
            threshold=0.022,
            summary=(
                f"Suspiciously flat Mon-Sun distribution (CV={cv:.4f}, chi2 p={p_val:.3f})."
                if wd_trig
                else f"Natural day-of-week variance observed (CV={cv:.4f})."
            ),
        )
    else:
        weekday_finding = DetectorFinding(
            detector="weekday_uniformity",
            category="STATISTICAL_SYNTHETIC",
            severity="PASS",
            triggered=False,
            metric_value=0.0,
            threshold=0.022,
            summary="Batch too small (<500 rows) or timestamp column absent.",
        )

    if localized_year_day_finding is not None:
        year_day_finding = localized_year_day_finding
    elif not resolved_final.date_col or total_rows < 50:
        year_day_finding = DetectorFinding(
            detector="year_day_swap",
            category="STRUCTURAL_HARD",
            severity="PASS",
            triggered=False,
            metric_value=0.0,
            threshold=0.90,
            summary="Timestamp column absent or batch too small.",
        )
    elif valid_ts_total < 50:
        year_day_finding = DetectorFinding(
            detector="year_day_swap",
            category="STRUCTURAL_HARD",
            severity="PASS",
            triggered=False,
            metric_value=0.0,
            threshold=0.90,
            summary="Insufficient ISO timestamps to evaluate Year/Day swap.",
        )
    else:
        n_years = len(year_day_counts)
        sorted_days = np.sort(global_day_counts[1:])
        top2_day_share = float(sorted_days[-2:].sum()) / float(max(valid_ts_total, 1))
        monthly_global = bool(year_day_counts) and is_monthly_day1_cadence(
            min(year_day_counts),
            max(year_day_counts),
            int(global_day_counts[1]),
            valid_ts_total,
        )
        global_trig = (
            n_years >= 15
            and top2_day_share >= 0.90
            and not monthly_global
            and not is_period_boundary_cadence(
                sum(v[0] for v in year_boundary_counts.values()),
                sum(v[1] for v in year_boundary_counts.values()),
                valid_ts_total,
            )
        )

        collapsed_years = 0
        collapsed_rows = 0
        collapsed_day1 = 0
        collapsed_yr_keys: list[int] = []
        for yr, arr in year_day_counts.items():
            y_tot = int(arr[1:].sum())
            if y_tot >= 3:
                y_top2 = int(np.sort(arr[1:])[-2:].sum())
                if (y_top2 / float(y_tot)) >= 0.90:
                    collapsed_years += 1
                    collapsed_rows += y_tot
                    collapsed_day1 += int(arr[1])
                    collapsed_yr_keys.append(yr)
        monthly_subpop = bool(collapsed_yr_keys) and is_monthly_day1_cadence(
            min(collapsed_yr_keys),
            max(collapsed_yr_keys),
            collapsed_day1,
            collapsed_rows,
        )
        subpop_trig = (
            collapsed_years >= 15
            and collapsed_rows >= 50
            and not monthly_subpop
            and not is_period_boundary_cadence(
                sum(year_boundary_counts.get(y, [0, 0])[0] for y in collapsed_yr_keys),
                sum(year_boundary_counts.get(y, [0, 0])[1] for y in collapsed_yr_keys),
                collapsed_rows,
            )
        )

        yd_severity = "PASS"
        if global_trig:
            yd_severity = grade_year_day_swap(
                max(year_day_counts),
                sum(int(a[1:].sum()) for y, a in year_day_counts.items() if SWAP_YEARS[0] <= y <= SWAP_YEARS[1]),
                valid_ts_total,
                clock_time_rows,
            )
            global_trig = yd_severity != "PASS"
        if subpop_trig and not global_trig:
            yd_severity = grade_year_day_swap(
                max(collapsed_yr_keys),
                sum(
                    int(year_day_counts[y][1:].sum())
                    for y in collapsed_yr_keys
                    if SWAP_YEARS[0] <= y <= SWAP_YEARS[1]
                ),
                collapsed_rows,
                0,
            )
            subpop_trig = yd_severity != "PASS"
            if subpop_trig:
                # The table's other dates are ordinary, so it is not a fixed-day series: refuse.
                yd_severity = "CRITICAL"
        yd_trig = global_trig or subpop_trig
        yd_label = (
            "swap detected" if yd_severity == "CRITICAL" else "swap possible, or a series dated on a fixed day,"
        )
        if global_trig:
            yd_summary = (
                f"Year/Day {yd_label} on '{resolved_final.date_col}': {n_years} distinct years "
                f"while {top2_day_share * 100:.1f}% of rows collapse onto <=2 day-of-month values."
            )
            yd_metric = round(top2_day_share, 4)
            yd_affected = valid_ts_total
        elif subpop_trig:
            yd_summary = (
                f"Localized Year/Day {yd_label} on '{resolved_final.date_col}': {collapsed_years} distinct years "
                f"({collapsed_rows:,d} rows) each collapse >=90% onto <=2 day-of-month values."
            )
            yd_metric = round(collapsed_rows / float(max(valid_ts_total, 1)), 5)
            yd_affected = collapsed_rows
        else:
            yd_summary = (
                f"Temporal span on '{resolved_final.date_col}' healthy ({n_years} distinct years, "
                f"top-2 day share {top2_day_share * 100:.1f}%)."
            )
            yd_metric = round(top2_day_share, 4)
            yd_affected = 0
        year_day_finding = DetectorFinding(
            detector="year_day_swap",
            category="STRUCTURAL_HARD",
            severity=yd_severity,
            triggered=yd_trig,
            metric_value=yd_metric,
            threshold=0.90,
            summary=yd_summary,
            affected_rows=yd_affected,
        )

    if localized_geo_finding is not None:
        geo_finding = localized_geo_finding
    elif total_rows < 500:
        geo_finding = DetectorFinding(
            detector="geo_entropy_birthday_paradox",
            category="STATISTICAL_SYNTHETIC",
            severity="PASS",
            triggered=False,
            metric_value=1.0,
            threshold=0.10,
            summary="Batch too small (<500 rows) for geo-entropy test.",
        )
    elif not geo_source_label:
        geo_finding = DetectorFinding(
            detector="geo_entropy_birthday_paradox",
            category="STATISTICAL_SYNTHETIC",
            severity="PASS",
            triggered=False,
            metric_value=1.0,
            threshold=0.10,
            summary="Address or normalized city/zip columns absent.",
        )
    elif geo_total_rows < 500:
        geo_finding = DetectorFinding(
            detector="geo_entropy_birthday_paradox",
            category="STATISTICAL_SYNTHETIC",
            severity="PASS",
            triggered=False,
            metric_value=1.0,
            threshold=0.10,
            summary="Insufficient structured addresses for geo-entropy test.",
        )
    else:
        n_cities = len(geo_city_totals)
        if n_cities < 3:
            geo_finding = DetectorFinding(
                detector="geo_entropy_birthday_paradox",
                category="STATISTICAL_SYNTHETIC",
                severity="PASS",
                triggered=False,
                metric_value=1.0,
                threshold=0.10,
                summary="Single/regional merchant (<3 cities) — skipped to prevent false positive.",
            )
        else:
            tracked_total = float(sum(geo_city_zip_counts.values()))
            cond_entropy = 0.0
            for (city_v, state_v, _zip_v), cnt in geo_city_zip_counts.items():
                ctot = geo_city_totals[(city_v, state_v)]
                p_z_given_c = max(cnt / float(ctot), 1e-12)
                p_cz = cnt / max(tracked_total, 1.0)
                cond_entropy -= p_cz * math.log2(min(p_z_given_c, 1.0))
            n_streets = len(geo_streets)
            avg_rows_per_city = tracked_total / max(n_cities, 1)
            geo_trig = (
                (n_cities >= 5 and cond_entropy < 0.10 and avg_rows_per_city >= 50)
                or (n_cities >= 5 and 0 < n_streets <= 60 and cond_entropy < 0.50)
            )
            geo_finding = DetectorFinding(
                detector="geo_entropy_birthday_paradox",
                category="STATISTICAL_SYNTHETIC",
                severity="HIGH" if geo_trig else "PASS",
                triggered=geo_trig,
                metric_value=round(cond_entropy, 4),
                threshold=0.10,
                summary=(
                    f"Synthetic geo fingerprint on '{geo_source_label}': H(ZIP | city, state)={cond_entropy:.4f} bits "
                    f"across {n_cities} city/state pairs and {n_streets} distinct streets."
                    if geo_trig
                    else f"Realistic geo entropy on '{geo_source_label}': H(ZIP | city, state)={cond_entropy:.3f} bits "
                    f"across {n_cities} city/state pairs ({n_streets} streets)."
                ),
            )

    core_findings = [
        inline_finding,
        _detect_header_row_looks_like_data(header_columns or [], csv_header_inferred=csv_header_inferred),
        year_day_finding,
        pk_finding,
        f32_finding,
        weekday_finding,
        geo_finding,
    ]

    # Probabilistic drift findings (bounded categorical from full stream + Wasserstein/Benford from reservoir)
    probabilistic_drift_findings: list[DetectorFinding] = []
    if baseline is not None:
        from silentdrift.drift import evaluate_baseline_drift

        # Run numeric Wasserstein on bounded reservoir
        res_drift = evaluate_baseline_drift(reservoir_df, baseline, active_policy)
        w_finding = next((f for f in res_drift if f.detector == "wasserstein_1d"), None)
        if w_finding is not None:
            probabilistic_drift_findings.append(w_finding)

        # Compute full-stream bounded categorical PSI/TVD
        eps = 1e-6
        worst_psi = 0.0
        worst_tvd = 0.0
        drifted_cats: list[str] = []
        for col, known_map in bounded_cat_counts.items():
            tot = bounded_cat_totals.get(col, 0)
            if tot == 0:
                continue
            ref_cat = baseline.categorical_columns[col]
            psi = 0.0
            tvd_sum = 0.0
            for k, ref_p in ref_cat.top_k_freqs.items():
                cand_p = known_map[k] / float(tot)
                psi += (max(cand_p, eps) - max(ref_p, eps)) * math.log(max(cand_p, eps) / max(ref_p, eps))
                tvd_sum += abs(cand_p - ref_p)
            cand_o = bounded_cat_other[col] / float(tot)
            if ref_cat.other_share > 0.0 or cand_o > 0.0:
                psi += (max(cand_o, eps) - max(ref_cat.other_share, eps)) * math.log(
                    max(cand_o, eps) / max(ref_cat.other_share, eps)
                )
                tvd_sum += abs(cand_o - ref_cat.other_share)
            tvd = 0.5 * tvd_sum
            worst_psi = max(worst_psi, psi)
            worst_tvd = max(worst_tvd, tvd)
            if psi >= active_policy.psi_threshold or tvd >= active_policy.tvd_threshold:
                drifted_cats.append(f"{col}(PSI={psi:.3f},TVD={tvd:.3f})")

        cat_trig = len(drifted_cats) > 0
        probabilistic_drift_findings.append(
            DetectorFinding(
                detector="categorical_psi_tvd",
                category="STATISTICAL_SYNTHETIC",
                severity="MEDIUM" if cat_trig else "PASS",
                triggered=cat_trig,
                metric_value=round(max(worst_psi, worst_tvd), 4),
                threshold=active_policy.psi_threshold,
                summary=(
                    f"Categorical drift on {len(drifted_cats)} column(s): {', '.join(drifted_cats[:5])}"
                    if cat_trig
                    else f"Categorical PSI/TVD within baseline (max PSI={worst_psi:.3f}, TVD={worst_tvd:.3f})."
                ),
                affected_rows=total_rows if cat_trig else 0,
            )
        )

    if active_policy.enable_benford:
        from silentdrift.drift import evaluate_benford

        probabilistic_drift_findings.extend(evaluate_benford(reservoir_df, active_policy))

    findings = core_findings + probabilistic_drift_findings
    ml_findings_list: list[DetectorFinding] = []
    if ml_baseline_df is not None and len(reservoir_df) > 0:
        from silentdrift.ml_drift import evaluate_ml_drift

        ml_findings_list = evaluate_ml_drift(ml_baseline_df, reservoir_df, column_mapping=column_mapping)
        probabilistic_drift_findings.extend(ml_findings_list)
        findings.extend(ml_findings_list)

    structural_hits = sum(
        1 for f in core_findings if f.category == "STRUCTURAL_HARD" and f.triggered and f.severity == "CRITICAL"
    )
    structural_soft_hits = sum(
        1 for f in core_findings if f.category == "STRUCTURAL_HARD" and f.triggered and f.severity != "CRITICAL"
    )
    builtin_synthetic_hits = sum(
        1 for f in core_findings if f.category == "STATISTICAL_SYNTHETIC" and f.triggered
    )
    precision_hits = sum(1 for f in core_findings if f.category == "FINANCIAL_PRECISION" and f.triggered)
    input_config_hits = sum(1 for f in core_findings if f.category == "INPUT_CONFIG" and f.triggered)
    drift_hits = [f for f in probabilistic_drift_findings if f.triggered]
    synthetic_hits = builtin_synthetic_hits + len(drift_hits)

    tainted = len(drift_hits) > 0
    taint_reasons = [f"{f.detector}: {f.summary}" for f in drift_hits]
    if missing_eq_key_cols:
        tainted = True
        taint_reasons.append(
            f"iceberg_mor_equality_deletes: missing equality-delete key column(s) {sorted(missing_eq_key_cols)} in streamed batch."
        )
    if extra_metadata:
        eq_cnt = int(extra_metadata.get("mor_equality_delete_files", 0))
        unresolved_eq = int(extra_metadata.get("mor_unresolved_equality_delete_files", 0))
        eq_applied = bool(extra_metadata.get("mor_equality_deletes_applied", False))
        if unresolved_eq > 0:
            tainted = True
            taint_reasons.append(
                f"iceberg_mor_equality_deletes: {unresolved_eq} equality-delete file(s) could not be resolved against table schema."
            )
        elif eq_cnt > 0 and not eq_applied:
            tainted = True
            taint_reasons.append(
                f"iceberg_mor_equality_deletes: {eq_cnt} equality-delete file(s) present (not anti-joined)."
            )

    if (
        structural_hits >= 1
        or builtin_synthetic_hits >= 2
        or (active_policy.block_float32 and precision_hits >= 1)
        or (active_policy.strict_taint and tainted)
    ):
        tier = TIER_3_HARD_REFUSAL
    elif (
        builtin_synthetic_hits == 1
        or precision_hits >= 1
        or tainted
        or input_config_hits >= 1
        or structural_soft_hits >= 1
    ):
        tier = TIER_2_PROBABILISTIC
    else:
        tier = TIER_1_DETERMINISTIC

    penalty = (
        (structural_hits * 0.40)
        + (structural_soft_hits * 0.10)
        + (builtin_synthetic_hits * 0.30)
        + (precision_hits * 0.15)
        + (len(drift_hits) * 0.10)
        + (input_config_hits * 0.10)
    )
    authenticity_score = round(max(0.0, 1.0 - penalty), 4)
    elapsed_ms = round((time.perf_counter() - t0) * 1000, 2)
    receipt_id = str(uuid.uuid4())
    created_at = datetime.datetime.now(datetime.timezone.utc).isoformat()
    resolved_dict = asdict(resolved_final)

    if not schema_hash:
        schema_hash = compute_schema_hash(pl.DataFrame())

    payload_for_hash: dict[str, Any] = {
        "schema_version": "1.0",
        "receipt_id": receipt_id,
        "created_at_utc": created_at,
        "actor_key_prefix": actor_prefix,
        "dataset_name": dataset_label,
        "input_sha256": input_sha256,
        "row_count": total_rows,
        "adjudication_tier": tier,
        "authenticity_score": authenticity_score,
        "structural_hard_hits": structural_hits,
        "synthetic_signal_hits": synthetic_hits,
        "tainted": tainted,
        "taint_reasons": taint_reasons,
        "resolved_columns": resolved_dict,
        "findings": [asdict(f) for f in findings],
    }
    receipt = FirewallReceipt(
        receipt_id=receipt_id,
        created_at_utc=created_at,
        actor_key_prefix=actor_prefix,
        dataset_name=dataset_label,
        input_sha256=input_sha256,
        row_count=total_rows,
        adjudication_tier=tier,
        authenticity_score=authenticity_score,
        structural_hard_hits=structural_hits,
        synthetic_signal_hits=synthetic_hits,
        elapsed_ms=elapsed_ms,
        resolved_columns=resolved_dict,
        findings=findings,
        receipt_sha256=_compute_receipt_hash(payload_for_hash),
        schema_version="1.0",
        input_hash_source="content",
        tainted=tainted,
        taint_reasons=taint_reasons,
    )

    attestation: DSSEAttestation | None = None
    if sign_key_pem is not None:
        from silentdrift.attestation import sign_receipt_dsse

        attestation = sign_receipt_dsse(
            receipt,
            private_key_pem=sign_key_pem,
            audited_paths=resolved_paths,
            schema_hash=schema_hash,
            policy=active_policy,
            engine=engine,
            table_uri=table_uri,
            snapshot_id_or_version=snapshot_id_or_version,
            baseline_sha256=baseline.sha256() if baseline is not None else "",
            base_dir=base_dir,
            storage_options=storage_options,
            precomputed_manifest=(manifest_sha256, audited_files),
        )

    metadata: dict[str, Any] = {
        "adjudication_tier": receipt.adjudication_tier,
        "tainted": receipt.tainted,
        "taint_reasons": receipt.taint_reasons,
        "manifest_sha256": manifest_sha256,
        "skipped_delete_files": skipped_delete_files,
        "schema_hash": schema_hash,
        "mor_deleted_rows_filtered": mor_deleted_rows_filtered,
        "mor_equality_deleted_rows_filtered": mor_equality_deleted_rows_filtered,
        "snapshot_properties": {
            "silentdrift.tainted": "true" if receipt.tainted else "false",
            "silentdrift.receipt_id": receipt.receipt_id,
        },
    }
    if extra_metadata:
        metadata.update(extra_metadata)
    if ml_findings_list:
        metadata["ml_findings"] = [asdict(f) for f in ml_findings_list]
    if registry is not None:
        custom_findings = registry.evaluate_custom_rules(reservoir_df, resolved_final)
        metadata["registry_findings"] = [asdict(f) for f in custom_findings]
    return LakehouseGateResult(
        receipt=receipt,
        attestation=attestation,
        audited_files=audited_files,
        skipped_delete_files=skipped_delete_files,
        metadata=metadata,
    )


def audit_batch_stream(
    batches: Any,
    *,
    engine: str,
    table_uri: str,
    snapshot_id_or_version: str,
    policy: FirewallPolicy | None = None,
    baseline: BaselineBundle | None = None,
    column_mapping: ColumnMapping | None = None,
    max_memory_mb: int = 256,
    actor_key_prefix: str | None = None,
    extra_metadata: dict[str, Any] | None = None,
) -> LakehouseGateResult:
    """Format-agnostic streaming gate for non-Parquet Arrow/Polars batch iterators (Lance, Hudi MoR, IPC)."""
    import tempfile

    budget_bytes = int(max(max_memory_mb, 1) * 1024 * 1024 * ARROW_EXPANSION_SAFETY_FACTOR)
    with tempfile.TemporaryDirectory(prefix="silentdrift_stream_") as td:
        shard_paths: list[Path] = []
        for idx, raw_batch in enumerate(batches):
            df = raw_batch if isinstance(raw_batch, pl.DataFrame) else pl.from_arrow(raw_batch)
            if not isinstance(df, pl.DataFrame) or len(df) == 0:
                continue
            batch_bytes = int(df.estimated_size("b"))
            if batch_bytes > budget_bytes:
                raise MemoryBudgetExceededError(
                    f"Streamed batch #{idx} ({batch_bytes:,d} bytes) exceeds safe memory budget "
                    f"({budget_bytes:,d} bytes for max_memory_mb={max_memory_mb})."
                )
            shard_p = Path(td) / f"batch_{idx:06d}.parquet"
            df.write_parquet(shard_p)
            shard_paths.append(shard_p)

        return audit_files_streaming(
            shard_paths,
            engine=engine,
            table_uri=table_uri,
            snapshot_id_or_version=snapshot_id_or_version,
            policy=policy,
            baseline=baseline,
            max_memory_mb=max_memory_mb,
            column_mapping=column_mapping,
            actor_key_prefix=actor_key_prefix,
            extra_metadata=extra_metadata,
        )
