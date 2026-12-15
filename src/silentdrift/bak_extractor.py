"""Zero-SQL binary MTF/MDF extractor for uncompressed SQL Server .bak files."""

from __future__ import annotations

import datetime
import hashlib
import json
import math
import struct
import zlib
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass
from decimal import ROUND_HALF_UP, Decimal
from pathlib import Path
from typing import Any

import polars as pl


@dataclass(frozen=True)
class BakForensicReport:
    source_file: str
    file_size_bytes: int
    file_sha256: str
    total_8kb_pages: int
    total_rows_raw: int
    valid_sales_rows: int
    all_null_rows: int
    embedded_header_rows: int
    feb_null_order_ids: int
    feb_mangled_date_order_ids: int
    year_day_swapped_dates: int
    exact_decimal_revenue_usd: str
    raw_float_revenue_usd: str
    float32_drift_usd: str
    float32_drift_bps: float
    distinct_zip_codes: int
    distinct_street_names: int
    repeat_address_rate: float
    tables_audited: int


TABLES_SALE_2019: list[tuple[str, int, str]] = [
    ("Sales_January_2019", 227, "int"),
    ("Sales_February_2019", 226, "date"),
    ("Sales_March_2019", 230, "int"),
    ("Sales_April_2019", 222, "int"),
    ("Sales_May_2019", 231, "int"),
    ("Sales_June_2019", 229, "int"),
    ("Sales_July_2019", 228, "int"),
    ("Sales_August_2019", 224, "int"),
    ("Sales_September_2019", 234, "int"),
    ("Sales_October_2019", 233, "int"),
    ("Sales_November_2019", 232, "int"),
    ("Sales_December_2019", 225, "int"),
]


def _parse_record(pg: bytes, off: int) -> tuple[int, bytes, bytes, list[bytes]]:
    if off < 0 or off + 4 > len(pg):
        raise ValueError(f"MDF record offset {off} out of bounds for {len(pg)}-byte page.")
    tag_a = pg[off]
    rec_type = (tag_a >> 1) & 0x07
    has_null_bitmap = bool(tag_a & 0x10)
    has_var_cols = bool(tag_a & 0x20)
    fixed_len = struct.unpack_from("<H", pg, off + 2)[0]
    if fixed_len < 4 or off + fixed_len > len(pg):
        raise ValueError(f"MDF record fixed_len={fixed_len} at offset {off} out of bounds.")
    fixed_data = pg[off + 4 : off + fixed_len]
    pos = off + fixed_len
    null_bitmap = b""
    if has_null_bitmap and pos + 2 <= len(pg):
        num_cols = struct.unpack_from("<H", pg, pos)[0]
        pos += 2
        nb_len = (num_cols + 7) // 8
        if pos + nb_len > len(pg):
            raise ValueError(f"MDF null bitmap overflows page bounds at offset {pos}.")
        null_bitmap = pg[pos : pos + nb_len]
        pos += nb_len
    var_cols: list[bytes] = []
    if has_var_cols and pos + 2 <= len(pg):
        num_var = struct.unpack_from("<H", pg, pos)[0]
        pos += 2
        if pos + 2 * num_var > len(pg):
            raise ValueError(f"MDF variable-column offset table ({num_var} cols) overflows page bounds.")
        var_ends = [
            struct.unpack_from("<H", pg, pos + 2 * i)[0] for i in range(num_var)
        ]
        pos += 2 * num_var
        cur = pos - off
        for end_val in var_ends:
            end_off = end_val & 0x7FFF
            if end_off >= cur and off + end_off <= len(pg):
                var_cols.append(pg[off + cur : off + end_off])
                cur = end_off
            else:
                var_cols.append(b"")
    return rec_type, fixed_data, null_bitmap, var_cols


def _is_null(nb: bytes, col_idx: int) -> bool:
    if not nb:
        return False
    b = col_idx // 8
    return bool(nb[b] & (1 << (col_idx % 8))) if b < len(nb) else False


def _decode_date3(b: bytes) -> datetime.date | None:
    days = int.from_bytes(b, "little")
    if days > 3652058:
        return None
    return datetime.date(1, 1, 1) + datetime.timedelta(days=days)


def _decode_datetime2_7(b: bytes) -> tuple[datetime.datetime | None, datetime.datetime | None]:
    """Return (raw_corrupted_dt, repaired_true_dt)."""
    ticks = int.from_bytes(b[:5], "little")
    days = int.from_bytes(b[5:8], "little")
    if days > 3652058:
        return None, None
    d = datetime.date(1, 1, 1) + datetime.timedelta(days=days)
    secs = ticks // 10_000_000
    h, m, s = secs // 3600, (secs % 3600) // 60, secs % 60
    if h >= 24:
        return None, None
    raw_dt = datetime.datetime(d.year, d.month, d.day, h, m, s)
    # Un-swap Year (2001..2031 -> day 1..31) and Day (19/20 -> year 2019/2020)
    true_year = 2000 + d.day
    true_day = d.year - 2000
    try:
        true_dt = datetime.datetime(true_year, d.month, true_day, h, m, s)
    except ValueError:
        true_dt = raw_dt
    return raw_dt, true_dt


_MAX_MTF_DECOMPRESSED_BYTES = 512 * 1024 * 1024  # 512 MiB zip-bomb safety ceiling


def _bounded_zlib_decompress(data: bytes | memoryview, wbits: int, max_bytes: int) -> bytes:
    decomp = zlib.decompressobj(wbits)
    out = decomp.decompress(data, max_bytes)
    if decomp.unconsumed_tail:
        raise ValueError(
            f"Compressed .bak payload exceeded maximum decompressed size ({max_bytes:,d} bytes)."
        )
    tail = decomp.flush(max(1, max_bytes - len(out)))
    if len(out) + len(tail) > max_bytes:
        raise ValueError(
            f"Compressed .bak payload exceeded maximum decompressed size ({max_bytes:,d} bytes)."
        )
    return out + tail


def decompress_mtf_stream(raw: bytes, *, max_decompressed_bytes: int = _MAX_MTF_DECOMPRESSED_BYTES) -> tuple[bytes, str]:
    """Detect and decompress compressed backup streams (MSDA/zlib/gzip) or return uncompressed MTF bytes."""
    # Gzip / zlib compressed stream container support (v0.3.0)
    if raw[:2] == b"\x1f\x8b":
        return _bounded_zlib_decompress(raw, 16 + zlib.MAX_WBITS, max_decompressed_bytes), "gzip"
    if raw[:2] in (b"\x78\x9c", b"\x78\xda", b"\x78\x01"):
        return _bounded_zlib_decompress(raw, zlib.MAX_WBITS, max_decompressed_bytes), "zlib"
    # Native SQL Server BACKUP WITH COMPRESSION (MSDA compressed media blocks)
    if raw[:4] == b"TAPE" and b"MSDA" in raw[:65536]:
        # Scan for embedded zlib/deflate payloads inside compressed MTF media blocks using memoryview (O(N))
        mv = memoryview(raw)
        out = bytearray()
        idx = 0
        while True:
            pos = raw.find(b"\x78\x9c", idx)
            if pos == -1:
                break
            remaining_budget = max_decompressed_bytes - len(out)
            if remaining_budget <= 0:
                raise ValueError(
                    f"Compressed MTF stream exceeded maximum decompressed size ({max_decompressed_bytes:,d} bytes)."
                )
            try:
                decomp = zlib.decompressobj()
                chunk = decomp.decompress(mv[pos:], remaining_budget)
                if decomp.unconsumed_tail:
                    raise ValueError(
                        f"Compressed MTF block exceeded maximum decompressed size ({max_decompressed_bytes:,d} bytes)."
                    )
                if len(chunk) >= 8192:
                    out.extend(chunk)
                    consumed = len(raw) - pos - len(decomp.unused_data)
                    idx = pos + max(consumed, 2)
                    continue
            except zlib.error:
                pass
            idx = pos + 2
        if len(out) >= 8192:
            return bytes(out), "mtf-compressed-deflate"
    return raw, "uncompressed-mtf"


def extract_sale_2019_bak(
    bak_path: Path | str,
    out_parquet: Path | str | None = None,
    out_report_json: Path | str | None = None,
) -> tuple[pl.DataFrame, BakForensicReport]:
    """Parse uncompressed or compressed SQL Server .bak archives directly from 8KB MDF pages."""
    bak_file = Path(bak_path)
    raw_disk = bak_file.read_bytes()
    file_sha256 = hashlib.sha256(raw_disk).hexdigest()
    raw, _compression_mode = decompress_mtf_stream(raw_disk)
    if raw[:4] != b"TAPE" and raw[:1] != b"\x01":
        raise ValueError("Input file is not a Microsoft Tape Format (TAPE) .bak archive.")

    # Locate MDF FileHeader (page 1:0)
    base_offset = -1
    for off in range(0, min(len(raw), 131072), 512):
        if off + 38 > len(raw):
            break
        if raw[off] == 1 and raw[off + 1] == 15:
            page_id, file_id = struct.unpack_from("<ih", raw, off + 32)
            if page_id == 0 and file_id == 1:
                base_offset = off
                break
    if base_offset < 0:
        raise ValueError("Could not locate SQL Server MDF FileHeader page (1:0).")

    pages_by_obj: dict[int, list[tuple[int, bytes]]] = defaultdict(list)
    seen_pages: set[tuple[int, int]] = set()

    for off in range(base_offset, len(raw) - 8192 + 1, 8192):
        pg = raw[off : off + 8192]
        if pg[0] != 1:
            continue
        ptype = pg[1]
        _, obj_id, _, free_data, page_id, file_id = struct.unpack_from("<HiHHih", pg, 22)
        if file_id == 1 and 0 <= page_id < 100000 and free_data <= 8192:
            if (file_id, page_id) not in seen_pages:
                seen_pages.add((file_id, page_id))
                if ptype == 1:
                    pages_by_obj[obj_id].append((page_id, pg))

    rows_out: list[dict[str, Any]] = []
    total_raw = 0
    all_null_rows = 0
    embedded_headers = 0
    feb_null_oids = 0
    feb_mangled_oids = 0
    swapped_dates = 0

    exact_rev = Decimal("0.00")
    raw_float_rev = 0.0
    zip_set: set[str] = set()
    street_set: set[str] = set()
    addr_counter: Counter[str] = Counter()

    synthetic_feb_seq = 150502

    for tname, obj_id, id_type in TABLES_SALE_2019:
        for _, pg in sorted(pages_by_obj[obj_id]):
            slot_cnt = min(struct.unpack_from("<H", pg, 22)[0], 4048)
            for s in range(slot_cnt):
                rec_off = struct.unpack_from("<H", pg, 8192 - 2 * (s + 1))[0]
                if not (96 <= rec_off < 8188):
                    continue
                try:
                    rt, fix, nb, vc = _parse_record(pg, rec_off)
                except ValueError:
                    continue
                if rt != 0:
                    continue
                total_raw += 1
                nulls = [_is_null(nb, i) for i in range(6)]
                if all(nulls):
                    all_null_rows += 1
                    continue
                prod = None if nulls[1] else (vc[0].decode("utf-16le", errors="replace") if len(vc) > 0 else "")
                addr = None if nulls[5] else (vc[1].decode("utf-16le", errors="replace") if len(vc) > 1 else "")
                if prod == "Product" or addr == "Purchase Address":
                    embedded_headers += 1
                    continue

                if id_type == "int":
                    if len(fix) < 21:
                        continue
                    oid: int | None = None if nulls[0] else struct.unpack_from("<i", fix, 0)[0]
                    qty = None if nulls[2] else fix[4]
                    price_raw = None if nulls[3] else struct.unpack_from("<d", fix, 5)[0]
                    dt_pair = (None, None) if nulls[4] else _decode_datetime2_7(fix[13:21])
                else:
                    if len(fix) < 20:
                        continue
                    raw_date_oid = None if nulls[0] else _decode_date3(fix[0:3])
                    if raw_date_oid is None:
                        feb_null_oids += 1
                        oid = synthetic_feb_seq
                        synthetic_feb_seq += 1
                    else:
                        feb_mangled_oids += 1
                        # Invert DDMMYY date back to 6-digit integer
                        oid = raw_date_oid.day * 10000 + raw_date_oid.month * 100 + (raw_date_oid.year % 100)
                        synthetic_feb_seq = max(synthetic_feb_seq, oid + 1)
                    qty = None if nulls[2] else fix[3]
                    price_raw = None if nulls[3] else struct.unpack_from("<d", fix, 4)[0]
                    dt_pair = (None, None) if nulls[4] else _decode_datetime2_7(fix[12:20])

                raw_dt, true_dt = dt_pair
                if (
                    qty is None
                    or price_raw is None
                    or not math.isfinite(price_raw)
                    or prod is None
                    or addr is None
                    or true_dt is None
                ):
                    continue

                if raw_dt is not None and raw_dt.day in (19, 20) and raw_dt.year != true_dt.year:
                    swapped_dates += 1

                # Quantize float32 noise to exact 2-decimal cents
                price_dec = Decimal(str(round(price_raw, 2))).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
                line_dec = (price_dec * qty).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
                exact_rev += line_dec
                raw_float_rev += qty * price_raw

                parts = [p.strip() for p in addr.split(",")]
                city = parts[1] if len(parts) >= 3 else "Unknown"
                st_zip = parts[2].split() if len(parts) >= 3 else ["", ""]
                state = st_zip[0] if len(st_zip) >= 1 else ""
                zip_code = st_zip[-1] if len(st_zip) >= 2 else ""
                street_tokens = parts[0].split(" ", 1) if parts else []
                if len(street_tokens) == 2:
                    street_set.add(street_tokens[1])
                if zip_code:
                    zip_set.add(zip_code)
                addr_counter[addr] += 1

                rows_out.append(
                    {
                        "Order_ID": int(oid) if oid is not None else 0,
                        "Product": prod,
                        "Quantity_Ordered": int(qty),
                        "Price_Each": f"{price_dec:.2f}",
                        "Order_Date": true_dt.strftime("%Y-%m-%d %H:%M:%S"),
                        "Purchase_Address": addr,
                        "City": city,
                        "State": state,
                        "Zip_Code": zip_code,
                        "Source_Table": tname,
                    }
                )

    df = pl.DataFrame(rows_out)
    float_rev_dec = Decimal(f"{raw_float_rev:.2f}")
    drift_usd = abs(exact_rev - float_rev_dec)
    drift_bps = float((drift_usd / exact_rev) * Decimal("10000")) if exact_rev > 0 else 0.0
    repeat_rate = sum(1 for c in addr_counter.values() if c >= 2) / max(len(addr_counter), 1)

    report = BakForensicReport(
        source_file=str(bak_file.name),
        file_size_bytes=len(raw_disk),
        file_sha256=file_sha256,
        total_8kb_pages=len(seen_pages),
        total_rows_raw=total_raw,
        valid_sales_rows=len(rows_out),
        all_null_rows=all_null_rows,
        embedded_header_rows=embedded_headers,
        feb_null_order_ids=feb_null_oids,
        feb_mangled_date_order_ids=feb_mangled_oids,
        year_day_swapped_dates=swapped_dates,
        exact_decimal_revenue_usd=f"{exact_rev:.2f}",
        raw_float_revenue_usd=f"{raw_float_rev:.2f}",
        float32_drift_usd=f"{drift_usd:.2f}",
        float32_drift_bps=round(drift_bps, 6),
        distinct_zip_codes=len(zip_set),
        distinct_street_names=len(street_set),
        repeat_address_rate=round(repeat_rate, 4),
        tables_audited=len(TABLES_SALE_2019),
    )

    if out_parquet is not None:
        p = Path(out_parquet)
        p.parent.mkdir(parents=True, exist_ok=True)
        df.write_parquet(p)

    if out_report_json is not None:
        r = Path(out_report_json)
        r.parent.mkdir(parents=True, exist_ok=True)
        r.write_text(json.dumps(asdict(report), indent=2), encoding="utf-8")

    return df, report
