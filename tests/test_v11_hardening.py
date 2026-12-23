"""Adversarial regression suite for SilentDrift v1.1.0 hardening upgrades."""

from __future__ import annotations

import json
import struct
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import fsspec
import numpy as np
import polars as pl
import pyarrow as pa
import pyarrow.parquet as pq
import pytest

from silentdrift.cli import EXIT_HARD_REFUSAL, EXIT_OK
from silentdrift.cli import main as cli_main
from silentdrift.firewall import (
    TIER_1_DETERMINISTIC,
    TIER_2_PROBABILISTIC,
    TIER_3_HARD_REFUSAL,
    FirewallPolicy,
    SilentDriftFirewall,
)
from silentdrift.lakehouse._deletion_vectors import decode_delta_deletion_vector
from silentdrift.lakehouse._streaming import audit_files_streaming
from silentdrift.lakehouse.delta_gate import audit_delta_version
from silentdrift.lakehouse.iceberg_gate import audit_iceberg_snapshot


def _encode_inline_bitmap_le(positions: list[int]) -> bytes:
    """Build an official Delta Protocol 64-bit Roaring bitmap (Magic 1681511377 LE) blob."""
    high_groups: dict[int, list[int]] = {}
    for pos in positions:
        high_groups.setdefault(pos >> 16, []).append(pos & 0xFFFF)
    keys = sorted(high_groups.keys())
    num_keys = len(keys)
    # 64-bit Roaring64 header: magic(4 LE) + uint64 num_high32_buckets + uint32 high32_key(0)
    buf = bytearray()
    buf += struct.pack("<I", 1681511377)
    buf += struct.pack("<Q", 1)
    buf += struct.pack("<I", 0)
    # 32-bit portable RoaringBitmap format for high32=0 (cookie=12346 + uint32 size)
    buf += struct.pack("<I", 12346)
    buf += struct.pack("<I", num_keys)
    for k in keys:
        vals = sorted(set(high_groups[k]))
        buf += struct.pack("<HH", k, len(vals) - 1)
    header_size = 8 + 8 * num_keys
    containers = bytearray()
    offsets: list[int] = []
    for k in keys:
        offsets.append(header_size + len(containers))
        for low in sorted(set(high_groups[k])):
            containers += struct.pack("<H", low)
    for off in offsets:
        buf += struct.pack("<I", off)
    buf += containers
    return bytes(buf)


def _z85_encode(data: bytes) -> str:
    alphabet = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ.-:+=^!/*?&<>()[]{}@%$#"
    assert len(data) % 4 == 0
    out: list[str] = []
    for i in range(0, len(data), 4):
        val = int.from_bytes(data[i : i + 4], "big")
        chars = []
        for _ in range(5):
            val, rem = divmod(val, 85)
            chars.append(alphabet[rem])
        out.extend(reversed(chars))
    return "".join(out)


def test_unclosed_quote_csv_fails_fast_not_memory_budget(tmp_path: Path) -> None:
    """Mid-file unclosed quote raises ValueError in the API (never MemoryBudgetExceededError); the CLI refuses the file."""
    bad_stream_csv = tmp_path / "unclosed_stream.csv"
    with bad_stream_csv.open("w", encoding="utf-8", newline="\n") as fh:
        fh.write("Order_ID,Product,Price_Each,Order_Date,Purchase_Address\n")
        for i in range(1, 35_000):
            if i == 50:
                fh.write(f'{i},"Unclosed Widget,29.99,2026-06-{(i % 28) + 1:02d},"10 Main St, Boston, MA 02215"\n')
            else:
                fh.write(f'{i},Widget,29.99,2026-06-{(i % 28) + 1:02d},"10 Main St, Boston, MA 02215"\n')

    with pytest.raises(ValueError, match="unclosed quote"):
        audit_files_streaming(
            [bad_stream_csv],
            engine="polars",
            table_uri=str(bad_stream_csv),
            snapshot_id_or_version="file",
            max_memory_mb=2,
        )

    refuse = ["--fail-on-refusal"]
    assert cli_main(["validate", str(bad_stream_csv), "--max-memory-mb", "2", *refuse]) == EXIT_HARD_REFUSAL

    small_bad = tmp_path / "unclosed_small.csv"
    small_bad.write_text(
        'Order_ID,Product,Price_Each\n1,"Broken Quote,19.99\n2,Clean,29.99\n',
        encoding="utf-8",
    )
    assert cli_main(["validate", str(small_bad), *refuse]) == EXIT_HARD_REFUSAL


def test_csv_locale_options_latin1_utf16_semicolon_comments_bom_cr(tmp_path: Path) -> None:
    """Support --delimiter, --encoding (latin1, utf-16), --comment-prefix, UTF-8 BOM, and classic CR newlines."""
    # 1. Semicolon + Latin-1 + leading comment lines
    latin_csv = tmp_path / "eu_latin1.csv"
    lines = [
        "# Export generated 2026-12-13",
        "# Currency EUR",
        "Order_ID;Product;Price_Each;Order_Date;Purchase_Address",
    ]
    for i in range(1, 101):
        lines.append(
            f'{1000 + i};"Café São Paulo";19.99;2026-07-{(i % 28) + 1:02d};"12 Rue Cler, Paris, FR 75007"'
        )
    latin_csv.write_bytes(("\r\n".join(lines) + "\r\n").encode("latin1"))

    assert (
        cli_main(
            [
                "validate",
                str(latin_csv),
                "--delimiter",
                ";",
                "--encoding",
                "latin1",
                "--comment-prefix",
                "#",
                "--fail-on-refusal",
            ]
        )
        == EXIT_OK
    )
    assert (
        cli_main(
            [
                "validate",
                str(latin_csv),
                "--delimiter",
                ";",
                "--encoding",
                "latin1",
                "--comment-prefix",
                "#",
                "--max-memory-mb",
                "4",
                "--fail-on-refusal",
            ]
        )
        == EXIT_OK
    )

    # 2. UTF-16 BOM CSV (both valid and unclosed-quote)
    utf16_csv = tmp_path / "export_utf16.csv"
    utf16_body = "\n".join(
        [
            "Order_ID\tProduct\tPrice_Each\tOrder_Date\tPurchase_Address",
            *[
                f"500{i}\tLaptop\t1299.99\t2026-08-{(i % 28) + 1:02d}\t100 Main St, Boston, MA 02215"
                for i in range(1, 60)
            ],
        ]
    )
    utf16_csv.write_bytes(utf16_body.encode("utf-16"))
    res_u16 = audit_files_streaming(
        [utf16_csv],
        engine="polars",
        table_uri=str(utf16_csv),
        snapshot_id_or_version="file",
        max_memory_mb=4,
        delimiter="\t",
        encoding="utf-16",
    )
    assert res_u16.receipt.row_count == 59
    assert res_u16.receipt.adjudication_tier == TIER_1_DETERMINISTIC

    # Verify UTF-16 unclosed quote fails cleanly
    utf16_bad = tmp_path / "bad_utf16.csv"
    utf16_bad.write_bytes('Order_ID\tProduct\n1\t"Broken\n2\tClean\n'.encode("utf-16"))
    assert cli_main(["validate", str(utf16_bad), "--delimiter", "\t", "--encoding", "utf-16", "--max-memory-mb", "4", "--fail-on-refusal"]) == EXIT_HARD_REFUSAL

    # 3. Classic CR-only newlines + UTF-8 BOM + legitimate RFC 4180 multiline quoted cell
    cr_bom_csv = tmp_path / "classic_mac_bom.csv"
    cr_text = (
        '\ufeffOrder_ID,Product,Price_Each,Order_Date\r'
        '1,"Line1\nLine2",49.99,2026-01-10\r'
        '2,Normal,12.50,2026-01-11\r'
    )
    cr_bom_csv.write_bytes(cr_text.encode("utf-8"))
    res_cr = audit_files_streaming(
        [cr_bom_csv],
        engine="polars",
        table_uri=str(cr_bom_csv),
        snapshot_id_or_version="file",
        max_memory_mb=4,
    )
    assert res_cr.receipt.row_count == 2
    assert res_cr.receipt.adjudication_tier == TIER_1_DETERMINISTIC


def test_kwd_three_decimal_currency_and_negative_refunds_no_false_positive(tmp_path: Path) -> None:
    """Clean 3-decimal KWD ledgers and negative refunds must never trigger float32 quantization false positives."""
    rng = np.random.default_rng(7)
    n = 1_000
    base_prices = np.round(rng.uniform(0.005, 999.995, size=n), 3)
    # Include negative refunds (-49.990, -12.345) and clean trailing-zero strings
    base_prices[:120] = -np.abs(base_prices[:120])
    clean_kwd_strs = [f"{v:.3f}" for v in base_prices]
    # Natural business-day skew (Mon-Fri 3x higher than Sat-Sun)
    natural_days = [1 + ((i * 7 + (i % 5)) % 28) for i in range(n)]
    df_clean = pl.DataFrame(
        {
            "Order_ID": [f"KWD-{i}" for i in range(n)],
            "Price_Each": clean_kwd_strs,
            "Order_Date": [f"2026-{(i % 12) + 1:02d}-{natural_days[i]:02d}" for i in range(n)],
        }
    )

    fw = SilentDriftFirewall()
    clean_receipt = fw.evaluate_dataframe(df_clean, dataset_name="kwd_clean")
    f32_clean = next(f for f in clean_receipt.findings if f.detector == "float32_quantization")
    assert f32_clean.triggered is False
    assert f32_clean.affected_rows == 0
    assert clean_receipt.adjudication_tier == TIER_1_DETERMINISTIC

    # Now inject genuine float32 IEEE-754 quantization noise across 10% of the KWD rows
    noisy_vals = [f"{np.float32(float(v)):.12f}".rstrip("0").rstrip(".") for v in base_prices[:150]]
    df_noisy = pl.DataFrame(
        {
            "Order_ID": [f"KWD-{i}" for i in range(n)],
            "Price_Each": noisy_vals + clean_kwd_strs[150:],
            "Order_Date": [f"2026-{(i % 12) + 1:02d}-{(i % 28) + 1:02d}" for i in range(n)],
        }
    )
    noisy_pq = tmp_path / "kwd_f32_noisy.parquet"
    df_noisy.write_parquet(noisy_pq)
    noisy_res = audit_files_streaming(
        [noisy_pq],
        engine="polars",
        table_uri=str(noisy_pq),
        snapshot_id_or_version="file",
        policy=FirewallPolicy(block_float32=True),
        max_memory_mb=16,
    )
    f32_noisy = next(f for f in noisy_res.receipt.findings if f.detector == "float32_quantization")
    assert f32_noisy.triggered is True
    assert noisy_res.receipt.adjudication_tier == TIER_3_HARD_REFUSAL

    warn_res = audit_files_streaming(
        [noisy_pq],
        engine="polars",
        table_uri=str(noisy_pq),
        snapshot_id_or_version="file",
        policy=FirewallPolicy(block_float32=False),
        max_memory_mb=16,
    )
    assert warn_res.receipt.adjudication_tier == TIER_2_PROBABILISTIC


def test_full_stream_localized_0_5_pct_year_day_swap_and_geo_entropy(tmp_path: Path) -> None:
    """Bounded full-stream accumulators must deterministically catch 0.5% localized corruptions past row 10,000."""
    # Shard 1 & 2 clean (199,000 rows), localized 0.5% Year/Day swap (1,000 rows spanning 25 years on day 01/02)
    clean_n = 199_000
    bad_n = 1_000
    shard_clean = tmp_path / "shard_clean.parquet"
    shard_tail = tmp_path / "shard_tail.parquet"

    pl.DataFrame(
        {
            "Order_ID": [str(i) for i in range(clean_n)],
            "Price_Each": ["29.99"] * clean_n,
            "Order_Date": [f"2024-{(i % 12) + 1:02d}-{(i % 28) + 1:02d}" for i in range(clean_n)],
        }
    ).write_parquet(shard_clean)

    # Mix 9,000 clean rows + 1,000 Year/Day swapped rows in same shard so batch-level dilution still exists
    mixed_dates = [f"2024-{(i % 12) + 1:02d}-{(i % 28) + 1:02d}" for i in range(9_000)] + [
        f"{2001 + (i % 25):04d}-{(i % 12) + 1:02d}-{1 + (i % 2):02d}" for i in range(bad_n)
    ]
    pl.DataFrame(
        {
            "Order_ID": [str(clean_n + i) for i in range(10_000)],
            "Price_Each": ["29.99"] * 10_000,
            "Order_Date": mixed_dates,
        }
    ).write_parquet(shard_tail)

    res_yd = audit_files_streaming(
        [shard_clean, shard_tail],
        engine="polars",
        table_uri="localized_yd_test",
        snapshot_id_or_version="1",
        max_memory_mb=16,
    )
    yd_finding = next(f for f in res_yd.receipt.findings if f.detector == "year_day_swap")
    assert yd_finding.triggered is True
    assert res_yd.receipt.adjudication_tier == TIER_3_HARD_REFUSAL

    # Localized Faker synthetic geo block past K=10,000 reservoir inside multi-shard stream
    geo_clean_pq = tmp_path / "geo_clean.parquet"
    geo_bad_pq = tmp_path / "geo_bad.parquet"
    clean_addrs = [
        f"{100 + i} {i % 400}th Ave, City_{i % 6}, ST {10000 + ((i % 6) * 100) + (i % 20):05d}"
        for i in range(30_000)
    ]
    pl.DataFrame(
        {
            "Order_ID": [str(i) for i in range(30_000)],
            "Price_Each": ["49.99"] * 30_000,
            "Purchase_Address": clean_addrs,
        }
    ).write_parquet(geo_clean_pq)

    bad_addrs = [
        f"{100 + (i % 10)} Fake{(i % 12) + 1} Blvd, SynthCity_{i % 6}, ZZ {90000 + (i % 6):05d}"
        for i in range(1_000)
    ]
    pl.DataFrame(
        {
            "Order_ID": [str(30_000 + i) for i in range(1_000)],
            "Price_Each": ["49.99"] * 1_000,
            "Purchase_Address": bad_addrs,
        }
    ).write_parquet(geo_bad_pq)

    res_geo = audit_files_streaming(
        [geo_clean_pq, geo_bad_pq],
        engine="polars",
        table_uri="localized_geo_test",
        snapshot_id_or_version="1",
        max_memory_mb=16,
    )
    geo_finding = next(f for f in res_geo.receipt.findings if f.detector == "geo_entropy_birthday_paradox")
    assert geo_finding.triggered is True


def test_delta_deletion_vectors_inline_and_on_disk_bin(tmp_path: Path) -> None:
    """Decode official Delta Protocol DV vectors (inline Z85 + on-disk .bin) and filter deleted corrupt rows."""
    # Official Delta Protocol spec vector -> {3, 4, 7, 11, 18, 29}
    spec_inline = {
        "storageType": "i",
        "pathOrInlineDv": "wi5b=000010000siXQKl0rr91000f55c8Xg0@@D72lkbi5=-{L",
        "sizeInBytes": 40,
        "cardinality": 6,
    }
    assert decode_delta_deletion_vector(spec_inline, table_uri=tmp_path) == {3, 4, 7, 11, 18, 29}

    # On-disk 'p' .bin Delta Deletion Vector (framed uint32 size + payload + IEEE CRC32)
    import zlib

    dv_blob = _encode_inline_bitmap_le([3, 7])
    bin_path = tmp_path / "deletion_vector_sample.bin"
    crc_val = zlib.crc32(dv_blob) & 0xFFFFFFFF
    bin_payload = b"\x01" + struct.pack(">I", len(dv_blob)) + dv_blob + struct.pack(">I", crc_val)
    bin_path.write_bytes(bin_payload)
    disk_dv = {
        "storageType": "p",
        "pathOrInlineDv": str(bin_path),
        "offset": 1,
        "sizeInBytes": len(dv_blob),
        "cardinality": 2,
    }
    assert decode_delta_deletion_vector(disk_dv, table_uri=tmp_path) == {3, 7}

    # On-disk 'u' (relative UUID) .bin + bitset & run container Roaring32 coverage
    uuid_bytes = b"\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f"
    uuid_z85 = _z85_encode(uuid_bytes)
    from silentdrift.lakehouse._deletion_vectors import decode_delta_dv_payload, resolve_delta_dv_path

    rel_uv = resolve_delta_dv_path(tmp_path, {"storageType": "u", "pathOrInlineDv": f"ab{uuid_z85}"})
    assert rel_uv is not None and "deletion_vector_" in rel_uv and rel_uv.endswith(".bin")

    # Run container + Bitset container + BE legacy magic vector check
    run_and_bitset_blob = bytearray()
    run_and_bitset_blob += struct.pack("<I", 1681511377) + struct.pack("<Q", 1) + struct.pack("<I", 0)
    run_and_bitset_blob += struct.pack("<I", 12347 | (1 << 16)) + b"\x02"  # 2 containers: key0=bitset(run=0), key1=run(run=1)
    run_and_bitset_blob += struct.pack("<HH", 0, 5000) + struct.pack("<HH", 1, 9)
    bitset_words = bytearray(8192)
    bitset_words[0] = 0b00000101  # bits 0 and 2 in bucket 0
    run_and_bitset_blob += bitset_words
    run_and_bitset_blob += struct.pack("<HHH", 1, 100, 2)  # 1 run: [100, 101, 102] in bucket 1 (65536 + 100..102)
    assert decode_delta_dv_payload(bytes(run_and_bitset_blob)) == {0, 2, 65636, 65637, 65638}

    # Build real Delta table commit v0 with 20 rows where rows 3 and 7 are corrupted (inline header + NULL key),
    # protected by an inline DV deleting positions {3, 7}
    delta_tbl = tmp_path / "delta_dv_table"
    delta_log = delta_tbl / "_delta_log"
    delta_log.mkdir(parents=True)

    rows = []
    for i in range(20):
        if i == 3:
            rows.append({"Order_ID": "Order_ID", "Price_Each": "Price_Each", "Order_Date": "Order_Date"})
        elif i == 7:
            rows.append({"Order_ID": None, "Price_Each": None, "Order_Date": None})
        else:
            rows.append({"Order_ID": str(100 + i), "Price_Each": "19.99", "Order_Date": "2026-05-10"})
    pq_file = delta_tbl / "part-00000.parquet"
    pl.DataFrame(rows).write_parquet(pq_file)

    pad_len = (-len(dv_blob)) % 4
    padded_z85 = _z85_encode(dv_blob + (b"\x00" * pad_len))
    commit_log = delta_log / "00000000000000000000.json"
    commit_log.write_text(
        json.dumps(
            {
                "add": {
                    "path": "part-00000.parquet",
                    "partitionValues": {},
                    "size": pq_file.stat().st_size,
                    "modificationTime": 1700000000000,
                    "dataChange": True,
                    "deletionVector": {
                        "storageType": "i",
                        "pathOrInlineDv": padded_z85,
                        "sizeInBytes": len(dv_blob),
                        "cardinality": 2,
                    },
                }
            }
        )
        + "\n",
        encoding="utf-8",
    )

    gate_res = audit_delta_version(delta_tbl, 0)
    assert gate_res.receipt.adjudication_tier == TIER_1_DETERMINISTIC
    assert gate_res.receipt.row_count == 18
    assert gate_res.metadata["deletion_vectors_detected"] == 1
    assert gate_res.metadata["deletion_vector_rows_requested"] == 2
    assert gate_res.metadata["mor_deleted_rows_filtered"] == 2

    # Same table commit WITHOUT the deletion vector must hard-refuse on corrupt rows 3 and 7
    (delta_log / "00000000000000000001.json").write_text(
        json.dumps(
            {
                "add": {
                    "path": "part-00000.parquet",
                    "partitionValues": {},
                    "size": pq_file.stat().st_size,
                    "modificationTime": 1700000000001,
                    "dataChange": True,
                }
            }
        )
        + "\n",
        encoding="utf-8",
    )
    uncovered = audit_delta_version(delta_tbl, 1)
    assert uncovered.receipt.adjudication_tier == TIER_3_HARD_REFUSAL


def test_iceberg_mor_position_deletes_and_equality_metadata(tmp_path: Path) -> None:
    """Iceberg MoR gate must filter deleted corrupt rows via POSITION_DELETES and count EQUALITY_DELETES."""
    data_pq = tmp_path / "data-000.parquet"
    pos_del_pq = tmp_path / "pos-del-000.parquet"
    eq_del_pq = tmp_path / "eq-del-000.parquet"

    pl.DataFrame(
        {
            "Order_ID": ["100", "Order_ID", None, "103", "104"],
            "Price_Each": ["19.99", "Price_Each", None, "29.99", "39.99"],
            "Order_Date": ["2026-05-01", "Order_Date", None, "2026-05-02", "2026-05-03"],
        }
    ).write_parquet(data_pq)

    pq.write_table(
        pa.table(
            {
                "file_path": pa.array([data_pq.as_uri(), data_pq.as_uri()], type=pa.string()),
                "pos": pa.array([1, 2], type=pa.int64()),
            }
        ),
        pos_del_pq,
    )
    pq.write_table(pa.table({"Order_ID": pa.array(["999"], type=pa.string())}), eq_del_pq)

    mock_entries = {
        "status": pa.array([1, 1, 1]),
        "snapshot_id": pa.array([42, 42, 42]),
        "data_file": pa.array(
            [
                {"content": 0, "file_path": data_pq.as_uri()},
                {"content": 1, "file_path": pos_del_pq.as_uri()},
                {"content": 2, "file_path": eq_del_pq.as_uri()},
            ]
        ),
    }

    fake_table = SimpleNamespace(
        snapshot_by_id=lambda sid: SimpleNamespace(snapshot_id=sid),
        location=lambda: tmp_path.as_uri(),
        inspect=SimpleNamespace(entries=lambda snapshot_id: mock_entries),
    )
    fake_catalog = SimpleNamespace(load_table=lambda _id: fake_table)

    with patch("pyiceberg.catalog.load_catalog", return_value=fake_catalog):
        res = audit_iceberg_snapshot(
            {"name": "local"},
            "fin.orders_mor",
            snapshot_id=42,
        )

    # v1.2.0: presence of un-evaluated EQUALITY_DELETES taints the receipt (TIER_2_PROBABILISTIC)
    assert res.receipt.adjudication_tier == TIER_2_PROBABILISTIC
    assert res.receipt.tainted is True
    assert any("equality" in reason.lower() for reason in res.receipt.taint_reasons)
    assert res.receipt.row_count == 3
    assert res.skipped_delete_files == 2
    assert res.metadata["mor_position_delete_files"] == 1
    assert res.metadata["mor_equality_delete_files"] == 1
    assert res.metadata["mor_deleted_rows_filtered"] == 2


def test_remote_cloud_uri_memory_streaming_and_delta_gate() -> None:
    """Remote fsspec memory:// URIs (emulating s3:// / gs://) must stream CSV, Parquet, and Delta logs end-to-end."""
    mem_fs = fsspec.filesystem("memory")
    base_uri = "memory://silentdrift_v11_cloud"

    # 1. Remote Parquet & Semicolon CSV
    pq_uri = f"{base_uri}/orders.parquet"
    csv_uri = f"{base_uri}/orders.csv"
    df = pl.DataFrame(
        {
            "Order_ID": [str(i) for i in range(1, 51)],
            "Price_Each": ["49.99"] * 50,
            "Order_Date": [f"2026-09-{(i % 28) + 1:02d}" for i in range(50)],
        }
    )
    with mem_fs.open("silentdrift_v11_cloud/orders.parquet", "wb") as fh:
        df.write_parquet(fh)
    with mem_fs.open("silentdrift_v11_cloud/orders.csv", "wb") as fh:
        fh.write(b"# cloud header\n")
        df.write_csv(fh, separator=";")

    pq_res = audit_files_streaming([pq_uri], engine="polars", table_uri=pq_uri, snapshot_id_or_version="1")
    assert pq_res.receipt.row_count == 50
    assert pq_res.receipt.adjudication_tier == TIER_1_DETERMINISTIC

    assert (
        cli_main(
            [
                "validate",
                csv_uri,
                "--delimiter",
                ";",
                "--comment-prefix",
                "#",
                "--storage-options",
                "{}",
                "--fail-on-refusal",
            ]
        )
        == EXIT_OK
    )

    # 2. Remote Delta table URI with inline bad row flagged cleanly as EXIT_HARD_REFUSAL
    bad_df = pl.DataFrame(
        {
            "Order_ID": ["1", "Order_ID"],
            "Price_Each": ["19.99", "Price_Each"],
            "Order_Date": ["2026-09-01", "Order_Date"],
        }
    )
    with mem_fs.open("silentdrift_v11_cloud/delta_tbl/part-0.parquet", "wb") as fh:
        bad_df.write_parquet(fh)
    with mem_fs.open("silentdrift_v11_cloud/delta_tbl/_delta_log/00000000000000000000.json", "wb") as fh:
        fh.write((json.dumps({"add": {"path": "part-0.parquet", "size": 512}}) + "\n").encode("utf-8"))

    delta_res = audit_delta_version("memory://silentdrift_v11_cloud/delta_tbl", 0)
    assert delta_res.receipt.adjudication_tier == TIER_3_HARD_REFUSAL
    assert cli_main(["gate", "delta", "memory://silentdrift_v11_cloud/delta_tbl", "--version", "0"]) == EXIT_HARD_REFUSAL


def test_macro_scale_float32_ulp_quantization_and_fp_guards(tmp_path: Path) -> None:
    """Macro ULP float32 detector catches $36T/enterprise float32 quantization while keeping 0% FP on clean data."""
    rng = np.random.default_rng(123)
    n = 600
    days = [1 + ((i * 7 + (i % 5)) % 28) for i in range(n)]
    dates = [f"2026-{(i % 12) + 1:02d}-{days[i]:02d}" for i in range(n)]

    # 1. Clean macro treasury-scale ($36T with cents) + sequential integers + round base-10 millions + repeated const
    clean_debt = 36_000_000_000_000.0 + rng.uniform(1_000.11, 900_000_000.99, size=n)
    clean_seq = np.arange(34_000_000.0, 34_000_000.0 + n, dtype=np.float64)
    clean_round = np.arange(1, n + 1, dtype=np.float64) * 1_000_000.0
    clean_const = np.repeat(33_554_436.0, n)

    fw = SilentDriftFirewall()
    for name, vals in [
        ("clean_debt_36t", clean_debt),
        ("clean_seq_int", clean_seq),
        ("clean_round_millions", clean_round),
        ("clean_const", clean_const),
    ]:
        df_ok = pl.DataFrame(
            {
                "Order_ID": [f"{name}-{i}" for i in range(n)],
                "Price_Each": [f"{v:.2f}" for v in vals],
                "Order_Date": dates,
            }
        )
        rcpt = fw.evaluate_dataframe(df_ok, dataset_name=name)
        f32_f = next(f for f in rcpt.findings if f.detector == "float32_quantization")
        assert f32_f.triggered is False, f"Unexpected FP on {name}: {f32_f}"
        assert rcpt.adjudication_tier == TIER_1_DETERMINISTIC

    # 2. Float32-corrupted macro $36T debt (including negative macro reversals) -> caught in BOTH eager and streaming
    f32_debt = np.float32(clean_debt).astype(np.float64)
    f32_debt[:60] = -f32_debt[:60]
    df_bad_macro = pl.DataFrame(
        {
            "Order_ID": [f"DEBT-{i}" for i in range(n)],
            "Price_Each": [f"{v:.1f}" for v in f32_debt],
            "Order_Date": dates,
        }
    )
    eager_bad = fw.evaluate_dataframe(
        df_bad_macro,
        dataset_name="f32_debt_eager",
        policy=FirewallPolicy(block_float32=True),
        raise_on_refusal=False,
    )
    f32_eager = next(f for f in eager_bad.findings if f.detector == "float32_quantization")
    assert f32_eager.triggered is True
    assert f32_eager.affected_rows >= 500
    assert eager_bad.adjudication_tier == TIER_3_HARD_REFUSAL

    macro_pq = tmp_path / "macro_f32.parquet"
    df_bad_macro.write_parquet(macro_pq)
    stream_bad = audit_files_streaming(
        [macro_pq],
        engine="polars",
        table_uri=str(macro_pq),
        snapshot_id_or_version="f32-macro",
        policy=FirewallPolicy(block_float32=True),
        max_memory_mb=16,
    )
    f32_stream = next(f for f in stream_bad.receipt.findings if f.detector == "float32_quantization")
    assert f32_stream.triggered is True
    assert stream_bad.receipt.adjudication_tier == TIER_3_HARD_REFUSAL

    # 3. Native Polars Float32 Parquet schema -> caught without string truncation hiding artifacts
    native_f32_pq = tmp_path / "native_f32.parquet"
    pl.DataFrame(
        {
            "Order_ID": [f"NF-{i}" for i in range(n)],
            "Price_Each": pl.Series(clean_debt, dtype=pl.Float32),
            "Order_Date": dates,
        }
    ).write_parquet(native_f32_pq)
    native_res = audit_files_streaming(
        [native_f32_pq],
        engine="polars",
        table_uri=str(native_f32_pq),
        snapshot_id_or_version="native-f32",
        policy=FirewallPolicy(block_float32=True),
        max_memory_mb=16,
    )
    assert next(f for f in native_res.receipt.findings if f.detector == "float32_quantization").triggered is True
    assert native_res.receipt.adjudication_tier == TIER_3_HARD_REFUSAL


def test_nested_geoparquet_binary_list_struct_and_native_datetime(tmp_path: Path) -> None:
    """Nested List(Struct), raw Binary WKB, Struct, and native Datetime Parquet tables must audit cleanly."""
    import datetime as dt

    from silentdrift.baseline import BaselineBundle

    pq_path = tmp_path / "geoparquet_like.parquet"
    n = 600
    days = [1 + ((i * 7 + (i % 5)) % 28) for i in range(n)]
    df = pl.DataFrame(
        {
            "id": [f"OV-{i}" for i in range(n)],
            "price": [19.99 + (i % 10) for i in range(n)],
            "pickup_datetime": [dt.datetime(2026, (i % 12) + 1, days[i], 10, 30) for i in range(n)],
            "geometry": [b"\x01\x01\x00\x00\xff\xfe\x80\x99" for _ in range(n)],
            "address_levels": [[{"value": "USA"}, {"value": "CA"}] for _ in range(n)],
            "bbox": [{"xmin": -122.4, "xmax": -122.3} for _ in range(n)],
        }
    )
    df.write_parquet(pq_path)

    base = BaselineBundle.from_dataframe(df)
    res = audit_files_streaming(
        [pq_path],
        engine="polars",
        table_uri=str(pq_path),
        snapshot_id_or_version="geo-1",
        baseline=base,
        max_memory_mb=16,
    )
    assert res.receipt.row_count == n
    assert res.receipt.adjudication_tier == TIER_1_DETERMINISTIC


def test_monthly_day1_financial_panel_no_false_positive_year_day_swap(tmp_path: Path) -> None:
    """Multi-decade YYYY-MM-01 monthly reporting panels (e.g. Fannie Mae) must not false-positive as Year/Day swap."""
    n = 1_200
    # 26 years (2000..2025) strictly on day 01 across 12 months
    monthly_dates = [f"{2000 + (i % 26):04d}-{(i % 12) + 1:02d}-01" for i in range(n)]
    clean_df = pl.DataFrame(
        {
            "Loan_Identifier": [f"LN-{i}" for i in range(n)],
            "Original_UPB": [f"{150_000 + (i % 500) * 100}.00" for i in range(n)],
            "Monthly_Reporting_Period": monthly_dates,
        }
    )
    fw = SilentDriftFirewall()
    eager_res = fw.evaluate_dataframe(clean_df, dataset_name="fannie_monthly_clean")
    assert next(f for f in eager_res.findings if f.detector == "year_day_swap").triggered is False
    assert eager_res.adjudication_tier == TIER_1_DETERMINISTIC

    pq_panel = tmp_path / "monthly_panel.parquet"
    clean_df.write_parquet(pq_panel)
    stream_res = audit_files_streaming(
        [pq_panel],
        engine="parquet",
        table_uri=str(pq_panel),
        snapshot_id_or_version="panel-1",
        max_memory_mb=16,
    )
    assert next(f for f in stream_res.receipt.findings if f.detector == "year_day_swap").triggered is False
    assert stream_res.receipt.adjudication_tier == TIER_1_DETERMINISTIC

    # Genuine '01 Year/Day swap (days 01..31 -> years 2001..2031 on day 01) MUST still hard-refuse
    swapped_df = clean_df.with_columns(
        pl.Series("Monthly_Reporting_Period", [f"{2001 + (i % 31):04d}-{(i % 12) + 1:02d}-01" for i in range(n)])
    )
    swap_res = fw.evaluate_dataframe(swapped_df, dataset_name="swapped_2001_future")
    assert next(f for f in swap_res.findings if f.detector == "year_day_swap").triggered is True
    assert swap_res.adjudication_tier == TIER_3_HARD_REFUSAL
