"""Tests for v2.4.0: format-agnostic audit_batch_stream(), Lance incremental fragment gate, and Hudi incremental gate."""

from __future__ import annotations

from datetime import datetime, timedelta

import polars as pl
import pyarrow as pa

from silentdrift.firewall import TIER_1_DETERMINISTIC, TIER_3_HARD_REFUSAL
from silentdrift.lakehouse._streaming import audit_batch_stream
from silentdrift.lakehouse.hudi_gate import audit_hudi_incremental
from silentdrift.lakehouse.lance_gate import audit_lance_version


def _make_clean_pa_table(n: int = 80, offset: int = 0) -> pa.Table:
    base = datetime(2026, 1, 1)
    df = pl.DataFrame(
        {
            "Order_ID": [str(100000 + offset + i) for i in range(n)],
            "Price_Each": [f"{(10.0 + ((offset + i) * 7.13) % 450.0):.2f}" for i in range(n)],
            "Order_Date": [
                (base + timedelta(days=int((offset + i) % 90), hours=int(i % 24))).strftime("%Y-%m-%d %H:%M:%S")
                for i in range(n)
            ],
            "Purchase_Address": [
                f"{100 + offset + i} Market_{offset + i} St, City_{(offset + i) % 35}, ST {10000 + offset + i}"
                for i in range(n)
            ],
        }
    )
    return df.to_arrow()


def _make_corrupt_pa_table() -> pa.Table:
    df = pl.DataFrame(
        {
            "Order_ID": ["Order_ID", "2026-01-01", "2026-01-02"],
            "Price_Each": ["Price_Each", "19.99", "29.99"],
            "Order_Date": ["Order_Date", "2026-01-01 00:00:00", "2026-01-02 00:00:00"],
            "Purchase_Address": [
                "Purchase_Address",
                "1 Bad St, City_0, ST 10000",
                "2 Bad St, City_1, ST 10001",
            ],
        }
    )
    return df.to_arrow()


def test_audit_batch_stream_accepts_arrow_record_batches() -> None:
    t1 = _make_clean_pa_table(60, offset=0)
    t2 = _make_clean_pa_table(60, offset=60)
    res = audit_batch_stream(
        t1.to_batches() + t2.to_batches(),
        engine="arrow-ipc",
        table_uri="mem://clean_stream",
        snapshot_id_or_version="1",
    )
    assert res.receipt.adjudication_tier == TIER_1_DETERMINISTIC
    assert res.receipt.row_count == 120


def test_lance_incremental_fragment_gate_never_rescans_v1() -> None:
    """Clean v1 fragment is never re-scanned when auditing corrupted v2 fragment."""
    scanned_frags: list[int] = []

    class _FakeFragment:
        def __init__(self, fid: int, table: pa.Table) -> None:
            self.fragment_id = fid
            self._table = table

        def to_batches(self, batch_size: int = 1024) -> list[pa.RecordBatch]:
            scanned_frags.append(self.fragment_id)
            return self._table.to_batches(max_chunksize=batch_size)

    f1 = _FakeFragment(1, _make_clean_pa_table(80, offset=0))
    f2 = _FakeFragment(2, _make_corrupt_pa_table())

    class _FakeLanceDataset:
        def __init__(self, version: int, frags: list[_FakeFragment]) -> None:
            self.version = version
            self._frags = frags

        def get_fragments(self) -> list[_FakeFragment]:
            return self._frags

    class _FakeLanceModule:
        def dataset(self, _uri: str, version: int | None = None) -> _FakeLanceDataset:
            if version == 1:
                return _FakeLanceDataset(1, [f1])
            return _FakeLanceDataset(2, [f1, f2])

    # Version 1: clean -> TIER_1_DETERMINISTIC
    res_v1 = audit_lance_version("s3://bucket/table.lance", version=1, lance_module=_FakeLanceModule())
    assert res_v1.receipt.adjudication_tier == TIER_1_DETERMINISTIC
    assert res_v1.receipt.row_count == 80
    assert res_v1.metadata["lance_added_fragments"] == 1
    assert scanned_frags == [1]

    # Version 2: ONLY fragment 2 is scanned (fragment 1 NOT re-scanned) -> TIER_3_HARD_REFUSAL
    scanned_frags.clear()
    res_v2 = audit_lance_version("s3://bucket/table.lance", version=2, lance_module=_FakeLanceModule())
    assert scanned_frags == [2]
    assert res_v2.receipt.adjudication_tier == TIER_3_HARD_REFUSAL
    assert res_v2.receipt.row_count == 3
    assert res_v2.metadata["lance_added_fragments"] == 1
    assert res_v2.metadata["lance_total_fragments"] == 2


def test_hudi_incremental_gate_audits_only_commit_delta() -> None:
    """Hudi incremental read streams Arrow RecordBatches from commit delta without touching v1."""
    clean_tbl = _make_clean_pa_table(70)
    bad_tbl = _make_corrupt_pa_table()

    class _FakeHudiTable:
        def __init__(self, uri: str) -> None:
            self.uri = uri

        def read_snapshot(self) -> list[pa.RecordBatch]:
            return clean_tbl.to_batches()

        def read_incremental_records(self, start_ts: str, end_ts: str | None) -> list[pa.RecordBatch]:
            assert start_ts == "20261214010000"
            return bad_tbl.to_batches()

    class _FakeHudiModule:
        HudiTable = _FakeHudiTable

    r1 = audit_hudi_incremental("s3://bucket/hudi_orders", hudi_module=_FakeHudiModule())
    assert r1.receipt.adjudication_tier == TIER_1_DETERMINISTIC
    assert r1.receipt.row_count == 70

    r2 = audit_hudi_incremental(
        "s3://bucket/hudi_orders",
        start_timestamp="20261214010000",
        end_timestamp="20261214020000",
        hudi_module=_FakeHudiModule(),
    )
    assert r2.receipt.adjudication_tier == TIER_3_HARD_REFUSAL
    assert r2.receipt.row_count == 3
