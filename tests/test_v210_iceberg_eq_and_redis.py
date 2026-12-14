"""Tests for v2.1.0: Iceberg MoR Equality-Delete row filtering and Redis distributed rate limiting."""

from __future__ import annotations

import os
import time
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import polars as pl
import pyarrow as pa
import pytest
from fastapi.testclient import TestClient

from silentdrift.api.app import RedisSlidingWindowRateLimiter, create_app
from silentdrift.firewall import TIER_1_DETERMINISTIC, TIER_2_PROBABILISTIC, TIER_3_HARD_REFUSAL
from silentdrift.lakehouse._streaming import MemoryBudgetExceededError, audit_parquet_files
from silentdrift.lakehouse.iceberg_gate import (
    _read_iceberg_equality_deletes,
    _read_iceberg_equality_deletes_scoped,
    audit_iceberg_snapshot,
)


@dataclass
class _FakeField:
    field_id: int
    name: str


class _FakeIcebergSchema:
    def __init__(self, fields: dict[int, str]) -> None:
        self._fields = {fid: _FakeField(fid, name) for fid, name in fields.items()}

    def find_field(self, field_id: int) -> _FakeField:
        if field_id not in self._fields:
            raise ValueError(f"Unknown field_id {field_id}")
        return self._fields[field_id]


def _make_clean_df(n: int = 120) -> pl.DataFrame:
    base = datetime(2026, 1, 1)
    return pl.DataFrame(
        {
            "Order_ID": [str(100000 + i) for i in range(n)],
            "Price_Each": [f"{(10.0 + (i * 7.13) % 450.0):.2f}" for i in range(n)],
            "Order_Date": [
                (base + timedelta(days=int(i % 90), hours=int(i % 24))).strftime("%Y-%m-%d %H:%M:%S")
                for i in range(n)
            ],
            "Purchase_Address": [
                f"{100 + i} Market_{i} St, City_{i % 35}, ST {10000 + i}" for i in range(n)
            ],
        }
    )


def test_iceberg_equality_deletes_filter_corrupted_rows(tmp_path: Path) -> None:
    clean_df = _make_clean_df(120)
    # Inject 2 corrupted inline-header rows + 2 date-coerced key rows
    bad_rows = pl.DataFrame(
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
    data_path = tmp_path / "data_001.parquet"
    pl.concat([clean_df, bad_rows]).write_parquet(data_path)

    # Without equality deletes, the corrupted rows trigger TIER_3_HARD_REFUSAL
    res_unfiltered = audit_parquet_files(
        [data_path],
        engine="iceberg",
        table_uri="db.orders",
        snapshot_id_or_version="1",
    )
    assert res_unfiltered.receipt.adjudication_tier == TIER_3_HARD_REFUSAL

    # Write Iceberg v2 equality-delete Parquet file targeting Order_ID (field_id=1)
    eq_del_path = tmp_path / "eq_del_001.parquet"
    pl.DataFrame({"Order_ID": ["Order_ID", "2026-01-01", "2026-01-02"]}).write_parquet(eq_del_path)

    schema = _FakeIcebergSchema({1: "Order_ID", 2: "Price_Each", 3: "Order_Date", 4: "Purchase_Address"})
    filters, unresolved = _read_iceberg_equality_deletes([(eq_del_path, [1])], schema)
    assert unresolved == 0
    assert len(filters) == 1

    res_filtered = audit_parquet_files(
        [data_path],
        engine="iceberg",
        table_uri="db.orders",
        snapshot_id_or_version="2",
        equality_delete_filters=filters,
        extra_metadata={
            "mor_equality_delete_files": 1,
            "mor_equality_deletes_applied": True,
            "mor_unresolved_equality_delete_files": 0,
        },
    )
    assert res_filtered.receipt.adjudication_tier == TIER_1_DETERMINISTIC
    assert res_filtered.receipt.tainted is False
    assert res_filtered.receipt.row_count == 120
    assert res_filtered.metadata["mor_equality_deleted_rows_filtered"] == 3
    assert res_filtered.metadata["mor_deleted_rows_filtered"] == 3


def test_iceberg_equality_deletes_composite_keys_and_unresolved_taint(tmp_path: Path) -> None:
    clean_df = _make_clean_df(60)
    data_path = tmp_path / "data_comp.parquet"
    clean_df.write_parquet(data_path)

    # Composite key delete on (Order_ID, Price_Each) targeting the first 2 rows
    eq_del_path = tmp_path / "eq_comp.parquet"
    clean_df.head(2).select(["Order_ID", "Price_Each"]).write_parquet(eq_del_path)

    schema = _FakeIcebergSchema({1: "Order_ID", 2: "Price_Each"})
    filters, unresolved = _read_iceberg_equality_deletes(
        [(eq_del_path, [1, 2]), (eq_del_path, [999]), (eq_del_path, None)],
        schema,
    )
    assert len(filters) == 1
    assert unresolved == 2

    res = audit_parquet_files(
        [data_path],
        engine="iceberg",
        table_uri="db.orders",
        snapshot_id_or_version="3",
        equality_delete_filters=filters,
        extra_metadata={
            "mor_equality_delete_files": 3,
            "mor_equality_deletes_applied": False,
            "mor_unresolved_equality_delete_files": unresolved,
        },
    )
    assert res.receipt.row_count == 58
    assert res.metadata["mor_equality_deleted_rows_filtered"] == 2
    assert res.receipt.tainted is True
    assert res.receipt.adjudication_tier == TIER_2_PROBABILISTIC
    assert any("could not be resolved" in r for r in res.receipt.taint_reasons)


def test_iceberg_equality_deletes_memory_budget_exceeded(tmp_path: Path) -> None:
    eq_del_path = tmp_path / "eq_huge.parquet"
    pl.DataFrame({"Order_ID": [str(i) for i in range(10_005)]}).write_parquet(eq_del_path)
    schema = _FakeIcebergSchema({1: "Order_ID"})
    with pytest.raises(MemoryBudgetExceededError):
        _read_iceberg_equality_deletes([(eq_del_path, [1])], schema, max_memory_mb=1)


class _InMemoryRedisLuaStub:
    """Deterministic stub simulating Redis atomic Lua sorted-set sliding window across workers."""

    def __init__(self, *, fail: bool = False) -> None:
        self.fail = fail
        self._zsets: dict[str, list[tuple[int, str]]] = {}

    def eval(
        self,
        script: str,
        numkeys: int,
        key: str,
        now_ms: int,
        window_ms: int,
        limit: int,
        member: str,
    ) -> int:
        assert numkeys == 1
        assert "ZREMRANGEBYSCORE" in script and "ZCARD" in script and "ZADD" in script
        if self.fail:
            raise ConnectionError("Redis unreachable")
        cutoff = now_ms - window_ms
        entries = [(ts, m) for ts, m in self._zsets.get(key, []) if ts > cutoff]
        if len(entries) >= limit:
            self._zsets[key] = entries
            return 0
        entries.append((now_ms, member))
        self._zsets[key] = entries
        return 1


def test_redis_distributed_rate_limiter_shared_across_workers(tmp_path: Path) -> None:
    shared_redis = _InMemoryRedisLuaStub()
    db_path = tmp_path / "shared_audit.db"

    app_worker_1 = create_app(db_path=db_path, rate_limit_max=3, rate_limit_window_s=60, redis_client=shared_redis)
    app_worker_2 = create_app(db_path=db_path, rate_limit_max=3, rate_limit_window_s=60, redis_client=shared_redis)

    raw_key, _ = app_worker_1.state.audit_store.create_api_key(scopes=["benchmark:read"])
    c1 = TestClient(app_worker_1)
    c2 = TestClient(app_worker_2)
    headers = {"X-API-Key": raw_key}

    # 2 requests to worker 1 + 1 request to worker 2 exhaust the shared global quota of 3
    assert c1.get("/v1/benchmark/latest", headers=headers).status_code in (200, 404)
    assert c1.get("/v1/benchmark/latest", headers=headers).status_code in (200, 404)
    assert c2.get("/v1/benchmark/latest", headers=headers).status_code in (200, 404)
    # 4th request to worker 1 must be rate-limited globally with 429
    r4 = c1.get("/v1/benchmark/latest", headers=headers)
    assert r4.status_code == 429
    assert "Retry-After" in r4.headers


def test_redis_rate_limiter_fail_closed_and_fail_open() -> None:
    broken_redis = _InMemoryRedisLuaStub(fail=True)
    closed_rl = RedisSlidingWindowRateLimiter(broken_redis, max_requests=5, window_seconds=60, fail_open=False)
    open_rl = RedisSlidingWindowRateLimiter(broken_redis, max_requests=5, window_seconds=60, fail_open=True)
    assert closed_rl.check("caller-1") is False
    assert open_rl.check("caller-1") is True


def test_iceberg_equality_delete_strict_sequence_and_partition_scoping(tmp_path: Path) -> None:
    """Apache Iceberg Spec: equality deletes apply strictly when data_seq < del_seq and same partition (or global)."""
    df_base = _make_clean_df(60)
    data_upsert = tmp_path / "data_upsert_seq5.parquet"
    data_old_us = tmp_path / "data_old_us_seq4.parquet"
    data_old_eu = tmp_path / "data_old_eu_seq4.parquet"
    df_base.write_parquet(data_upsert)
    df_base.write_parquet(data_old_us)
    df_base.write_parquet(data_old_eu)

    eq_del_us = tmp_path / "eq_del_us_seq5.parquet"
    eq_del_global = tmp_path / "eq_del_global_seq5.parquet"
    pl.DataFrame({"Order_ID": ["100000", "100001"]}).write_parquet(eq_del_us)
    pl.DataFrame({"Order_ID": ["100002"]}).write_parquet(eq_del_global)

    schema = _FakeIcebergSchema({1: "Order_ID"})

    # 1. Scoped planner check:
    # - data_upsert (seq=5, US) vs eq_del_us (seq=5, US) -> NOT applied (5 < 5 is False; preserves UPSERT)
    # - data_old_eu (seq=4, EU) vs eq_del_us (seq=5, US) -> NOT applied (partition mismatch),
    #   but eq_del_global (seq=5, unpartitioned) -> APPLIED (deletes 100002)
    # - data_old_us (seq=4, US) vs eq_del_us (seq=5, US) + eq_del_global (seq=5, global) -> BOTH applied (3 rows)
    filters_by_file, unresolved = _read_iceberg_equality_deletes_scoped(
        delete_specs=[
            (eq_del_us, [1], 5, (("region", "US"),)),
            (eq_del_global, [1], 5, ()),
        ],
        data_files=[
            (data_upsert, 5, (("region", "US"),)),
            (data_old_us, 4, (("region", "US"),)),
            (data_old_eu, 4, (("region", "EU"),)),
        ],
        table_schema=schema,
    )
    assert unresolved == 0

    res = audit_parquet_files(
        [data_upsert, data_old_us, data_old_eu],
        engine="iceberg",
        table_uri="fin.orders_partitioned",
        snapshot_id_or_version="50",
        equality_delete_filters_by_file=filters_by_file,
        extra_metadata={
            "mor_equality_delete_files": 2,
            "mor_equality_deletes_applied": True,
            "mor_unresolved_equality_delete_files": 0,
        },
    )
    # 60 (upsert untouched) + 57 (old_us - 3) + 59 (old_eu - 1) = 176
    assert res.receipt.row_count == 176
    assert res.metadata["mor_equality_deleted_rows_filtered"] == 4
    assert res.receipt.tainted is False

    # 2. Same-commit UPSERT via audit_iceberg_snapshot() (equal sequence_number=5 -> 0 rows deleted)
    mock_entries = {
        "status": pa.array([1, 1]),
        "snapshot_id": pa.array([50, 50]),
        "sequence_number": pa.array([5, 5]),
        "data_file": pa.array(
            [
                {"content": 0, "file_path": data_upsert.as_uri(), "partition": {"region": "US"}},
                {
                    "content": 2,
                    "file_path": eq_del_us.as_uri(),
                    "partition": {"region": "US"},
                    "equality_ids": [1],
                },
            ]
        ),
    }
    fake_table = SimpleNamespace(
        snapshot_by_id=lambda sid: SimpleNamespace(snapshot_id=sid, sequence_number=5),
        location=lambda: tmp_path.as_uri(),
        schema=lambda: schema,
        inspect=SimpleNamespace(entries=lambda snapshot_id: mock_entries),
    )
    fake_catalog = SimpleNamespace(load_table=lambda _id: fake_table)
    with patch("pyiceberg.catalog.load_catalog", return_value=fake_catalog):
        upsert_res = audit_iceberg_snapshot({"name": "local"}, "fin.orders_upsert", snapshot_id=50)
    assert upsert_res.receipt.row_count == 60
    assert upsert_res.metadata["mor_equality_deleted_rows_filtered"] == 0
    assert upsert_res.receipt.tainted is False


def test_live_redis_container_sliding_window(tmp_path: Path) -> None:
    """Guarded live integration test against a real Redis server (set SILENTDRIFT_TEST_REDIS_URL)."""
    redis_url = os.getenv("SILENTDRIFT_TEST_REDIS_URL")
    if not redis_url:
        pytest.skip("SILENTDRIFT_TEST_REDIS_URL not set; skipping live Redis integration test.")

    db_path = tmp_path / "live_redis_audit.db"
    w1 = create_app(db_path=db_path, rate_limit_max=2, rate_limit_window_s=2, redis_url=redis_url)
    w2 = create_app(db_path=db_path, rate_limit_max=2, rate_limit_window_s=2, redis_url=redis_url)
    raw_key, _ = w1.state.audit_store.create_api_key(scopes=["benchmark:read"])
    headers = {"X-API-Key": raw_key}
    c1, c2 = TestClient(w1), TestClient(w2)

    assert c1.get("/v1/benchmark/latest", headers=headers).status_code in (200, 404)
    assert c2.get("/v1/benchmark/latest", headers=headers).status_code in (200, 404)
    r3 = c1.get("/v1/benchmark/latest", headers=headers)
    assert r3.status_code == 429
    assert "Retry-After" in r3.headers

    # Wait for 2-second sliding window to expire and verify quota resets cleanly
    time.sleep(2.2)
    assert c2.get("/v1/benchmark/latest", headers=headers).status_code in (200, 404)
