"""Comprehensive v0.6.0 tests: Iceberg & Delta incremental diff gates, streaming caps, and 5-engine leaderboard."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
from typing import Any

import numpy as np
import polars as pl
import pyarrow as pa
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from deltalake import write_deltalake
from pyiceberg.catalog.sql import SqlCatalog

from silentdrift.attestation import VerificationStatus, verify_attestation
from silentdrift.baseline import BaselineBundle
from silentdrift.chaos_benchmark import run_chaos_benchmark
from silentdrift.cli import EXIT_HARD_REFUSAL, _build_builtin_golden
from silentdrift.cli import main as cli_main
from silentdrift.firewall import (
    TIER_1_DETERMINISTIC,
    TIER_2_PROBABILISTIC,
    TIER_3_HARD_REFUSAL,
    BatchQuarantinedError,
    FirewallPolicy,
)
from silentdrift.lakehouse import (
    MemoryBudgetExceededError,
    audit_delta_version,
    audit_iceberg_snapshot,
    gate_delta_write,
)
from silentdrift.lakehouse._streaming import _derive_batch_size, audit_parquet_files
from silentdrift.mutator import generate_chaos_suite


def _make_ed25519_keys(tmp_path: Path) -> tuple[Path, Path]:
    priv = Ed25519PrivateKey.generate()
    priv_path = tmp_path / "priv.pem"
    pub_path = tmp_path / "pub.pem"
    priv_path.write_bytes(
        priv.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    pub_path.write_bytes(
        priv.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )
    return priv_path, pub_path


def test_iceberg_incremental_snapshot_diff_and_dsse_verification(tmp_path: Path) -> None:
    priv_path, pub_path = _make_ed25519_keys(tmp_path)
    warehouse_dir = tmp_path / "iceberg_wh"
    warehouse_dir.mkdir()
    warehouse_loc = warehouse_dir.as_posix()
    sqlite_uri = f"sqlite:///{(tmp_path / 'iceberg_catalog.db').as_posix()}"
    catalog_cfg: dict[str, Any] = {
        "name": "local_sql",
        "type": "sql",
        "uri": sqlite_uri,
        "warehouse": warehouse_loc,
    }

    catalog = SqlCatalog("local_sql", uri=sqlite_uri, warehouse=warehouse_loc)
    catalog.create_namespace("fin")

    # Snapshot 1: clean baseline batch (100 rows)
    clean_pa = pa.table(
        {
            "Order_ID": [str(150502 + i) for i in range(100)],
            "Product": ["Widget"] * 100,
            "Quantity_Ordered": [1] * 100,
            "Price_Each": ["19.99"] * 100,
            "Order_Date": [f"2019-01-{(i % 28) + 1:02d} 10:00:00" for i in range(100)],
            "Purchase_Address": [f"{100 + i} Main St, Boston, MA 02215" for i in range(100)],
        }
    )
    tbl = catalog.create_table("fin.orders", schema=clean_pa.schema)
    tbl.append(clean_pa)
    snap1 = tbl.current_snapshot()
    assert snap1 is not None

    # Create a named branch pointing to snap1 and audit snap1 with DSSE signing
    tbl.manage_snapshots().create_branch(snap1.snapshot_id, "audit_clean").commit()
    res1 = audit_iceberg_snapshot(
        catalog_cfg,
        "fin.orders",
        branch="audit_clean",
        sign_key_pem=priv_path,
    )
    assert res1.receipt.adjudication_tier == TIER_1_DETERMINISTIC
    assert res1.receipt.row_count == 100
    assert len(res1.audited_files) == 1
    assert res1.attestation is not None

    att_path = tmp_path / "iceberg_snap1.dsse.json"
    res1.attestation.to_json(att_path)
    ver = verify_attestation(att_path, Path(tbl.location().replace("file:///", "").replace("file://", "")), public_key_pem=pub_path)
    assert ver.ok and ver.status == VerificationStatus.VERIFIED

    # Snapshot 2: append corrupt batch (inline CSV header row) — must scan ONLY snap2's 50 rows, NOT snap1's 100 rows
    corrupt_pa = pa.table(
        {
            "Order_ID": ["Order_ID"] + [str(200000 + i) for i in range(49)],
            "Product": ["Product"] + ["Widget"] * 49,
            "Quantity_Ordered": [1] * 50,
            "Price_Each": ["19.99"] * 50,
            "Order_Date": ["Order_Date"] + [f"2019-02-{(i % 28) + 1:02d} 10:00:00" for i in range(49)],
            "Purchase_Address": ["Purchase_Address"] + [f"{200 + i} Oak St, Boston, MA 02215" for i in range(49)],
        }
    )
    tbl.append(corrupt_pa)
    snap2 = tbl.current_snapshot()
    assert snap2 is not None and snap2.snapshot_id != snap1.snapshot_id

    res2 = audit_iceberg_snapshot(catalog_cfg, "fin.orders", snapshot_id=snap2.snapshot_id)
    assert len(res2.audited_files) == 1
    assert res2.receipt.row_count == 50  # Proves snap1's 100 rows were NOT rescanned!
    assert res2.receipt.adjudication_tier == TIER_3_HARD_REFUSAL

    # CLI gate iceberg returns exit code 2 on snap2
    cfg_path = tmp_path / "iceberg_cfg.json"
    cfg_path.write_text(json.dumps(catalog_cfg), encoding="utf-8")
    rc = cli_main(
        [
            "gate",
            "iceberg",
            "fin.orders",
            "--catalog-config",
            str(cfg_path),
            "--snapshot-id",
            str(snap2.snapshot_id),
        ]
    )
    assert rc == EXIT_HARD_REFUSAL


def test_delta_prewrite_refusal_and_incremental_commit_diff_with_dsse(tmp_path: Path) -> None:
    priv_path, pub_path = _make_ed25519_keys(tmp_path)
    delta_dir = tmp_path / "delta_orders"

    clean_df = pl.DataFrame(
        {
            "Order_ID": [str(150502 + i) for i in range(120)],
            "Product": ["Laptop"] * 120,
            "Quantity_Ordered": [1] * 120,
            "Price_Each": ["999.99"] * 120,
            "Order_Date": [f"2019-03-{(i % 28) + 1:02d} 10:00:00" for i in range(120)],
            "Purchase_Address": [f"{100 + i} Pine St, Dallas, TX 75001" for i in range(120)],
        }
    )

    # 1. Pre-write gate passes clean Polars DataFrame and PyArrow Table
    rcpt_pre = gate_delta_write(clean_df)
    assert rcpt_pre.adjudication_tier == TIER_1_DETERMINISTIC
    rcpt_arrow = gate_delta_write(clean_df.to_arrow())
    assert rcpt_arrow.adjudication_tier == TIER_1_DETERMINISTIC

    # 2. Pre-write gate refuses corrupt batch before write_deltalake
    bad_df = pl.DataFrame(
        {
            "Order_ID": ["Order_ID", "150503"],
            "Product": ["Product", "Laptop"],
            "Quantity_Ordered": [1, 1],
            "Price_Each": ["999.99", "999.99"],
            "Order_Date": ["Order_Date", "2019-03-01 10:00:00"],
            "Purchase_Address": ["Purchase_Address", "101 Pine St, Dallas, TX 75001"],
        }
    )
    with pytest.raises(BatchQuarantinedError):
        gate_delta_write(bad_df)

    # 3. Commit version 0 (120 rows) and version 1 (append 40 rows)
    write_deltalake(str(delta_dir), clean_df.to_arrow(), mode="overwrite")
    append_df = clean_df.head(40)
    write_deltalake(str(delta_dir), append_df.to_arrow(), mode="append")

    # audit_delta_version(version=1) must audit ONLY the 40 rows added in version 1, NOT version 0's 120 rows!
    res_v1 = audit_delta_version(delta_dir, version=1, sign_key_pem=priv_path)
    assert res_v1.receipt.row_count == 40
    assert len(res_v1.audited_files) == 1
    assert res_v1.receipt.adjudication_tier == TIER_1_DETERMINISTIC
    assert res_v1.attestation is not None

    att_path = tmp_path / "delta_v1.dsse.json"
    res_v1.attestation.to_json(att_path)
    ver = verify_attestation(att_path, delta_dir, public_key_pem=pub_path)
    assert ver.ok and ver.status == VerificationStatus.VERIFIED

    # 4. Commit version 2 (overwrite triggers remove actions -> skipped_delete_files > 0)
    write_deltalake(str(delta_dir), clean_df.head(30).to_arrow(), mode="overwrite")
    res_v2 = audit_delta_version(delta_dir, version=2)
    assert res_v2.receipt.row_count == 30
    assert res_v2.skipped_delete_files >= 2

    # 5. CLI gate delta end-to-end
    meta_path = tmp_path / "delta_meta.json"
    rc = cli_main(
        [
            "gate",
            "delta",
            str(delta_dir),
            "--version",
            "2",
            "--out-metadata",
            str(meta_path),
        ]
    )
    assert rc == 0
    assert json.loads(meta_path.read_text(encoding="utf-8"))["skipped_delete_files"] >= 2


def test_streaming_memory_budget_error_and_baseline_drift(tmp_path: Path) -> None:
    rng = np.random.default_rng(123)
    n = 1200
    ref_df = pl.DataFrame(
        {
            "amount": rng.uniform(10.0, 100.0, size=n),
            "region": rng.choice(["NA", "EU"], size=n, p=[0.6, 0.4]).tolist(),
        }
    )
    baseline = BaselineBundle.from_dataframe(ref_df)

    # Shifted parquet triggers tainted TIER_2 via streaming engine
    drifted_pq = tmp_path / "drifted.parquet"
    pl.DataFrame(
        {
            "amount": rng.uniform(500.0, 900.0, size=n),
            "region": rng.choice(["APAC", "EU"], size=n, p=[0.8, 0.2]).tolist(),
        }
    ).write_parquet(drifted_pq)

    res = audit_parquet_files(
        [drifted_pq],
        engine="delta",
        table_uri="test_tbl",
        snapshot_id_or_version="1",
        baseline=baseline,
        policy=FirewallPolicy(),
        max_memory_mb=64,
    )
    assert res.receipt.tainted is True
    assert res.receipt.adjudication_tier == TIER_2_PROBABILISTIC
    assert any("wasserstein_1d" in r for r in res.receipt.taint_reasons)
    assert any("categorical_psi_tvd" in r for r in res.receipt.taint_reasons)

    # Empty file list returns clean 0-row result
    empty_res = audit_parquet_files(
        [],
        engine="iceberg",
        table_uri="empty_tbl",
        snapshot_id_or_version="0",
    )
    assert empty_res.receipt.row_count == 0
    assert empty_res.receipt.adjudication_tier == TIER_1_DETERMINISTIC

    # MemoryBudgetExceededError when single-row size exceeds 0.25x budget
    class _FakeRG:
        total_byte_size = 2_000_000

    class _FakeMeta:
        num_rows = 1
        num_row_groups = 1

        def row_group(self, idx: int) -> _FakeRG:
            return _FakeRG()

    class _FakePF:
        metadata = _FakeMeta()

    with pytest.raises(MemoryBudgetExceededError):
        _derive_batch_size(_FakePF(), max_memory_mb=1)


def test_isolated_5_engine_chaos_benchmark_and_leaderboard_aggregator(tmp_path: Path) -> None:
    golden = _build_builtin_golden(rows=1500)
    mutated = generate_chaos_suite(golden, tmp_path / "mutated", sample_rows=1500, seed=42)
    artifacts_dir = tmp_path / "engine_artifacts"
    artifacts_dir.mkdir()

    for eng in ("duckdb", "polars", "pandas", "datafusion", "sqlite"):
        sc = run_chaos_benchmark(
            mutated,
            out_scorecard_json=artifacts_dir / f"{eng}.json",
            engines=(eng,),
        )
        assert len(sc["engine_summary"]) == 1
        assert eng in sc["engine_versions"]

    # Load and run scripts/aggregate_leaderboard.py
    agg_script = Path(__file__).resolve().parent.parent / "scripts" / "aggregate_leaderboard.py"
    spec = importlib.util.spec_from_file_location("aggregate_leaderboard", agg_script)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    out_lb = tmp_path / "leaderboard_latest.json"
    web_lb = tmp_path / "web_leaderboard.json"
    lb = mod.aggregate_scorecards(artifacts_dir, out_lb, copy_to=web_lb)
    assert set(lb["engine_summary"].keys()) == {"DuckDB", "Polars", "Pandas", "DataFusion", "SQLite"}
    assert out_lb.exists() and web_lb.exists()
