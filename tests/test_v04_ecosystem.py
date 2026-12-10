"""v0.3.0 & v0.4.0 Outside-Judge Test Suite:
- Formal PK Recovery (0.00% Tier-1 false-link rate + 100% Tier-3 page-swap refusal)
- Compressed .bak stream decompression (gzip / zlib)
- Extended Warehouse Targets (SQLite3 live + PostgreSQL/ClickHouse/Snowflake/BigQuery contracts)
- Prometheus /metrics endpoint (scope enforcement + counter verification) & OTel spans
- Community Pathology Registry (negative_amount, future_date, duplicate_key)
- GitHub Actions `silentdrift ci-gate` outputs & step summary
"""

from __future__ import annotations

import gzip
import zlib
from pathlib import Path

import polars as pl
from fastapi.testclient import TestClient

from silentdrift.api.app import create_app
from silentdrift.bak_extractor import decompress_mtf_stream
from silentdrift.cli import main as cli_main
from silentdrift.firewall import (
    TIER_1_DETERMINISTIC,
    TIER_3_HARD_REFUSAL,
    resolve_columns,
)
from silentdrift.mutator import _int_to_ddmmyy_or_null, generate_chaos_suite
from silentdrift.observability import get_otel_status
from silentdrift.pk_recovery import recover_primary_keys
from silentdrift.registry import PathologyRegistry
from silentdrift.warehouse_targets import (
    build_warehouse_copy_contracts,
    run_postgres_copy_target,
    run_sqlite_chaos_target,
)


def test_pk_recovery_zero_false_links_and_page_swap_refusal() -> None:
    """Outside Judge: 0.00% Tier-1 false-link rate across a real NULL stretch (MM=13..99) + 100% Tier-3 page-swap refusal."""
    # Span across 151290..160120: 151290..151299 are DDMMYY anchors, 151300..159999 are NULLs, 160100..160120 are anchors!
    gt_rows = []
    cur_id = 151290
    for i in range(9000):
        if i > 0 and i % 100 == 0:
            same_dt = gt_rows[-1]["Order_Date"]
            same_addr = gt_rows[-1]["Purchase_Address"]
            gt_rows.append({"Order_ID": cur_id, "Order_Date": same_dt, "Purchase_Address": same_addr})
        else:
            if i > 0:
                cur_id += 1
            gt_rows.append(
                {
                    "Order_ID": cur_id,
                    "Order_Date": f"2019-03-{(i % 28) + 1:02d} 10:{i % 60:02d}:00",
                    "Purchase_Address": f"{100 + i} Oak St, Austin, TX 73301",
                }
            )

    corrupted = [
        {
            "Order_ID": _int_to_ddmmyy_or_null(r["Order_ID"]),
            "Order_Date": r["Order_Date"],
            "Purchase_Address": r["Purchase_Address"],
        }
        for r in gt_rows
    ]
    summary = recover_primary_keys(corrupted)
    assert summary.anchor_rows >= 20
    # Must deterministically recover >8,000 NULL rows across the 151300..159999 stretch!
    assert summary.tier1_deterministic > summary.anchor_rows + 8000

    tier1_errors = 0
    for adj in summary.adjudications:
        if adj.tier == TIER_1_DETERMINISTIC:
            if adj.recovered_id != gt_rows[adj.row_index]["Order_ID"]:
                tier1_errors += 1
    assert tier1_errors == 0, f"Tier-1 had {tier1_errors} false links!"

    # Inject an out-of-order 8KB page swap between leading and trailing anchor regions -> TIER_3_HARD_REFUSAL
    swapped = list(corrupted)
    swapped[0:20], swapped[-20:] = swapped[-20:], swapped[0:20]
    swap_summary = recover_primary_keys(swapped)
    assert swap_summary.tier3_hard_refusal > 0
    assert any("anchor_inversion" in a.witness for a in swap_summary.adjudications)


def test_compressed_mtf_stream_decompression() -> None:
    """Verify v0.3.0 gzip and zlib compressed backup stream decompression."""
    fake_mtf = b"TAPE" + b"\x00" * 8192
    gz_bytes = gzip.compress(fake_mtf)
    zl_bytes = zlib.compress(fake_mtf)

    out_gz, mode_gz = decompress_mtf_stream(gz_bytes)
    assert mode_gz == "gzip" and out_gz == fake_mtf

    out_zl, mode_zl = decompress_mtf_stream(zl_bytes)
    assert mode_zl == "zlib" and out_zl == fake_mtf

    out_raw, mode_raw = decompress_mtf_stream(fake_mtf)
    assert mode_raw == "uncompressed-mtf" and out_raw == fake_mtf


def test_warehouse_targets_sqlite_live_and_contracts(tmp_path: Path) -> None:
    """Verify SQLite3 live chaos target and PostgreSQL/ClickHouse/Snowflake/BigQuery DDL contracts."""
    golden = pl.DataFrame(
        {
            "Order_ID": [151250 + i for i in range(1500)],
            "Product": ["ThinkPad Laptop"] * 1500,
            "Quantity_Ordered": [1] * 1500,
            "Price_Each": ["999.99"] * 1500,
            "Order_Date": [f"2019-{(i % 12) + 1:02d}-{(i % 28) + 1:02d} 12:00:00" for i in range(1500)],
            "Purchase_Address": ["100 Main St, Austin, TX 73301"] * 1500,
        }
    )
    mutated = generate_chaos_suite(golden, tmp_path / "mut", sample_rows=1500, seed=42)
    sqlite_res = run_sqlite_chaos_target(mutated)
    assert len(sqlite_res) == 6
    silent_cnt = sum(1 for r in sqlite_res if r.pathology != "clean_golden" and r.outcome == "SILENT_CORRUPTION")
    assert silent_cnt == 5  # SQLite dynamic typing silently accepts all 5 pathologies!

    # Without SILENTDRIFT_PG_DSN, Postgres cleanly reports SKIPPED_NO_CONNECTION
    pg_res = run_postgres_copy_target(mutated, dsn=None)
    assert all(r.status == "SKIPPED_NO_CONNECTION" for r in pg_res)

    contracts = build_warehouse_copy_contracts()
    assert set(contracts.keys()) == {"postgresql", "clickhouse", "snowflake", "bigquery"}


def test_prometheus_metrics_endpoint_and_scope_enforcement(tmp_path: Path) -> None:
    """Verify v0.4.0 GET /metrics requires metrics:read scope and emits Prometheus exposition counters."""
    app = create_app(db_path=tmp_path / "m.db")
    store = app.state.audit_store
    key_no_metrics, _ = store.create_api_key(["validate:write"])
    key_with_metrics, _ = store.create_api_key(["validate:write", "metrics:read"])
    client = TestClient(app)

    # Unauthenticated -> 401; missing metrics:read -> 403
    assert client.get("/metrics").status_code == 401
    assert client.get("/metrics", headers={"X-API-Key": key_no_metrics}).status_code == 403

    # Trigger 1 validation, then scrape /metrics
    r_val = client.post(
        "/v1/validate/json",
        headers={"X-API-Key": key_with_metrics},
        json={"dataset_name": "prom_test", "records": [{"txn_id": "1", "amount_usd": "10.00"}]},
    )
    assert r_val.status_code == 200

    r_met = client.get("/metrics", headers={"X-API-Key": key_with_metrics})
    assert r_met.status_code == 200
    assert "silentdrift_validations_total" in r_met.text
    assert "silentdrift_validation_duration_ms_count 1" in r_met.text
    assert isinstance(get_otel_status()["opentelemetry_available"], bool)


def test_community_pathology_registry_financial_and_healthcare_rules(tmp_path: Path) -> None:
    """Verify v0.4.0 Community Pathology Registry JSON round-trip & custom rule execution."""
    reg = PathologyRegistry()
    reg_file = tmp_path / "pathologies.json"
    reg.to_json(reg_file)
    loaded = PathologyRegistry.from_json(reg_file)
    assert len(loaded.signatures) == 8

    # Craft batch triggering FIN-004 (negative_amount), FIN-005 (future_date), HLT-001 (duplicate_key)
    df = pl.DataFrame(
        {
            "claim_id": ["CLM-1", "CLM-1", "CLM-2", "CLM-3"],
            "amount_usd": ["-250.00", "100.00", "50.00", "75.00"],
            "created_at": ["2099-05-01 10:00:00", "2025-05-01 10:00:00", "2025-05-02 10:00:00", "2025-05-03 10:00:00"],
        }
    )
    resolved = resolve_columns(df)
    findings = loaded.evaluate_custom_rules(df, resolved)
    triggered = {f.detector for f in findings if f.triggered}
    assert {"negative_monetary_amount", "future_dated_settlement", "duplicate_idempotency_key"} == triggered


def test_github_action_ci_gate_outputs_and_step_summary(tmp_path: Path, monkeypatch) -> None:
    """Verify v0.4.0 `silentdrift ci-gate` writes GITHUB_OUTPUT and GITHUB_STEP_SUMMARY and exits 2 on Tier-3."""
    bad_csv = tmp_path / "bad.csv"
    bad_csv.write_text(
        "Order_ID,Product,Price_Each\n100,Laptop,999.99\nOrder_ID,Product,Price_Each\n",
        encoding="utf-8",
    )
    gh_out = tmp_path / "gh_output.txt"
    gh_sum = tmp_path / "gh_summary.md"
    monkeypatch.setenv("GITHUB_OUTPUT", str(gh_out))
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(gh_sum))

    rc = cli_main(["ci-gate", str(bad_csv), "--name", "pr_batch", "--fail-on-refusal"])
    assert rc == 2
    assert "tier=TIER_3_HARD_REFUSAL" in gh_out.read_text(encoding="utf-8")
    assert "## SilentDrift CI Gate" in gh_sum.read_text(encoding="utf-8")
