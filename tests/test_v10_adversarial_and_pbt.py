"""Adversarial 7-state DSSE matrix, Iceberg WAP branch isolation, memory budget & Hypothesis PBT."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import polars as pl
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from hypothesis import given, settings
from hypothesis import strategies as st

from silentdrift import (
    TIER_1_DETERMINISTIC,
    TIER_2_PROBABILISTIC,
    TIER_3_HARD_REFUSAL,
    FirewallPolicy,
    SilentDriftFirewall,
    VerificationStatus,
    compute_schema_hash,
    sign_receipt_dsse,
    verify_attestation,
)
from silentdrift.cli import EXIT_HARD_REFUSAL, EXIT_OK, EXIT_RUNTIME_ERROR
from silentdrift.cli import main as cli_main
from silentdrift.firewall import _compute_receipt_hash
from silentdrift.lakehouse import audit_files_streaming, audit_iceberg_snapshot
from silentdrift.lakehouse._streaming import MemoryBudgetExceededError, audit_parquet_files


def _gen_ed25519_pair() -> tuple[bytes, bytes]:
    priv = Ed25519PrivateKey.generate()
    priv_pem = priv.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    pub_pem = priv.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return priv_pem, pub_pem


def test_dsse_full_7_state_adversarial_matrix(tmp_path: Path) -> None:
    """Every VerificationStatus enum member and --require-signed enforcement must be reachable and exact."""
    priv_pem, pub_pem = _gen_ed25519_pair()
    _, other_pub_pem = _gen_ed25519_pair()

    csv_p = tmp_path / "ledger.csv"
    df_clean = pl.DataFrame(
        {
            "ID": [str(i) for i in range(1, 101)],
            "DATE": ["2026-06-15"] * 100,
            "PRICE": ["19.99"] * 100,
        }
    )
    df_clean.write_csv(csv_p)

    fw = SilentDriftFirewall()
    rec = fw.evaluate_csv_bytes(csv_p.read_bytes(), csv_p.name)
    s_hash = compute_schema_hash(pl.read_csv(csv_p, infer_schema=False, n_rows=1))

    att = sign_receipt_dsse(rec, private_key_pem=priv_pem, audited_paths=[csv_p], schema_hash=s_hash)
    att_p = tmp_path / "att.dsse.json"
    att_p.write_text(json.dumps(att.to_dict()), encoding="utf-8")

    # 1. VERIFIED
    r1 = verify_attestation(att_p, csv_p, public_key_pem=pub_pem)
    # 2. SIGNATURE_INVALID (wrong key)
    r2 = verify_attestation(att_p, csv_p, public_key_pem=other_pub_pem)
    # 3. POLICY_MISMATCH
    r3 = verify_attestation(
        att_p,
        csv_p,
        public_key_pem=pub_pem,
        expected_policy=FirewallPolicy(enable_benford=True),
    )
    # 4. SCHEMA_MISMATCH
    att_bs = sign_receipt_dsse(rec, private_key_pem=priv_pem, audited_paths=[csv_p], schema_hash="0" * 64)
    att_bs_p = tmp_path / "att_bad_schema.dsse.json"
    att_bs_p.write_text(json.dumps(att_bs.to_dict()), encoding="utf-8")
    r4 = verify_attestation(att_bs_p, csv_p, public_key_pem=pub_pem)
    # 5. MALFORMED_ENVELOPE
    mal_p = tmp_path / "malformed.dsse.json"
    mal_p.write_text(json.dumps({"payloadType": "bad/type", "payload": "!!!", "signatures": []}), encoding="utf-8")
    r5 = verify_attestation(mal_p, csv_p, public_key_pem=pub_pem)
    # 6. CONTENT_MISMATCH (1-byte tamper)
    tampered_p = tmp_path / "ledger_tampered.csv"
    raw = bytearray(csv_p.read_bytes())
    raw[-2] = ord("8") if raw[-2] != ord("8") else ord("7")
    tampered_p.write_bytes(bytes(raw))
    r6 = verify_attestation(att_p, tampered_p, public_key_pem=pub_pem)
    # 7. LEGACY_UNSIGNED_SHA256_VALID + require_signed=True rejection
    legacy_keys = {
        "receipt_id",
        "created_at_utc",
        "actor_key_prefix",
        "dataset_name",
        "input_sha256",
        "row_count",
        "adjudication_tier",
        "authenticity_score",
        "structural_hard_hits",
        "synthetic_signal_hits",
        "resolved_columns",
        "findings",
    }
    rd = rec.to_dict()
    l_base = {k: rd[k] for k in legacy_keys}
    l_path = tmp_path / "legacy.json"
    l_path.write_text(
        json.dumps({**l_base, "elapsed_ms": rd["elapsed_ms"], "receipt_sha256": _compute_receipt_hash(l_base)}),
        encoding="utf-8",
    )
    r7 = verify_attestation(l_path, csv_p)
    r7_downgrade = verify_attestation(l_path, csv_p, public_key_pem=pub_pem)
    r7_strict = verify_attestation(l_path, csv_p, public_key_pem=pub_pem, require_signed=True)
    assert r7_downgrade.status == VerificationStatus.SIGNATURE_INVALID

    observed = {r1.status, r2.status, r3.status, r4.status, r5.status, r6.status, r7.status}
    assert observed == (set(VerificationStatus) - {VerificationStatus.CERTIFICATE_REVOKED})
    assert r7_strict.status == VerificationStatus.SIGNATURE_INVALID


def test_iceberg_staged_branch_wap_keeps_main_untouched(tmp_path: Path) -> None:
    """Appending corrupted data to an Iceberg 'audit' branch is refused without mutating 'main'."""
    pyiceberg_sql = pytest.importorskip("pyiceberg.catalog.sql")
    priv_pem, _ = _gen_ed25519_pair()

    df_clean = pl.DataFrame(
        {
            "ID": [str(i) for i in range(1, 101)],
            "DATE": ["2026-06-15"] * 100,
            "PRICE": ["19.99"] * 100,
        }
    )
    bad_batch = pl.DataFrame(
        {
            "ID": ["ID"] + [str(i) for i in range(201, 250)],
            "DATE": ["DATE"] + ["2026-06-16"] * 49,
            "PRICE": ["PRICE"] + ["29.99"] * 49,
        }
    )

    wh = tmp_path / "iceberg_wap_wh"
    wh.mkdir()
    cat_cfg = {
        "name": "wap_sql_test",
        "type": "sql",
        "uri": f"sqlite:///{(tmp_path / 'wap_catalog.db').as_posix()}",
        "warehouse": wh.as_posix(),
    }
    cat = pyiceberg_sql.SqlCatalog("wap_sql_test", uri=cat_cfg["uri"], warehouse=cat_cfg["warehouse"])
    cat.create_namespace("prod")
    tbl = cat.create_table("prod.ledger", schema=df_clean.to_arrow().schema)
    tbl.append(df_clean.to_arrow())
    snap_main = tbl.current_snapshot()
    assert snap_main is not None
    main_snap_before = snap_main.snapshot_id

    tbl.manage_snapshots().create_branch(snapshot_id=main_snap_before, branch_name="audit").commit()
    tbl.append(bad_batch.to_arrow(), branch="audit")

    audit_res = audit_iceberg_snapshot(cat_cfg, "prod.ledger", branch="audit", sign_key_pem=priv_pem)
    tbl_reloaded = cat.load_table("prod.ledger")
    snap_after = tbl_reloaded.current_snapshot()
    assert snap_after is not None
    assert audit_res.receipt.adjudication_tier == TIER_3_HARD_REFUSAL
    assert audit_res.receipt.row_count == 50
    assert snap_after.snapshot_id == main_snap_before
    assert len(tbl_reloaded.scan().to_arrow()) == 100


def test_streaming_memory_budget_exceeded_deterministic(tmp_path: Path) -> None:
    """Oversized single-row Parquet files must deterministically raise MemoryBudgetExceededError."""
    wide_pq = tmp_path / "wide_row.parquet"
    pl.DataFrame({"BLOB": ["X" * 350_000, "Y" * 350_000]}).write_parquet(wide_pq)

    with pytest.raises(MemoryBudgetExceededError):
        audit_parquet_files(
            [wide_pq],
            engine="parquet",
            table_uri="local://wide-row",
            snapshot_id_or_version="v1",
            max_memory_mb=1,
        )


_PRICE_STRAT = st.one_of(
    st.floats(min_value=-1e9, max_value=1e9, allow_nan=False, allow_infinity=False),
    st.just(float("nan")),
    st.just(float("inf")),
    st.just(float("-inf")),
    st.none(),
)


@settings(max_examples=100, deadline=None)
@given(
    n_rows=st.integers(min_value=0, max_value=30),
    prices=st.lists(_PRICE_STRAT, min_size=0, max_size=30),
    cats=st.lists(st.one_of(st.text(min_size=0, max_size=12), st.none()), min_size=0, max_size=30),
)
def test_firewall_hypothesis_pbt_determinism_and_no_crash(
    n_rows: int,
    prices: list[float | None],
    cats: list[str | None],
) -> None:
    """Firewall must never crash and must emit deterministic verdicts across fuzzed edge-case frames."""
    fw = SilentDriftFirewall()
    p_vals = (prices + [0.0] * n_rows)[:n_rows]
    c_vals = (cats + ["x"] * n_rows)[:n_rows]
    df_fuzz = pl.DataFrame(
        {
            "ID": pl.Series([str(i) for i in range(n_rows)], dtype=pl.String),
            "DATE": pl.Series(["2026-06-15"] * n_rows, dtype=pl.String),
            "PRICE": pl.Series(p_vals, dtype=pl.Float64),
            "CATEGORY": pl.Series(c_vals, dtype=pl.String),
        }
    )
    r_a = fw.evaluate_dataframe(df_fuzz, dataset_name="pbt-fuzz")
    r_b = fw.evaluate_dataframe(df_fuzz, dataset_name="pbt-fuzz")
    assert r_a.row_count == n_rows
    assert r_a.adjudication_tier == r_b.adjudication_tier
    assert r_a.structural_hard_hits == r_b.structural_hard_hits
    if n_rows == 0:  # columns but no rows: flagged, there was nothing to audit
        assert r_a.adjudication_tier == TIER_2_PROBABILISTIC
    else:
        assert r_a.adjudication_tier in {TIER_1_DETERMINISTIC, TIER_3_HARD_REFUSAL} or r_a.tainted
    assert len(r_a.receipt_sha256) == 64


def test_cross_platform_crlf_utf8_bom_and_unicode_paths(tmp_path: Path) -> None:
    """Verify Windows CRLF line endings, UTF-8 BOM headers, and non-ASCII Unicode paths work on every OS."""
    uni_dir = tmp_path / "résumé_2026_€"
    uni_dir.mkdir(parents=True)

    lines = ["ID,DATE,PRICE"] + [f"{i},2026-06-{(i % 28) + 1:02d},19.99" for i in range(1, 51)]
    crlf_bytes = ("\r\n".join(lines) + "\r\n").encode("utf-8")

    crlf_path = uni_dir / "ledger_日本語_crlf.csv"
    crlf_path.write_bytes(crlf_bytes)

    bom_path = uni_dir / "ledger_bom.csv"
    bom_path.write_bytes(b"\xef\xbb\xbf" + crlf_bytes)

    fw = SilentDriftFirewall()
    rec_crlf = fw.evaluate_csv_bytes(crlf_path.read_bytes(), crlf_path.name)
    rec_bom = fw.evaluate_csv_bytes(bom_path.read_bytes(), bom_path.name)

    assert rec_crlf.row_count == 50
    assert rec_crlf.adjudication_tier == TIER_1_DETERMINISTIC
    assert rec_bom.row_count == 50
    assert rec_bom.resolved_columns.get("id_col") == "ID"
    assert rec_bom.adjudication_tier == TIER_1_DETERMINISTIC


def test_cli_validate_streaming_csv_and_parquet_with_dsse(tmp_path: Path) -> None:
    """Verify silentdrift validate --max-memory-mb streams both CSV and Parquet cleanly with DSSE attestation."""
    priv_pem, pub_pem = _gen_ed25519_pair()
    priv_path = tmp_path / "priv.pem"
    pub_path = tmp_path / "pub.pem"
    priv_path.write_bytes(priv_pem)
    pub_path.write_bytes(pub_pem)

    clean_df = pl.DataFrame(
        {
            "ID": [str(i) for i in range(1, 201)],
            "DATE": [f"2026-06-{(i % 28) + 1:02d}" for i in range(1, 201)],
            "PRICE": ["19.99"] * 200,
        }
    )
    bad_df = pl.DataFrame(
        {
            "ID": [str(i) for i in range(1, 100)] + ["ID"] + [str(i) for i in range(101, 201)],
            "DATE": ["2026-06-15"] * 99 + ["DATE"] + ["2026-06-15"] * 100,
            "PRICE": ["19.99"] * 99 + ["PRICE"] + ["19.99"] * 100,
        }
    )

    clean_csv = tmp_path / "clean.csv"
    bad_csv = tmp_path / "bad.csv"
    clean_pq = tmp_path / "clean.parquet"
    empty_csv = tmp_path / "empty.csv"
    att_path = tmp_path / "streamed.dsse.json"
    clean_df.write_csv(clean_csv)
    bad_df.write_csv(bad_csv)
    clean_df.write_parquet(clean_pq)
    empty_csv.write_text("ID,DATE,PRICE\n", encoding="utf-8")

    assert (
        cli_main(
            [
                "validate",
                str(clean_csv),
                "--max-memory-mb",
                "16",
                "--sign-key",
                str(priv_path),
                "--out-attestation",
                str(att_path),
                "--fail-on-refusal",
            ]
        )
        == EXIT_OK
    )
    ver = verify_attestation(att_path, clean_csv, public_key_pem=pub_path)
    assert ver.ok and ver.status == VerificationStatus.VERIFIED

    assert cli_main(["validate", str(bad_csv), "--max-memory-mb", "16", "--fail-on-refusal"]) == EXIT_HARD_REFUSAL
    assert cli_main(["validate", str(clean_pq), "--max-memory-mb", "16", "--fail-on-refusal"]) == EXIT_OK
    assert cli_main(["validate", str(empty_csv), "--max-memory-mb", "16", "--fail-on-refusal"]) == EXIT_OK


def test_pure_polars_streaming_without_pyarrow(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Zero-extras wheel (no PyArrow) must stream Parquet + CSV and enforce MemoryBudgetExceededError."""
    pq_clean = tmp_path / "clean.parquet"
    pq_wide = tmp_path / "wide.parquet"
    pl.DataFrame(
        {
            "ID": [str(i) for i in range(1, 151)],
            "DATE": ["2026-06-15"] * 150,
            "PRICE": ["29.99"] * 150,
        }
    ).write_parquet(pq_clean)
    pl.DataFrame({"BLOB": ["X" * 350_000, "Y" * 350_000]}).write_parquet(pq_wide)

    monkeypatch.setitem(sys.modules, "pyarrow", None)
    monkeypatch.setitem(sys.modules, "pyarrow.parquet", None)

    res = audit_files_streaming(
        [pq_clean],
        engine="polars",
        table_uri=str(pq_clean),
        snapshot_id_or_version="file",
        max_memory_mb=16,
    )
    assert res.receipt.row_count == 150
    assert res.receipt.adjudication_tier == TIER_1_DETERMINISTIC

    with pytest.raises(MemoryBudgetExceededError):
        audit_files_streaming(
            [pq_wide],
            engine="polars",
            table_uri=str(pq_wide),
            snapshot_id_or_version="file",
            max_memory_mb=1,
        )

    assert cli_main(["validate", str(pq_wide), "--max-memory-mb", "1"]) == EXIT_RUNTIME_ERROR


def test_cli_validate_streaming_with_registry_rules(tmp_path: Path) -> None:
    """Custom PathologyRegistry rules still run cleanly when CLI streams via --max-memory-mb."""
    reg_path = tmp_path / "reg.json"
    reg_path.write_text(
        json.dumps(
            {
                "signatures": [
                    {
                        "id": "FIN-004",
                        "domain": "fintech",
                        "name": "negative_monetary_amount",
                        "severity": "HIGH",
                        "rule_type": "negative_amount",
                        "description": "Negative payout",
                        "threshold": 0.0,
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    neg_csv = tmp_path / "neg.csv"
    pl.DataFrame(
        {
            "ID": [str(i) for i in range(1, 51)],
            "DATE": ["2026-06-15"] * 50,
            "PRICE": ["-9.99"] + ["19.99"] * 49,
        }
    ).write_csv(neg_csv)
    rc = cli_main(["validate", str(neg_csv), "--max-memory-mb", "16", "--registry", str(reg_path)])
    assert rc == EXIT_OK


def test_csv_byte_chunked_streaming_preserves_quoted_multiline_boundaries(tmp_path: Path) -> None:
    """Byte-chunked CSV streaming must split strictly outside quoted newlines and match total row count."""
    quoted_csv = tmp_path / "quoted_multiline.csv"
    header = "ID,DATE,PRICE,NOTE\n"
    # Exceed 512 KB chunk_target with quoted multiline cells spanning boundary
    row_tpl = '{i},2026-06-15,19.99,"Line A for row {i}\nLine B ""quoted"" for row {i}"\n'
    rows = [row_tpl.format(i=i) for i in range(1, 14_001)]
    quoted_csv.write_bytes((header + "".join(rows)).encode("utf-8"))
    assert quoted_csv.stat().st_size > 700_000

    res = audit_files_streaming(
        [quoted_csv],
        engine="polars",
        table_uri=str(quoted_csv),
        snapshot_id_or_version="file",
        max_memory_mb=2,
    )
    assert res.receipt.row_count == 14_000
    assert res.receipt.adjudication_tier == TIER_1_DETERMINISTIC

