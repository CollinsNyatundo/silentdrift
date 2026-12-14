"""v1.2.0 Full-System Audit Remediation Tests: Security, DSSE, Parity, Lakehouse, CLI & BAK."""

from __future__ import annotations

import datetime
import json
import struct
from pathlib import Path
from typing import Any

import numpy as np
import polars as pl
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

from silentdrift import (
    TIER_1_DETERMINISTIC,
    TIER_3_HARD_REFUSAL,
    BaselineBundle,
    BatchQuarantinedError,
    FirewallPolicy,
    SilentDriftFirewall,
    VerificationStatus,
    compute_schema_hash,
    sign_receipt_dsse,
    verify_attestation,
)
from silentdrift.api.app import create_app
from silentdrift.bak_extractor import extract_sale_2019_bak
from silentdrift.cli import EXIT_HARD_REFUSAL, EXIT_OK
from silentdrift.cli import main as cli_main
from silentdrift.drift import evaluate_benford
from silentdrift.firewall import resolve_columns
from silentdrift.integrations.pipeline_adapter import dlt_validate_resource
from silentdrift.lakehouse._deletion_vectors import decode_delta_deletion_vector, z85_decode
from silentdrift.lakehouse._streaming import audit_files_streaming
from silentdrift.lakehouse._uris import join_uri, normalize_object_uri, open_binary_stream
from silentdrift.lakehouse.delta_gate import audit_delta_version
from silentdrift.pk_recovery import is_valid_ddmmyy_int, recover_primary_keys


def _gen_keys() -> tuple[bytes, bytes]:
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


def test_dsse_directory_path_traversal_and_forged_keyid_rejected(tmp_path: Path) -> None:
    """C1/C2/M10: Reject directory path traversal and never trust unsigned sig_entry.keyid."""
    priv_pem, pub_pem = _gen_keys()
    snap_dir = tmp_path / "snap"
    snap_dir.mkdir()
    p = snap_dir / "part-0.parquet"
    df = pl.DataFrame({"ID": ["1", "2"], "DATE": ["2026-06-15", "2026-06-16"], "PRICE": ["10.00", "20.00"]})
    df.write_parquet(p)

    # Also write a secret outside snap_dir
    outside = tmp_path / "secret.parquet"
    df.write_parquet(outside)

    fw = SilentDriftFirewall()
    rec = fw.evaluate_dataframe(df, dataset_name="snap", raw_bytes=p.read_bytes())
    att = sign_receipt_dsse(
        rec,
        private_key_pem=priv_pem,
        audited_paths=[p],
        schema_hash=compute_schema_hash(df),
        base_dir=snap_dir,
    )
    att_dict = att.to_dict()
    real_keyid = att_dict["signatures"][0]["keyid"]
    # Forge unsigned keyid hint -> verifier must still return cryptographically derived real_keyid
    att_dict["signatures"][0]["keyid"] = "deadbeefcafebabe"
    att_p = tmp_path / "forged_hint.dsse.json"
    att_p.write_text(json.dumps(att_dict), encoding="utf-8")
    res_hint = verify_attestation(att_p, snap_dir, public_key_pem=pub_pem)
    assert res_hint.status == VerificationStatus.VERIFIED
    assert res_hint.keyid == real_keyid

    # Craft signed attestation with ../secret.parquet traversal in audited_files
    trav_att = sign_receipt_dsse(
        rec,
        private_key_pem=priv_pem,
        audited_paths=[p],
        schema_hash=compute_schema_hash(df),
        precomputed_manifest=("0" * 64, [{"relative_path": "../secret.parquet", "byte_size": 10, "file_sha256": "0" * 64}]),
    )
    trav_p = tmp_path / "traversal.dsse.json"
    trav_att.to_json(trav_p)
    res_trav = verify_attestation(trav_p, snap_dir, public_key_pem=pub_pem)
    assert res_trav.status == VerificationStatus.MALFORMED_ENVELOPE


def test_api_v12_json_body_cap_content_hash_and_prod_docs(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """H2/H3/M16: Enforce JSON body size limit, canonical content hash, and production docs disable."""
    monkeypatch.setenv("SILENTDRIFT_ENV", "production")
    app = create_app(db_path=tmp_path / "audit.db", rate_limit_max=5)
    raw_key, _ = app.state.audit_store.create_api_key(scopes=["validate:write", "receipts:read"])
    client = TestClient(app)

    # Production mode disables OpenAPI/Swagger endpoints
    assert client.get("/docs").status_code == 404
    assert client.get("/openapi.json").status_code == 404

    # /v1/validate/json hashes actual content (two different payloads -> different input_sha256)
    headers = {"X-API-Key": raw_key}
    r1 = client.post(
        "/v1/validate/json",
        headers=headers,
        json={"dataset_name": "batch_a", "records": [{"ID": "1", "PRICE": "19.99", "DATE": "2026-06-15"}]},
    )
    r2 = client.post(
        "/v1/validate/json",
        headers=headers,
        json={"dataset_name": "batch_b", "records": [{"ID": "2", "PRICE": "29.99", "DATE": "2026-06-15"}]},
    )
    assert r1.status_code == 200 and r2.status_code == 200
    assert r1.json()["input_sha256"] != r2.json()["input_sha256"]

    # Oversized Content-Length header on /v1/validate/json rejected with 413
    r_big = client.post(
        "/v1/validate/json",
        headers={**headers, "Content-Length": str(11 * 1024 * 1024)},
        content=b"{}",
    )
    assert r_big.status_code == 413


def test_ssrf_http_uri_blocked_by_default_and_delta_url_unquote_and_dv_crc(tmp_path: Path) -> None:
    """H5/C8/H12: Block HTTP/HTTPS SSRF by default, unquote Delta paths, verify DV CRC32 & cardinality."""
    with pytest.raises(ValueError, match="SSRF"):
        open_binary_stream("http://169.254.169.254/latest/meta-data/")

    assert normalize_object_uri("s3a://bucket/path.parquet") == "s3://bucket/path.parquet"
    assert normalize_object_uri("s3n://bucket/path.parquet") == "s3://bucket/path.parquet"

    # Delta partitioned path with URL-encoded space (%20) + file:// table URI + same-commit add/remove
    delta_tbl = tmp_path / "delta_encoded"
    part_dir = delta_tbl / "city=New York"
    log_dir = delta_tbl / "_delta_log"
    part_dir.mkdir(parents=True)
    log_dir.mkdir(parents=True)
    pq_good = part_dir / "part-0.parquet"
    pq_removed = part_dir / "part-removed.parquet"
    pl.DataFrame({"Order_ID": ["1", "2"], "Price_Each": ["19.99", "29.99"], "Order_Date": ["2026-06-15", "2026-06-16"]}).write_parquet(pq_good)
    pl.DataFrame({"Order_ID": ["Order_ID"], "Price_Each": ["Price_Each"], "Order_Date": ["Order_Date"]}).write_parquet(pq_removed)

    (log_dir / "00000000000000000000.json").write_text(
        "\n".join(
            [
                json.dumps({"add": {"path": "city=New%20York/part-0.parquet", "size": 100}}),
                json.dumps({"add": {"path": "city=New%20York/part-removed.parquet", "size": 100}}),
                json.dumps({"remove": {"path": "city=New%20York/part-removed.parquet"}}),
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    assert "file:" not in join_uri(delta_tbl.as_uri(), "_delta_log/00000000000000000000.json")
    res = audit_delta_version(delta_tbl.as_uri(), 0)
    assert res.receipt.row_count == 2
    assert res.receipt.adjudication_tier == TIER_1_DETERMINISTIC

    # Delta DV CRC32 mismatch and Z85 uint32 overflow must raise ValueError
    with pytest.raises(ValueError, match="overflows uint32"):
        z85_decode("#####")
    bad_bin = tmp_path / "bad_crc.bin"
    dummy_dv = struct.pack("<I", 1681511377) + struct.pack("<Q", 0)
    bad_bin.write_bytes(b"\x01" + struct.pack(">I", len(dummy_dv)) + dummy_dv + struct.pack(">I", 0xDEADBEEF))
    with pytest.raises(ValueError, match="CRC32 mismatch"):
        decode_delta_deletion_vector(
            {"storageType": "p", "pathOrInlineDv": str(bad_bin), "offset": 1, "sizeInBytes": len(dummy_dv), "cardinality": 0},
            table_uri=tmp_path,
        )


def test_streaming_parity_ddmmyy_column_resolution_benford_and_all_null_baseline(tmp_path: Path) -> None:
    """C5/C6/H10/H11: Streaming catches 1% date-coerced IDs; token-boundary resolve; Benford 3e-5; all-NULL baseline."""
    # 1. Streaming ddmmyy_key_wipe must catch even 1% date-coerced IDs (matching eager mode)
    n = 1_000
    ids = [str(1000 + i) for i in range(n)]
    ids[500] = "2020-05-15"  # 0.1% date-coerced ID
    pq_pk = tmp_path / "pk_1_date.parquet"
    pl.DataFrame({"Order_ID": ids, "Price_Each": ["19.99"] * n, "Order_Date": ["2026-06-15"] * n}).write_parquet(pq_pk)
    res_pk = audit_files_streaming([pq_pk], engine="parquet", table_uri=str(pq_pk), snapshot_id_or_version="1")
    pk_f = next(f for f in res_pk.receipt.findings if f.detector == "ddmmyy_key_wipe")
    assert pk_f.triggered is True and res_pk.receipt.adjudication_tier == TIER_3_HARD_REFUSAL

    # 2. Token-boundary column resolution must not bind 'valid', 'coffee', 'gzip_size'
    df_ambig = pl.DataFrame({"valid": [True, False], "coffee": ["latte", "mocha"], "gzip_size": [100, 200]})
    resolved = resolve_columns(df_ambig)
    assert resolved.id_col is None and resolved.price_col is None and resolved.zip_col is None

    # 3. Benford leading digit on 3e-5 (IEEE-754 float64 mantissa boundary)
    df_benf = pl.DataFrame({"val": np.full(600, 3e-5) * np.logspace(0, 3, 600)})
    bf = evaluate_benford(df_benf, FirewallPolicy(enable_benford=True))
    assert len(bf) == 1

    # 4. 100%-NULL Float64 column must NOT be profiled as categorical in BaselineBundle
    df_null_num = pl.DataFrame({"amount": pl.Series([None, None, None], dtype=pl.Float64), "cat": ["A", "B", "A"]})
    base = BaselineBundle.from_dataframe(df_null_num)
    assert "amount" not in base.categorical_columns

    # 5. pk_recovery: 7-digit ID guard + invalidated preceding interval on anchor inversion
    assert is_valid_ddmmyy_int(-1) is False
    assert is_valid_ddmmyy_int(1_234_567) is False
    inv_rows: list[dict[str, Any]] = [
        {"Order_ID": "100", "Order_Date": "2026-01-01", "Purchase_Address": "1 A St"},
        {"Order_ID": "", "Order_Date": "2026-01-02", "Purchase_Address": "2 B St"},
        {"Order_ID": "102", "Order_Date": "2026-01-03", "Purchase_Address": "3 C St"},
        {"Order_ID": "50", "Order_Date": "2026-01-04", "Purchase_Address": "4 D St"},
    ]
    rec_sum = recover_primary_keys(inv_rows)
    assert rec_sum.adjudications[1].tier == TIER_3_HARD_REFUSAL


def test_ci_gate_default_fail_closed_dlt_empty_cli_subcommands_and_bak_mdf(tmp_path: Path) -> None:
    """H6/H7/Wave3: ci-gate fails closed by default; dlt refuses empty batch; CLI & synthetic MDF extraction."""
    bad_csv = tmp_path / "bad.csv"
    bad_csv.write_text("Order_ID,Price_Each,Order_Date\nOrder_ID,Price_Each,Order_Date\n1,10.00,2026-06-15\n", encoding="utf-8")

    # ci-gate defaults to fail-closed (exit 2) without needing --fail-on-refusal
    assert cli_main(["ci-gate", str(bad_csv)]) == EXIT_HARD_REFUSAL
    assert cli_main(["ci-gate", str(bad_csv), "--no-fail-on-refusal"]) == EXIT_OK

    # dlt_validate_resource refuses empty batches when raise_on_refusal=True
    with pytest.raises(BatchQuarantinedError):
        list(dlt_validate_resource([], dataset_name="empty_dlt", raise_on_refusal=True))

    # CLI create-key & registry subcommands
    assert cli_main(["create-key", "--db", str(tmp_path / "keys.db"), "--scopes", "validate:write"]) == EXIT_OK
    reg_out = tmp_path / "reg.json"
    assert cli_main(["registry", "--export", str(reg_out)]) == EXIT_OK
    assert reg_out.is_file()

    # Synthetic 8 KB SQL Server MDF page extraction (FileHeader 1:0 + 1 Data page for Sales_July_2019 obj_id=228)
    header_page = bytearray(8192)
    header_page[0] = 1
    header_page[1] = 15  # FileHeader
    struct.pack_into("<ih", header_page, 32, 0, 1)

    data_page = bytearray(8192)
    data_page[0] = 1
    data_page[1] = 1  # Data page
    struct.pack_into("<HiHHih", data_page, 22, 1, 228, 0, 200, 1, 1)  # slot_cnt=1, obj_id=228
    # Build 1 fixed+varlen record at offset 96
    rec = bytearray()
    rec.extend(bytes([0x30, 0x00]))  # statusA=0x30 (null bitmap + varlen), statusB=0
    rec.extend(struct.pack("<H", 25))  # fix_len=25 (4 + 21 fixed bytes: int4 + byte1 + float8 + datetime2_8)
    fix = bytearray(21)
    struct.pack_into("<i", fix, 0, 150502)
    fix[4] = 2  # qty=2
    struct.pack_into("<d", fix, 5, 19.99)
    # Swapped MM/DD/YY date stored as 2015-07-19 -> repaired to 2019-07-15
    days_since_0001 = (datetime.date(2015, 7, 19) - datetime.date(1, 1, 1)).days
    fix[13:18] = (0).to_bytes(5, "little")
    fix[18:21] = days_since_0001.to_bytes(3, "little")
    rec.extend(fix)
    rec.extend(struct.pack("<H", 6))  # ncols=6
    rec.extend(bytes([0x00]))  # null bitmap (0 nulls)
    prod_u16 = "USB-C Cable".encode("utf-16le")
    addr_u16 = "123 Main St, Boston, MA 02215".encode("utf-16le")
    var_start = len(rec) + 2 + 4
    rec.extend(struct.pack("<H", 2))  # nvar=2
    rec.extend(struct.pack("<H", var_start + len(prod_u16)))
    rec.extend(struct.pack("<H", var_start + len(prod_u16) + len(addr_u16)))
    rec.extend(prod_u16 + addr_u16)
    data_page[96 : 96 + len(rec)] = rec
    struct.pack_into("<H", data_page, 8190, 96)  # slot 0 offset

    bak_file = tmp_path / "synthetic_sale_2019.bak"
    bak_file.write_bytes(b"TAPE" + b"\x00" * 508 + bytes(header_page) + bytes(data_page))
    out_df, report = extract_sale_2019_bak(bak_file)
    assert len(out_df) == 1
    assert report.exact_decimal_revenue_usd == "39.98"
