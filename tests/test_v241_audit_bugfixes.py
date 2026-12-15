"""Regression test suite verifying all Critical, Intermediate, and Normal audit fixes (v2.4.1)."""

from __future__ import annotations

import datetime
import json
import struct
import zlib
from pathlib import Path
from typing import Any

import numpy as np
import polars as pl
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.x509.oid import NameOID

from silentdrift import SilentDriftFirewall
from silentdrift.attestation import (
    VerificationStatus,
    sign_receipt_dsse,
    sign_receipt_sigstore,
    verify_attestation,
    verify_sigstore_bundle,
)
from silentdrift.bak_extractor import _parse_record, decompress_mtf_stream, extract_sale_2019_bak
from silentdrift.baseline import BaselineBundle, compute_schema_hash, create_ml_baseline_sample
from silentdrift.cli import main as cli_main
from silentdrift.drift import evaluate_baseline_drift
from silentdrift.firewall import (
    TIER_1_DETERMINISTIC,
    TIER_2_PROBABILISTIC,
    TIER_3_HARD_REFUSAL,
    BatchQuarantinedError,
    FirewallPolicy,
)
from silentdrift.integrations.mlflow_gate import validate_mlflow_training_data
from silentdrift.integrations.pipeline_adapter import dlt_validate_resource
from silentdrift.lakehouse._deletion_vectors import (
    _decode_roaring32,
    decode_delta_deletion_vector,
    resolve_delta_dv_path,
)
from silentdrift.lakehouse._streaming import (
    MemoryBudgetExceededError,
    OversizedQuotedCellError,
    _iter_csv_byte_chunks,
    audit_batch_stream,
    audit_files_streaming,
)
from silentdrift.lakehouse._uris import _validate_http_uri_safe
from silentdrift.lakehouse.delta_gate import audit_delta_version
from silentdrift.lakehouse.hudi_gate import audit_hudi_incremental
from silentdrift.lakehouse.lance_gate import audit_lance_version
from silentdrift.ml_drift import evaluate_ml_drift
from silentdrift.pk_recovery import invert_ddmmyy_date, recover_primary_keys


def test_bug001_and_bug004_ml_baseline_eager_and_streaming_tainting(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    rng = np.random.default_rng(7)
    x = rng.normal(0.0, 1.0, 200)
    base_df = pl.DataFrame({"x": x, "y": x * 2.0 + rng.normal(0.0, 0.05, 200)})
    cand_df = pl.DataFrame({"x": x, "y": rng.permutation(x * 2.0)})

    ml_sample = tmp_path / "ml_sample.parquet"
    base_df.write_parquet(ml_sample)
    cand_csv = tmp_path / "cand.csv"
    cand_df.write_csv(cand_csv)

    gh_out = tmp_path / "gh_out.txt"
    monkeypatch.setenv("GITHUB_OUTPUT", str(gh_out))

    # Eager path: must update receipt.tainted, tier -> TIER_2, GITHUB_OUTPUT, exit code 3, keep ml_findings
    rc = cli_main(
        [
            "ci-gate",
            str(cand_csv),
            "--ml-baseline",
            str(ml_sample),
            "--taint-exit-code",
            "3",
            "--no-fail-on-refusal",
        ]
    )
    assert rc == 3
    eager_out = json.loads(capsys.readouterr().out)
    assert eager_out["tainted"] is True
    assert eager_out["adjudication_tier"] == TIER_2_PROBABILISTIC
    assert "ml_findings" in eager_out
    assert "tainted=true" in gh_out.read_text(encoding="utf-8")

    # Streaming path (--max-memory-mb): must also run ML drift and taint receipt
    rc_stream = cli_main(
        [
            "ci-gate",
            str(cand_csv),
            "--ml-baseline",
            str(ml_sample),
            "--max-memory-mb",
            "64",
            "--strict-taint",
            "--fail-on-refusal",
        ]
    )
    assert rc_stream == 2
    stream_out = json.loads(capsys.readouterr().out)
    assert stream_out["tainted"] is True
    assert stream_out["adjudication_tier"] == TIER_3_HARD_REFUSAL
    assert "ml_findings" in stream_out


def test_bug002_sigstore_verify_rejects_missing_target_and_checks_schema(tmp_path: Path) -> None:
    fp = tmp_path / "data.csv"
    fp.write_text("Order_ID,Price_Each\n1001,19.99\n1002,29.99\n", encoding="utf-8")
    df = pl.read_csv(fp, infer_schema=False)
    rec = SilentDriftFirewall().evaluate_csv_bytes(fp.read_bytes(), dataset_name="sig_test")

    class _FakeSigner:
        def sign_dsse(self, stmt: dict[str, Any]) -> dict[str, Any]:
            return {"statement": stmt}

    bundle = sign_receipt_sigstore(
        rec,
        audited_paths=[fp],
        schema_hash=compute_schema_hash(df),
        signer=_FakeSigner(),
    )
    bundle_path = tmp_path / "bundle.sigstore.json"
    bundle_path.write_text(json.dumps(bundle), encoding="utf-8")

    class _FakeVerifier:
        def verify_dsse(self, raw_text: str, _policy: Any) -> tuple[str, bytes]:
            parsed = json.loads(raw_text)
            return "application/vnd.in-toto+json", json.dumps(parsed["statement"]).encode("utf-8")

    # Nonexistent target must fail CONTENT_MISMATCH (never VERIFIED)
    res_missing = verify_sigstore_bundle(bundle_path, tmp_path / "does_not_exist.csv", verifier=_FakeVerifier())
    assert res_missing.status == VerificationStatus.CONTENT_MISMATCH

    # Valid file verifies cleanly
    res_ok = verify_sigstore_bundle(bundle_path, fp, verifier=_FakeVerifier())
    assert res_ok.status == VerificationStatus.VERIFIED


def test_bug003_bug009_bug010_x509_binding_crl_fail_closed_and_curve_lock(tmp_path: Path) -> None:
    fp = tmp_path / "ledger.csv"
    fp.write_text("Order_ID,Price_Each\n1001,19.99\n", encoding="utf-8")
    df = pl.read_csv(fp, infer_schema=False)
    rec = SilentDriftFirewall().evaluate_csv_bytes(fp.read_bytes(), dataset_name="x509_test")

    ca_key = ec.generate_private_key(ec.SECP256R1())
    key_a = ed25519.Ed25519PrivateKey.generate()
    key_b = ed25519.Ed25519PrivateKey.generate()
    now = datetime.datetime.now(datetime.timezone.utc)
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test CA")])

    cert_b = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Other Signer")]))
        .issuer_name(ca_name)
        .public_key(key_b.public_key())
        .serial_number(22222)
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .sign(ca_key, hashes.SHA256())
    )
    crl = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(ca_name)
        .last_update(now - datetime.timedelta(hours=1))
        .next_update(now + datetime.timedelta(days=1))
        .sign(ca_key, hashes.SHA256())
    )
    crl_path = tmp_path / "ca.crl.pem"
    crl_path.write_bytes(crl.public_bytes(serialization.Encoding.PEM))

    att = sign_receipt_dsse(
        rec,
        private_key_pem=key_a.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        ),
        audited_paths=[fp],
        schema_hash=compute_schema_hash(df),
    )
    att_path = tmp_path / "att.json"
    att.to_json(att_path)

    pub_a_pem = key_a.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    cert_b_pem = cert_b.public_bytes(serialization.Encoding.PEM)

    # BUG-003: mismatched cert_pem + public_key_pem must be rejected
    res_mismatch = verify_attestation(att_path, fp, public_key_pem=pub_a_pem, cert_pem=cert_b_pem, crl_path=crl_path)
    assert res_mismatch.status == VerificationStatus.SIGNATURE_INVALID

    # BUG-009: crl_path without cert must fail closed
    res_no_cert = verify_attestation(att_path, fp, public_key_pem=pub_a_pem, crl_path=crl_path)
    assert res_no_cert.status == VerificationStatus.CERTIFICATE_REVOKED

    # BUG-010: non-P-256 curve (SECP384R1) must be rejected
    weak_key = ec.generate_private_key(ec.SECP384R1())
    weak_pub = weak_key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    res_curve = verify_attestation(att_path, fp, public_key_pem=weak_pub)
    assert res_curve.status == VerificationStatus.SIGNATURE_INVALID


def test_bug034_ssrf_blocks_cgnat_multicast_and_alibaba_imds(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SILENTDRIFT_ALLOW_HTTP_URIS", "true")
    for blocked in ["http://100.64.0.1/a.csv", "http://100.100.100.200/latest", "http://224.0.0.1/x", "http://0.0.0.0/x"]:
        with pytest.raises(ValueError, match="Blocked"):
            _validate_http_uri_safe(blocked)


def test_bug036_bug043_bug044_bug046_delta_dv_security_and_bounds(tmp_path: Path) -> None:
    tbl = tmp_path / "delta_tbl"
    (tbl / "_delta_log").mkdir(parents=True)

    # BUG-036: absolute path outside table root rejected
    with pytest.raises(ValueError, match="escapes local table root"):
        resolve_delta_dv_path(tbl, {"storageType": "p", "pathOrInlineDv": str(tmp_path / "secret.bin")})

    # BUG-043: Roaring32 16-bit run overflow rejected
    # cookie=12347 (1 container), run_bits=0x01, header=(key=0, card_m1=0), n_runs=1, start=65530, len_m1=10 -> overflow
    bad_roaring = struct.pack("<IBHHH", 12347, 1, 0, 0, 1) + struct.pack("<HH", 65530, 10)
    with pytest.raises(ValueError, match="overflows 16-bit"):
        _decode_roaring32(bad_roaring, 0)

    # BUG-044: negative offset rejected
    with pytest.raises(ValueError, match="negative"):
        decode_delta_deletion_vector(
            {"storageType": "p", "pathOrInlineDv": str(tbl / "dv.bin"), "offset": -5, "sizeInBytes": 16},
            table_uri=tbl,
        )

    # BUG-046: cross-scheme remote URI inside local Delta commit log rejected
    (tbl / "_delta_log" / "00000000000000000000.json").write_text(
        json.dumps({"add": {"path": "s3://attacker-bucket/evil.parquet"}}) + "\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="remote URI"):
        audit_delta_version(str(tbl), version=0)


def test_bug037_and_bug053_pk_recovery_monotonicity_and_superscript() -> None:
    assert invert_ddmmyy_date("²") is None
    assert invert_ddmmyy_date("123456") == 123456

    # Swapped page boundary: 1000 -> 500 -> (null) -> 502 -> (null) -> 504
    rows = [
        {"Order_ID": "1000", "Order_Date": "2019-01-01", "Purchase_Address": "A"},
        {"Order_ID": "500", "Order_Date": "2019-01-02", "Purchase_Address": "B"},
        {"Order_ID": "", "Order_Date": "2019-01-03", "Purchase_Address": "C"},
        {"Order_ID": "502", "Order_Date": "2019-01-04", "Purchase_Address": "D"},
        {"Order_ID": "", "Order_Date": "2019-01-05", "Purchase_Address": "E"},
        {"Order_ID": "504", "Order_Date": "2019-01-06", "Purchase_Address": "F"},
    ]
    summary = recover_primary_keys(rows)
    # Row 2 and Row 4 must NOT be falsely promoted to TIER_1_DETERMINISTIC
    assert summary.adjudications[2].tier == TIER_3_HARD_REFUSAL
    assert summary.adjudications[4].tier == TIER_3_HARD_REFUSAL


def test_bug038_and_bug055_dlt_row100_and_mlflow_active_run_error() -> None:
    # BUG-038: corrupt string at row 102 should trigger BatchQuarantinedError, not Polars ComputeError
    rows: list[dict[str, Any]] = [{"Order_ID": i, "Price_Each": 19.99} for i in range(105)]
    rows[102]["Order_ID"] = "Order_ID"
    rows[102]["Price_Each"] = "Price_Each"
    with pytest.raises(BatchQuarantinedError):
        list(dlt_validate_resource(rows, dataset_name="dlt_corrupt", raise_on_refusal=True))

    # BUG-055: active_run() raising must NOT suppress BatchQuarantinedError
    class _BrokenMlflow:
        def active_run(self) -> Any:
            raise RuntimeError("MLflow server unreachable")

    bad_df = pl.DataFrame({"Order_ID": ["1001", "Order_ID"], "Price_Each": ["19.99", "Price_Each"]})
    with pytest.warns(RuntimeWarning), pytest.raises(BatchQuarantinedError):
        validate_mlflow_training_data(bad_df, "bad_mlflow", block_on_tier3=True, mlflow_module=_BrokenMlflow())


def test_bug006_bug007_bug019_bug028_streaming_hardening(tmp_path: Path) -> None:
    # BUG-006: 2-line oversized quoted cell spanning 512 KiB chunk boundary raises OversizedQuotedCellError
    csv_p = tmp_path / "giant_cell.csv"
    csv_p.write_text('Order_ID,Notes\n1001,"' + ("A" * 300_000) + "\n" + ("B" * 300_000) + '"\n', encoding="utf-8")
    with pytest.raises(OversizedQuotedCellError):
        list(_iter_csv_byte_chunks(csv_p, max_memory_mb=1, max_cell_bytes=400_000))

    # BUG-007: schema drift across batches in audit_batch_stream must not raise ShapeError
    b1 = pl.DataFrame({"Order_ID": ["1", "2"], "Price_Each": ["10.00", "20.00"]})
    b2 = pl.DataFrame({"Order_ID": ["3", "4"], "Price_Each": ["30.00", "40.00"], "Extra": ["a", "b"]})
    res_drift = audit_batch_stream(
        [b1, b2],
        engine="lance",
        table_uri="mem://tbl",
        snapshot_id_or_version="2",
        policy=FirewallPolicy(enable_benford=True),
    )
    assert res_drift.receipt.row_count == 4

    # BUG-019: empty resolved_paths preserves unresolved equality-delete tainting & dataset_name_override
    res_empty = audit_files_streaming(
        [],
        engine="iceberg",
        table_uri="ns.tbl",
        snapshot_id_or_version="1",
        dataset_name_override="custom_name",
        extra_metadata={"mor_unresolved_equality_delete_files": 2},
    )
    assert res_empty.receipt.dataset_name == "custom_name"
    assert res_empty.receipt.tainted is True

    # BUG-028: oversized batch raises MemoryBudgetExceededError before temp write
    big_df = pl.DataFrame({"x": np.arange(200_000, dtype=np.int64)})
    with pytest.raises(MemoryBudgetExceededError):
        audit_batch_stream([big_df], engine="lance", table_uri="mem://big", snapshot_id_or_version="1", max_memory_mb=1)


def test_bug008_bug025_bug026_lance_and_hudi_gates() -> None:
    # BUG-026: end_timestamp without start_timestamp raises ValueError
    with pytest.raises(ValueError, match="end_timestamp requires start_timestamp"):
        audit_hudi_incremental("mem://hudi", end_timestamp="20260102000000", hudi_module=object())

    # BUG-008: in-place fragment update (same fragment_id, changed data_files) is audited
    class _Frag:
        def __init__(self, fid: int, files: list[str], rows: pl.DataFrame) -> None:
            self.fragment_id = fid
            self._files = files
            self._rows = rows

        def data_files(self) -> list[str]:
            return self._files

        def to_batches(self, batch_size: int = 1000) -> list[Any]:
            return [self._rows.to_arrow()]

    class _DS:
        def __init__(self, version: int, frags: list[_Frag]) -> None:
            self.version = version
            self._frags = frags

        def get_fragments(self) -> list[_Frag]:
            return self._frags

    v1_df = pl.DataFrame({"Order_ID": ["1001", "1002"], "Price_Each": ["10.00", "20.00"]})
    v2_df = pl.DataFrame({"Order_ID": ["1001", "Order_ID"], "Price_Each": ["10.00", "Price_Each"]})

    class _FakeLance:
        def dataset(self, _uri: str, version: int | None = None) -> _DS:
            if version == 1:
                return _DS(1, [_Frag(0, ["f0_a.lance"], v1_df)])
            return _DS(2, [_Frag(0, ["f0_a.lance", "f0_b.lance"], v2_df)])

    res = audit_lance_version("mem://lance", version=2, max_memory_mb=64, lance_module=_FakeLance())
    assert res.receipt.adjudication_tier == TIER_3_HARD_REFUSAL
    assert res.metadata["lance_added_fragments"] == 1


def test_bug014_bug016_bug024_bug029_bug041_bug049_ml_baseline_and_count_col(tmp_path: Path) -> None:
    # BUG-041 & BUG-049 & BUG-024: column named "count" and pl.Duration never crash
    df_edge = pl.DataFrame(
        {
            "count": ["a", "b", "a", "b"] * 20,
            "val": [1.0, 2.0, 3.0, 4.0] * 20,
            "dur": [datetime.timedelta(seconds=i) for i in range(80)],
        }
    )
    bundle = BaselineBundle.from_dataframe(df_edge)
    drift_findings = evaluate_baseline_drift(df_edge, bundle, FirewallPolicy())
    assert isinstance(drift_findings, list)

    # BUG-016: create_ml_baseline_sample strips PII tokens & street_col
    pii_df = pl.DataFrame(
        {
            "Order_ID": ["1", "2"],
            "email": ["a@b.com", "c@d.com"],
            "phone_number": ["123", "456"],
            "street": ["1 Main St", "2 Oak Ave"],
            "amount": [10.0, 20.0],
        }
    )
    out_pq, _ = create_ml_baseline_sample(pii_df, tmp_path / "scrubbed.parquet")
    scrubbed = pl.read_parquet(out_pq)
    assert scrubbed.columns == ["amount"]

    # BUG-014 & BUG-029: whitespace-padded numeric strings detected + max_rows=2 clamped safely
    b_ws = pl.DataFrame({"x": [" 10.0 "] * 50, "y": [" 20.0 "] * 50})
    c_ws = pl.DataFrame({"x": [" 9999.0 "] * 50, "y": [" 8888.0 "] * 50})
    ml_res = evaluate_ml_drift(b_ws, c_ws, max_rows=2)
    assert ml_res[0].triggered is True

    # BUG-039 & BUG-040: NULL state geo & nested price_col do not crash or false-positive
    geo_df = pl.DataFrame(
        {
            "City": [f"City{i % 6}" for i in range(600)],
            "State": [None if i % 2 == 0 else "CA" for i in range(600)],
            "ZIP": [f"{10000 + (i % 6) * 10 + (i % 5)}" for i in range(600)],
            "Price_Each": [[1.0, 2.0] for _ in range(600)],
        }
    )
    rec = SilentDriftFirewall().evaluate_dataframe(geo_df, dataset_name="geo_nested")
    assert rec.adjudication_tier == TIER_1_DETERMINISTIC


def test_bug047_and_bug054_bak_extractor_bounds_and_zip_bomb(tmp_path: Path) -> None:
    # Truncated < 38 byte .bak raises ValueError (never struct.error)
    short_bak = tmp_path / "short.bak"
    short_bak.write_bytes(b"TAPE" + b"\x00" * 10)
    with pytest.raises(ValueError, match="MDF FileHeader"):
        extract_sale_2019_bak(short_bak)

    # Out-of-bounds _parse_record raises ValueError
    with pytest.raises(ValueError, match="out of bounds"):
        _parse_record(b"\x00" * 10, 8)

    # Zip bomb exceeds max_decompressed_bytes and fails closed
    bomb = zlib.compress(b"A" * 100_000)
    with pytest.raises(ValueError, match="exceeded maximum decompressed size"):
        decompress_mtf_stream(bomb, max_decompressed_bytes=4096)


def test_attestation_x509_ca_crl_expiry_and_issuer_checks(tmp_path: Path) -> None:
    fp = tmp_path / "ledger.csv"
    fp.write_text("Order_ID,Price_Each\n1001,19.99\n", encoding="utf-8")
    df = pl.read_csv(fp, infer_schema=False)
    rec = SilentDriftFirewall().evaluate_csv_bytes(fp.read_bytes(), dataset_name="ca_crl")

    ca_key = ec.generate_private_key(ec.SECP256R1())
    other_ca_key = ec.generate_private_key(ec.SECP256R1())
    leaf_key = ed25519.Ed25519PrivateKey.generate()
    now = datetime.datetime.now(datetime.timezone.utc)
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Root CA")])
    other_ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Other CA")])

    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(1)
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .sign(ca_key, hashes.SHA256())
    )
    ca_cert_pem = ca_cert.public_bytes(serialization.Encoding.PEM)

    valid_leaf = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Leaf")]))
        .issuer_name(ca_name)
        .public_key(leaf_key.public_key())
        .serial_number(101)
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=10))
        .sign(ca_key, hashes.SHA256())
    )
    expired_leaf = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Expired")]))
        .issuer_name(ca_name)
        .public_key(leaf_key.public_key())
        .serial_number(102)
        .not_valid_before(now - datetime.timedelta(days=10))
        .not_valid_after(now - datetime.timedelta(days=1))
        .sign(ca_key, hashes.SHA256())
    )

    att = sign_receipt_dsse(
        rec,
        private_key_pem=leaf_key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        ),
        audited_paths=[fp],
        schema_hash=compute_schema_hash(df),
    )
    att_path = tmp_path / "att.json"
    att.to_json(att_path)

    valid_leaf_pem = valid_leaf.public_bytes(serialization.Encoding.PEM)
    expired_leaf_pem = expired_leaf.public_bytes(serialization.Encoding.PEM)

    # 1. Expired leaf cert rejected
    assert verify_attestation(att_path, fp, public_key_pem=expired_leaf_pem).status == VerificationStatus.SIGNATURE_INVALID

    # 2. Valid CRL + CA verifies cleanly
    ok_crl = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(ca_name)
        .last_update(now - datetime.timedelta(hours=1))
        .next_update(now + datetime.timedelta(days=1))
        .sign(ca_key, hashes.SHA256())
    )
    ok_crl_p = tmp_path / "ok.crl.pem"
    ok_crl_p.write_bytes(ok_crl.public_bytes(serialization.Encoding.PEM))
    assert (
        verify_attestation(att_path, fp, public_key_pem=valid_leaf_pem, crl_path=ok_crl_p, ca_cert_pem=ca_cert_pem).status
        == VerificationStatus.VERIFIED
    )

    # 3. Wrong-issuer CRL fails closed
    wrong_iss_crl = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(other_ca_name)
        .last_update(now - datetime.timedelta(hours=1))
        .next_update(now + datetime.timedelta(days=1))
        .sign(other_ca_key, hashes.SHA256())
    )
    wrong_iss_p = tmp_path / "wrong_iss.crl.pem"
    wrong_iss_p.write_bytes(wrong_iss_crl.public_bytes(serialization.Encoding.PEM))
    assert (
        verify_attestation(att_path, fp, public_key_pem=valid_leaf_pem, crl_path=wrong_iss_p).status
        == VerificationStatus.CERTIFICATE_REVOKED
    )

    # 4. Expired CRL fails closed
    exp_crl = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(ca_name)
        .last_update(now - datetime.timedelta(days=5))
        .next_update(now - datetime.timedelta(hours=1))
        .sign(ca_key, hashes.SHA256())
    )
    exp_crl_p = tmp_path / "exp.crl.pem"
    exp_crl_p.write_bytes(exp_crl.public_bytes(serialization.Encoding.PEM))
    assert (
        verify_attestation(att_path, fp, public_key_pem=valid_leaf_pem, crl_path=exp_crl_p).status
        == VerificationStatus.CERTIFICATE_REVOKED
    )

    # 5. Forged CRL signature against ca_cert_pem fails closed
    forged_crl = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(ca_name)
        .last_update(now - datetime.timedelta(hours=1))
        .next_update(now + datetime.timedelta(days=1))
        .sign(other_ca_key, hashes.SHA256())
    )
    forged_crl_p = tmp_path / "forged.crl.pem"
    forged_crl_p.write_bytes(forged_crl.public_bytes(serialization.Encoding.PEM))
    assert (
        verify_attestation(att_path, fp, public_key_pem=valid_leaf_pem, crl_path=forged_crl_p, ca_cert_pem=ca_cert_pem).status
        == VerificationStatus.CERTIFICATE_REVOKED
    )


def test_sigstore_directory_and_malformed_statement_guards(tmp_path: Path) -> None:
    d = tmp_path / "tbl"
    d.mkdir()
    f1 = d / "part1.csv"
    f2 = d / "part2.csv"
    f1.write_text("Order_ID,Price_Each\n1001,19.99\n", encoding="utf-8")
    f2.write_text("Order_ID,Price_Each\n1002,29.99\n", encoding="utf-8")
    df = pl.read_csv(f1, infer_schema=False)
    rec = SilentDriftFirewall().evaluate_csv_bytes(f1.read_bytes(), dataset_name="dir_sig")

    class _FakeSigner:
        def sign_dsse(self, stmt: dict[str, Any]) -> dict[str, Any]:
            return {"statement": stmt}

    class _FakeVerifier:
        def verify_dsse(self, raw_text: str, _policy: Any) -> tuple[str, bytes]:
            parsed = json.loads(raw_text)
            return "application/vnd.in-toto+json", json.dumps(parsed["statement"]).encode("utf-8")

    bundle = sign_receipt_sigstore(
        rec,
        audited_paths=[f1, f2],
        base_dir=d,
        schema_hash=compute_schema_hash(df),
        signer=_FakeSigner(),
    )
    bp = tmp_path / "dir.sigstore.json"
    bp.write_text(json.dumps(bundle), encoding="utf-8")
    assert verify_sigstore_bundle(bp, d, verifier=_FakeVerifier()).status == VerificationStatus.VERIFIED

    # Tamper one file inside dir -> CONTENT_MISMATCH
    f2.write_text("Order_ID,Price_Each\n1002,999.99\n", encoding="utf-8")
    assert verify_sigstore_bundle(bp, d, verifier=_FakeVerifier()).status == VerificationStatus.CONTENT_MISMATCH

    # Missing bundle file -> MALFORMED_ENVELOPE
    assert verify_sigstore_bundle(tmp_path / "no.json", f1, verifier=_FakeVerifier()).status == VerificationStatus.MALFORMED_ENVELOPE

    # Malformed subject / predicate -> MALFORMED_ENVELOPE
    bad_bp = tmp_path / "bad.sigstore.json"
    bad_bp.write_text(
        json.dumps(
            {
                "statement": {
                    "_type": "https://in-toto.io/Statement/v1",
                    "predicateType": "https://silentdrift.dev/attestation/v1",
                    "subject": ["not-a-dict"],
                    "predicate": {},
                }
            }
        ),
        encoding="utf-8",
    )
    assert verify_sigstore_bundle(bad_bp, f1, verifier=_FakeVerifier()).status == VerificationStatus.MALFORMED_ENVELOPE

