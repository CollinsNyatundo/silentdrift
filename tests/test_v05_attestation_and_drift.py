"""Comprehensive v0.5.0 tests: atomic SQLite migrations, DSSE v1.0 Ed25519, 1D drift & Benford."""

from __future__ import annotations

import base64
import json
import sqlite3
from pathlib import Path
from typing import Any

import numpy as np
import polars as pl
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient
from scipy import stats

from silentdrift.api.app import create_app
from silentdrift.attestation import (
    DSSE_PAYLOAD_TYPE,
    VerificationStatus,
    sign_receipt_dsse,
    verify_attestation,
)
from silentdrift.baseline import BaselineBundle, compute_schema_hash
from silentdrift.cli import EXIT_HARD_REFUSAL, _build_builtin_golden
from silentdrift.cli import main as cli_main
from silentdrift.firewall import (
    TIER_1_DETERMINISTIC,
    TIER_2_PROBABILISTIC,
    TIER_3_HARD_REFUSAL,
    FirewallPolicy,
    SilentDriftFirewall,
    _chisquare_df6_pvalue,
    _compute_receipt_hash,
)
from silentdrift.integrations.mlflow_gate import validate_mlflow_training_data
from silentdrift.storage import AuditStore


def _generate_ed25519_pair(tmp_path: Path) -> tuple[Path, Path]:
    priv = Ed25519PrivateKey.generate()
    priv_pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_pem = priv.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    priv_path = tmp_path / "ed25519_private.pem"
    pub_path = tmp_path / "ed25519_public.pem"
    priv_path.write_bytes(priv_pem)
    pub_path.write_bytes(pub_pem)
    return priv_path, pub_path


def test_closed_form_chisquare_df6_matches_scipy() -> None:
    for counts in (
        np.array([100, 100, 100, 100, 100, 100, 100], dtype=np.float64),
        np.array([120, 95, 110, 88, 102, 91, 94], dtype=np.float64),
        np.array([200, 50, 150, 75, 125, 60, 40], dtype=np.float64),
    ):
        _, p_scipy = stats.chisquare(counts)
        p_closed = _chisquare_df6_pvalue(counts)
        assert abs(p_closed - float(p_scipy)) < 1e-12


def test_atomic_sqlite_v0_to_v1_migration_and_api_dto_parity(tmp_path: Path) -> None:
    db_path = tmp_path / "legacy_v04.db"
    # Create an authentic v0.4.0 10-column database at user_version=0
    con = sqlite3.connect(str(db_path))
    con.executescript(
        """
        CREATE TABLE api_keys (
            key_id TEXT PRIMARY KEY,
            key_prefix TEXT NOT NULL,
            key_hash TEXT NOT NULL UNIQUE,
            scopes TEXT NOT NULL,
            is_active INTEGER NOT NULL DEFAULT 1,
            created_at TEXT NOT NULL
        );
        CREATE TABLE audit_receipts (
            receipt_id TEXT PRIMARY KEY,
            created_at TEXT NOT NULL,
            actor_key_prefix TEXT NOT NULL,
            dataset_name TEXT NOT NULL,
            input_sha256 TEXT NOT NULL,
            row_count INTEGER NOT NULL,
            adjudication_tier TEXT NOT NULL,
            authenticity_score REAL NOT NULL,
            findings_json TEXT NOT NULL,
            receipt_sha256 TEXT NOT NULL
        );
        INSERT INTO audit_receipts VALUES (
            'legacy-rcpt-1', '2026-01-01T00:00:00+00:00', 'sd_legacy00', 'legacy_ds',
            'abc123', 100, 'TIER_1_DETERMINISTIC', 1.0, '[]', 'deadbeef'
        );
        """
    )
    con.close()

    # Opening with v0.5.0 AuditStore migrates atomically to user_version=1
    store = AuditStore(db_path)
    con_check = sqlite3.connect(str(db_path))
    assert con_check.execute("PRAGMA user_version").fetchone()[0] == 1
    con_check.close()

    raw_key, _ = store.create_api_key(["validate:write", "receipts:read", "admin:read"])
    caller = store.authenticate_key(raw_key)
    assert caller is not None

    legacy_rec = store.get_receipt_for_caller("legacy-rcpt-1", caller)
    assert legacy_rec is not None
    assert legacy_rec["schema_version"] == "0.4.0"
    assert legacy_rec["tainted"] is False

    # Verify FastAPI POST /v1/validate and GET /v1/receipts/{id} under extra="forbid"
    app = create_app(db_path=db_path)
    client = TestClient(app)
    headers = {"X-API-Key": raw_key}

    # Legacy migrated receipt deserializes cleanly
    r_leg = client.get("/v1/receipts/legacy-rcpt-1", headers=headers)
    assert r_leg.status_code == 200
    assert r_leg.json()["schema_version"] == "0.4.0"

    # New v0.5.0 POST /v1/validate returns schema_version="1.0" and tainted=False
    csv_payload = b"Order_ID,Price_Each,Order_Date\n1,10.00,2019-01-01 10:00:00\n2,20.00,2019-01-02 10:00:00\n"
    r_post = client.post(
        "/v1/validate",
        data={"dataset_name": "test_v05"},
        files={"file": ("test_v05.csv", csv_payload, "text/csv")},
        headers=headers,
    )
    assert r_post.status_code == 200
    body = r_post.json()
    assert body["schema_version"] == "1.0"
    assert body["tainted"] is False

    r_get = client.get(f"/v1/receipts/{body['receipt_id']}", headers=headers)
    assert r_get.status_code == 200
    assert r_get.json()["schema_version"] == "1.0"


def test_dsse_ed25519_sign_verify_tamper_and_legacy_v04(tmp_path: Path) -> None:
    priv_path, pub_path = _generate_ed25519_pair(tmp_path)
    # Create a distinct second keypair in a subdirectory
    other_dir = tmp_path / "other_keys"
    other_dir.mkdir()
    _, wrong_pub = _generate_ed25519_pair(other_dir)

    csv_path = tmp_path / "ledger.csv"
    df = _build_builtin_golden(rows=200)
    df.write_csv(csv_path)
    raw = csv_path.read_bytes()

    fw = SilentDriftFirewall()
    policy = FirewallPolicy(enable_benford=False, wasserstein_threshold=0.25)
    receipt = fw.evaluate_csv_bytes(raw, dataset_name="ledger", policy=policy)
    assert receipt.input_hash_source == "content"

    df_str = pl.read_csv(csv_path, infer_schema=False)
    att = sign_receipt_dsse(
        receipt,
        private_key_pem=priv_path,
        audited_paths=[csv_path],
        schema_hash=compute_schema_hash(df_str),
        policy=policy,
    )
    # Verify DSSE v1.0 standard RFC 4648 Base64 encoding
    assert att.payloadType == DSSE_PAYLOAD_TYPE
    decoded = base64.b64decode(att.payload, validate=True)
    assert b'"manifest_sha256"' in decoded

    att_path = tmp_path / "ledger.dsse.json"
    att.to_json(att_path)

    # 1. Valid verification
    res_ok = verify_attestation(att_path, csv_path, public_key_pem=pub_path, expected_policy=policy)
    assert res_ok.ok and res_ok.status == VerificationStatus.VERIFIED

    # 2. Policy mismatch
    res_pol = verify_attestation(
        att_path,
        csv_path,
        public_key_pem=pub_path,
        expected_policy=FirewallPolicy(enable_benford=True),
    )
    assert not res_pol.ok and res_pol.status == VerificationStatus.POLICY_MISMATCH

    # 3. Wrong public key
    res_sig = verify_attestation(att_path, csv_path, public_key_pem=wrong_pub)
    assert not res_sig.ok and res_sig.status == VerificationStatus.SIGNATURE_INVALID

    # 4. 1-byte content tamper
    tampered_csv = tmp_path / "ledger.csv"
    tampered_csv.write_bytes(raw[:-1] + (b"0" if raw[-1:] != b"0" else b"1"))
    res_tamper = verify_attestation(att_path, tampered_csv, public_key_pem=pub_path)
    assert not res_tamper.ok and res_tamper.status == VerificationStatus.CONTENT_MISMATCH

    # 5. Refuse metadata-only receipt signing
    meta_receipt = fw.evaluate_dataframe(df, dataset_name="in_mem", raw_bytes=None)
    assert meta_receipt.input_hash_source == "metadata_only"
    with pytest.raises(ValueError, match="metadata-only"):
        sign_receipt_dsse(
            meta_receipt,
            private_key_pem=priv_path,
            audited_paths=[csv_path],
            schema_hash=compute_schema_hash(df_str),
        )

    # 6. Legacy v0.4.0 unsigned receipt verification (with allowed envelope keys & real target SHA-256)
    from silentdrift.attestation import hash_file_chunked

    _, current_csv_sha = hash_file_chunked(csv_path)
    legacy_base: dict[str, Any] = {
        "receipt_id": "rcpt-v04",
        "created_at_utc": "2026-01-01T00:00:00+00:00",
        "actor_key_prefix": "cli-local",
        "dataset_name": "old_ds",
        "input_sha256": current_csv_sha,
        "row_count": 10,
        "adjudication_tier": TIER_1_DETERMINISTIC,
        "authenticity_score": 1.0,
        "structural_hard_hits": 0,
        "synthetic_signal_hits": 0,
        "resolved_columns": {},
        "findings": [],
    }
    legacy_envelope = dict(legacy_base)
    legacy_envelope["receipt_sha256"] = _compute_receipt_hash(legacy_base)
    legacy_envelope["elapsed_ms"] = 12.34
    legacy_path = tmp_path / "legacy_v04_receipt.json"
    legacy_path.write_text(json.dumps(legacy_envelope), encoding="utf-8")

    res_leg = verify_attestation(legacy_path, csv_path)
    assert res_leg.ok and res_leg.status == VerificationStatus.LEGACY_UNSIGNED_SHA256_VALID

    # Passing public_key_pem implicitly enforces signed verification (anti-downgrade v1.2.0)
    res_leg_downgrade = verify_attestation(legacy_path, csv_path, public_key_pem=pub_path)
    assert not res_leg_downgrade.ok and res_leg_downgrade.status == VerificationStatus.SIGNATURE_INVALID

    res_leg_strict = verify_attestation(legacy_path, csv_path, require_signed=True)
    assert not res_leg_strict.ok and res_leg_strict.status == VerificationStatus.SIGNATURE_INVALID

    # Unknown injected key rejected
    legacy_envelope["injected_evil"] = True
    legacy_path.write_text(json.dumps(legacy_envelope), encoding="utf-8")
    res_bad = verify_attestation(legacy_path, csv_path)
    assert not res_bad.ok and res_bad.status == VerificationStatus.MALFORMED_ENVELOPE

    # 7. Multi-file directory verification + missing-file + schema mismatch
    multi_dir = tmp_path / "snapshot_dir"
    multi_dir.mkdir()
    p1 = multi_dir / "part-0.parquet"
    p2 = multi_dir / "part-1.parquet"
    df.head(100).write_parquet(p1)
    df.tail(100).write_parquet(p2)
    att_multi = sign_receipt_dsse(
        receipt,
        private_key_pem=priv_path,
        audited_paths=[p1, p2],
        schema_hash=compute_schema_hash(df),
        policy=policy,
        base_dir=multi_dir,
    )
    att_multi_path = tmp_path / "multi.dsse.json"
    att_multi.to_json(att_multi_path)
    res_multi = verify_attestation(att_multi_path, multi_dir, public_key_pem=pub_path)
    assert res_multi.ok and res_multi.status == VerificationStatus.VERIFIED

    # Single file passed for multi-file attestation fails closed
    res_single_err = verify_attestation(att_multi_path, p1, public_key_pem=pub_path)
    assert not res_single_err.ok and res_single_err.status == VerificationStatus.CONTENT_MISMATCH

    # Missing file on disk fails closed
    p2.unlink()
    res_missing = verify_attestation(att_multi_path, multi_dir, public_key_pem=pub_path)
    assert not res_missing.ok and res_missing.status == VerificationStatus.CONTENT_MISMATCH

    # Malformed JSON attestation fails closed
    bad_json = tmp_path / "bad.json"
    bad_json.write_text("{not-json", encoding="utf-8")
    res_mal = verify_attestation(bad_json, csv_path, public_key_pem=pub_path)
    assert not res_mal.ok and res_mal.status == VerificationStatus.MALFORMED_ENVELOPE


def test_baseline_1d_drift_edge_cases_and_nigrini_benford(tmp_path: Path) -> None:
    rng = np.random.default_rng(42)
    n = 1500
    # Zero-inflated column (IQR == 0), constant column, low-card categorical, high-card ID
    discount = np.where(rng.random(n) < 0.85, 0.0, rng.uniform(5.0, 20.0, size=n))
    ref_df = pl.DataFrame(
        {
            "discount": discount,
            "fee_const": np.full(n, 2.50),
            "region": rng.choice(["NA", "EU", "APAC"], size=n, p=[0.5, 0.3, 0.2]).tolist(),
            "txn_uuid": [f"uuid-{i:06d}" for i in range(n)],
            "amount": np.power(10.0, rng.uniform(1.0, 4.0, size=n)),  # Benford-conforming log-uniform
        }
    )

    bundle = BaselineBundle.from_dataframe(ref_df)
    b_path = tmp_path / "baseline.json"
    bundle.to_json(b_path)
    loaded = BaselineBundle.from_json(b_path)
    assert loaded.sha256() == bundle.sha256()
    assert loaded.numeric_columns["discount"].iqr == 0.0

    fw = SilentDriftFirewall()
    # Clean in-distribution candidate + Benford enabled -> PASS, untainted
    pol_benford = FirewallPolicy(enable_benford=True)
    rcpt_clean = fw.evaluate_dataframe(ref_df, "clean_batch", policy=pol_benford, baseline=loaded)
    assert rcpt_clean.tainted is False
    assert rcpt_clean.adjudication_tier == TIER_1_DETERMINISTIC

    # Shifted candidate: constant fee mutated + region flipped + unseen category -> tainted TIER_2
    drifted_df = pl.DataFrame(
        {
            "discount": discount + 50.0,
            "fee_const": np.full(n, 9.99),
            "region": rng.choice(["LATAM", "EU", "APAC"], size=n, p=[0.7, 0.2, 0.1]).tolist(),
            "txn_uuid": [f"new-uuid-{i:06d}" for i in range(n)],
            "amount": np.power(10.0, rng.uniform(1.0, 4.0, size=n)),
        }
    )
    rcpt_drift = fw.evaluate_dataframe(drifted_df, "drifted_batch", policy=FirewallPolicy(), baseline=loaded)
    assert rcpt_drift.tainted is True
    assert rcpt_drift.adjudication_tier == TIER_2_PROBABILISTIC
    assert any("wasserstein_1d" in r for r in rcpt_drift.taint_reasons)
    assert any("categorical_psi_tvd" in r for r in rcpt_drift.taint_reasons)

    # strict_taint escalates tainted batch to TIER_3_HARD_REFUSAL
    rcpt_strict = fw.evaluate_dataframe(
        drifted_df, "drifted_strict", policy=FirewallPolicy(strict_taint=True), baseline=loaded
    )
    assert rcpt_strict.adjudication_tier == TIER_3_HARD_REFUSAL

    # Nigrini Benford auto-skips fixed-price SKU catalogs (_build_builtin_golden)
    sku_df = _build_builtin_golden(rows=1000)
    rcpt_sku = fw.evaluate_dataframe(sku_df, "sku_catalog", policy=pol_benford)
    benford_finding = next(f for f in rcpt_sku.findings if f.detector == "benford_nigrini")
    assert benford_finding.triggered is False
    assert "skipped" in benford_finding.summary.lower()

    # Nigrini Benford triggers on manipulated continuous totals spanning >=2 orders of magnitude
    bad_amounts = np.concatenate(
        [
            rng.uniform(80.0, 99.9, size=600),
            rng.uniform(800.0, 999.9, size=600),
            rng.uniform(8000.0, 9999.9, size=600),
        ]
    )
    bad_benford_df = pl.DataFrame({"invoice_total": bad_amounts})
    rcpt_bad_b = fw.evaluate_dataframe(bad_benford_df, "manipulated_totals", policy=pol_benford)
    b_find = next(f for f in rcpt_bad_b.findings if f.detector == "benford_nigrini")
    assert b_find.triggered is True
    assert rcpt_bad_b.tainted is True
    assert rcpt_bad_b.adjudication_tier == TIER_2_PROBABILISTIC


def test_cli_end_to_end_parquet_baseline_attestation_and_mlflow(tmp_path: Path) -> None:
    priv_path, pub_path = _generate_ed25519_pair(tmp_path)
    rng = np.random.default_rng(7)
    n = 600
    df = pl.DataFrame(
        {
            "amount": rng.uniform(10.0, 500.0, size=n),
            "tier": rng.choice(["A", "B", "C"], size=n).tolist(),
        }
    )
    pq_path = tmp_path / "batch.parquet"
    df.write_parquet(pq_path)

    base_path = tmp_path / "baseline.json"
    assert cli_main(["baseline", "create", str(pq_path), "--out", str(base_path)]) == 0
    assert base_path.exists()

    pol_path = tmp_path / "policy.json"
    pol_path.write_text(json.dumps(FirewallPolicy().to_dict()), encoding="utf-8")

    att_path = tmp_path / "batch.dsse.json"
    meta_path = tmp_path / "meta.json"
    rc = cli_main(
        [
            "validate",
            str(pq_path),
            "--baseline",
            str(base_path),
            "--policy",
            str(pol_path),
            "--sign-key",
            str(priv_path),
            "--out-attestation",
            str(att_path),
            "--out-metadata",
            str(meta_path),
        ]
    )
    assert rc == 0
    assert att_path.exists()
    assert json.loads(meta_path.read_text(encoding="utf-8"))["tainted"] is False

    # Verify via CLI
    rc_ver = cli_main(
        [
            "verify-attestation",
            str(att_path),
            str(pq_path),
            "--public-key",
            str(pub_path),
            "--policy",
            str(pol_path),
            "--require-signed",
        ]
    )
    assert rc_ver == 0

    # Shifted parquet with --taint-exit-code 3
    shifted_pq = tmp_path / "shifted.parquet"
    pl.DataFrame(
        {
            "amount": rng.uniform(1000.0, 2000.0, size=n),
            "tier": rng.choice(["A", "B", "C"], size=n).tolist(),
        }
    ).write_parquet(shifted_pq)
    rc_taint = cli_main(
        [
            "validate",
            str(shifted_pq),
            "--baseline",
            str(base_path),
            "--taint-exit-code",
            "3",
        ]
    )
    assert rc_taint == 3

    # --strict-taint + --fail-on-refusal exits 2
    rc_strict = cli_main(
        [
            "validate",
            str(shifted_pq),
            "--baseline",
            str(base_path),
            "--strict-taint",
            "--fail-on-refusal",
        ]
    )
    assert rc_strict == EXIT_HARD_REFUSAL

    # MLflow gate with signing + tags
    class _FakeMLflow:
        def __init__(self) -> None:
            self.metrics: dict[str, float] = {}
            self.tags: dict[str, str] = {}
            self.dicts: dict[str, Any] = {}

        def active_run(self) -> object:
            return object()

        def log_metric(self, k: str, v: float) -> None:
            self.metrics[k] = v

        def set_tag(self, k: str, v: str) -> None:
            self.tags[k] = v

        def log_dict(self, d: dict[str, Any], path: str) -> None:
            self.dicts[path] = d

    fake_mlf = _FakeMLflow()
    rcpt = validate_mlflow_training_data(
        df,
        dataset_name="mlflow_ds",
        mlflow_module=fake_mlf,
        baseline=BaselineBundle.from_json(base_path),
        sign_key_pem=priv_path,
        source_path=pq_path,
    )
    assert rcpt.schema_version == "1.0"
    assert fake_mlf.tags["silentdrift.tainted"] == "false"
    assert "silentdrift.baseline_sha256" in fake_mlf.tags
    assert "silentdrift_attestation.dsse.json" in fake_mlf.dicts

    with pytest.raises(ValueError, match="source_path is required"):
        validate_mlflow_training_data(df, "no_src", mlflow_module=fake_mlf, sign_key_pem=priv_path)
