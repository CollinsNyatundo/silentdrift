"""Tests for v2.3.0: AWS KMS ECDSA/Ed25519 signing, X.509 CRL revocation, and Sigstore in-toto bundles."""

from __future__ import annotations

import datetime
import json
from pathlib import Path
from typing import Any

import polars as pl
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.hazmat.primitives.asymmetric.utils import Prehashed
from cryptography.x509.oid import NameOID

from silentdrift.attestation import (
    IN_TOTO_PAYLOAD_TYPE,
    VerificationStatus,
    sign_receipt_dsse,
    sign_receipt_sigstore,
    verify_attestation,
    verify_sigstore_bundle,
)
from silentdrift.baseline import compute_schema_hash
from silentdrift.firewall import FirewallPolicy, SilentDriftFirewall
from silentdrift.signing_providers import AwsKmsProvider


class _FakeAwsKmsClient:
    """In-memory simulator matching AWS KMS Sign API constraints (including 4096B RAW limit)."""

    def __init__(self, key: ec.EllipticCurvePrivateKey | ed25519.Ed25519PrivateKey) -> None:
        self._key = key
        self.calls: list[dict[str, Any]] = []

    def get_public_key(self, KeyId: str) -> dict[str, Any]:
        spki = self._key.public_key().public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        return {"KeyId": KeyId, "PublicKey": spki}

    def sign(self, KeyId: str, Message: bytes, MessageType: str, SigningAlgorithm: str) -> dict[str, Any]:
        self.calls.append(
            {"KeyId": KeyId, "len": len(Message), "MessageType": MessageType, "SigningAlgorithm": SigningAlgorithm}
        )
        assert len(Message) <= 4096, "AWS KMS hard limit 4096 bytes exceeded!"
        if SigningAlgorithm == "ECDSA_SHA_256":
            assert MessageType == "DIGEST" and len(Message) == 32
            assert isinstance(self._key, ec.EllipticCurvePrivateKey)
            sig = self._key.sign(Message, ec.ECDSA(Prehashed(hashes.SHA256())))
            return {"Signature": sig}
        if SigningAlgorithm == "ED25519_SHA_512":
            assert MessageType == "RAW"
            assert isinstance(self._key, ed25519.Ed25519PrivateKey)
            sig = self._key.sign(Message)
            return {"Signature": sig}
        raise ValueError(SigningAlgorithm)


def _make_sample_csv(tmp_path: Path, name: str = "ledger.csv") -> tuple[Path, pl.DataFrame]:
    df = pl.DataFrame(
        {
            "Order_ID": [str(1000 + i) for i in range(40)],
            "Price_Each": [f"{12.5 + i:.2f}" for i in range(40)],
            "Order_Date": [f"2026-01-{(i % 28) + 1:02d} 10:00:00" for i in range(40)],
            "Purchase_Address": [f"{i} Main St, City_{i}, TX 73301" for i in range(40)],
        }
    )
    fp = tmp_path / name
    df.write_csv(fp)
    return fp, df


def test_aws_kms_ecdsa_digest_signs_large_pae_over_10kb_and_verifies(tmp_path: Path) -> None:
    """AwsKmsProvider ECDSA_SHA_256 + MessageType=DIGEST handles >10 KB PAE without hitting 4096B limit."""
    fp, df = _make_sample_csv(tmp_path)
    fw = SilentDriftFirewall()
    # Embed large dataset_name so the serialized DSSE PAE exceeds 10,000 bytes
    receipt = fw.evaluate_csv_bytes(fp.read_bytes(), dataset_name="big_manifest_" + ("x" * 10_500))

    ec_priv = ec.generate_private_key(ec.SECP256R1())
    pub_pem = ec_priv.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    kms_client = _FakeAwsKmsClient(ec_priv)
    provider = AwsKmsProvider("arn:aws:kms:us-east-1:123456789012:key/test-ec", kms_client=kms_client)

    att = sign_receipt_dsse(
        receipt,
        signing_provider=provider,
        audited_paths=[fp],
        schema_hash=compute_schema_hash(df),
    )
    att_path = tmp_path / "kms_ecdsa.att.json"
    att.to_json(att_path)

    assert kms_client.calls[0]["MessageType"] == "DIGEST"
    assert kms_client.calls[0]["len"] == 32

    res = verify_attestation(att_path, fp, public_key_pem=pub_pem, require_signed=True)
    assert res.status == VerificationStatus.VERIFIED, res.details


def test_aws_kms_ed25519_enforces_4096_byte_guard() -> None:
    ed_priv = ed25519.Ed25519PrivateKey.generate()
    kms_client = _FakeAwsKmsClient(ed_priv)
    provider = AwsKmsProvider(
        "arn:aws:kms:us-east-1:123456789012:key/test-ed",
        signing_algorithm="ED25519_SHA_512",
        kms_client=kms_client,
    )
    # <= 4096 bytes succeeds
    sig = provider.sign(b"small-pae")
    assert len(sig) == 64
    # > 4096 bytes fails cleanly with explicit guidance
    with pytest.raises(ValueError, match="4096"):
        provider.sign(b"A" * 5000)


def test_x509_crl_revocation_check_blocks_revoked_certificate(tmp_path: Path) -> None:
    fp, df = _make_sample_csv(tmp_path)
    fw = SilentDriftFirewall()
    receipt = fw.evaluate_csv_bytes(fp.read_bytes(), dataset_name="crl_test")

    ca_key = ec.generate_private_key(ec.SECP256R1())
    leaf_key = ed25519.Ed25519PrivateKey.generate()
    now = datetime.datetime.now(datetime.timezone.utc)

    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "SilentDrift Test CA")])
    leaf_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "SilentDrift Signer")])
    leaf_cert = (
        x509.CertificateBuilder()
        .subject_name(leaf_name)
        .issuer_name(ca_name)
        .public_key(leaf_key.public_key())
        .serial_number(987654321)
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .sign(ca_key, hashes.SHA256())
    )
    leaf_cert_pem = leaf_cert.public_bytes(serialization.Encoding.PEM)

    # 1. Empty CRL (not revoked) -> VERIFIED
    empty_crl = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(ca_name)
        .last_update(now - datetime.timedelta(hours=1))
        .next_update(now + datetime.timedelta(days=1))
        .sign(ca_key, hashes.SHA256())
    )
    empty_crl_path = tmp_path / "empty.crl.pem"
    empty_crl_path.write_bytes(empty_crl.public_bytes(serialization.Encoding.PEM))

    # 2. CRL revoking leaf_cert serial 987654321 -> CERTIFICATE_REVOKED
    revoked_entry = (
        x509.RevokedCertificateBuilder()
        .serial_number(987654321)
        .revocation_date(now - datetime.timedelta(minutes=5))
        .build()
    )
    revoked_crl = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(ca_name)
        .last_update(now - datetime.timedelta(hours=1))
        .next_update(now + datetime.timedelta(days=1))
        .add_revoked_certificate(revoked_entry)
        .sign(ca_key, hashes.SHA256())
    )
    revoked_crl_path = tmp_path / "revoked.crl.pem"
    revoked_crl_path.write_bytes(revoked_crl.public_bytes(serialization.Encoding.PEM))

    priv_pem = leaf_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    att = sign_receipt_dsse(
        receipt,
        private_key_pem=priv_pem,
        audited_paths=[fp],
        schema_hash=compute_schema_hash(df),
    )
    att_path = tmp_path / "cert_signed.att.json"
    att.to_json(att_path)

    res_ok = verify_attestation(att_path, fp, public_key_pem=leaf_cert_pem, crl_path=empty_crl_path)
    assert res_ok.status == VerificationStatus.VERIFIED, res_ok.details

    res_revoked = verify_attestation(att_path, fp, public_key_pem=leaf_cert_pem, crl_path=revoked_crl_path)
    assert res_revoked.status == VerificationStatus.CERTIFICATE_REVOKED


def test_sigstore_in_toto_bundle_roundtrip_and_tamper_rejection(tmp_path: Path) -> None:
    fp, df = _make_sample_csv(tmp_path)
    fw = SilentDriftFirewall()
    receipt = fw.evaluate_csv_bytes(fp.read_bytes(), dataset_name="sigstore_ledger")
    policy = FirewallPolicy()

    class _FakeSigstoreSigner:
        def sign_dsse(self, stmt_dict: dict[str, Any]) -> dict[str, Any]:
            return {
                "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
                "dsseEnvelope": {
                    "payloadType": IN_TOTO_PAYLOAD_TYPE,
                    "payload": json.dumps(stmt_dict),
                },
            }

    class _FakeSigstoreVerifier:
        def __init__(self, *, fail: bool = False) -> None:
            self.fail = fail

        def verify_dsse(self, raw_text: str, _policy: Any) -> tuple[str, bytes]:
            if self.fail:
                raise RuntimeError("Invalid Rekor v2 inclusion proof")
            b = json.loads(raw_text)
            env = b["dsseEnvelope"]
            return env["payloadType"], env["payload"].encode("utf-8")

    bundle_dict = sign_receipt_sigstore(
        receipt,
        audited_paths=[fp],
        schema_hash=compute_schema_hash(df),
        policy=policy,
        signer=_FakeSigstoreSigner(),
    )
    bundle_path = tmp_path / "ledger.sigstore.json"
    bundle_path.write_text(json.dumps(bundle_dict, indent=2), encoding="utf-8")

    res_ok = verify_sigstore_bundle(
        bundle_path, fp, verifier=_FakeSigstoreVerifier(), expected_policy=policy
    )
    assert res_ok.status == VerificationStatus.VERIFIED, res_ok.details

    # Tampered Rekor inclusion proof -> SIGNATURE_INVALID
    res_bad_log = verify_sigstore_bundle(
        bundle_path, fp, verifier=_FakeSigstoreVerifier(fail=True), expected_policy=policy
    )
    assert res_bad_log.status == VerificationStatus.SIGNATURE_INVALID

    # Tampered target file -> CONTENT_MISMATCH
    fp.write_text(fp.read_text(encoding="utf-8") + "9999,1.00,2026-01-01 00:00:00,X\n", encoding="utf-8")
    res_tampered = verify_sigstore_bundle(
        bundle_path, fp, verifier=_FakeSigstoreVerifier(), expected_policy=policy
    )
    assert res_tampered.status == VerificationStatus.CONTENT_MISMATCH
