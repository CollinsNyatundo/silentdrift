"""DSSE v1.0 Ed25519 cryptographic attestations and local/air-gapped verification."""

from __future__ import annotations

import base64
import datetime
import hashlib
import json
import unicodedata
from dataclasses import asdict, dataclass
from enum import Enum
from pathlib import Path
from typing import Any, Sequence

import polars as pl

from silentdrift.baseline import compute_schema_hash
from silentdrift.firewall import FirewallPolicy, FirewallReceipt, _compute_receipt_hash
from silentdrift.licensing import current_license_evidence

DSSE_PAYLOAD_TYPE = "application/vnd.silentdrift.attestation+json;v=1"
IN_TOTO_PAYLOAD_TYPE = "application/vnd.in-toto+json"
IN_TOTO_STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
SILENTDRIFT_PREDICATE_TYPE = "https://silentdrift.dev/attestation/v1"

_LEGACY_V04_HASHED_KEYS = frozenset(
    {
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
)
_LEGACY_V04_ALLOWED_ENVELOPE_KEYS = _LEGACY_V04_HASHED_KEYS | frozenset(
    {"elapsed_ms", "receipt_sha256", "registry_findings"}
)


class VerificationStatus(str, Enum):
    VERIFIED = "VERIFIED"
    LEGACY_UNSIGNED_SHA256_VALID = "LEGACY_UNSIGNED_SHA256_VALID"
    SIGNATURE_INVALID = "SIGNATURE_INVALID"
    CERTIFICATE_REVOKED = "CERTIFICATE_REVOKED"
    CONTENT_MISMATCH = "CONTENT_MISMATCH"
    SCHEMA_MISMATCH = "SCHEMA_MISMATCH"
    POLICY_MISMATCH = "POLICY_MISMATCH"
    MALFORMED_ENVELOPE = "MALFORMED_ENVELOPE"


@dataclass(frozen=True)
class DSSEAttestation:
    payloadType: str
    payload: str
    signatures: list[dict[str, str]]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def to_json(self, path: Path | str | None = None) -> str:
        rendered = json.dumps(self.to_dict(), indent=2)
        if path is not None:
            out = Path(path)
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(rendered, encoding="utf-8")
        return rendered


@dataclass(frozen=True)
class VerificationResult:
    status: VerificationStatus
    keyid: str | None
    details: str

    @property
    def ok(self) -> bool:
        return self.status in (
            VerificationStatus.VERIFIED,
            VerificationStatus.LEGACY_UNSIGNED_SHA256_VALID,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status.value,
            "ok": self.ok,
            "keyid": self.keyid,
            "details": self.details,
        }


def _require_crypto() -> tuple[Any, Any, Any]:
    try:
        import rfc8785
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PrivateKey,
            Ed25519PublicKey,
        )
    except ImportError as exc:
        raise ImportError(
            "Missing optional dependency 'cryptography' or 'rfc8785'. "
            'Install with: pip install "silentdrift[crypto]"'
        ) from exc
    return rfc8785, serialization, (Ed25519PrivateKey, Ed25519PublicKey)


def hash_file_chunked(
    path: Path | str,
    chunk_size: int = 1_048_576,
    *,
    storage_options: dict[str, Any] | None = None,
) -> tuple[int, str]:
    """Stream a local file or remote URI (s3/gs/abfs/memory) in 1 MB chunks and return (byte_size, sha256_hex)."""
    from silentdrift.lakehouse._uris import is_remote_uri, open_binary_stream

    h = hashlib.sha256()
    size = 0
    if is_remote_uri(path):
        with open_binary_stream(path, storage_options=storage_options) as fh:
            while True:
                chunk = fh.read(chunk_size)
                if not chunk:
                    break
                size += len(chunk)
                h.update(chunk)
        return size, h.hexdigest()

    p = Path(path)
    with p.open("rb") as fh:
        while True:
            chunk = fh.read(chunk_size)
            if not chunk:
                break
            size += len(chunk)
            h.update(chunk)
    return size, h.hexdigest()


def compute_file_manifest(
    paths: Sequence[Path | str],
    *,
    base_dir: Path | str | None = None,
    storage_options: dict[str, Any] | None = None,
) -> tuple[str, list[dict[str, Any]]]:
    """Compute sorted UTF-8 NFC manifest_sha256 and audited_files list over local files or cloud URIs."""
    from silentdrift.lakehouse._uris import is_remote_uri

    entries: list[dict[str, Any]] = []
    for raw_p in paths:
        if is_remote_uri(raw_p):
            s_uri = str(raw_p)
            if base_dir is not None and is_remote_uri(base_dir):
                prefix = str(base_dir).rstrip("/") + "/"
                rel = s_uri[len(prefix) :] if s_uri.startswith(prefix) else s_uri.rsplit("/", 1)[-1]
            else:
                rel = s_uri.rsplit("/", 1)[-1]
        else:
            p = Path(raw_p)
            if base_dir is not None and not is_remote_uri(base_dir):
                try:
                    rel = p.resolve().relative_to(Path(base_dir).resolve()).as_posix()
                except ValueError as exc:
                    raise ValueError(
                        f"Audited file '{p}' is outside base_dir '{base_dir}'."
                    ) from exc
            else:
                rel = p.name
        rel_nfc = unicodedata.normalize("NFC", rel)
        if any(ch in rel_nfc for ch in ("\t", "\n", "\r", "\x00")):
            raise ValueError(f"Manifest relative_path contains forbidden control characters: {rel_nfc!r}")
        byte_size, file_sha = hash_file_chunked(raw_p, storage_options=storage_options)
        entries.append(
            {
                "relative_path": rel_nfc,
                "byte_size": byte_size,
                "file_sha256": file_sha,
            }
        )

    entries.sort(key=lambda e: (str(e["relative_path"]), int(e["byte_size"]), str(e["file_sha256"])))
    manifest_lines = "".join(
        f"{e['relative_path']}\t{e['byte_size']}\t{e['file_sha256']}\n" for e in entries
    ).encode("utf-8")
    return hashlib.sha256(manifest_lines).hexdigest(), entries


def dsse_pae(payload_type: str, payload_bytes: bytes) -> bytes:
    """DSSE v1.0 Pre-Authentication Encoding (PAE)."""
    pt_bytes = payload_type.encode("utf-8")
    prefix = f"DSSEv1 {len(pt_bytes)} ".encode("ascii") + pt_bytes + f" {len(payload_bytes)} ".encode("ascii")
    return prefix + payload_bytes


def _load_pem_bytes(source: Path | str | bytes) -> bytes:
    if isinstance(source, bytes):
        return source
    if isinstance(source, str) and "-----BEGIN " in source:
        return source.encode("utf-8")
    p = Path(source)
    if p.exists() and p.is_file():
        return p.read_bytes()
    return str(source).encode("utf-8")


def _compute_keyid(public_key: Any, serialization: Any) -> str:
    spki_der = public_key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return hashlib.sha256(spki_der).hexdigest()[:16]


def sign_receipt_dsse(
    receipt: FirewallReceipt,
    *,
    private_key_pem: Path | str | bytes | None = None,
    signing_provider: Any | None = None,
    audited_paths: Sequence[Path | str],
    schema_hash: str,
    policy: FirewallPolicy | None = None,
    engine: str = "polars",
    table_uri: str = "",
    snapshot_id_or_version: str = "file",
    baseline_sha256: str = "",
    base_dir: Path | str | None = None,
    storage_options: dict[str, Any] | None = None,
    precomputed_manifest: tuple[str, list[dict[str, Any]]] | None = None,
) -> DSSEAttestation:
    """Emit a DSSE v1.0 attestation bound to committed file bytes and policy/schema hashes."""
    if receipt.input_hash_source != "content":
        raise ValueError(
            "Refusing to sign a metadata-only receipt (input_hash_source != 'content'). "
            "Provide raw file bytes or committed file paths to prevent TOCTOU bypass."
        )
    if not audited_paths:
        raise ValueError("audited_paths must contain at least one committed file.")
    if signing_provider is None and private_key_pem is None:
        raise ValueError("Either private_key_pem or signing_provider must be provided.")

    rfc8785, serialization, (ed25519_priv_cls, _) = _require_crypto()
    priv_key: Any = None
    if signing_provider is None:
        assert private_key_pem is not None
        priv_key = serialization.load_pem_private_key(_load_pem_bytes(private_key_pem), password=None)
        if not isinstance(priv_key, ed25519_priv_cls):
            raise ValueError("Only Ed25519 private keys are supported for direct PEM signing; use a SigningProvider for KMS/ECDSA.")

    if precomputed_manifest is not None:
        manifest_sha256, audited_files = precomputed_manifest
    else:
        manifest_sha256, audited_files = compute_file_manifest(
            audited_paths,
            base_dir=base_dir,
            storage_options=storage_options,
        )
    active_policy = policy or FirewallPolicy()
    from silentdrift import __version__

    statement: dict[str, Any] = {
        "schema_version": "1.0",
        "engine": engine,
        "table_uri": table_uri or receipt.dataset_name,
        "snapshot_id_or_version": str(snapshot_id_or_version),
        "manifest_sha256": manifest_sha256,
        "audited_files": audited_files,
        "policy_hash": active_policy.policy_hash(),
        "schema_hash": schema_hash,
        "baseline_sha256": baseline_sha256,
        "tool_version": __version__,
        "receipt": receipt.to_dict(),
    }
    license_evidence = current_license_evidence()
    if license_evidence is not None:
        statement["license"] = license_evidence

    payload_bytes: bytes = rfc8785.dumps(statement)
    pae = dsse_pae(DSSE_PAYLOAD_TYPE, payload_bytes)
    if signing_provider is not None:
        sig_bytes = signing_provider.sign(pae)
        keyid = str(signing_provider.key_id)
    else:
        sig_bytes = priv_key.sign(pae)
        keyid = _compute_keyid(priv_key.public_key(), serialization)

    return DSSEAttestation(
        payloadType=DSSE_PAYLOAD_TYPE,
        payload=base64.b64encode(payload_bytes).decode("ascii"),
        signatures=[
            {
                "keyid": keyid,
                "sig": base64.b64encode(sig_bytes).decode("ascii"),
            }
        ],
    )


def _compute_target_schema_hash(file_paths: Sequence[Path]) -> str:
    hashes: list[str] = []
    for fp in file_paths:
        suffix = fp.suffix.lower()
        if suffix == ".parquet":
            df = pl.read_parquet(fp, n_rows=1)
        else:
            df = pl.read_csv(
                fp,
                infer_schema=False,
                ignore_errors=False,
                n_rows=1,
                null_values=["", "NULL", "null", "NaN"],
            )
        hashes.append(compute_schema_hash(df))
    if len(set(hashes)) > 1:
        raise ValueError(f"Inconsistent schemas across {len(file_paths)} target files.")
    return hashes[0]


def _verify_legacy_v04_receipt(
    raw: dict[str, Any],
    target_path: Path | str,
    require_signed: bool,
) -> VerificationResult:
    if require_signed:
        return VerificationResult(
            status=VerificationStatus.SIGNATURE_INVALID,
            keyid=None,
            details="Unsigned legacy v0.4.0 receipt rejected because cryptographic verification was required.",
        )
    extra_keys = set(raw.keys()) - _LEGACY_V04_ALLOWED_ENVELOPE_KEYS
    if extra_keys:
        return VerificationResult(
            status=VerificationStatus.MALFORMED_ENVELOPE,
            keyid=None,
            details=f"Legacy receipt contains unallowlisted keys: {sorted(extra_keys)}",
        )
    missing = _LEGACY_V04_HASHED_KEYS - set(raw.keys())
    if missing or "receipt_sha256" not in raw:
        return VerificationResult(
            status=VerificationStatus.MALFORMED_ENVELOPE,
            keyid=None,
            details=f"Legacy receipt missing required fields: {sorted(missing)}",
        )
    base_payload = {k: raw[k] for k in _LEGACY_V04_HASHED_KEYS}
    expected_sha = _compute_receipt_hash(base_payload)
    if expected_sha != str(raw["receipt_sha256"]):
        return VerificationResult(
            status=VerificationStatus.CONTENT_MISMATCH,
            keyid=None,
            details="Legacy v0.4.0 receipt_sha256 does not match canonical payload.",
        )
    target = Path(target_path)
    if not target.is_file():
        return VerificationResult(
            status=VerificationStatus.CONTENT_MISMATCH,
            keyid=None,
            details=f"Legacy v0.4.0 target file does not exist: '{target}'.",
        )
    _, actual_file_sha = hash_file_chunked(target)
    if actual_file_sha != str(raw["input_sha256"]):
        return VerificationResult(
            status=VerificationStatus.CONTENT_MISMATCH,
            keyid=None,
            details=(
                f"Legacy v0.4.0 target SHA-256 mismatch (expected {raw['input_sha256']}, "
                f"computed {actual_file_sha})."
            ),
        )
    return VerificationResult(
        status=VerificationStatus.LEGACY_UNSIGNED_SHA256_VALID,
        keyid=None,
        details="Verified legacy v0.4.0 unsigned receipt and target SHA-256 integrity (no Ed25519 signature).",
    )


def verify_attestation(
    attestation_path: Path | str,
    target_path: Path | str,
    *,
    public_key_pem: Path | str | bytes | None = None,
    expected_policy: FirewallPolicy | None = None,
    require_signed: bool = False,
    crl_path: Path | str | None = None,
    cert_pem: Path | str | bytes | None = None,
    ca_cert_pem: Path | str | bytes | None = None,
) -> VerificationResult:
    """Verify a DSSE v1.0 Ed25519 attestation (or legacy v0.4.0 receipt) locally against target bytes."""
    try:
        raw = json.loads(Path(attestation_path).read_text(encoding="utf-8"))
    except Exception as exc:
        return VerificationResult(
            status=VerificationStatus.MALFORMED_ENVELOPE,
            keyid=None,
            details=f"Failed to parse attestation JSON: {exc}",
        )

    if not isinstance(raw, dict):
        return VerificationResult(
            status=VerificationStatus.MALFORMED_ENVELOPE,
            keyid=None,
            details="Attestation JSON root must be an object.",
        )

    if "payloadType" not in raw and "signatures" not in raw:
        effective_require_signed = (
            require_signed
            or (public_key_pem is not None)
            or (expected_policy is not None)
            or (cert_pem is not None)
            or (crl_path is not None)
            or (ca_cert_pem is not None)
        )
        return _verify_legacy_v04_receipt(raw, target_path, require_signed=effective_require_signed)

    if public_key_pem is None:
        return VerificationResult(
            status=VerificationStatus.SIGNATURE_INVALID,
            keyid=None,
            details="A PEM --public-key is required to verify signed DSSE attestations.",
        )

    _, serialization, (_, ed25519_pub_cls) = _require_crypto()
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec

    pub_bytes = _load_pem_bytes(public_key_pem)
    leaf_cert: Any = None
    pub_from_pem: Any = None
    if b"-----BEGIN CERTIFICATE-----" in pub_bytes:
        try:
            pub_cert = x509.load_pem_x509_certificate(pub_bytes)
            pub_from_pem = pub_cert.public_key()
            if cert_pem is None:
                leaf_cert = pub_cert
        except Exception as exc:
            return VerificationResult(
                status=VerificationStatus.SIGNATURE_INVALID,
                keyid=None,
                details=f"Failed to load X.509 certificate PEM: {exc}",
            )
    else:
        try:
            pub_from_pem = serialization.load_pem_public_key(pub_bytes)
        except Exception as exc:
            return VerificationResult(
                status=VerificationStatus.SIGNATURE_INVALID,
                keyid=None,
                details=f"Failed to load public key PEM: {exc}",
            )

    if cert_pem is not None:
        try:
            leaf_cert = x509.load_pem_x509_certificate(_load_pem_bytes(cert_pem))
        except Exception as exc:
            return VerificationResult(
                status=VerificationStatus.SIGNATURE_INVALID,
                keyid=None,
                details=f"Failed to load X.509 certificate PEM: {exc}",
            )
        # Bind leaf_cert's public key to public_key_pem (prevents revoked-key + unrevoked-cert pairing)
        cert_spki = leaf_cert.public_key().public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        pub_spki = pub_from_pem.public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        if cert_spki != pub_spki:
            return VerificationResult(
                status=VerificationStatus.SIGNATURE_INVALID,
                keyid=None,
                details="X.509 certificate public key does not match provided --public-key.",
            )

    pub_key = pub_from_pem
    if not (
        isinstance(pub_key, ed25519_pub_cls)
        or (isinstance(pub_key, ec.EllipticCurvePublicKey) and isinstance(pub_key.curve, ec.SECP256R1))
    ):
        return VerificationResult(
            status=VerificationStatus.SIGNATURE_INVALID,
            keyid=None,
            details="Provided public key must be an Ed25519 or ECDSA (P-256) key.",
        )

    if crl_path is not None and leaf_cert is None:
        return VerificationResult(
            status=VerificationStatus.CERTIFICATE_REVOKED,
            keyid=_compute_keyid(pub_key, serialization),
            details="CRL verification requested without an X.509 signing certificate (fail-closed).",
        )

    ca_cert: Any = None
    if ca_cert_pem is not None:
        try:
            ca_cert = x509.load_pem_x509_certificate(_load_pem_bytes(ca_cert_pem))
        except Exception as exc:
            return VerificationResult(
                status=VerificationStatus.SIGNATURE_INVALID,
                keyid=None,
                details=f"Failed to load CA certificate PEM: {exc}",
            )

    if leaf_cert is not None:
        now_utc = datetime.datetime.now(datetime.timezone.utc)
        if now_utc < leaf_cert.not_valid_before_utc or now_utc > leaf_cert.not_valid_after_utc:
            return VerificationResult(
                status=VerificationStatus.SIGNATURE_INVALID,
                keyid=_compute_keyid(pub_key, serialization),
                details="X.509 signing certificate is expired or not yet valid.",
            )
        if ca_cert is not None:
            try:
                leaf_cert.verify_directly_issued_by(ca_cert)
            except Exception as exc:
                return VerificationResult(
                    status=VerificationStatus.SIGNATURE_INVALID,
                    keyid=_compute_keyid(pub_key, serialization),
                    details=f"X.509 signing certificate failed CA verification: {exc}",
                )

    if leaf_cert is not None and crl_path is not None:
        try:
            crl_bytes = Path(crl_path).read_bytes()
            crl = (
                x509.load_pem_x509_crl(crl_bytes)
                if b"-----BEGIN X509 CRL-----" in crl_bytes
                else x509.load_der_x509_crl(crl_bytes)
            )
        except Exception as exc:
            return VerificationResult(
                status=VerificationStatus.CERTIFICATE_REVOKED,
                keyid=None,
                details=f"Failed to load CRL (fail-closed): {exc}",
            )
        if crl.issuer != leaf_cert.issuer:
            return VerificationResult(
                status=VerificationStatus.CERTIFICATE_REVOKED,
                keyid=_compute_keyid(pub_key, serialization),
                details="CRL issuer does not match signing certificate issuer (fail-closed).",
            )
        now_utc = datetime.datetime.now(datetime.timezone.utc)
        if crl.next_update_utc is not None and crl.next_update_utc < now_utc:
            return VerificationResult(
                status=VerificationStatus.CERTIFICATE_REVOKED,
                keyid=_compute_keyid(pub_key, serialization),
                details="CRL nextUpdate has expired (fail-closed).",
            )
        if ca_cert is not None and not crl.is_signature_valid(ca_cert.public_key()):
            return VerificationResult(
                status=VerificationStatus.CERTIFICATE_REVOKED,
                keyid=_compute_keyid(pub_key, serialization),
                details="CRL signature failed CA verification (fail-closed).",
            )
        if crl.get_revoked_certificate_by_serial_number(leaf_cert.serial_number) is not None:
            return VerificationResult(
                status=VerificationStatus.CERTIFICATE_REVOKED,
                keyid=_compute_keyid(leaf_cert.public_key(), serialization),
                details=f"Signing certificate serial {leaf_cert.serial_number} is revoked in CRL.",
            )

    payload_type = raw.get("payloadType")
    payload_b64 = raw.get("payload")
    signatures = raw.get("signatures")
    if (
        payload_type != DSSE_PAYLOAD_TYPE
        or not isinstance(payload_b64, str)
        or not isinstance(signatures, list)
        or len(signatures) == 0
    ):
        return VerificationResult(
            status=VerificationStatus.MALFORMED_ENVELOPE,
            keyid=None,
            details="Invalid DSSE v1.0 envelope structure or unsupported payloadType.",
        )

    try:
        payload_bytes = base64.b64decode(payload_b64, validate=True)
    except Exception as exc:
        return VerificationResult(
            status=VerificationStatus.MALFORMED_ENVELOPE,
            keyid=None,
            details=f"DSSE payload is not valid standard RFC 4648 Base64: {exc}",
        )

    pae = dsse_pae(payload_type, payload_bytes)
    expected_keyid = _compute_keyid(pub_key, serialization)
    sig_verified = False
    matched_keyid: str | None = None
    for sig_entry in signatures:
        if not isinstance(sig_entry, dict) or "sig" not in sig_entry:
            continue
        try:
            sig_raw = base64.b64decode(str(sig_entry["sig"]), validate=True)
            if isinstance(pub_key, ec.EllipticCurvePublicKey):
                pub_key.verify(sig_raw, pae, ec.ECDSA(hashes.SHA256()))
            else:
                pub_key.verify(sig_raw, pae)
            sig_verified = True
            matched_keyid = expected_keyid
            break
        except Exception:
            continue

    if not sig_verified:
        return VerificationResult(
            status=VerificationStatus.SIGNATURE_INVALID,
            keyid=expected_keyid,
            details="Ed25519 signature verification failed.",
        )

    try:
        statement = json.loads(payload_bytes.decode("utf-8"))
    except Exception as exc:
        return VerificationResult(
            status=VerificationStatus.MALFORMED_ENVELOPE,
            keyid=matched_keyid,
            details=f"Decoded DSSE payload is not valid JSON: {exc}",
        )
    if not isinstance(statement, dict):
        return VerificationResult(
            status=VerificationStatus.MALFORMED_ENVELOPE,
            keyid=matched_keyid,
            details="Decoded DSSE payload root must be a JSON object.",
        )

    audited_files = statement.get("audited_files")
    if not isinstance(audited_files, list) or len(audited_files) == 0:
        return VerificationResult(
            status=VerificationStatus.MALFORMED_ENVELOPE,
            keyid=matched_keyid,
            details="Attestation payload missing audited_files manifest.",
        )

    target = Path(target_path)
    resolved_files: list[Path] = []
    base_dir: Path | None = None
    if target.is_file():
        if len(audited_files) != 1:
            return VerificationResult(
                status=VerificationStatus.CONTENT_MISMATCH,
                keyid=matched_keyid,
                details=f"Expected {len(audited_files)} audited files, got single file '{target}'.",
            )
        resolved_files = [target]
    elif target.is_dir():
        base_dir = target
        target_resolved = target.resolve()
        for entry in audited_files:
            if not isinstance(entry, dict):
                return VerificationResult(
                    status=VerificationStatus.MALFORMED_ENVELOPE,
                    keyid=matched_keyid,
                    details="Attestation audited_files entry must be an object.",
                )
            rel = str(entry.get("relative_path", ""))
            rel_path = Path(rel)
            if not rel or rel_path.is_absolute() or ".." in rel_path.parts:
                return VerificationResult(
                    status=VerificationStatus.MALFORMED_ENVELOPE,
                    keyid=matched_keyid,
                    details=f"Unsafe relative_path in attestation manifest: '{rel}'.",
                )
            candidate = target / rel_path
            try:
                resolved_cand = candidate.resolve()
            except OSError as exc:
                return VerificationResult(
                    status=VerificationStatus.MALFORMED_ENVELOPE,
                    keyid=matched_keyid,
                    details=f"Invalid audited file path '{rel}': {exc}",
                )
            if not resolved_cand.is_relative_to(target_resolved):
                return VerificationResult(
                    status=VerificationStatus.MALFORMED_ENVELOPE,
                    keyid=matched_keyid,
                    details=f"Path traversal detected in attestation manifest: '{rel}'.",
                )
            if not candidate.is_file():
                return VerificationResult(
                    status=VerificationStatus.CONTENT_MISMATCH,
                    keyid=matched_keyid,
                    details=f"Audited file missing on disk: '{candidate}'.",
                )
            resolved_files.append(candidate)
    else:
        return VerificationResult(
            status=VerificationStatus.CONTENT_MISMATCH,
            keyid=matched_keyid,
            details=f"Target path does not exist: '{target}'.",
        )

    actual_manifest_sha, actual_entries = compute_file_manifest(resolved_files, base_dir=base_dir)
    # If single file was renamed on disk, compare content SHA-256 + byte_size if relative_path matches
    if actual_manifest_sha != str(statement.get("manifest_sha256", "")):
        # Also catch exact byte/hash tampering cleanly
        return VerificationResult(
            status=VerificationStatus.CONTENT_MISMATCH,
            keyid=matched_keyid,
            details=(
                f"Manifest SHA-256 mismatch (expected {statement.get('manifest_sha256')}, "
                f"computed {actual_manifest_sha}; files={len(actual_entries)})."
            ),
        )

    try:
        actual_schema_hash = _compute_target_schema_hash(resolved_files)
    except Exception as exc:
        return VerificationResult(
            status=VerificationStatus.SCHEMA_MISMATCH,
            keyid=matched_keyid,
            details=f"Failed to compute target schema hash: {exc}",
        )
    if actual_schema_hash != str(statement.get("schema_hash", "")):
        return VerificationResult(
            status=VerificationStatus.SCHEMA_MISMATCH,
            keyid=matched_keyid,
            details=(
                f"Schema hash mismatch (expected {statement.get('schema_hash')}, "
                f"computed {actual_schema_hash})."
            ),
        )

    if expected_policy is not None:
        if expected_policy.policy_hash() != str(statement.get("policy_hash", "")):
            return VerificationResult(
                status=VerificationStatus.POLICY_MISMATCH,
                keyid=matched_keyid,
                details=(
                    f"Policy hash mismatch (expected {expected_policy.policy_hash()}, "
                    f"attested {statement.get('policy_hash')})."
                ),
            )

    return VerificationResult(
        status=VerificationStatus.VERIFIED,
        keyid=matched_keyid,
        details=f"DSSE v1.0 signature, manifest ({len(resolved_files)} file(s)), and schema verified.",
    )


def build_in_toto_statement(
    receipt: FirewallReceipt,
    *,
    audited_files: list[dict[str, Any]],
    manifest_sha256: str,
    schema_hash: str,
    policy: FirewallPolicy | None = None,
    engine: str = "polars",
    table_uri: str = "",
    snapshot_id_or_version: str = "file",
    baseline_sha256: str = "",
) -> dict[str, Any]:
    """Build an in-toto Statement/v1 JSON object for Sigstore/Rekor v2 DSSE signing."""
    from silentdrift import __version__

    active_policy = policy or FirewallPolicy()
    subjects = [
        {"name": str(entry["relative_path"]), "digest": {"sha256": str(entry["file_sha256"])}}
        for entry in audited_files
    ]
    predicate: dict[str, Any] = {
        "schema_version": "1.0",
        "engine": engine,
        "table_uri": table_uri or receipt.dataset_name,
        "snapshot_id_or_version": str(snapshot_id_or_version),
        "manifest_sha256": manifest_sha256,
        "policy_hash": active_policy.policy_hash(),
        "schema_hash": schema_hash,
        "baseline_sha256": baseline_sha256,
        "tool_version": __version__,
        "receipt": receipt.to_dict(),
    }
    license_evidence = current_license_evidence()
    if license_evidence is not None:
        predicate["license"] = license_evidence
    return {
        "_type": IN_TOTO_STATEMENT_TYPE,
        "subject": subjects,
        "predicateType": SILENTDRIFT_PREDICATE_TYPE,
        "predicate": predicate,
    }


def sign_receipt_sigstore(
    receipt: FirewallReceipt,
    *,
    audited_paths: Sequence[Path | str],
    schema_hash: str,
    policy: FirewallPolicy | None = None,
    signer: Any | None = None,
    identity_token: Any | None = None,
    engine: str = "polars",
    table_uri: str = "",
    snapshot_id_or_version: str = "file",
    baseline_sha256: str = "",
    base_dir: Path | str | None = None,
    storage_options: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Sign a SilentDrift in-toto Statement/v1 via Sigstore/Rekor v2 (`silentdrift[sigstore]`)."""
    if receipt.input_hash_source != "content":
        raise ValueError("Refusing to sign a metadata-only receipt via Sigstore.")
    if not audited_paths:
        raise ValueError("audited_paths must contain at least one committed file.")

    manifest_sha256, audited_files = compute_file_manifest(
        audited_paths,
        base_dir=base_dir,
        storage_options=storage_options,
    )
    stmt_dict = build_in_toto_statement(
        receipt,
        audited_files=audited_files,
        manifest_sha256=manifest_sha256,
        schema_hash=schema_hash,
        policy=policy,
        engine=engine,
        table_uri=table_uri,
        snapshot_id_or_version=snapshot_id_or_version,
        baseline_sha256=baseline_sha256,
    )

    if signer is not None:
        bundle = signer.sign_dsse(stmt_dict)
        return json.loads(bundle.to_json()) if hasattr(bundle, "to_json") else dict(bundle)

    import importlib

    try:
        sigstore_dsse: Any = importlib.import_module("sigstore.dsse")
        sigstore_models: Any = importlib.import_module("sigstore.models")
        sigstore_oidc: Any = importlib.import_module("sigstore.oidc")
        sigstore_sign: Any = importlib.import_module("sigstore.sign")
    except ImportError as exc:
        raise ImportError(
            "Missing optional dependency 'sigstore'. Install with: pip install \"silentdrift[sigstore]\""
        ) from exc

    stmt_obj = sigstore_dsse.Statement(json.dumps(stmt_dict, separators=(",", ":")).encode("utf-8"))
    trust_config = sigstore_models.ClientTrustConfig.production()
    ctx = sigstore_sign.SigningContext.from_trust_config(trust_config)
    if identity_token is None:
        raw_oidc = sigstore_oidc.detect_credential()
        if raw_oidc is not None:
            resolved_token = sigstore_oidc.IdentityToken(raw_oidc)
        else:
            issuer = sigstore_oidc.Issuer(trust_config.signing_config.get_oidc_url())
            resolved_token = issuer.identity_token()
    elif isinstance(identity_token, str):
        resolved_token = sigstore_oidc.IdentityToken(identity_token)
    else:
        resolved_token = identity_token
    with ctx.signer(resolved_token) as live_signer:
        bundle = live_signer.sign_dsse(stmt_obj)
    return json.loads(bundle.to_json())


def verify_sigstore_bundle(
    bundle_path: Path | str,
    target_path: Path | str,
    *,
    verifier: Any | None = None,
    verification_policy: Any | None = None,
    expected_policy: FirewallPolicy | None = None,
) -> VerificationResult:
    """Verify a Sigstore DSSE bundle against Rekor v2 and local target file/directory content."""
    try:
        raw_text = Path(bundle_path).read_text(encoding="utf-8")
    except Exception as exc:
        return VerificationResult(
            status=VerificationStatus.MALFORMED_ENVELOPE,
            keyid=None,
            details=f"Failed to read Sigstore bundle file: {exc}",
        )
    try:
        if verifier is not None:
            payload_type, payload_bytes = verifier.verify_dsse(raw_text, verification_policy)
        else:
            if verification_policy is None:
                return VerificationResult(
                    status=VerificationStatus.SIGNATURE_INVALID,
                    keyid=None,
                    details="A Sigstore verification_policy is required when verifying live bundles.",
                )
            import importlib

            try:
                sigstore_models: Any = importlib.import_module("sigstore.models")
                sigstore_verify: Any = importlib.import_module("sigstore.verify")
            except ImportError as exc:
                raise ImportError(
                    "Missing optional dependency 'sigstore'. Install with: pip install \"silentdrift[sigstore]\""
                ) from exc
            bundle_obj = sigstore_models.Bundle.from_json(raw_text)
            live_verifier = sigstore_verify.Verifier.production()
            payload_type, payload_bytes = live_verifier.verify_dsse(bundle_obj, verification_policy)
    except ImportError:
        raise
    except Exception as exc:
        return VerificationResult(
            status=VerificationStatus.SIGNATURE_INVALID,
            keyid=None,
            details=f"Sigstore/Rekor verification failed: {exc}",
        )

    if payload_type != IN_TOTO_PAYLOAD_TYPE:
        return VerificationResult(
            status=VerificationStatus.MALFORMED_ENVELOPE,
            keyid=None,
            details=f"Unexpected Sigstore DSSE payloadType '{payload_type}'.",
        )

    try:
        stmt = json.loads(payload_bytes.decode("utf-8"))
    except Exception as exc:
        return VerificationResult(
            status=VerificationStatus.MALFORMED_ENVELOPE,
            keyid=None,
            details=f"Invalid in-toto JSON payload: {exc}",
        )
    if not isinstance(stmt, dict):
        return VerificationResult(
            status=VerificationStatus.MALFORMED_ENVELOPE,
            keyid=None,
            details="Sigstore in-toto payload must decode to a JSON object.",
        )
    if stmt.get("_type") != IN_TOTO_STATEMENT_TYPE or stmt.get("predicateType") != SILENTDRIFT_PREDICATE_TYPE:
        return VerificationResult(
            status=VerificationStatus.MALFORMED_ENVELOPE,
            keyid=None,
            details="Sigstore bundle does not contain a SilentDrift in-toto Statement/v1.",
        )

    subjects = stmt.get("subject")
    if not isinstance(subjects, list) or len(subjects) == 0:
        return VerificationResult(
            status=VerificationStatus.MALFORMED_ENVELOPE,
            keyid=None,
            details="Sigstore in-toto Statement/v1 must contain at least one subject.",
        )
    for entry in subjects:
        if not isinstance(entry, dict) or not isinstance(entry.get("digest"), dict):
            return VerificationResult(
                status=VerificationStatus.MALFORMED_ENVELOPE,
                keyid=None,
                details="Sigstore in-toto subject entries must be objects with a digest object.",
            )

    raw_pred = stmt.get("predicate")
    if raw_pred is not None and not isinstance(raw_pred, dict):
        return VerificationResult(
            status=VerificationStatus.MALFORMED_ENVELOPE,
            keyid=None,
            details="Sigstore in-toto predicate must be a JSON object.",
        )
    pred: dict[str, Any] = raw_pred or {}

    target = Path(target_path)
    resolved_targets: list[Path] = []
    if target.is_file():
        if len(subjects) != 1:
            return VerificationResult(
                status=VerificationStatus.CONTENT_MISMATCH,
                keyid="sigstore",
                details=f"Expected {len(subjects)} subject(s), got single file '{target}'.",
            )
        _, actual_sha = hash_file_chunked(target)
        expected_sha = str(subjects[0]["digest"].get("sha256", ""))
        if actual_sha != expected_sha:
            return VerificationResult(
                status=VerificationStatus.CONTENT_MISMATCH,
                keyid="sigstore",
                details=f"Target SHA-256 mismatch (expected {expected_sha}, got {actual_sha}).",
            )
        resolved_targets = [target]
    elif target.is_dir():
        target_root = target.resolve()
        for entry in subjects:
            rel_name = str(entry.get("name", ""))
            cand = (target_root / rel_name).resolve()
            if not cand.is_relative_to(target_root) or not cand.is_file():
                return VerificationResult(
                    status=VerificationStatus.CONTENT_MISMATCH,
                    keyid="sigstore",
                    details=f"Subject '{rel_name}' missing or escapes target directory '{target}'.",
                )
            _, actual_sha = hash_file_chunked(cand)
            expected_sha = str(entry["digest"].get("sha256", ""))
            if actual_sha != expected_sha:
                return VerificationResult(
                    status=VerificationStatus.CONTENT_MISMATCH,
                    keyid="sigstore",
                    details=f"Subject '{rel_name}' SHA-256 mismatch (expected {expected_sha}, got {actual_sha}).",
                )
            resolved_targets.append(cand)
    else:
        return VerificationResult(
            status=VerificationStatus.CONTENT_MISMATCH,
            keyid="sigstore",
            details=f"Target path does not exist: '{target}'.",
        )

    expected_schema_hash = str(pred.get("schema_hash", ""))
    if expected_schema_hash and resolved_targets:
        actual_schema_hash = _compute_target_schema_hash(resolved_targets)
        if actual_schema_hash and actual_schema_hash != expected_schema_hash:
            return VerificationResult(
                status=VerificationStatus.SCHEMA_MISMATCH,
                keyid="sigstore",
                details=(
                    f"Target schema_hash mismatch (expected {expected_schema_hash}, "
                    f"computed {actual_schema_hash})."
                ),
            )

    if expected_policy is not None and expected_policy.policy_hash() != str(pred.get("policy_hash", "")):
        return VerificationResult(
            status=VerificationStatus.POLICY_MISMATCH,
            keyid="sigstore",
            details="Policy hash mismatch in Sigstore in-toto predicate.",
        )

    return VerificationResult(
        status=VerificationStatus.VERIFIED,
        keyid="sigstore",
        details="Sigstore/Rekor v2 DSSE in-toto Statement/v1 and subject digest verified.",
    )
