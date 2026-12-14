"""Pluggable cryptographic signing providers (Local Ed25519, AWS KMS ECDSA/Ed25519, HSM)."""

from __future__ import annotations

import hashlib
import importlib
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

AWS_KMS_RAW_MAX_BYTES = 4096


@runtime_checkable
class SigningProvider(Protocol):
    """Protocol for DSSE PAE signing backends (local keys, cloud KMS, HSM)."""

    @property
    def key_id(self) -> str: ...

    @property
    def algorithm(self) -> str: ...

    def sign(self, pae_bytes: bytes) -> bytes: ...


class LocalEd25519Provider:
    """Local PEM-backed Ed25519 signing provider."""

    def __init__(self, private_key_pem: Path | str | bytes) -> None:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        if isinstance(private_key_pem, bytes):
            pem_bytes = private_key_pem
        elif isinstance(private_key_pem, str) and "-----BEGIN " in private_key_pem:
            pem_bytes = private_key_pem.encode("utf-8")
        else:
            p = Path(private_key_pem)
            pem_bytes = p.read_bytes() if p.exists() and p.is_file() else str(private_key_pem).encode("utf-8")

        priv = serialization.load_pem_private_key(pem_bytes, password=None)
        if not isinstance(priv, Ed25519PrivateKey):
            raise ValueError("LocalEd25519Provider requires an Ed25519 private key PEM.")
        self._priv = priv
        spki_der = priv.public_key().public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        self._key_id = hashlib.sha256(spki_der).hexdigest()[:16]

    @property
    def key_id(self) -> str:
        return self._key_id

    @property
    def algorithm(self) -> str:
        return "ED25519"

    def sign(self, pae_bytes: bytes) -> bytes:
        return self._priv.sign(pae_bytes)


class AwsKmsProvider:
    """AWS KMS signing provider (silentdrift[kms]).

    Defaults to ``ECDSA_SHA_256`` with ``MessageType='DIGEST'`` (SHA-256 pre-hash) so arbitrary-size
    DSSE manifests never hit AWS KMS's 4,096-byte ``RAW`` message ceiling. ``ED25519_SHA_512``
    (``MessageType='RAW'``) is supported strictly when ``len(pae_bytes) <= 4096``.
    """

    def __init__(
        self,
        kms_key_id: str,
        *,
        signing_algorithm: str = "ECDSA_SHA_256",
        kms_client: Any | None = None,
        region_name: str | None = None,
    ) -> None:
        if signing_algorithm not in ("ECDSA_SHA_256", "ED25519_SHA_512"):
            raise ValueError(
                f"Unsupported AWS KMS signing_algorithm '{signing_algorithm}'. "
                "Use 'ECDSA_SHA_256' (recommended, unlimited size) or 'ED25519_SHA_512' (<=4096B PAE)."
            )
        if kms_client is None:
            try:
                boto3: Any = importlib.import_module("boto3")
            except ImportError as exc:
                raise ImportError(
                    "Missing optional dependency 'boto3'. Install with: pip install \"silentdrift[kms]\""
                ) from exc
            kms_client = boto3.client("kms", region_name=region_name)

        self._kms = kms_client
        self._kms_key_id = kms_key_id
        self._algorithm = signing_algorithm
        pub_resp = self._kms.get_public_key(KeyId=kms_key_id)
        spki_der = bytes(pub_resp["PublicKey"])
        self._key_id = hashlib.sha256(spki_der).hexdigest()[:16]

    @property
    def key_id(self) -> str:
        return self._key_id

    @property
    def algorithm(self) -> str:
        return self._algorithm

    def sign(self, pae_bytes: bytes) -> bytes:
        if self._algorithm == "ED25519_SHA_512":
            if len(pae_bytes) > AWS_KMS_RAW_MAX_BYTES:
                raise ValueError(
                    f"AWS KMS ED25519_SHA_512 requires MessageType='RAW' with <= {AWS_KMS_RAW_MAX_BYTES} bytes "
                    f"(got {len(pae_bytes):,d} bytes). Use signing_algorithm='ECDSA_SHA_256' for large manifests."
                )
            resp = self._kms.sign(
                KeyId=self._kms_key_id,
                Message=pae_bytes,
                MessageType="RAW",
                SigningAlgorithm="ED25519_SHA_512",
            )
            return bytes(resp["Signature"])

        digest = hashlib.sha256(pae_bytes).digest()
        resp = self._kms.sign(
            KeyId=self._kms_key_id,
            Message=digest,
            MessageType="DIGEST",
            SigningAlgorithm="ECDSA_SHA_256",
        )
        return bytes(resp["Signature"])
