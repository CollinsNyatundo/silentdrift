"""Parameterized SQLite WAL audit receipt and hashed API-key store with atomic migrations."""

from __future__ import annotations

import contextlib
import datetime
import hashlib
import hmac
import json
import secrets
import sqlite3
import uuid
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from silentdrift.firewall import FirewallReceipt

LATEST_SCHEMA_VERSION = 1

_BASE_DDL_STATEMENTS: tuple[str, ...] = (
    """
    CREATE TABLE IF NOT EXISTS api_keys (
        key_id TEXT PRIMARY KEY,
        key_prefix TEXT NOT NULL UNIQUE,
        key_hash TEXT NOT NULL UNIQUE,
        scopes TEXT NOT NULL,
        is_active INTEGER NOT NULL DEFAULT 1,
        created_at TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS audit_receipts (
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
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_receipts_created ON audit_receipts(created_at DESC)",
    "CREATE INDEX IF NOT EXISTS idx_receipts_owner ON audit_receipts(actor_key_prefix)",
)

_MIGRATIONS: dict[int, tuple[str, ...]] = {
    1: (
        "ALTER TABLE audit_receipts ADD COLUMN schema_version TEXT NOT NULL DEFAULT '0.4.0'",
        "ALTER TABLE audit_receipts ADD COLUMN attestation_json TEXT",
        "ALTER TABLE audit_receipts ADD COLUMN baseline_sha256 TEXT",
        "ALTER TABLE audit_receipts ADD COLUMN tainted INTEGER NOT NULL DEFAULT 0",
    ),
}


@dataclass(frozen=True)
class AuthenticatedCaller:
    key_id: str
    key_prefix: str
    scopes: frozenset[str]


class AuditStore:
    """Append-only receipt store and hashed API key store (zero plaintext secrets)."""

    def __init__(self, db_path: Path | str) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    @contextlib.contextmanager
    def _connect(
        self,
        *,
        isolation_level: Literal["DEFERRED", "IMMEDIATE", "EXCLUSIVE"] | None = "DEFERRED",
    ) -> Iterator[sqlite3.Connection]:
        con = sqlite3.connect(str(self.db_path), timeout=10.0, isolation_level=isolation_level)
        con.row_factory = sqlite3.Row
        try:
            con.execute("PRAGMA foreign_keys=ON;")
            if isolation_level is None:
                yield con
            else:
                with con:
                    yield con
        finally:
            con.close()

    def _init_schema(self) -> None:
        with self._connect(isolation_level=None) as con:
            con.execute("PRAGMA journal_mode=WAL;")
            con.execute("BEGIN IMMEDIATE")
            try:
                for stmt in _BASE_DDL_STATEMENTS:
                    con.execute(stmt)
                row = con.execute("PRAGMA user_version").fetchone()
                current_version = int(row[0]) if row is not None else 0
                for target_version in sorted(_MIGRATIONS):
                    if current_version < target_version:
                        for ddl in _MIGRATIONS[target_version]:
                            con.execute(ddl)
                        con.execute(f"PRAGMA user_version = {target_version}")
                        current_version = target_version
                con.execute("COMMIT")
            except Exception:
                if con.in_transaction:
                    con.execute("ROLLBACK")
                raise

    @staticmethod
    def hash_api_key(raw_key: str) -> str:
        return hashlib.sha256(raw_key.encode("utf-8")).hexdigest()

    def create_api_key(self, scopes: list[str]) -> tuple[str, str]:
        """Create a high-entropy API key, store only its SHA-256 hash, return (raw_key, key_prefix)."""
        raw_key = f"sd_{secrets.token_urlsafe(32)}"
        key_prefix = raw_key[:11]
        key_hash = self.hash_api_key(raw_key)
        key_id = str(uuid.uuid4())
        now = datetime.datetime.now(datetime.timezone.utc).isoformat()
        scope_str = ",".join(sorted(set(scopes)))
        with self._connect() as con:
            con.execute(
                "INSERT INTO api_keys (key_id, key_prefix, key_hash, scopes, is_active, created_at) VALUES (?, ?, ?, ?, 1, ?)",
                (key_id, key_prefix, key_hash, scope_str, now),
            )
        return raw_key, key_prefix

    def revoke_api_key(self, key_prefix: str) -> None:
        with self._connect() as con:
            con.execute("UPDATE api_keys SET is_active = 0 WHERE key_prefix = ?", (key_prefix,))

    def authenticate_key(self, raw_key: str) -> AuthenticatedCaller | None:
        if not raw_key or len(raw_key) < 16:
            return None
        candidate_hash = self.hash_api_key(raw_key)
        with self._connect() as con:
            row = con.execute(
                "SELECT key_id, key_prefix, key_hash, scopes, is_active FROM api_keys WHERE key_hash = ?",
                (candidate_hash,),
            ).fetchone()
        if row is None or int(row["is_active"]) != 1:
            return None
        if not hmac.compare_digest(str(row["key_hash"]), candidate_hash):
            return None
        scopes = frozenset(s.strip() for s in str(row["scopes"]).split(",") if s.strip())
        return AuthenticatedCaller(
            key_id=str(row["key_id"]),
            key_prefix=str(row["key_prefix"]),
            scopes=scopes,
        )

    def save_receipt(
        self,
        receipt: FirewallReceipt,
        attestation_json: str | None = None,
        baseline_sha256: str | None = None,
    ) -> None:
        with self._connect() as con:
            con.execute(
                """
                INSERT INTO audit_receipts (
                    receipt_id, created_at, actor_key_prefix, dataset_name,
                    input_sha256, row_count, adjudication_tier, authenticity_score,
                    findings_json, receipt_sha256, schema_version, attestation_json,
                    baseline_sha256, tainted
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    receipt.receipt_id,
                    receipt.created_at_utc,
                    receipt.actor_key_prefix,
                    receipt.dataset_name,
                    receipt.input_sha256,
                    receipt.row_count,
                    receipt.adjudication_tier,
                    receipt.authenticity_score,
                    json.dumps([f.__dict__ for f in receipt.findings]),
                    receipt.receipt_sha256,
                    receipt.schema_version,
                    attestation_json,
                    baseline_sha256,
                    int(receipt.tainted),
                ),
            )

    def get_receipt_for_caller(
        self, receipt_id: str, caller: AuthenticatedCaller
    ) -> dict[str, Any] | None:
        """Enforce BOLA/IDOR ownership: caller only sees own receipts unless admin:read."""
        with self._connect() as con:
            row = con.execute(
                "SELECT * FROM audit_receipts WHERE receipt_id = ?",
                (receipt_id,),
            ).fetchone()
        if row is None:
            return None
        if "admin:read" not in caller.scopes and str(row["actor_key_prefix"]) != caller.key_prefix:
            return None
        return {
            "receipt_id": str(row["receipt_id"]),
            "created_at_utc": str(row["created_at"]),
            "actor_key_prefix": str(row["actor_key_prefix"]),
            "dataset_name": str(row["dataset_name"]),
            "input_sha256": str(row["input_sha256"]),
            "row_count": int(row["row_count"]),
            "adjudication_tier": str(row["adjudication_tier"]),
            "authenticity_score": float(row["authenticity_score"]),
            "findings": json.loads(str(row["findings_json"])),
            "receipt_sha256": str(row["receipt_sha256"]),
            "schema_version": str(row["schema_version"]),
            "attestation_json": row["attestation_json"],
            "baseline_sha256": row["baseline_sha256"],
            "tainted": bool(row["tainted"]),
        }
