"""Negative Security Tests mapped directly to docs/07-SECURITY-FRAMEWORK.md (75-Vulnerability Handbook)."""

from __future__ import annotations

import sqlite3
from pathlib import Path

from fastapi.testclient import TestClient

from silentdrift.api.app import MAX_UPLOAD_BYTES, create_app


VALID_CSV = (
    b"Order_ID,Product,Quantity_Ordered,Price_Each,Order_Date,Purchase_Address\n"
    b"100001,Laptop,1,999.99,2024-05-01 10:00:00,\"123 Oak St, Austin, TX 78701\"\n"
)


def _setup_client(tmp_path: Path, rate_limit_max: int = 20) -> tuple[TestClient, str, str, str]:
    db_path = tmp_path / "audit.db"
    sc_path = tmp_path / "scorecard.json"
    sc_path.write_text('{"engine_summary":{}}', encoding="utf-8")
    app = create_app(db_path=db_path, scorecard_path=sc_path, rate_limit_max=rate_limit_max, rate_limit_window_s=60)
    store = app.state.audit_store
    key_a, _ = store.create_api_key(["validate:write", "receipts:read"])
    key_b, _ = store.create_api_key(["validate:write", "receipts:read"])
    key_readonly, _ = store.create_api_key(["receipts:read"])
    return TestClient(app), key_a, key_b, key_readonly


def test_unauthenticated_endpoints_fail_closed(tmp_path: Path) -> None:
    """Vuln #03: Missing Authentication on Sensitive Endpoints."""
    client, _, _, _ = _setup_client(tmp_path)
    assert client.get("/v1/health").status_code == 200
    assert client.post("/v1/validate", files={"file": ("a.csv", VALID_CSV)}, data={"dataset_name": "ok"}).status_code == 401
    assert client.get("/v1/receipts/fake-id").status_code == 401
    assert client.get("/v1/benchmark/latest").status_code == 401


def test_missing_scope_returns_403(tmp_path: Path) -> None:
    """Vuln #02 & #73: Broken Function Level Authorization / Missing API Scope Checks."""
    client, _, _, key_ro = _setup_client(tmp_path)
    r = client.post(
        "/v1/validate",
        headers={"X-API-Key": key_ro},
        files={"file": ("a.csv", VALID_CSV)},
        data={"dataset_name": "ok"},
    )
    assert r.status_code == 403


def test_bola_cross_key_receipt_denied(tmp_path: Path) -> None:
    """Vuln #01: Broken Object Level Authorization (IDOR/BOLA)."""
    client, key_a, key_b, _ = _setup_client(tmp_path)
    r_create = client.post(
        "/v1/validate",
        headers={"X-API-Key": key_a},
        files={"file": ("a.csv", VALID_CSV)},
        data={"dataset_name": "tenant_a_batch"},
    )
    assert r_create.status_code == 200
    receipt_id = r_create.json()["receipt_id"]

    # Owner can read
    assert client.get(f"/v1/receipts/{receipt_id}", headers={"X-API-Key": key_a}).status_code == 200
    # Different API key MUST be denied (404 to prevent enumeration)
    assert client.get(f"/v1/receipts/{receipt_id}", headers={"X-API-Key": key_b}).status_code == 404


def test_no_plaintext_keys_stored_in_db(tmp_path: Path) -> None:
    """Vuln #07 & #72: Hard-Coded Secrets / Insecure API Key Storage."""
    _, key_a, _, _ = _setup_client(tmp_path)
    con = sqlite3.connect(str(tmp_path / "audit.db"))
    rows = con.execute("SELECT key_hash, key_prefix FROM api_keys").fetchall()
    con.close()
    assert len(rows) == 3
    for khash, kprefix in rows:
        assert key_a not in khash
        assert key_a not in kprefix
        assert len(khash) == 64  # SHA-256 hex


def test_revoked_key_rejected(tmp_path: Path) -> None:
    """Vuln #72: API Key Revocation."""
    client, key_a, _, _ = _setup_client(tmp_path)
    store = client.app.state.audit_store
    store.revoke_api_key(key_a[:11])
    r = client.get("/v1/receipts/any", headers={"X-API-Key": key_a})
    assert r.status_code == 401


def test_path_traversal_and_sql_injection_rejected(tmp_path: Path) -> None:
    """Vuln #08 & #36: SQL Injection & Path Traversal."""
    client, key_a, _, _ = _setup_client(tmp_path)
    for bad_name in ["../../etc/passwd", "foo; DROP TABLE audit_receipts;--", "a/b\\c"]:
        r = client.post(
            "/v1/validate",
            headers={"X-API-Key": key_a},
            files={"file": ("a.csv", VALID_CSV)},
            data={"dataset_name": bad_name},
        )
        assert r.status_code == 422

    # SQL injection attempt in receipt_id path param returns clean 404
    r_sqli = client.get("/v1/receipts/' OR '1'='1", headers={"X-API-Key": key_a})
    assert r_sqli.status_code == 404


def test_oversized_and_binary_upload_rejected(tmp_path: Path) -> None:
    """Vuln #38, #39 & #46: Unrestricted File Upload / Content-Type Confusion / Resource Exhaustion."""
    client, key_a, _, _ = _setup_client(tmp_path)
    # Binary NUL-byte payload rejected
    r_bin = client.post(
        "/v1/validate",
        headers={"X-API-Key": key_a},
        files={"file": ("evil.exe", b"MZ\x90\x00\x03\x00\x00\x00")},
        data={"dataset_name": "bin_test"},
    )
    assert r_bin.status_code == 400

    # Oversized >10MB upload rejected with 413
    big_payload = b"a" * (MAX_UPLOAD_BYTES + 10)
    r_big = client.post(
        "/v1/validate",
        headers={"X-API-Key": key_a},
        files={"file": ("big.csv", big_payload)},
        data={"dataset_name": "big_test"},
    )
    assert r_big.status_code == 413


def test_api_key_in_query_rejected_and_security_headers_present(tmp_path: Path) -> None:
    """Vuln #31, #32, #33, #49, #53: Credentials in URLs, CORS, CSP & Security Headers."""
    client, key_a, _, _ = _setup_client(tmp_path)
    r_q = client.get(f"/v1/health?api_key={key_a}")
    assert r_q.status_code == 400

    r_ok = client.get("/v1/health", headers={"Origin": "https://evil-attacker.example"})
    assert r_ok.status_code == 200
    assert r_ok.headers.get("X-Content-Type-Options") == "nosniff"
    assert r_ok.headers.get("X-Frame-Options") == "DENY"
    assert "frame-ancestors 'none'" in r_ok.headers.get("Content-Security-Policy", "")
    assert r_ok.headers.get("Access-Control-Allow-Origin") is None


def test_rate_limiting_enforces_429(tmp_path: Path) -> None:
    """Vuln #45: Missing Rate Limiting on Sensitive APIs."""
    client, key_a, _, _ = _setup_client(tmp_path, rate_limit_max=3)
    for _ in range(3):
        r = client.get("/v1/receipts/nonexistent", headers={"X-API-Key": key_a})
        assert r.status_code == 404
    r_429 = client.get("/v1/receipts/nonexistent", headers={"X-API-Key": key_a})
    assert r_429.status_code == 429
    assert "Retry-After" in r_429.headers
