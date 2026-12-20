"""Tests for v2.6.0 commercial license verification (Polar keys, cache, offline SD1 tokens, CLI stamping)."""

from __future__ import annotations

import base64
import json
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from silentdrift import licensing
from silentdrift.licensing import (
    CACHE_TTL_S,
    MODE_COMMERCIAL,
    MODE_ENTERPRISE,
    MODE_INVALID,
    MODE_NONCOMMERCIAL,
    MODE_OFFLINE,
    MODE_TEAM,
    OFFLINE_GRACE_S,
    LicenseConfigError,
    fingerprint,
    resolve_license,
)

ORG_ID = "11111111-1111-4111-8111-111111111111"
TEAM_BENEFIT = "22222222-2222-4222-8222-222222222222"
ENT_BENEFIT = "33333333-3333-4333-8333-333333333333"
KEY = "SD-1C285B2D-6CE6-4BC7-B8BE-ADB6A7E304DA"
NOW = 1_800_000_000.0


@pytest.fixture(autouse=True)
def _configured(monkeypatch: pytest.MonkeyPatch, request: pytest.FixtureRequest) -> Iterator[None]:
    if request.node.name != "test_release_licensing_config_sanity":
        monkeypatch.setattr(licensing, "POLAR_ORGANIZATION_ID", ORG_ID)
        monkeypatch.setattr(licensing, "BENEFIT_TIERS", {TEAM_BENEFIT: MODE_TEAM, ENT_BENEFIT: MODE_ENTERPRISE})
    monkeypatch.delenv("SILENTDRIFT_LICENSE_KEY", raising=False)
    licensing.set_current_license(None)
    yield
    licensing.set_current_license(None)


def _polar_body(benefit_id: str = TEAM_BENEFIT, **overrides: Any) -> dict[str, Any]:
    """A 200 body shaped like Polar's 2026-10 reference, including the customer data we must never store."""
    body: dict[str, Any] = {
        "id": "lk_1",
        "organization_id": ORG_ID,
        "customer_id": "cus_1",
        "customer": {
            "email": "buyer@example.com",
            "name": "Jane Buyer",
            "billing_name": "Acme Ltd",
            "billing_address": {"line1": "1 Main St", "city": "Nairobi", "country": "KE"},
            "tax_id": ["KE123456"],
            "external_id": "usr_42",
        },
        "member": {"email": "seat@example.com"},
        "benefit_id": benefit_id,
        "key": KEY,
        "display_key": "****-E304DA",
        "status": "granted",
        "expires_at": None,
        "validations": 3,
    }
    body.update(overrides)
    return body


class FakeTransport:
    """Records calls and replays scripted (status, headers, body) responses or raises an exception."""

    def __init__(self, *responses: tuple[int, dict[str, str], Any] | BaseException) -> None:
        self.responses = list(responses)
        self.calls: list[dict[str, Any]] = []

    def __call__(self, url: str, body: bytes, headers: dict[str, str], timeout: float) -> tuple[int, dict[str, str], bytes]:
        self.calls.append({"url": url, "body": json.loads(body), "headers": headers, "timeout": timeout})
        item = self.responses.pop(0)
        if isinstance(item, BaseException):
            raise item
        status, resp_headers, payload = item
        raw = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
        return status, resp_headers, raw


def _resolve(key: str | None, tmp_path: Path, transport: FakeTransport | None = None, **kw: Any) -> licensing.LicenseStatus:
    return resolve_license(
        key,
        cache_dir=tmp_path / "cache",
        transport=transport or FakeTransport(),
        now=kw.pop("now", NOW),
        sleep=lambda _s: None,
        **kw,
    )


def _seed_cache(tmp_path: Path, checked_at: float, mode: str = MODE_TEAM) -> None:
    status = _resolve(KEY, tmp_path, FakeTransport((200, {}, _polar_body())), now=checked_at)
    assert status.mode == MODE_TEAM
    if mode != MODE_TEAM:
        path = next((tmp_path / "cache").glob("*.json"))
        entry = json.loads(path.read_text())
        entry["mode"] = mode
        path.write_text(json.dumps(entry))


# --- Polar responses -------------------------------------------------------------------------


def test_no_key_is_noncommercial_without_network(tmp_path: Path) -> None:
    transport = FakeTransport()
    status = _resolve(None, tmp_path, transport)
    assert status.mode == MODE_NONCOMMERCIAL
    assert not status.commercial
    assert transport.calls == []


def test_team_and_enterprise_benefits_map_to_tiers(tmp_path: Path) -> None:
    team = _resolve(KEY, tmp_path / "a", FakeTransport((200, {}, _polar_body(TEAM_BENEFIT))))
    ent = _resolve(KEY, tmp_path / "b", FakeTransport((200, {}, _polar_body(ENT_BENEFIT))))
    assert team.mode == MODE_TEAM and team.commercial and team.source == "polar"
    assert ent.mode == MODE_ENTERPRISE and ent.benefit_id == ENT_BENEFIT


def test_unmapped_benefit_is_plain_commercial(tmp_path: Path) -> None:
    status = _resolve(KEY, tmp_path, FakeTransport((200, {}, _polar_body("44444444-4444-4444-8444-444444444444"))))
    assert status.mode == MODE_COMMERCIAL and status.commercial


def test_request_is_pinned_to_org_and_sends_no_usage_increment(tmp_path: Path) -> None:
    transport = FakeTransport((200, {}, _polar_body()))
    _resolve(KEY, tmp_path, transport)
    call = transport.calls[0]
    assert call["url"] == licensing.POLAR_VALIDATE_URL
    assert call["body"] == {"key": KEY, "organization_id": ORG_ID}
    assert call["headers"]["Content-Type"] == "application/json"


def test_response_for_another_org_is_rejected(tmp_path: Path) -> None:
    body = _polar_body(organization_id="99999999-9999-4999-8999-999999999999")
    status = _resolve(KEY, tmp_path, FakeTransport((200, {}, body)))
    assert status.mode == MODE_INVALID


def test_404_is_invalid_and_not_retried(tmp_path: Path) -> None:
    transport = FakeTransport((404, {}, {"error": "ResourceNotFound", "detail": "License key not found"}))
    status = _resolve(KEY, tmp_path, transport)
    assert status.mode == MODE_INVALID
    assert len(transport.calls) == 1


def test_404_drops_a_previously_cached_verification(tmp_path: Path) -> None:
    _seed_cache(tmp_path, checked_at=NOW - CACHE_TTL_S - 10)
    status = _resolve(KEY, tmp_path, FakeTransport((404, {}, {"error": "ResourceNotFound"})))
    assert status.mode == MODE_INVALID
    assert list((tmp_path / "cache").glob("*.json")) == []


def test_422_is_our_bug_and_raises(tmp_path: Path) -> None:
    with pytest.raises(LicenseConfigError, match="422"):
        _resolve(KEY, tmp_path, FakeTransport((422, {}, {"detail": [{"msg": "bad"}]})))


def test_429_honours_retry_after_once_then_succeeds(tmp_path: Path) -> None:
    slept: list[float] = []
    transport = FakeTransport((429, {"Retry-After": "2"}, b""), (200, {}, _polar_body()))
    status = resolve_license(KEY, cache_dir=tmp_path, transport=transport, now=NOW, sleep=slept.append)
    assert status.mode == MODE_TEAM
    assert slept == [2.0]
    assert len(transport.calls) == 2


def test_429_with_long_retry_after_does_not_wait(tmp_path: Path) -> None:
    slept: list[float] = []
    transport = FakeTransport((429, {"Retry-After": "60"}, b""))
    status = resolve_license(KEY, cache_dir=tmp_path, transport=transport, now=NOW, sleep=slept.append)
    assert slept == []
    assert status.mode == MODE_NONCOMMERCIAL
    assert "never verified" in status.detail


@pytest.mark.parametrize(
    "failure",
    [
        (503, {}, b"down"),
        (400, {}, {"error": "BadRequest"}),
        TimeoutError("timed out"),
        OSError("network unreachable"),
    ],
)
def test_transient_failure_without_prior_verification_is_not_commercial(tmp_path: Path, failure: Any) -> None:
    status = _resolve(KEY, tmp_path, FakeTransport(failure))
    assert status.mode == MODE_NONCOMMERCIAL
    assert not status.commercial


def test_transient_failure_within_grace_is_unverified_offline(tmp_path: Path) -> None:
    _seed_cache(tmp_path, checked_at=NOW - CACHE_TTL_S - 3600)
    status = _resolve(KEY, tmp_path, FakeTransport((503, {}, b"down")))
    assert status.mode == MODE_OFFLINE
    assert status.commercial
    assert status.benefit_id == TEAM_BENEFIT


def test_offline_grace_is_capped(tmp_path: Path) -> None:
    _seed_cache(tmp_path, checked_at=NOW - OFFLINE_GRACE_S - 1)
    status = _resolve(KEY, tmp_path, FakeTransport(OSError("blocked")))
    assert status.mode == MODE_NONCOMMERCIAL
    assert not status.commercial


# --- Cache ------------------------------------------------------------------------------------


def test_fresh_cache_skips_the_network(tmp_path: Path) -> None:
    _seed_cache(tmp_path, checked_at=NOW - 60)
    transport = FakeTransport()
    status = _resolve(KEY, tmp_path, transport)
    assert status.mode == MODE_TEAM and status.source == "cache"
    assert transport.calls == []


def test_cache_for_a_different_key_is_ignored(tmp_path: Path) -> None:
    _seed_cache(tmp_path, checked_at=NOW - 60)
    other = "SD-00000000-0000-4000-8000-000000000000"
    transport = FakeTransport((404, {}, {"error": "ResourceNotFound"}))
    status = _resolve(other, tmp_path, transport)
    assert status.mode == MODE_INVALID
    assert len(transport.calls) == 1


def test_cache_never_holds_the_key_or_customer_data(tmp_path: Path) -> None:
    _seed_cache(tmp_path, checked_at=NOW)
    files = list((tmp_path / "cache").glob("*"))
    assert files
    blob = "".join(p.read_text() for p in files)
    for secret in (KEY, "E304DA", "buyer@example.com", "seat@example.com", "Jane Buyer", "Acme Ltd",
                   "1 Main St", "KE123456", "usr_42", "cus_1"):
        assert secret not in blob
    entry = json.loads(files[0].read_text())
    assert set(entry) <= {"version", "fingerprint", "organization_id", "status", "benefit_id", "mode",
                          "expires_at", "checked_at"}


def test_cache_with_expired_key_is_not_reused(tmp_path: Path) -> None:
    body = _polar_body(expires_at="2027-01-15T00:00:00Z")
    _resolve(KEY, tmp_path, FakeTransport((200, {}, body)), now=NOW - 60)
    after_expiry = 1_800_000_000.0 + 10**8  # far past 2027-01-15
    transport = FakeTransport((404, {}, {"error": "ResourceNotFound"}))
    status = _resolve(KEY, tmp_path, transport, now=after_expiry)
    assert status.mode == MODE_INVALID
    assert len(transport.calls) == 1


def test_corrupt_cache_is_ignored(tmp_path: Path) -> None:
    cache = tmp_path / "cache"
    cache.mkdir()
    (cache / f"{fingerprint(KEY)}.json").write_text("{not json")
    status = _resolve(KEY, tmp_path, FakeTransport((200, {}, _polar_body())))
    assert status.mode == MODE_TEAM


def test_offline_mode_uses_cache_and_never_calls_network(tmp_path: Path) -> None:
    _seed_cache(tmp_path, checked_at=NOW - CACHE_TTL_S - 60)
    transport = FakeTransport()
    status = _resolve(KEY, tmp_path, transport, offline=True)
    assert status.mode == MODE_OFFLINE
    assert transport.calls == []
    empty = _resolve(KEY, tmp_path / "none", FakeTransport(), offline=True)
    assert empty.mode == MODE_NONCOMMERCIAL


def test_unconfigured_build_refuses_key_verification(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(licensing, "POLAR_ORGANIZATION_ID", "")
    with pytest.raises(LicenseConfigError, match="not configured"):
        _resolve(KEY, tmp_path, FakeTransport())


def test_evidence_has_fingerprint_not_key(tmp_path: Path) -> None:
    status = _resolve(KEY, tmp_path, FakeTransport((200, {}, _polar_body())))
    evidence = status.to_evidence()
    assert evidence["mode"] == MODE_TEAM
    assert evidence["key_fingerprint"] == fingerprint(KEY)
    assert evidence["benefit_id"] == TEAM_BENEFIT
    assert KEY not in json.dumps(evidence)


# --- Offline SD1 tokens -------------------------------------------------------------------------


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


@pytest.fixture
def issuer(monkeypatch: pytest.MonkeyPatch) -> Any:
    ed25519 = pytest.importorskip("cryptography.hazmat.primitives.asymmetric.ed25519")
    serialization = pytest.importorskip("cryptography.hazmat.primitives.serialization")
    priv = ed25519.Ed25519PrivateKey.generate()
    raw_pub = priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    monkeypatch.setattr(licensing, "ISSUER_PUBLIC_KEYS", {"k2026": _b64(raw_pub)})
    return priv


def _token(priv: Any, **claims: Any) -> str:
    payload = {"kid": "k2026", "sub": "Acme Ltd", "tier": MODE_ENTERPRISE, "iat": int(NOW) - 60,
               "exp": int(NOW) + 86_400}
    payload.update(claims)
    body = _b64(json.dumps(payload, separators=(",", ":")).encode())
    sig = priv.sign(f"SD1.{body}".encode())
    return f"SD1.{body}.{_b64(sig)}"


def test_valid_sd1_token_is_enterprise_offline(tmp_path: Path, issuer: Any) -> None:
    transport = FakeTransport()
    status = _resolve(_token(issuer), tmp_path, transport)
    assert status.mode == MODE_ENTERPRISE and status.source == "offline_token"
    assert transport.calls == []


def test_sd1_token_tolerates_clock_skew(tmp_path: Path, issuer: Any) -> None:
    status = _resolve(_token(issuer, exp=int(NOW) - 120), tmp_path)
    assert status.mode == MODE_ENTERPRISE


@pytest.mark.parametrize(
    "mutate",
    [
        lambda tok: tok[:-4] + ("AAAA" if not tok.endswith("AAAA") else "BBBB"),  # bad signature
        lambda tok: tok.replace("SD1.", "SD1.x", 1),  # payload tampered
    ],
)
def test_tampered_sd1_token_is_invalid(tmp_path: Path, issuer: Any, mutate: Any) -> None:
    assert _resolve(mutate(_token(issuer)), tmp_path).mode == MODE_INVALID


def test_expired_or_unknown_kid_sd1_token_is_invalid(tmp_path: Path, issuer: Any) -> None:
    assert _resolve(_token(issuer, exp=int(NOW) - 3600), tmp_path).mode == MODE_INVALID
    assert _resolve(_token(issuer, kid="retired"), tmp_path).mode == MODE_INVALID
    assert _resolve(_token(issuer, iat=int(NOW) + 3600), tmp_path).mode == MODE_INVALID
    assert _resolve(_token(issuer, tier="GOD_MODE"), tmp_path).mode == MODE_INVALID


def test_sd1_token_without_crypto_extra_raises(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def _missing() -> Any:
        raise ImportError("cryptography")

    monkeypatch.setattr(licensing, "_load_ed25519", _missing)
    with pytest.raises(LicenseConfigError, match=r"silentdrift\[crypto\]"):
        _resolve("SD1.e30.AAAA", tmp_path)


# --- CLI integration ----------------------------------------------------------------------------


def _csv(tmp_path: Path) -> Path:
    path = tmp_path / "data.csv"
    rows = ["Order_ID,Product,Quantity_Ordered,Price_Each,Order_Date,Purchase_Address"]
    for i in range(60):
        rows.append(f"{1000 + i},Widget,{1 + i % 3},{9.99 + i % 7},2019-0{1 + i % 9}-1{i % 9} 10:15:00,"
                    f"\"{100 + i} Main St, Austin, TX 73301\"")
    path.write_text("\n".join(rows) + "\n", encoding="utf-8")
    return path


@pytest.fixture
def team_license(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    transport = FakeTransport(*[(200, {}, _polar_body())] * 4)
    monkeypatch.setattr(licensing, "_default_transport", transport)
    monkeypatch.setenv("SILENTDRIFT_LICENSE_CACHE_DIR", str(tmp_path / "lcache"))
    monkeypatch.setenv("SILENTDRIFT_LICENSE_KEY", KEY)


def test_cli_ci_gate_stamps_every_output(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, team_license: None,
                                         capsys: pytest.CaptureFixture[str]) -> None:
    from silentdrift.cli import main

    gh_out = tmp_path / "gh_out.txt"
    gh_sum = tmp_path / "gh_sum.md"
    monkeypatch.setenv("GITHUB_OUTPUT", str(gh_out))
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(gh_sum))
    meta = tmp_path / "meta.json"
    rc = main(["ci-gate", str(_csv(tmp_path)), "--no-fail-on-refusal", "--out-metadata", str(meta)])
    assert rc == 0
    printed = json.loads(capsys.readouterr().out)
    assert printed["license"]["mode"] == MODE_TEAM
    assert "license_mode=COMMERCIAL_TEAM" in gh_out.read_text()
    assert "COMMERCIAL_TEAM" in gh_sum.read_text()
    meta_obj = json.loads(meta.read_text())
    assert meta_obj["license"]["mode"] == MODE_TEAM
    assert meta_obj["snapshot_properties"]["silentdrift.license_mode"] == MODE_TEAM
    for blob in (gh_out.read_text(), gh_sum.read_text(), meta.read_text(), json.dumps(printed)):
        assert KEY not in blob


def test_cli_receipt_hash_is_independent_of_license(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                    capsys: pytest.CaptureFixture[str]) -> None:
    from silentdrift.cli import main

    data = _csv(tmp_path)
    monkeypatch.setattr(licensing, "_default_transport", FakeTransport((200, {}, _polar_body())))
    monkeypatch.setenv("SILENTDRIFT_LICENSE_CACHE_DIR", str(tmp_path / "lcache"))

    def _hash_with(env_key: str | None) -> str:
        if env_key:
            monkeypatch.setenv("SILENTDRIFT_LICENSE_KEY", env_key)
        else:
            monkeypatch.delenv("SILENTDRIFT_LICENSE_KEY", raising=False)
        assert main(["validate", str(data), "--name", "fixed"]) == 0
        out = json.loads(capsys.readouterr().out)
        payload = {k: v for k, v in out.items() if k not in {"receipt_id", "created_at_utc", "elapsed_ms",
                                                            "receipt_sha256", "license"}}
        return json.dumps(payload, sort_keys=True)

    assert _hash_with(None) == _hash_with(KEY)


def test_cli_require_commercial_fails_fast_without_license(tmp_path: Path,
                                                           capsys: pytest.CaptureFixture[str]) -> None:
    from silentdrift.cli import EXIT_UNLICENSED, main

    rc = main(["ci-gate", str(_csv(tmp_path)), "--require-commercial"])
    assert rc == EXIT_UNLICENSED == 4
    assert "commercial license" in capsys.readouterr().err.lower()


def test_cli_require_commercial_passes_with_team_key(tmp_path: Path, team_license: None,
                                                     capsys: pytest.CaptureFixture[str]) -> None:
    from silentdrift.cli import main

    assert main(["validate", str(_csv(tmp_path)), "--require-commercial"]) == 0


def test_cli_sd1_without_crypto_exits_78(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from silentdrift.cli import EXIT_CONFIG_MISSING_EXTRA, main

    def _missing() -> Any:
        raise ImportError("cryptography")

    monkeypatch.setattr(licensing, "_load_ed25519", _missing)
    monkeypatch.setenv("SILENTDRIFT_LICENSE_KEY", "SD1.e30.AAAA")
    assert main(["validate", str(_csv(tmp_path))]) == EXIT_CONFIG_MISSING_EXTRA


def test_signed_statement_carries_license_evidence(tmp_path: Path, team_license: None,
                                                   capsys: pytest.CaptureFixture[str]) -> None:
    pytest.importorskip("rfc8785")
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    from silentdrift.cli import main

    key_path = tmp_path / "sign.pem"
    key_path.write_bytes(
        Ed25519PrivateKey.generate().private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        )
    )
    att = tmp_path / "att.json"
    rc = main(["validate", str(_csv(tmp_path)), "--sign-key", str(key_path), "--out-attestation", str(att)])
    assert rc == 0
    envelope = json.loads(att.read_text())
    statement = json.loads(base64.b64decode(envelope["payload"]))
    assert statement["license"]["mode"] == MODE_TEAM
    assert statement["license"]["key_fingerprint"] == fingerprint(KEY)
    assert "license" not in statement["receipt"]


def test_library_signing_without_cli_has_no_license_key(tmp_path: Path) -> None:
    from silentdrift.attestation import build_in_toto_statement
    from silentdrift.firewall import SilentDriftFirewall

    licensing.set_current_license(None)
    import polars as pl

    receipt = SilentDriftFirewall().evaluate_dataframe(pl.read_csv(_csv(tmp_path)), dataset_name="lib")
    stmt = build_in_toto_statement(receipt, audited_files=[], manifest_sha256="0" * 64, schema_hash="s")
    assert "license" not in stmt["predicate"]


def test_api_sidecar_reports_license_mode(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient

    from silentdrift.api.app import create_app

    monkeypatch.setenv("SILENTDRIFT_ENV", "development")
    sc_path = tmp_path / "scorecard.json"
    sc_path.write_text("{}", encoding="utf-8")
    app = create_app(db_path=tmp_path / "audit.db", scorecard_path=sc_path)
    client = TestClient(app)
    raw_key, _ = app.state.audit_store.create_api_key(["validate:write"])
    resp = client.post(
        "/v1/validate",
        headers={"X-API-Key": raw_key},
        files={"file": ("d.csv", _csv(tmp_path).read_bytes(), "text/csv")},
        data={"dataset_name": "d"},
    )
    assert resp.status_code == 200, resp.text
    assert resp.json()["license_mode"] == MODE_NONCOMMERCIAL


def test_resolve_from_env_is_quiet_noop_when_unset(tmp_path: Path) -> None:
    assert licensing.resolve_from_env(cache_dir=tmp_path).mode == MODE_NONCOMMERCIAL


def test_now_default_is_wall_clock(tmp_path: Path) -> None:
    before = time.time()
    status = resolve_license(KEY, cache_dir=tmp_path, transport=FakeTransport((200, {}, _polar_body())),
                             sleep=lambda _s: None)
    assert status.checked_at is not None
    assert before - 1 <= status.checked_at_epoch <= time.time() + 1


def test_stdlib_transport_against_a_local_server() -> None:
    """Exercise the real urllib transport (200 and HTTP-error paths) without touching the internet."""
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer

    seen: list[dict[str, Any]] = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802 - http.server API
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            seen.append(body)
            code = 200 if body["key"] == KEY else 404
            payload = json.dumps(_polar_body() if code == 200 else {"error": "ResourceNotFound"}).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Retry-After", "1")
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, *_args: Any) -> None:
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        url = f"http://127.0.0.1:{server.server_port}/validate"
        headers = {"Content-Type": "application/json"}
        ok = licensing._urllib_transport(url, json.dumps({"key": KEY}).encode(), headers, 5.0)
        missing = licensing._urllib_transport(url, json.dumps({"key": "nope"}).encode(), headers, 5.0)
    finally:
        server.shutdown()
    assert ok[0] == 200 and json.loads(ok[2])["benefit_id"] == TEAM_BENEFIT
    assert missing[0] == 404 and licensing._retry_after(missing[1]) == 1.0
    assert [b["key"] for b in seen] == [KEY, "nope"]


def test_release_licensing_config_sanity() -> None:
    """Validate real shipped Polar IDs, issuer public keys, and version parity (no mocks)."""
    import re
    import tomllib
    import uuid

    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    import silentdrift

    # 1. Polar organization ID and benefit map
    org_uuid = uuid.UUID(licensing.POLAR_ORGANIZATION_ID)
    assert str(org_uuid) == licensing.POLAR_ORGANIZATION_ID
    assert licensing.BENEFIT_TIERS
    valid_modes = {licensing.MODE_TEAM, licensing.MODE_ENTERPRISE, licensing.MODE_COMMERCIAL}
    for benefit_id, mode in licensing.BENEFIT_TIERS.items():
        assert str(uuid.UUID(benefit_id)) == benefit_id
        assert mode in valid_modes

    # 2. Embedded Ed25519 issuer public keys decode to 32 raw bytes
    assert licensing.ISSUER_PUBLIC_KEYS
    for kid, pub_b64 in licensing.ISSUER_PUBLIC_KEYS.items():
        assert kid.strip() == kid and len(kid) > 0
        raw = licensing._b64decode(pub_b64)
        assert len(raw) == 32
        Ed25519PublicKey.from_public_bytes(raw)

    # 3. Version parity across VERSION, pyproject.toml, and package __version__
    root = Path(__file__).resolve().parents[1]
    ver_file = (root / "VERSION").read_text(encoding="utf-8").strip()
    pyproject = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))
    assert ver_file == pyproject["project"]["version"] == silentdrift.__version__
    assert re.fullmatch(r"\d+\.\d+\.\d+", ver_file)


def test_action_manifest_has_no_invalid_expressions() -> None:
    """Catch GitHub Actions template traps in action.yml that actionlint skips for composite metadata."""
    import re

    root = Path(__file__).resolve().parents[1]
    action_text = (root / "action.yml").read_text(encoding="utf-8")

    # GitHub evaluates ${{ ... }} even inside description strings, where steps/secrets are invalid.
    for lineno, line in enumerate(action_text.splitlines(), start=1):
        stripped = line.lstrip()
        if stripped.startswith(("description:", "name:")):
            assert "${{" not in line, f"action.yml:{lineno} must not contain ${{{{ }}}} in {stripped}"

    # Composite actions cannot access the `secrets` context directly.
    for expr in re.findall(r"\$\{\{(.*?)\}\}", action_text, flags=re.DOTALL):
        assert "secrets." not in expr, f"action.yml expression must not reference secrets: {expr!r}"
