"""Regression tests for the v2.4.1 follow-up audit (body cap, JSON inference, rate limiter, DNS rebinding)."""

from __future__ import annotations

import asyncio
import json
import socket
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from silentdrift.api.app import MAX_UPLOAD_BYTES, SlidingWindowRateLimiter, create_app
from silentdrift.lakehouse import _uris


def _client(tmp_path: Path) -> tuple[TestClient, str]:
    sc_path = tmp_path / "scorecard.json"
    sc_path.write_text("{}", encoding="utf-8")
    app = create_app(db_path=tmp_path / "audit.db", scorecard_path=sc_path, rate_limit_max=50)
    key, _ = app.state.audit_store.create_api_key(["validate:write", "receipts:read"])
    return TestClient(app, raise_server_exceptions=False), key


def _chunks(total: int, chunk: int = 1024 * 1024) -> Iterator[bytes]:
    sent = 0
    while sent < total:
        n = min(chunk, total - sent)
        sent += n
        yield b" " * n


def test_chunked_json_body_without_content_length_is_capped(tmp_path: Path) -> None:
    """A chunked body (no Content-Length) larger than the cap must get 413, not be buffered whole."""
    client, key = _client(tmp_path)
    r = client.post(
        "/v1/validate/json",
        headers={"X-API-Key": key, "Content-Type": "application/json"},
        content=_chunks(MAX_UPLOAD_BYTES + 2 * 1024 * 1024),
    )
    assert r.status_code == 413


def test_chunked_multipart_body_is_capped(tmp_path: Path) -> None:
    client, key = _client(tmp_path)
    boundary = "sdboundary"
    head = (
        f"--{boundary}\r\nContent-Disposition: form-data; name=\"dataset_name\"\r\n\r\nok\r\n"
        f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.csv\"\r\n"
        "Content-Type: text/csv\r\n\r\n"
    ).encode()

    def body() -> Iterator[bytes]:
        yield head
        yield from _chunks(MAX_UPLOAD_BYTES + 2 * 1024 * 1024)

    r = client.post(
        "/v1/validate",
        headers={"X-API-Key": key, "Content-Type": f"multipart/form-data; boundary={boundary}"},
        content=body(),
    )
    assert r.status_code == 413


def test_oversized_content_length_rejected_fast(tmp_path: Path) -> None:
    client, key = _client(tmp_path)
    payload = json.dumps({"dataset_name": "x", "records": [{"a": "b" * (MAX_UPLOAD_BYTES + 10)}]})
    r = client.post(
        "/v1/validate/json",
        headers={"X-API-Key": key, "Content-Type": "application/json"},
        content=payload,
    )
    assert r.status_code == 413


def test_json_batch_keeps_columns_that_appear_after_row_100(tmp_path: Path) -> None:
    """Records whose keys first appear after Polars' default 100-row inference window must not 400 or vanish."""
    client, key = _client(tmp_path)
    records: list[dict[str, Any]] = [{"order_id": str(100000 + i), "price": "10.00"} for i in range(150)]
    records.append({"order_id": "999999", "price": "10.00", "late_column": "999.989990234375"})
    r = client.post(
        "/v1/validate/json",
        headers={"X-API-Key": key},
        json={"dataset_name": "late_keys", "records": records},
    )
    assert r.status_code == 200, r.text
    assert r.json()["row_count"] == 151


def test_json_batch_mixed_types_fail_loudly(tmp_path: Path) -> None:
    """strict=True: an uncastable mixed-type column is a 400, never a silent null cast."""
    client, key = _client(tmp_path)
    records: list[dict[str, Any]] = [{"amt": i} for i in range(150)] + [{"amt": {"nested": True}}]
    r = client.post(
        "/v1/validate/json",
        headers={"X-API-Key": key},
        json={"dataset_name": "mixed", "records": records},
    )
    assert r.status_code == 400


def test_rate_limiter_table_stays_bounded_and_fast() -> None:
    rl = SlidingWindowRateLimiter(max_requests=5, window_seconds=60, max_keys=1_000)
    t0 = time.perf_counter()
    for i in range(50_000):
        assert rl.check(f"ip:{i}")
    elapsed = time.perf_counter() - t0
    assert len(rl._hits) <= 1_000
    # The old sort-on-every-request path took many seconds here; O(1) eviction finishes quickly.
    assert elapsed < 5.0


def test_rate_limiter_recently_active_key_survives_eviction() -> None:
    rl = SlidingWindowRateLimiter(max_requests=3, window_seconds=60, max_keys=100)
    for _ in range(3):
        assert rl.check("victim")
    for i in range(99):
        rl.check(f"flood:{i}")
    rl.check("victim")  # denied, but refreshes recency
    for i in range(99, 150):
        rl.check(f"flood:{i}")
    # victim was touched more recently than the evicted flood keys, so its history (and limit) survives
    assert len(rl._hits) <= 100
    assert "victim" in rl._hits
    assert not rl.check("victim")


def test_rate_limiter_still_enforces_limit() -> None:
    rl = SlidingWindowRateLimiter(max_requests=2, window_seconds=60)
    assert rl.check("k") and rl.check("k")
    assert not rl.check("k")


def test_resolver_rejects_rebound_private_address(monkeypatch: pytest.MonkeyPatch) -> None:
    """DNS rebinding: an address that turns private at connect time is refused by the aiohttp resolver."""
    aiohttp = pytest.importorskip("aiohttp")
    resolver_cls = _uris._public_only_resolver_cls(aiohttp)

    async def fake_resolve(self: Any, host: str, port: int = 0, family: int = socket.AF_INET) -> Any:
        return [{"hostname": host, "host": "169.254.169.254", "port": port, "family": family, "proto": 0, "flags": 0}]

    monkeypatch.setattr(aiohttp.ThreadedResolver, "resolve", fake_resolve)

    async def run() -> None:
        resolver = resolver_cls()
        with pytest.raises(OSError, match="non-public"):
            await resolver.resolve("rebind.example", 443)

    asyncio.run(run())


def test_resolver_allows_public_address(monkeypatch: pytest.MonkeyPatch) -> None:
    aiohttp = pytest.importorskip("aiohttp")
    resolver_cls = _uris._public_only_resolver_cls(aiohttp)

    async def fake_resolve(self: Any, host: str, port: int = 0, family: int = socket.AF_INET) -> Any:
        return [{"hostname": host, "host": "93.184.215.14", "port": port, "family": family, "proto": 0, "flags": 0}]

    monkeypatch.setattr(aiohttp.ThreadedResolver, "resolve", fake_resolve)

    async def run() -> Any:
        return await resolver_cls().resolve("public.example", 443)

    assert asyncio.run(run())[0]["host"] == "93.184.215.14"


def test_fsspec_open_refuses_loopback_at_connect_time(monkeypatch: pytest.MonkeyPatch) -> None:
    """End to end: even with the pre-flight check skipped, the connect-time resolver refuses loopback."""
    pytest.importorskip("aiohttp")
    pytest.importorskip("fsspec")
    import http.server
    import socketserver
    import threading

    class _Quiet(http.server.SimpleHTTPRequestHandler):
        def log_message(self, *args: Any) -> None:
            pass

    srv = socketserver.TCPServer(("127.0.0.1", 0), _Quiet)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    url = f"http://localhost:{srv.server_address[1]}/README.md"
    checked: list[str] = []
    real_check = _uris._require_public_ip

    def spy(ip_text: str, uri: str) -> None:
        checked.append(ip_text)
        real_check(ip_text, uri)

    monkeypatch.setattr(_uris, "_require_public_ip", spy)
    try:
        with pytest.raises(Exception):
            _uris._open_via_fsspec(url)
        assert checked, "connect-time resolver was not used"
    finally:
        srv.shutdown()
        srv.server_close()


def test_http_opens_use_hardened_client() -> None:
    opts = _uris._harden_http_options({})
    assert opts["allow_redirects"] is False
    assert opts["get_client"] is _uris._ssrf_safe_get_client
