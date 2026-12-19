"""Regression tests for the v2.5.0 API input hardening (body cap, JSON inference, rate limiter, DNS rebinding)."""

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
from starlette.applications import Starlette
from starlette.routing import Mount

from silentdrift._records import LossyRecordsError, value_kept
from silentdrift.api.app import (
    MAX_UPLOAD_BYTES,
    MULTIPART_OVERHEAD_BYTES,
    SlidingWindowRateLimiter,
    _route_path,
    create_app,
)
from silentdrift.integrations.pipeline_adapter import dlt_validate_resource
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


_BOUNDARY = "sdboundary"
_MULTIPART_HEAD = (
    f"--{_BOUNDARY}\r\nContent-Disposition: form-data; name=\"dataset_name\"\r\n\r\nok\r\n"
    f"--{_BOUNDARY}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.csv\"\r\n"
    "Content-Type: text/csv\r\n\r\n"
).encode()
_OVER_EVERY_CAP = MAX_UPLOAD_BYTES + MULTIPART_OVERHEAD_BYTES + 1024 * 1024


def _oversized_body(route: str, declared: bool) -> Any:
    head = _MULTIPART_HEAD if route == "/v1/validate" else b""
    if declared:
        return head + b" " * _OVER_EVERY_CAP

    def gen() -> Iterator[bytes]:
        yield head
        yield from _chunks(_OVER_EVERY_CAP)

    return gen()


# Value: protects=each route's 413 body keeps the key and message it returned before this release;
# fails_when=the middleware or the mid-stream handler answers with a different key or message; why_new=other
# cap tests check only the status code; seam=none; no_claim=413s raised by the routes' own row-count checks
@pytest.mark.parametrize("declared", [True, False], ids=["content-length", "chunked"])
@pytest.mark.parametrize(
    ("route", "content_type", "expected"),
    [
        ("/v1/validate/json", "application/json", {"error": "JSON payload exceeds 10 MB limit."}),
        ("/v1/validate", f"multipart/form-data; boundary={_BOUNDARY}", {"detail": "Uploaded CSV exceeds 10 MB limit."}),
    ],
    ids=["json", "upload"],
)
def test_413_body_matches_each_routes_previous_contract(
    tmp_path: Path, route: str, content_type: str, expected: dict[str, str], declared: bool
) -> None:
    client, key = _client(tmp_path)
    r = client.post(
        route, headers={"X-API-Key": key, "Content-Type": content_type}, content=_oversized_body(route, declared)
    )
    assert r.status_code == 413
    assert r.json() == expected
    assert r.headers["X-Content-Type-Options"] == "nosniff"


# Value: protects=the exact 10 MB JSON cap still applies when the API is mounted under a path prefix;
# fails_when=caps are matched on the raw path, so a prefix falls back to the 64 KB larger general cap;
# why_new=other cap tests call the app at its root; seam=none; no_claim=proxies that rewrite paths themselves
@pytest.mark.parametrize("declared", [True, False], ids=["content-length", "chunked"])
def test_json_cap_holds_under_a_mount_prefix(tmp_path: Path, declared: bool) -> None:
    client, key = _client(tmp_path)
    parent = TestClient(Starlette(routes=[Mount("/sd", app=client.app)]), raise_server_exceptions=False)
    size = MAX_UPLOAD_BYTES + 1024  # over the JSON cap, under the general cap
    body: Any = b" " * size if declared else _chunks(size)
    r = parent.post(
        "/sd/v1/validate/json", headers={"X-API-Key": key, "Content-Type": "application/json"}, content=body
    )
    assert r.status_code == 413, r.text
    assert r.json() == {"error": "JSON payload exceeds 10 MB limit."}


@pytest.mark.parametrize(
    ("path", "root_path", "expected"),
    [
        ("/sd/v1/validate/json", "/sd", "/v1/validate/json"),
        ("/v1/validate/json", "/sd", "/v1/validate/json"),  # proxy already stripped the prefix
        ("/sdx/v1/validate/json", "/sd", "/sdx/v1/validate/json"),  # prefix must end at a path segment
        ("/sd", "/sd", "/"),
        ("/sd/v1/validate/json", "/sd/", "/v1/validate/json"),  # trailing slash on root_path
        ("/v1/validate/json", "/", "/v1/validate/json"),
        ("/v1/validate/json", "", "/v1/validate/json"),
    ],
)
def test_route_path_strips_only_a_whole_root_prefix(path: str, root_path: str, expected: str) -> None:
    assert _route_path({"path": path, "root_path": root_path}) == expected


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


# Value: protects=nested values that Polars rewrites during type unification are refused, not audited;
# fails_when=the lossless check compares only top-level nulls; why_new=mixed-type test covers top-level columns
# only; seam=none; no_claim=coercion inside the drift audit itself
@pytest.mark.parametrize(
    "records",
    [
        [{"a": {"x": 1}}] * 3 + [{"a": {"x": {"y": 1}}}],  # struct field int nulled by later object
        [{"a": [1, 2]}] * 3 + [{"a": [{"k": 1}]}],  # list of ints rewritten as list of structs
    ],
    ids=["struct-field-nulled", "list-items-rewritten"],
)
def test_json_batch_nested_coercion_fails_loudly(tmp_path: Path, records: list[dict[str, Any]]) -> None:
    client, key = _client(tmp_path)
    r = client.post(
        "/v1/validate/json",
        headers={"X-API-Key": key},
        json={"dataset_name": "nested", "records": records},
    )
    assert r.status_code == 400, r.text


def _nested(depth: int) -> Any:
    value: Any = 1
    for _ in range(depth):
        value = [value]
    return value


# Value: protects=deeply nested JSON is a 400 before Polars or the lossless check can overflow a stack;
# fails_when=the nesting-depth guard is removed or runs after the frame is built; why_new=no test sends deep
# nesting; seam=none; no_claim=depths near 800, which crash Polars natively (not sent: it would kill pytest)
@pytest.mark.parametrize(("depth", "expected"), [(31, 200), (500, 400)])
def test_json_batch_nesting_depth_is_bounded(tmp_path: Path, depth: int, expected: int) -> None:
    client, key = _client(tmp_path)
    r = client.post(
        "/v1/validate/json",
        headers={"X-API-Key": key},
        json={"dataset_name": "deep", "records": [{"a": _nested(depth)}]},
    )
    assert r.status_code == expected, r.text


# Value: protects=the nested-value comparator accepts kept values and rejects every rewrite shape;
# fails_when=a branch of value_kept is inverted or dropped; why_new=the endpoint tests reach only two
# shapes; seam=none (module-level helper used by the endpoint); no_claim=which shapes Polars actually produces
@pytest.mark.parametrize(
    ("orig", "out", "kept"),
    [
        ({"x": 1}, {"x": 1, "y": None}, True),  # field added from another row stays null
        ({"x": 1}, {"x": 1, "y": 2}, False),  # added field carries a value this row never had
        ({"x": 1}, [1], False),
        ([1, 2], [1], False),  # length changed
        ([1, 2], (1, 2), False),
        (float("nan"), float("nan"), True),
        (1, 1.0, True),
        (1, "1", True),  # scalar carried as text
        ("a", "b", False),
        (1, None, False),
        (None, 0, False),
        (True, "true", True),  # bool carried as Polars text
        (True, "1", False),
        (1, "01", False),  # text that reads differently is not the same value
        (0.1, "0.1", True),
        (1e20, "100000000000000000000", True),
        (0.5, "x", False),
        (2**53 + 1, 9007199254740992.0, False),  # integer precision lost in a Float64 column
    ],
)
def test_nested_value_comparator(orig: Any, out: Any, kept: bool) -> None:
    assert value_kept(orig, out) is kept


# Value: protects=JSON integers that lose precision in a Float64 column are refused, and faithful text is kept;
# fails_when=float or mixed-text columns are not compared against the input; why_new=the nested tests cover struct
# and list columns only; seam=none; no_claim=precision inside the drift detectors
@pytest.mark.parametrize(
    ("records", "expected"),
    [
        ([{"a": 2**53 + 1}, {"a": 0.5}], 400),  # 9007199254740993 would audit as ...992
        ([{"a": 1}, {"a": "x"}, {"a": True}, {"a": 0.1}], 200),  # read back as '1', 'x', 'true', '0.1'
    ],
    ids=["float-precision-lost", "faithful-text-kept"],
)
def test_json_batch_scalar_coercion(tmp_path: Path, records: list[dict[str, Any]], expected: int) -> None:
    client, key = _client(tmp_path)
    r = client.post(
        "/v1/validate/json",
        headers={"X-API-Key": key},
        json={"dataset_name": "scalars", "records": records},
    )
    assert r.status_code == expected, r.text


# Value: protects=the dlt adapter refuses records Polars would null or rewrite, before the batch is yielded for
# load; fails_when=the adapter builds the frame with strict=False or skips the lossless check; why_new=existing dlt
# tests feed only clean or quarantine-worthy rows; seam=none; no_claim=dlt's own type handling at load time
@pytest.mark.parametrize(
    "records",
    [
        [{"a": {"x": 1}}] * 3 + [{"a": {"x": {"y": 1}}}],
        [{"a": 1}, {"a": {"k": 1}}],  # strict=False nulled the int silently
        [{"a": 2**53 + 1}, {"a": 0.5}],
        [{"a": _nested(500)}],
    ],
    ids=["struct-field-nulled", "scalar-nulled", "float-precision-lost", "too-deep"],
)
def test_dlt_adapter_refuses_lossy_records(records: list[dict[str, Any]]) -> None:
    with pytest.raises(LossyRecordsError):
        list(dlt_validate_resource(records, dataset_name="lossy", raise_on_refusal=False))


def test_dlt_adapter_keeps_late_columns() -> None:
    rows: list[dict[str, Any]] = [{"Order_ID": str(1000 + i), "Price_Each": "9.99"} for i in range(150)]
    rows.append({"Order_ID": "2000", "Price_Each": "9.99", "late": "x"})
    yielded = list(dlt_validate_resource(rows, dataset_name="late", raise_on_refusal=False))
    assert yielded == rows


# Value: protects=a JSON batch with explicit nulls and missing keys is accepted, not refused as lossy;
# fails_when=the lossless check miscounts explicit nulls or missing keys; why_new=other JSON tests send no
# null values; seam=none; no_claim=null-handling inside the drift audit itself
def test_json_batch_with_explicit_nulls_and_missing_keys_is_accepted(tmp_path: Path) -> None:
    client, key = _client(tmp_path)
    records: list[dict[str, Any]] = [{"sku": f"S{i}", "note": None if i % 3 == 0 else "ok"} for i in range(120)]
    records += [{"sku": "S-no-note"}, {"sku": "S-empty", "note": None, "flag": None}]
    r = client.post(
        "/v1/validate/json",
        headers={"X-API-Key": key},
        json={"dataset_name": "nulls", "records": records},
    )
    assert r.status_code == 200, r.text
    assert r.json()["row_count"] == 122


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


# Value: protects=keys whose window has expired are evicted before any live key; fails_when=the expiry sweep in
# _evict is removed or inverted, so stale keys fill the table; why_new=other limiter tests run inside one window;
# seam=none; no_claim=wall-clock behavior (monotonic clock is faked)
def test_rate_limiter_evicts_expired_keys_first(monkeypatch: pytest.MonkeyPatch) -> None:
    clock = [0.0]
    monkeypatch.setattr("silentdrift.api.app.time.monotonic", lambda: clock[0])
    rl = SlidingWindowRateLimiter(max_requests=5, window_seconds=10, max_keys=3)
    for k in ("a", "b", "c"):
        assert rl.check(k)
    clock[0] = 100.0
    assert rl.check("d")
    # a, b and c are all outside the window, so the sweep drops them, not only enough to fit the cap.
    assert list(rl._hits) == ["d"]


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


# Value: protects=IPv6 addresses that carry a private IPv4 (NAT64, IPv4-compatible, 6to4, Teredo, mapped) are
# refused, and ones carrying a public IPv4 still pass; fails_when=the check trusts ipaddress.is_global for IPv6
# transition forms; why_new=other SSRF tests use plain IPv4 or loopback; seam=none; no_claim=operator-chosen NAT64
# prefixes (RFC 6052 network-specific), which no static check can recognise
@pytest.mark.parametrize(
    ("address", "allowed"),
    [
        ("64:ff9b::a9fe:a9fe", False),  # NAT64 of 169.254.169.254 (cloud metadata)
        ("64:ff9b::7f00:1", False),  # NAT64 of 127.0.0.1
        ("64:ff9b::a00:5", False),  # NAT64 of 10.0.0.5
        ("::a9fe:a9fe", False),  # IPv4-compatible 169.254.169.254
        ("::7f00:1", False),  # IPv4-compatible 127.0.0.1
        ("64:ff9b:1::a00:1", False),  # local-use NAT64
        ("2002:a9fe:a9fe::1", False),  # 6to4 of 169.254.169.254
        ("2001:0:4136:e378:8000:63bf:3fff:fdd2", False),  # Teredo
        ("::ffff:10.0.0.1", False),
        ("::1", False),
        ("::", False),
        ("64:ff9b::808:808", True),  # NAT64 of 8.8.8.8
        ("::ffff:8.8.8.8", True),
        ("2606:4700:4700::1111", True),
        ("8.8.8.8", True),
    ],
)
def test_ssrf_check_judges_ipv4_embedded_in_ipv6(address: str, allowed: bool) -> None:
    if allowed:
        _uris._require_public_ip(address, "http://example.test/x")
    else:
        with pytest.raises(ValueError, match="Blocked non-public IP"):
            _uris._require_public_ip(address, "http://example.test/x")
