"""Hardened FastAPI sidecar implementing docs/07-SECURITY-FRAMEWORK.md."""

from __future__ import annotations

import importlib
import json
import logging
import math
import os
import re
import threading
import time
import uuid
from collections import OrderedDict, deque
from pathlib import Path
from typing import Any, NamedTuple

import polars as pl
from fastapi import Depends, FastAPI, File, Form, Header, HTTPException, Request, UploadFile, status
from fastapi.concurrency import run_in_threadpool
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, PlainTextResponse
from pydantic import BaseModel, ConfigDict

from silentdrift import __version__
from silentdrift.firewall import TIER_3_HARD_REFUSAL, SilentDriftFirewall
from silentdrift.observability import SilentDriftMetrics
from silentdrift.storage import AuditStore, AuthenticatedCaller

MAX_UPLOAD_BYTES = 10 * 1024 * 1024  # 10 MB hard ceiling (Vuln #38, #46)
MULTIPART_OVERHEAD_BYTES = 64 * 1024  # room for multipart boundaries and form fields around the file
MAX_JSON_NESTING_DEPTH = 32  # deeper JSON crashes Polars' native stack; real tabular records stay far below
MAX_SYNC_ROWS = 250_000              # 250k row hard ceiling per sync API call (Vuln #46)
DATASET_NAME_RE = re.compile(r"^[a-zA-Z0-9._-]{1,128}$")

logger = logging.getLogger("silentdrift.api")


class _RedactingFormatter(logging.Formatter):
    _SECRET_RE = re.compile(r"(sd_[A-Za-z0-9_-]{12,}|Bearer\s+\S+)", re.IGNORECASE)

    def format(self, record: logging.LogRecord) -> str:
        raw_msg = record.getMessage()
        safe_msg = self._SECRET_RE.sub("[REDACTED]", raw_msg)
        payload = {
            "ts": self.formatTime(record, self.datefmt),
            "level": record.levelname,
            "msg": safe_msg,
        }
        return json.dumps(payload, ensure_ascii=True)


if not logger.handlers:
    _handler = logging.StreamHandler()
    _handler.setFormatter(_RedactingFormatter())
    logger.addHandler(_handler)
    logger.setLevel(logging.INFO)


class FindingDTO(BaseModel):
    model_config = ConfigDict(extra="forbid")
    detector: str
    category: str
    severity: str
    triggered: bool
    metric_value: float
    threshold: float
    summary: str
    affected_rows: int


class ValidationReceiptDTO(BaseModel):
    model_config = ConfigDict(extra="forbid")
    receipt_id: str
    created_at_utc: str
    actor_key_prefix: str
    dataset_name: str
    input_sha256: str
    row_count: int
    adjudication_tier: str
    authenticity_score: float
    findings: list[FindingDTO]
    receipt_sha256: str
    schema_version: str = "0.4.0"
    attestation_json: str | None = None
    baseline_sha256: str | None = None
    tainted: bool = False


class JsonBatchValidateRequest(BaseModel):
    """Strict DTO rejecting mass-assignment or client-supplied role/scope/tier fields (Vuln #04, #41)."""

    model_config = ConfigDict(extra="forbid")
    dataset_name: str
    records: list[dict[str, Any]]
    strict_http: bool = False


class HealthDTO(BaseModel):
    model_config = ConfigDict(extra="forbid")
    status: str
    version: str


class BodyCap(NamedTuple):
    """A request-body byte limit plus the 413 body a route has always returned (key and message)."""

    max_bytes: int
    error_key: str
    message: str

    def response(self) -> JSONResponse:
        return JSONResponse(status_code=status.HTTP_413_CONTENT_TOO_LARGE, content={self.error_key: self.message})


class _BodyTooLarge(HTTPException):
    def __init__(self, cap: BodyCap) -> None:
        super().__init__(status_code=status.HTTP_413_CONTENT_TOO_LARGE, detail=cap.message)
        self.cap = cap


def _route_path(scope: Any) -> str:
    """The request path relative to the app, so a prefix (root_path) does not hide a route's own cap."""
    path: str = scope.get("path", "")
    root: str = scope.get("root_path", "").rstrip("/")
    if root and path.startswith(root) and (len(path) == len(root) or path[len(root)] == "/"):
        return path[len(root) :] or "/"
    return path


class RequestBodySizeLimitMiddleware:
    """Pure-ASGI body cap that counts received bytes, so chunked or understated bodies cannot bypass it."""

    def __init__(self, app: Any, default_cap: BodyCap, path_caps: dict[str, BodyCap] | None = None) -> None:
        self.app = app
        self.default_cap = default_cap
        self.path_caps = dict(path_caps or {})

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        cap = self.path_caps.get(_route_path(scope), self.default_cap)
        limit = cap.max_bytes
        for name, value in scope.get("headers") or []:
            if name.lower() == b"content-length":
                if not value.isdigit() or int(value) > limit:
                    await cap.response()({"type": "http"}, _empty_receive, send)
                    return

        received = 0
        response_started = False

        async def limited_receive() -> Any:
            nonlocal received
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > limit:
                    raise _BodyTooLarge(cap)
            return message

        async def tracking_send(message: Any) -> None:
            nonlocal response_started
            if message["type"] == "http.response.start":
                response_started = True
            await send(message)

        try:
            await self.app(scope, limited_receive, tracking_send)
        except _BodyTooLarge:
            if not response_started:
                await cap.response()({"type": "http"}, _empty_receive, send)


def _json_frame_is_lossless(records: list[dict[str, Any]], df: pl.DataFrame) -> bool:
    """True when the frame has every input key and no value was lost or rewritten during type coercion.

    Polars can null out values whose type does not fit the inferred column type (for example integers in a
    column that later holds an object), even with strict=True, and inside structs and lists it can also rewrite
    them (a list of ints becomes a list of structs). A firewall must refuse that, not audit it.
    """
    explicit_nulls: dict[str, int] = {}
    present: dict[str, int] = {}
    for rec in records:
        for k, v in rec.items():
            present[k] = present.get(k, 0) + 1
            if v is None:
                explicit_nulls[k] = explicit_nulls.get(k, 0) + 1
    if set(present) != set(df.columns):
        return False
    n = len(records)
    for col in df.columns:
        # A missing key and an explicit null both become null; anything beyond that was lost in coercion.
        if df[col].null_count() != explicit_nulls.get(col, 0) + (n - present[col]):
            return False
    # Null counts cannot see changes inside structs and lists, so compare nested columns value by value.
    for col in df.columns:
        if df[col].dtype.is_nested():
            for orig, out in zip((rec.get(col) for rec in records), df[col].to_list(), strict=True):
                if not _nested_value_kept(orig, out):
                    return False
    return True


def _json_nesting_exceeds(records: list[dict[str, Any]], limit: int) -> bool:
    """True when any record holds containers nested more than ``limit`` levels deep.

    Iterative on purpose: very deep JSON overflows Polars' native stack (killing the process) and Python's
    recursion limit, so the depth is measured before either sees it.
    """
    stack: list[tuple[Any, int]] = [(rec, 0) for rec in records]
    while stack:
        value, depth = stack.pop()
        if isinstance(value, dict):
            children: Any = value.values()
        elif isinstance(value, list):
            children = value
        else:
            continue
        if depth >= limit:
            return True
        stack.extend((child, depth + 1) for child in children)
    return False


def _nested_value_kept(orig: Any, out: Any) -> bool:
    """True when ``out`` (read back from Polars) still carries the JSON value ``orig``."""
    if orig is None:
        return out is None
    if isinstance(orig, dict):
        if not isinstance(out, dict):
            return False
        if not all(_nested_value_kept(v, out.get(k)) for k, v in orig.items()):
            return False
        # Struct fields added from other rows must stay null for this row.
        return all(v is None for k, v in out.items() if k not in orig)
    if isinstance(orig, list):
        if not isinstance(out, list) or len(out) != len(orig):
            return False
        return all(_nested_value_kept(o, v) for o, v in zip(orig, out, strict=True))
    if out is None or isinstance(out, (dict, list)):
        return False
    if isinstance(orig, float) and isinstance(out, float) and math.isnan(orig) and math.isnan(out):
        return True
    if out == orig:
        return True
    # A scalar carried as text is kept, as for top-level mixed int/str columns.
    return isinstance(out, str) and not isinstance(orig, str)


async def _empty_receive() -> dict[str, Any]:
    return {"type": "http.request", "body": b"", "more_body": False}


class SlidingWindowRateLimiter:
    """Thread-safe in-memory sliding-window rate limiter with bounded O(1) LRU key eviction (Vuln #45)."""

    def __init__(self, max_requests: int = 60, window_seconds: int = 60, max_keys: int = 10_000) -> None:
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self.max_keys = max_keys
        self._lock = threading.Lock()
        # Ordered by last hit: the front holds the least recently seen keys.
        self._hits: OrderedDict[str, deque[float]] = OrderedDict()

    def _evict(self, cutoff: float) -> None:
        # Drop expired keys from the front (amortized O(1)), then cap the table size.
        while self._hits:
            _, oldest = next(iter(self._hits.items()))
            if oldest and oldest[-1] >= cutoff:
                break
            self._hits.popitem(last=False)
        while len(self._hits) > self.max_keys:
            self._hits.popitem(last=False)

    def check(self, key: str) -> bool:
        now = time.monotonic()
        cutoff = now - self.window_seconds
        with self._lock:
            q = self._hits.get(key)
            if q is None:
                q = deque()
                self._hits[key] = q
            else:
                self._hits.move_to_end(key)
            while q and q[0] < cutoff:
                q.popleft()
            if len(q) >= self.max_requests:
                return False
            q.append(now)
            if len(self._hits) > self.max_keys:
                self._evict(cutoff)
            return True


_REDIS_SLIDING_WINDOW_LUA = """
local key = KEYS[1]
local t = redis.call('TIME')
local now_ms = (tonumber(t[1]) * 1000) + math.floor(tonumber(t[2]) / 1000)
local window_ms = tonumber(ARGV[2])
local limit = tonumber(ARGV[3])
local member = ARGV[4]
redis.call('ZREMRANGEBYSCORE', key, '-inf', now_ms - window_ms)
local current = redis.call('ZCARD', key)
if current >= limit then
    return 0
end
redis.call('ZADD', key, now_ms, member)
redis.call('PEXPIRE', key, window_ms + 1000)
return 1
"""


class RedisSlidingWindowRateLimiter:
    """Atomic Redis Lua sorted-set sliding-window rate limiter for multi-worker deployments."""

    def __init__(
        self,
        redis_client: Any,
        *,
        max_requests: int = 60,
        window_seconds: int = 60,
        key_prefix: str = "silentdrift:rl:",
        fail_open: bool = False,
    ) -> None:
        self._client = redis_client
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self.key_prefix = key_prefix
        self.fail_open = fail_open

    @classmethod
    def from_url(
        cls,
        redis_url: str,
        *,
        max_requests: int = 60,
        window_seconds: int = 60,
        key_prefix: str = "silentdrift:rl:",
        fail_open: bool = False,
    ) -> RedisSlidingWindowRateLimiter:
        try:
            redis_lib: Any = importlib.import_module("redis")
        except ImportError as exc:
            raise ImportError(
                "Missing optional dependency 'redis'. Install with: pip install \"silentdrift[redis]\""
            ) from exc
        client = redis_lib.Redis.from_url(redis_url, decode_responses=True, socket_timeout=2.0)
        return cls(
            client,
            max_requests=max_requests,
            window_seconds=window_seconds,
            key_prefix=key_prefix,
            fail_open=fail_open,
        )

    def check(self, key: str) -> bool:
        now_ms = int(time.time() * 1000)
        window_ms = int(self.window_seconds * 1000)
        member = f"{now_ms}:{uuid.uuid4().hex}"
        full_key = f"{self.key_prefix}{key}"
        try:
            allowed = self._client.eval(
                _REDIS_SLIDING_WINDOW_LUA,
                1,
                full_key,
                now_ms,
                window_ms,
                self.max_requests,
                member,
            )
            return bool(int(allowed))
        except Exception as exc:
            logger.warning("Redis rate limiter error (%s); fail_open=%s", type(exc).__name__, self.fail_open)
            return self.fail_open


def create_app(
    db_path: Path | str | None = None,
    scorecard_path: Path | str | None = None,
    rate_limit_max: int = 60,
    rate_limit_window_s: int = 60,
    max_sync_rows: int = MAX_SYNC_ROWS,
    redis_url: str | None = None,
    redis_client: Any | None = None,
) -> FastAPI:
    env = os.getenv("SILENTDRIFT_ENV", "development").lower()
    is_prod = env == "production"

    app = FastAPI(
        title="SilentDrift Firewall API",
        version=__version__,
        docs_url=None if is_prod else "/docs",
        redoc_url=None if is_prod else "/redoc",
        openapi_url=None if is_prod else "/openapi.json",
    )

    store = AuditStore(db_path or Path(os.getenv("SILENTDRIFT_DB_PATH", "data/silentdrift_audit.db")))
    resolved_redis_url = redis_url if redis_url is not None else os.getenv("SILENTDRIFT_REDIS_URL")
    redis_fail_open = os.getenv("SILENTDRIFT_REDIS_FAIL_OPEN", "false").lower() in ("1", "true", "yes")
    limiter: SlidingWindowRateLimiter | RedisSlidingWindowRateLimiter
    preauth_limiter: SlidingWindowRateLimiter | RedisSlidingWindowRateLimiter
    if redis_client is not None:
        limiter = RedisSlidingWindowRateLimiter(
            redis_client,
            max_requests=rate_limit_max,
            window_seconds=rate_limit_window_s,
            key_prefix="silentdrift:rl:auth:",
            fail_open=redis_fail_open,
        )
        preauth_limiter = RedisSlidingWindowRateLimiter(
            redis_client,
            max_requests=max(rate_limit_max * 2, 120),
            window_seconds=rate_limit_window_s,
            key_prefix="silentdrift:rl:preauth:",
            fail_open=redis_fail_open,
        )
    elif resolved_redis_url:
        limiter = RedisSlidingWindowRateLimiter.from_url(
            resolved_redis_url,
            max_requests=rate_limit_max,
            window_seconds=rate_limit_window_s,
            key_prefix="silentdrift:rl:auth:",
            fail_open=redis_fail_open,
        )
        preauth_limiter = RedisSlidingWindowRateLimiter(
            limiter._client,
            max_requests=max(rate_limit_max * 2, 120),
            window_seconds=rate_limit_window_s,
            key_prefix="silentdrift:rl:preauth:",
            fail_open=redis_fail_open,
        )
    else:
        limiter = SlidingWindowRateLimiter(max_requests=rate_limit_max, window_seconds=rate_limit_window_s)
        preauth_limiter = SlidingWindowRateLimiter(
            max_requests=max(rate_limit_max * 2, 120),
            window_seconds=rate_limit_window_s,
        )
    metrics = SilentDriftMetrics()
    scorecard_file = Path(
        scorecard_path
        if scorecard_path is not None
        else os.getenv("SILENTDRIFT_SCORECARD_PATH", "benchmarks/latest_scorecard.json")
    )

    app.state.audit_store = store
    app.state.rate_limiter = limiter
    app.state.metrics = metrics

    # Strict CORS allowlist (Vuln #31)
    raw_origins = os.getenv("SILENTDRIFT_CORS_ORIGINS", "http://localhost:3000,http://127.0.0.1:3000")
    allowed_origins = [o.strip() for o in raw_origins.split(",") if o.strip() and o.strip() != "*"]
    app.add_middleware(
        CORSMiddleware,
        allow_origins=allowed_origins,
        allow_credentials=False,
        allow_methods=["GET", "POST"],
        allow_headers=["X-API-Key", "Content-Type"],
    )

    # Body cap (Vuln #38, #46): counts bytes actually received, so chunked bodies are bounded too.
    # Added before the http middleware below so it sits inside it: the 413 raised from receive() then
    # reaches FastAPI as an HTTPException (not wrapped by BaseHTTPMiddleware) and gets security headers.
    # Each route keeps the 413 body it has always returned, so clients see no change in key or message.
    app.add_middleware(
        RequestBodySizeLimitMiddleware,
        default_cap=BodyCap(MAX_UPLOAD_BYTES + MULTIPART_OVERHEAD_BYTES, "detail", "Request body exceeds the size limit."),
        path_caps={
            "/v1/validate": BodyCap(
                MAX_UPLOAD_BYTES + MULTIPART_OVERHEAD_BYTES, "detail", "Uploaded CSV exceeds 10 MB limit."
            ),
            "/v1/validate/json": BodyCap(MAX_UPLOAD_BYTES, "error", "JSON payload exceeds 10 MB limit."),
        },
    )

    @app.exception_handler(_BodyTooLarge)
    async def body_too_large_handler(request: Request, exc: _BodyTooLarge) -> JSONResponse:
        # A body that grows past its cap mid-stream must return the same 413 as a declared oversize one.
        return exc.cap.response()

    @app.middleware("http")
    async def security_headers_and_query_guard(request: Request, call_next: Any) -> Any:
        lower_q = {k.lower() for k in request.query_params.keys()}
        if lower_q & {"api_key", "x-api-key", "apikey", "token"}:
            return JSONResponse(
                status_code=status.HTTP_400_BAD_REQUEST,
                content={"error": "Credentials must be sent via X-API-Key header, never in URLs."},
            )

        response = await call_next(request)
        response.headers["Content-Security-Policy"] = (
            "default-src 'none'; frame-ancestors 'none'; base-uri 'none'"
        )
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
        return response

    @app.exception_handler(Exception)
    async def generic_exception_handler(request: Request, exc: Exception) -> JSONResponse:
        correlation_id = str(uuid.uuid4())
        logger.error("unhandled_error correlation_id=%s path=%s err=%s", correlation_id, request.url.path, type(exc).__name__)
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={"error": "Internal server error", "correlation_id": correlation_id},
        )

    async def get_caller(
        request: Request,
        x_api_key: str | None = Header(default=None, alias="X-API-Key"),
    ) -> AuthenticatedCaller:
        client_host = request.client.host if request.client else "local"
        if not x_api_key:
            if not await run_in_threadpool(preauth_limiter.check, f"unauth:{client_host}"):
                raise HTTPException(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    detail="Rate limit exceeded.",
                    headers={"Retry-After": str(preauth_limiter.window_seconds)},
                )
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Missing X-API-Key header.")
        if not await run_in_threadpool(preauth_limiter.check, f"ip:{client_host}"):
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Rate limit exceeded.",
                headers={"Retry-After": str(preauth_limiter.window_seconds)},
            )
        caller = await run_in_threadpool(store.authenticate_key, x_api_key)
        if caller is None:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or revoked API key.")
        if not await run_in_threadpool(limiter.check, caller.key_id):
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Rate limit exceeded.",
                headers={"Retry-After": str(limiter.window_seconds)},
            )
        return caller

    def require_scope(required: str) -> Any:
        async def _dep(caller: AuthenticatedCaller = Depends(get_caller)) -> AuthenticatedCaller:
            if required not in caller.scopes:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail=f"Missing required scope: {required}",
                )
            return caller

        return _dep

    @app.get("/v1/health", response_model=HealthDTO)
    async def health() -> HealthDTO:
        return HealthDTO(status="ok", version=__version__)

    @app.post("/v1/validate", response_model=ValidationReceiptDTO)
    async def validate_batch(
        file: UploadFile = File(...),
        dataset_name: str = Form(...),
        strict_http: bool = Form(default=False),
        caller: AuthenticatedCaller = Depends(require_scope("validate:write")),
    ) -> JSONResponse | ValidationReceiptDTO:
        if not DATASET_NAME_RE.match(dataset_name):
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="Invalid dataset_name; allowed pattern ^[a-zA-Z0-9._-]{1,128}$.",
            )

        raw = await file.read(MAX_UPLOAD_BYTES + 1)
        if len(raw) > MAX_UPLOAD_BYTES:
            raise HTTPException(
                status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                detail="Uploaded CSV exceeds 10 MB limit.",
            )
        if not raw or b"\x00" in raw:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Uploaded file must be a non-empty UTF-8 CSV (binary payloads rejected).",
            )
        try:
            await run_in_threadpool(raw.decode, "utf-8")
        except UnicodeDecodeError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Uploaded file is not valid UTF-8 CSV.",
            ) from exc

        try:
            df = await run_in_threadpool(
                pl.read_csv,
                raw,
                infer_schema=False,
                ignore_errors=False,
                null_values=["", "NULL", "null", "NaN"],
            )
        except Exception as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Malformed CSV payload.",
            ) from exc

        if len(df) > max_sync_rows:
            raise HTTPException(
                status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                detail=f"Row count {len(df)} exceeds sync API ceiling of {max_sync_rows:,d} rows.",
            )

        fw = SilentDriftFirewall(actor_key_prefix=caller.key_prefix)
        receipt = await run_in_threadpool(fw.evaluate_dataframe, df, dataset_name, raw, False)
        await run_in_threadpool(store.save_receipt, receipt)
        metrics.record(receipt)

        dto = ValidationReceiptDTO(
            receipt_id=receipt.receipt_id,
            created_at_utc=receipt.created_at_utc,
            actor_key_prefix=receipt.actor_key_prefix,
            dataset_name=receipt.dataset_name,
            input_sha256=receipt.input_sha256,
            row_count=receipt.row_count,
            adjudication_tier=receipt.adjudication_tier,
            authenticity_score=receipt.authenticity_score,
            findings=[FindingDTO(**f.__dict__) for f in receipt.findings],
            receipt_sha256=receipt.receipt_sha256,
            schema_version=receipt.schema_version,
            tainted=receipt.tainted,
        )
        if strict_http and receipt.adjudication_tier == TIER_3_HARD_REFUSAL:
            return JSONResponse(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, content=dto.model_dump())
        return dto

    @app.post("/v1/validate/json", response_model=ValidationReceiptDTO)
    async def validate_json_batch(
        payload: JsonBatchValidateRequest,
        caller: AuthenticatedCaller = Depends(require_scope("validate:write")),
    ) -> JSONResponse | ValidationReceiptDTO:
        if not DATASET_NAME_RE.match(payload.dataset_name):
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="Invalid dataset_name; allowed pattern ^[a-zA-Z0-9._-]{1,128}$.",
            )
        if len(payload.records) > max_sync_rows:
            raise HTTPException(
                status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                detail=f"Row count {len(payload.records)} exceeds sync API ceiling of {max_sync_rows:,d} rows.",
            )
        if await run_in_threadpool(_json_nesting_exceeds, payload.records, MAX_JSON_NESTING_DEPTH):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"JSON records nest deeper than {MAX_JSON_NESTING_DEPTH} levels.",
            )
        try:
            df = await run_in_threadpool(
                # Scan every record for the schema: a key that first appears after row 100 must not be
                # dropped or rejected. strict=True keeps mixed-type columns a loud 400, never a silent cast.
                lambda: pl.DataFrame(payload.records, infer_schema_length=None, strict=True)
                if payload.records
                else pl.DataFrame()
            )
        except Exception as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Malformed or incompatible JSON record types.",
            ) from exc
        if not await run_in_threadpool(_json_frame_is_lossless, payload.records, df):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Malformed or incompatible JSON record types.",
            )
        canonical_bytes = json.dumps(payload.records, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
        fw = SilentDriftFirewall(actor_key_prefix=caller.key_prefix)
        receipt = await run_in_threadpool(fw.evaluate_dataframe, df, payload.dataset_name, canonical_bytes, False)
        await run_in_threadpool(store.save_receipt, receipt)
        metrics.record(receipt)
        dto = ValidationReceiptDTO(
            receipt_id=receipt.receipt_id,
            created_at_utc=receipt.created_at_utc,
            actor_key_prefix=receipt.actor_key_prefix,
            dataset_name=receipt.dataset_name,
            input_sha256=receipt.input_sha256,
            row_count=receipt.row_count,
            adjudication_tier=receipt.adjudication_tier,
            authenticity_score=receipt.authenticity_score,
            findings=[FindingDTO(**f.__dict__) for f in receipt.findings],
            receipt_sha256=receipt.receipt_sha256,
            schema_version=receipt.schema_version,
            tainted=receipt.tainted,
        )
        if payload.strict_http and receipt.adjudication_tier == TIER_3_HARD_REFUSAL:
            return JSONResponse(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, content=dto.model_dump())
        return dto

    @app.get("/v1/receipts/{receipt_id}", response_model=ValidationReceiptDTO)
    async def get_receipt(
        receipt_id: str,
        caller: AuthenticatedCaller = Depends(require_scope("receipts:read")),
    ) -> ValidationReceiptDTO:
        record = await run_in_threadpool(store.get_receipt_for_caller, receipt_id, caller)
        if record is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Receipt not found.")
        return ValidationReceiptDTO(**record)

    @app.get("/v1/benchmark/latest")
    async def get_latest_benchmark(
        caller: AuthenticatedCaller = Depends(require_scope("benchmark:read")),
    ) -> dict[str, Any]:
        _ = caller
        if not scorecard_file.exists():
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="No benchmark scorecard found.")
        return json.loads(scorecard_file.read_text(encoding="utf-8"))

    @app.get("/metrics", response_class=PlainTextResponse)
    async def prometheus_metrics(
        caller: AuthenticatedCaller = Depends(require_scope("metrics:read")),
    ) -> PlainTextResponse:
        _ = caller
        return PlainTextResponse(
            content=metrics.render_prometheus_text(),
            media_type="text/plain; version=0.0.4; charset=utf-8",
        )

    return app
