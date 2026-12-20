"""Commercial license verification (v2.6.0).

SilentDrift is free for noncommercial use under PolyForm Noncommercial 1.0.0. Commercial use needs a
license key bought through Polar. This module checks such a key and returns a :class:`LicenseStatus`
that the CLI, the GitHub Action and the API sidecar stamp into their outputs.

What this is, and is not:

* It is a compliance signal and audit evidence. Every run records which license mode it ran under.
* It is not copy protection. The verifier is public source and a fork can remove it.

Network use: verifying a Polar key sends the key, SilentDrift's Polar organization ID and the caller's
IP address to ``api.polar.sh``. Nothing else is sent. Runs without a key make no network call, and
``offline=True`` (``--license-offline``) never calls the network.

Only an allowlist of fields is cached (status, benefit, expiry, check time and a SHA-256 fingerprint of
the key). The key itself and every customer field in Polar's response are never written to disk.
"""

from __future__ import annotations

import base64
import binascii
import contextvars
import hashlib
import json
import os
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

# --- Release configuration ------------------------------------------------------------------------
# These identify SilentDrift's own Polar organization and benefits. They are deliberately not
# overridable from the environment: letting a caller point the verifier at another organization
# would let anyone license themselves with a key from their own store.
POLAR_ORGANIZATION_ID = "dee01e97-bbf8-43ab-a17d-c7f493dbc48a"
# Polar License Key benefit ID -> license mode (values match MODE_TEAM / MODE_ENTERPRISE below).
BENEFIT_TIERS: dict[str, str] = {
    # "SilentDrift Commercial License Key": Commercial Team (Monthly) and (Annual).
    "f73c6353-c1da-4a46-98d2-dc17273e8afe": "COMMERCIAL_TEAM",
    # "SilentDrift Enterprise License Key": Enterprise (Annual).
    "112a0ee6-b749-4929-ab2a-f963824e1340": "COMMERCIAL_ENTERPRISE",
}
# Offline enterprise token issuer keys: key ID -> base64url raw 32-byte Ed25519 public key.
ISSUER_PUBLIC_KEYS: dict[str, str] = {
    "sd-issuer-2026-12": "hmrYho8S_bl0N6O_C6-5MPQVg_Q-r5xhJMdmDD3tjKw",
}

POLAR_VALIDATE_URL = "https://api.polar.sh/v1/customer-portal/license-keys/validate"
REQUEST_TIMEOUT_S = 5.0
MAX_RETRY_AFTER_S = 10.0
CACHE_TTL_S = 24 * 3600
OFFLINE_GRACE_S = 7 * 24 * 3600
CLOCK_SKEW_S = 300
TOKEN_PREFIX = "SD1."
CACHE_VERSION = 1

MODE_NONCOMMERCIAL = "NONCOMMERCIAL_ONLY"
MODE_TEAM = "COMMERCIAL_TEAM"
MODE_ENTERPRISE = "COMMERCIAL_ENTERPRISE"
MODE_COMMERCIAL = "COMMERCIAL"
MODE_OFFLINE = "COMMERCIAL_UNVERIFIED_OFFLINE"
MODE_INVALID = "INVALID_LICENSE"

COMMERCIAL_MODES = frozenset({MODE_TEAM, MODE_ENTERPRISE, MODE_COMMERCIAL, MODE_OFFLINE})
_TOKEN_TIERS = frozenset({MODE_TEAM, MODE_ENTERPRISE, MODE_COMMERCIAL})
_CACHE_FIELDS = ("version", "fingerprint", "organization_id", "status", "benefit_id", "mode", "expires_at",
                 "checked_at")

Transport = Callable[[str, bytes, dict[str, str], float], tuple[int, dict[str, str], bytes]]


class LicenseConfigError(RuntimeError):
    """The license could not be checked because of a setup problem, not because the key is bad."""

    def __init__(self, message: str, *, missing_extra: bool = False) -> None:
        super().__init__(message)
        self.missing_extra = missing_extra


@dataclass(frozen=True)
class LicenseStatus:
    mode: str
    source: str  # none | polar | cache | offline_grace | offline_token | error
    detail: str = ""
    key_fingerprint: str | None = None
    benefit_id: str | None = None
    checked_at_epoch: float | None = None
    expires_at: str | None = None
    licensee: str | None = None

    @property
    def commercial(self) -> bool:
        return self.mode in COMMERCIAL_MODES

    @property
    def checked_at(self) -> str | None:
        if self.checked_at_epoch is None:
            return None
        return datetime.fromtimestamp(self.checked_at_epoch, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    def to_evidence(self) -> dict[str, Any]:
        """Fields safe to publish in receipts, attestations and CI logs. Never contains the key."""
        evidence: dict[str, Any] = {"mode": self.mode, "source": self.source}
        for name in ("key_fingerprint", "benefit_id", "checked_at", "expires_at", "licensee"):
            value = getattr(self, name)
            if value is not None:
                evidence[name] = value
        if POLAR_ORGANIZATION_ID and self.source in ("polar", "cache", "offline_grace"):
            evidence["polar_organization_id"] = POLAR_ORGANIZATION_ID
        return evidence


def fingerprint(key: str) -> str:
    return hashlib.sha256(key.strip().encode("utf-8")).hexdigest()


# --- Current-run license, read by attestation builders ----------------------------------------------

_CURRENT: contextvars.ContextVar[LicenseStatus | None] = contextvars.ContextVar("silentdrift_license", default=None)


def set_current_license(status: LicenseStatus | None) -> None:
    _CURRENT.set(status)


def current_license_evidence() -> dict[str, Any] | None:
    status = _CURRENT.get()
    return status.to_evidence() if status is not None else None


# --- Network -------------------------------------------------------------------------------------


def _urllib_transport(url: str, body: bytes, headers: dict[str, str], timeout: float) -> tuple[int, dict[str, str], bytes]:
    request = urllib.request.Request(url, data=body, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(request, timeout=timeout) as resp:  # noqa: S310 - fixed https URL
            return int(resp.status), dict(resp.headers.items()), resp.read(1024 * 1024)
    except urllib.error.HTTPError as exc:
        return int(exc.code), dict(exc.headers.items()) if exc.headers else {}, exc.read(64 * 1024)


_default_transport: Transport = _urllib_transport


def _retry_after(headers: dict[str, str]) -> float | None:
    for name, value in headers.items():
        if name.lower() == "retry-after":
            try:
                return max(0.0, float(value))
            except ValueError:
                return None
    return None


# --- Cache ---------------------------------------------------------------------------------------


def default_cache_dir() -> Path:
    env = os.getenv("SILENTDRIFT_LICENSE_CACHE_DIR")
    if env:
        return Path(env)
    base = os.getenv("XDG_CACHE_HOME") or str(Path.home() / ".cache")
    return Path(base) / "silentdrift" / "license"


def _cache_path(cache_dir: Path, fp: str) -> Path:
    return cache_dir / f"{fp}.json"


def _read_cache(cache_dir: Path, fp: str) -> dict[str, Any] | None:
    try:
        entry = json.loads(_cache_path(cache_dir, fp).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(entry, dict) or entry.get("version") != CACHE_VERSION or entry.get("fingerprint") != fp:
        return None
    if entry.get("organization_id") != POLAR_ORGANIZATION_ID or entry.get("mode") not in COMMERCIAL_MODES:
        return None
    if not isinstance(entry.get("checked_at"), (int, float)):
        return None
    return entry


def _write_cache(cache_dir: Path, entry: dict[str, Any]) -> None:
    safe = {name: entry.get(name) for name in _CACHE_FIELDS}
    try:
        cache_dir.mkdir(parents=True, exist_ok=True)
        target = _cache_path(cache_dir, str(safe["fingerprint"]))
        tmp = target.with_suffix(".tmp")
        tmp.write_text(json.dumps(safe, sort_keys=True), encoding="utf-8")
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        os.replace(tmp, target)
    except OSError:
        pass  # A read-only cache only costs a network call next time.


def _drop_cache(cache_dir: Path, fp: str) -> None:
    try:
        _cache_path(cache_dir, fp).unlink()
    except OSError:
        pass


def _key_expired(expires_at: str | None, now: float) -> bool:
    if not expires_at:
        return False
    try:
        moment = datetime.fromisoformat(expires_at.replace("Z", "+00:00"))
    except ValueError:
        return True
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.timestamp() <= now


def _status_from_cache(entry: dict[str, Any], *, mode: str, source: str, detail: str) -> LicenseStatus:
    return LicenseStatus(
        mode=mode,
        source=source,
        detail=detail,
        key_fingerprint=str(entry["fingerprint"]),
        benefit_id=entry.get("benefit_id"),
        checked_at_epoch=float(entry["checked_at"]),
        expires_at=entry.get("expires_at"),
    )


def _fallback(cache_dir: Path, fp: str, now: float, reason: str) -> LicenseStatus:
    """Polar could not answer. Only a verification within the grace window keeps commercial status."""
    entry = _read_cache(cache_dir, fp)
    if entry is not None and now - float(entry["checked_at"]) <= OFFLINE_GRACE_S and not _key_expired(
        entry.get("expires_at"), now
    ):
        return _status_from_cache(entry, mode=MODE_OFFLINE, source="offline_grace",
                                  detail=f"{reason}; using verification from {int(now - entry['checked_at'])}s ago")
    return LicenseStatus(
        mode=MODE_NONCOMMERCIAL,
        source="error",
        detail=f"{reason}; key never verified within the last {OFFLINE_GRACE_S // 86400} days",
        key_fingerprint=fp,
    )


# --- Offline SD1 enterprise tokens ---------------------------------------------------------------


def _load_ed25519() -> Any:
    from cryptography.hazmat.primitives.asymmetric import ed25519

    return ed25519


def _b64decode(part: str) -> bytes:
    return base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))


def _verify_token(token: str, now: float) -> LicenseStatus:
    try:
        ed25519 = _load_ed25519()
    except ImportError as exc:
        raise LicenseConfigError(
            'Offline SD1 license tokens need Ed25519 support. Install with: pip install "silentdrift[crypto]"',
            missing_extra=True,
        ) from exc
    from cryptography.exceptions import InvalidSignature

    fp = fingerprint(token)

    def invalid(why: str) -> LicenseStatus:
        return LicenseStatus(mode=MODE_INVALID, source="offline_token", detail=why, key_fingerprint=fp)

    parts = token.strip().split(".")
    if len(parts) != 3:
        return invalid("malformed SD1 token")
    _, body, sig = parts
    try:
        claims = json.loads(_b64decode(body))
        signature = _b64decode(sig)
    except (ValueError, binascii.Error):
        return invalid("malformed SD1 token")
    if not isinstance(claims, dict):
        return invalid("malformed SD1 token")
    pub_b64 = ISSUER_PUBLIC_KEYS.get(str(claims.get("kid", "")))
    if pub_b64 is None:
        return invalid("SD1 token signed by an unknown key ID")
    try:
        ed25519.Ed25519PublicKey.from_public_bytes(_b64decode(pub_b64)).verify(signature, f"SD1.{body}".encode())
    except (InvalidSignature, ValueError):
        return invalid("SD1 token signature does not verify")
    tier = claims.get("tier")
    exp, iat = claims.get("exp"), claims.get("iat")
    if tier not in _TOKEN_TIERS or not isinstance(exp, (int, float)) or not isinstance(iat, (int, float)):
        return invalid("SD1 token has missing or unknown claims")
    if now > exp + CLOCK_SKEW_S:
        return invalid("SD1 token has expired")
    if iat > now + CLOCK_SKEW_S:
        return invalid("SD1 token is not valid yet")
    return LicenseStatus(
        mode=str(tier),
        source="offline_token",
        detail=f"offline token {claims.get('kid')}",
        key_fingerprint=fp,
        checked_at_epoch=now,
        expires_at=datetime.fromtimestamp(exp, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        licensee=str(claims["sub"]) if claims.get("sub") else None,
    )


# --- Entry points --------------------------------------------------------------------------------


def resolve_license(
    key: str | None,
    *,
    cache_dir: Path | None = None,
    offline: bool = False,
    now: float | None = None,
    transport: Transport | None = None,
    sleep: Callable[[float], None] = time.sleep,
) -> LicenseStatus:
    """Work out which license mode this run is under.

    Raises :class:`LicenseConfigError` for setup problems (unconfigured build, missing crypto extra, or a
    request Polar rejects as malformed). Network failures never raise: they fall back as documented above.
    """
    key = (key or "").strip()
    if not key:
        return LicenseStatus(mode=MODE_NONCOMMERCIAL, source="none", detail="no license key provided")
    current = time.time() if now is None else now
    if key.startswith(TOKEN_PREFIX):
        return _verify_token(key, current)
    if not POLAR_ORGANIZATION_ID:
        raise LicenseConfigError("License verification is not configured in this build of SilentDrift.")

    fp = fingerprint(key)
    cache = cache_dir if cache_dir is not None else default_cache_dir()
    entry = _read_cache(cache, fp)
    if entry is not None and not _key_expired(entry.get("expires_at"), current):
        if current - float(entry["checked_at"]) <= CACHE_TTL_S:
            return _status_from_cache(entry, mode=str(entry["mode"]), source="cache", detail="verified recently")
    if offline:
        return _fallback(cache, fp, current, "offline mode")

    send = transport or _default_transport
    body = json.dumps({"key": key, "organization_id": POLAR_ORGANIZATION_ID}).encode("utf-8")
    headers = {"Content-Type": "application/json", "Accept": "application/json",
               "User-Agent": f"silentdrift/{_tool_version()}"}
    response: tuple[int, dict[str, str], bytes] | None = None
    for attempt in range(2):
        try:
            response = send(POLAR_VALIDATE_URL, body, headers, REQUEST_TIMEOUT_S)
        except (OSError, TimeoutError) as exc:
            return _fallback(cache, fp, current, f"Polar unreachable ({type(exc).__name__})")
        status_code, resp_headers, _ = response
        if status_code != 429 or attempt == 1:
            break
        wait = _retry_after(resp_headers)
        if wait is None or wait > MAX_RETRY_AFTER_S:
            break
        sleep(wait)
    assert response is not None
    status_code, _, raw = response

    if status_code == 200:
        try:
            data = json.loads(raw)
        except ValueError:
            return _fallback(cache, fp, current, "Polar returned an unreadable response")
        if not isinstance(data, dict) or data.get("organization_id") != POLAR_ORGANIZATION_ID:
            _drop_cache(cache, fp)
            return LicenseStatus(mode=MODE_INVALID, source="polar", detail="key belongs to another organization",
                                 key_fingerprint=fp)
        if data.get("status") != "granted":
            _drop_cache(cache, fp)
            return LicenseStatus(mode=MODE_INVALID, source="polar", detail=f"key status {data.get('status')!r}",
                                 key_fingerprint=fp)
        benefit_id = data.get("benefit_id")
        mode = BENEFIT_TIERS.get(str(benefit_id), MODE_COMMERCIAL)
        expires_at = data.get("expires_at") if isinstance(data.get("expires_at"), str) else None
        _write_cache(cache, {"version": CACHE_VERSION, "fingerprint": fp, "organization_id": POLAR_ORGANIZATION_ID,
                             "status": "granted", "benefit_id": benefit_id, "mode": mode,
                             "expires_at": expires_at, "checked_at": current})
        return LicenseStatus(mode=mode, source="polar", detail="verified with Polar", key_fingerprint=fp,
                             benefit_id=str(benefit_id) if benefit_id else None, checked_at_epoch=current,
                             expires_at=expires_at)
    if status_code == 404:
        _drop_cache(cache, fp)
        return LicenseStatus(mode=MODE_INVALID, source="polar",
                             detail="key not found, revoked, disabled or expired", key_fingerprint=fp)
    if status_code == 422:
        raise LicenseConfigError("Polar rejected the license request as malformed (HTTP 422). Please report this.")
    if status_code == 429:
        return _fallback(cache, fp, current, "Polar rate limit reached (HTTP 429)")
    return _fallback(cache, fp, current, f"unexpected HTTP {status_code} from Polar")


def resolve_from_env(*, cache_dir: Path | None = None, offline: bool = False) -> LicenseStatus:
    return resolve_license(os.getenv("SILENTDRIFT_LICENSE_KEY"), cache_dir=cache_dir, offline=offline)


def _tool_version() -> str:
    from silentdrift import __version__

    return __version__
