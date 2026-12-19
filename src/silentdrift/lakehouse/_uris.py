"""Cloud/object-store & local URI abstraction for lakehouse streaming and manifests (v1.2.0)."""

from __future__ import annotations

import importlib
import ipaddress
import os
import socket
from pathlib import Path
from typing import IO, Any
from urllib.parse import urlparse
from urllib.request import url2pathname

_OBJECT_STORE_SCHEMES = frozenset(
    {"s3", "s3a", "s3n", "gs", "gcs", "abfs", "abfss", "az", "adl", "memory", "mock"}
)
_HTTP_SCHEMES = frozenset({"http", "https"})


def _validate_http_uri_safe(uri: str) -> None:
    if os.getenv("SILENTDRIFT_ALLOW_HTTP_URIS", "").lower() not in ("1", "true", "yes"):
        raise ValueError(
            f"HTTP/HTTPS URI '{uri}' is blocked by default to prevent SSRF. "
            "Set SILENTDRIFT_ALLOW_HTTP_URIS=true to opt in explicitly."
        )
    parsed = urlparse(uri)
    host = (parsed.hostname or "").strip().lower()
    if not host or host in ("localhost", "metadata.google.internal", "169.254.169.254"):
        raise ValueError(f"Blocked unsafe HTTP/HTTPS host in URI: '{uri}'.")
    try:
        infos = socket.getaddrinfo(host, parsed.port or (443 if parsed.scheme == "https" else 80))
    except OSError as exc:
        raise ValueError(f"Failed to resolve host '{host}': {exc}") from exc
    for info in infos:
        _require_public_ip(str(info[4][0]), uri)


_NAT64_WELL_KNOWN = ipaddress.IPv6Network("64:ff9b::/96")  # RFC 6052; the stdlib reports it global
_NAT64_LOCAL_USE = ipaddress.IPv6Network("64:ff9b:1::/48")  # RFC 8215; global on unpatched Pythons


def _v4_is_public(ip: ipaddress.IPv4Address) -> bool:
    return ip.is_global and not ip.is_multicast


def _ip_is_public(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """True only for a globally reachable address, including any IPv4 address an IPv6 address carries.

    IPv4-mapped (``::ffff:0:0/96``), IPv4-compatible (``::/96``) and well-known NAT64 (``64:ff9b::/96``)
    addresses stand for the IPv4 address in their low 32 bits, so they are judged by it: the stdlib reports
    ``64:ff9b::a9fe:a9fe`` (NAT64 of 169.254.169.254) and ``::7f00:1`` as global. 6to4 and Teredo addresses
    tunnel to embedded IPv4 addresses, so they are refused when any of those is not public.
    """
    if isinstance(ip, ipaddress.IPv4Address):
        return _v4_is_public(ip)
    if ip in _NAT64_LOCAL_USE:
        return False
    embedded = ip.ipv4_mapped
    if embedded is None and (ip in _NAT64_WELL_KNOWN or 1 < int(ip) < 2**32):
        embedded = ipaddress.IPv4Address(ip.packed[12:])
    if embedded is not None:
        return _v4_is_public(embedded)
    tunneled: list[ipaddress.IPv4Address] = []
    if ip.sixtofour is not None:
        tunneled.append(ip.sixtofour)
    if ip.teredo is not None:
        tunneled.extend(ip.teredo)
    if not all(_v4_is_public(t) for t in tunneled):
        return False
    return ip.is_global and not ip.is_multicast


def _require_public_ip(ip_text: str, uri: str) -> None:
    ip_obj = ipaddress.ip_address(ip_text.split("%", 1)[0])
    if not _ip_is_public(ip_obj):
        raise ValueError(f"Blocked non-public IP address ({ip_obj}) resolved for URI '{uri}'.")


_PUBLIC_ONLY_RESOLVER_CLS: Any = None


def _public_only_resolver_cls(aiohttp: Any) -> Any:
    """Build (once) an aiohttp resolver that re-checks every address at connect time.

    The pre-flight check in _validate_http_uri_safe resolves the host once; aiohttp then resolves it
    again to connect. A short-TTL DNS record could answer differently the second time (DNS rebinding),
    so the addresses aiohttp will actually connect to are validated here as well.
    """
    global _PUBLIC_ONLY_RESOLVER_CLS
    if _PUBLIC_ONLY_RESOLVER_CLS is None:

        class _PublicOnlyResolver(aiohttp.ThreadedResolver):
            async def resolve(self, host: str, port: int = 0, family: int = socket.AF_INET) -> Any:
                results = await super().resolve(host, port, family)
                for res in results:
                    try:
                        _require_public_ip(str(res["host"]), host)
                    except ValueError as exc:
                        raise OSError(str(exc)) from exc
                return results

        _PUBLIC_ONLY_RESOLVER_CLS = _PublicOnlyResolver
    return _PUBLIC_ONLY_RESOLVER_CLS


async def _ssrf_safe_get_client(**kwargs: Any) -> Any:
    """fsspec HTTPFileSystem get_client hook: aiohttp session whose resolver refuses non-public IPs."""
    aiohttp = importlib.import_module("aiohttp")
    kwargs.pop("connector", None)
    connector = aiohttp.TCPConnector(resolver=_public_only_resolver_cls(aiohttp)())
    return aiohttp.ClientSession(connector=connector, **kwargs)


def _harden_http_options(opts: dict[str, Any]) -> dict[str, Any]:
    opts["allow_redirects"] = False
    opts["get_client"] = _ssrf_safe_get_client
    return opts


def is_remote_uri(target: Path | str) -> bool:
    """Return True if target uses a non-local object-store / remote URI scheme."""
    if isinstance(target, Path):
        return False
    parsed = urlparse(str(target))
    scheme = parsed.scheme.lower()
    return scheme in _OBJECT_STORE_SCHEMES or scheme in _HTTP_SCHEMES


def normalize_object_uri(uri: str) -> str:
    """Canonicalize Hadoop S3 schemes (s3a://, s3n://) to s3:// for consistent matching."""
    low = uri.lower()
    if low.startswith("s3a://"):
        return "s3://" + uri[6:]
    if low.startswith("s3n://"):
        return "s3://" + uri[6:]
    return uri


def normalize_target(target: Path | str) -> Path | str:
    """Convert file:// URIs or local strings into Path; keep remote URIs as strings."""
    if isinstance(target, Path):
        return target
    s = str(target)
    if is_remote_uri(s):
        return s
    parsed = urlparse(s)
    if parsed.scheme == "file":
        raw_path = parsed.path
        # Handle Windows file://C:/path where urlparse places 'C:' in netloc
        if parsed.netloc and len(parsed.netloc) == 2 and parsed.netloc[1] == ":":
            raw_path = f"/{parsed.netloc}{raw_path}"
        return Path(url2pathname(raw_path))
    return Path(s)


def join_uri(base: Path | str, rel: str) -> str:
    """Join a relative child path onto either a local directory (or file://) or a remote URI prefix."""
    clean_rel = rel.lstrip("/")
    norm_base = normalize_target(base)
    if isinstance(norm_base, Path):
        return str(norm_base / clean_rel)
    return f"{norm_base.rstrip('/')}/{clean_rel}"


def _open_via_fsspec(uri: str, storage_options: dict[str, Any] | None = None) -> IO[bytes] | None:
    opts = dict(storage_options or {})
    if urlparse(uri).scheme.lower() in _HTTP_SCHEMES:
        _harden_http_options(opts)
    try:
        fsspec = importlib.import_module("fsspec")
        of = fsspec.open(uri, mode="rb", **opts)
        return of.open()
    except ImportError:
        return None


def _pyarrow_fs_from_uri(uri: str, storage_options: dict[str, Any] | None = None) -> tuple[Any, str]:
    pafs = importlib.import_module("pyarrow.fs")
    parsed = urlparse(uri)
    scheme = parsed.scheme.lower()
    opts = dict(storage_options or {})
    if scheme in ("s3", "s3a", "s3n"):
        anon = bool(opts.get("anon", opts.get("anonymous", False)))
        s3_kwargs: dict[str, Any] = {"anonymous": anon}
        if "endpoint_url" in opts:
            s3_kwargs["endpoint_override"] = opts["endpoint_url"]
        if "region" in opts:
            s3_kwargs["region"] = opts["region"]
        fs = pafs.S3FileSystem(**s3_kwargs)
        fs_path = f"{parsed.netloc}{parsed.path}".lstrip("/")
        return fs, fs_path
    if scheme in ("gs", "gcs"):
        anon = bool(opts.get("anon", opts.get("anonymous", False)))
        fs = pafs.GcsFileSystem(anonymous=anon)
        fs_path = f"{parsed.netloc}{parsed.path}".lstrip("/")
        return fs, fs_path
    return pafs.FileSystem.from_uri(uri)


def open_binary_stream(
    target: Path | str,
    storage_options: dict[str, Any] | None = None,
) -> IO[bytes]:
    """Open a binary readable stream for either local files or remote URIs (s3/gs/abfs/memory)."""
    norm = normalize_target(target)
    if isinstance(norm, Path):
        return norm.open("rb")

    if urlparse(norm).scheme.lower() in _HTTP_SCHEMES:
        _validate_http_uri_safe(norm)

    stream = _open_via_fsspec(norm, storage_options=storage_options)
    if stream is not None:
        return stream

    try:
        fs, fs_path = _pyarrow_fs_from_uri(norm, storage_options=storage_options)
    except ImportError as exc:
        raise ImportError(
            f"Remote URI '{norm}' requires optional dependency 'fsspec' or 'pyarrow'. "
            'Install with: pip install "silentdrift[cloud]" or "pip install fsspec"'
        ) from exc
    return fs.open_input_file(fs_path)


def read_uri_bytes(
    target: Path | str,
    storage_options: dict[str, Any] | None = None,
) -> bytes:
    """Read full raw bytes from a local path or remote URI."""
    with open_binary_stream(target, storage_options=storage_options) as fh:
        return fh.read()


def read_uri_range(
    target: Path | str,
    offset: int,
    length: int,
    storage_options: dict[str, Any] | None = None,
) -> bytes:
    """Read a byte slice from a local path or remote URI (used for Delta DV .bin files)."""
    with open_binary_stream(target, storage_options=storage_options) as fh:
        fh.seek(offset)
        return fh.read(length)


def open_pyarrow_parquet(
    target: Path | str,
    storage_options: dict[str, Any] | None = None,
) -> Any:
    """Open a pyarrow.parquet.ParquetFile over a local path or remote URI."""
    pq = importlib.import_module("pyarrow.parquet")
    norm = normalize_target(target)
    if isinstance(norm, Path):
        return pq.ParquetFile(str(norm))

    opts = dict(storage_options or {})
    if urlparse(norm).scheme.lower() in _HTTP_SCHEMES:
        _validate_http_uri_safe(norm)
        _harden_http_options(opts)

    try:
        fsspec = importlib.import_module("fsspec")
        pafs = importlib.import_module("pyarrow.fs")
        fs_obj, inner_path = fsspec.core.url_to_fs(norm, **opts)
        return pq.ParquetFile(inner_path, filesystem=pafs.PyFileSystem(pafs.FSSpecHandler(fs_obj)))
    except ImportError:
        fs, fs_path = _pyarrow_fs_from_uri(norm, storage_options=opts)
        return pq.ParquetFile(fs_path, filesystem=fs)
