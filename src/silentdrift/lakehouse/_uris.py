"""Cloud/object-store & local URI abstraction for lakehouse streaming and manifests (v1.1.0)."""

from __future__ import annotations

import importlib
from pathlib import Path
from typing import IO, Any
from urllib.parse import urlparse
from urllib.request import url2pathname

_REMOTE_SCHEMES = frozenset({"s3", "s3a", "gs", "gcs", "abfs", "abfss", "az", "adl", "memory", "mock", "http", "https"})


def is_remote_uri(target: Path | str) -> bool:
    """Return True if target uses a non-local object-store / remote URI scheme."""
    if isinstance(target, Path):
        return False
    parsed = urlparse(str(target))
    return parsed.scheme.lower() in _REMOTE_SCHEMES


def normalize_target(target: Path | str) -> Path | str:
    """Convert file:// URIs or local strings into Path; keep remote URIs as strings."""
    s = str(target)
    if is_remote_uri(s):
        return s
    parsed = urlparse(s)
    if parsed.scheme == "file":
        return Path(url2pathname(parsed.path))
    return Path(s)


def join_uri(base: Path | str, rel: str) -> str:
    """Join a relative child path onto either a local directory or a remote URI prefix."""
    clean_rel = rel.lstrip("/")
    if is_remote_uri(base):
        return f"{str(base).rstrip('/')}/{clean_rel}"
    return str(Path(base) / clean_rel)


def _open_via_fsspec(uri: str, storage_options: dict[str, Any] | None = None) -> IO[bytes] | None:
    try:
        fsspec = importlib.import_module("fsspec")
    except ImportError:
        return None
    opts = dict(storage_options or {})
    of = fsspec.open(uri, mode="rb", **opts)
    return of.open()


def open_binary_stream(
    target: Path | str,
    storage_options: dict[str, Any] | None = None,
) -> IO[bytes]:
    """Open a binary readable stream for either local files or remote URIs (s3/gs/abfs/memory)."""
    norm = normalize_target(target)
    if isinstance(norm, Path):
        return norm.open("rb")

    stream = _open_via_fsspec(norm, storage_options=storage_options)
    if stream is not None:
        return stream

    try:
        pafs = importlib.import_module("pyarrow.fs")
    except ImportError as exc:
        raise ImportError(
            f"Remote URI '{norm}' requires optional dependency 'fsspec' or 'pyarrow'. "
            'Install with: pip install "silentdrift[iceberg]" or "pip install fsspec"'
        ) from exc
    fs, fs_path = pafs.FileSystem.from_uri(norm)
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

    try:
        fsspec = importlib.import_module("fsspec")
        pafs = importlib.import_module("pyarrow.fs")
        fs_obj, inner_path = fsspec.core.url_to_fs(norm, **(storage_options or {}))
        pa_fs = pafs.PyFileSystem(pafs.FSSpecHandler(fs_obj))
        return pq.ParquetFile(inner_path, filesystem=pa_fs)
    except Exception:
        pafs = importlib.import_module("pyarrow.fs")
        pa_fs, fs_path = pafs.FileSystem.from_uri(norm)
        return pq.ParquetFile(fs_path, filesystem=pa_fs)
