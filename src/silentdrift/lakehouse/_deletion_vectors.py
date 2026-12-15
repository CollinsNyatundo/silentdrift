"""Pure-Python Delta Lake Deletion Vector (Roaring64 + Z85) decoder (v1.1.0)."""

from __future__ import annotations

import struct
import uuid
import zlib
from pathlib import Path
from typing import Any

from silentdrift.lakehouse._uris import is_remote_uri, join_uri, normalize_target, read_uri_range

_MAX_DV_BYTES = 64 * 1024 * 1024  # 64 MiB hard ceiling on single Deletion Vector payload

_Z85_ALPHABET = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ.-:+=^!/*?&<>()[]{}@%$#"
_Z85_MAP = {ch: idx for idx, ch in enumerate(_Z85_ALPHABET)}
_DELTA_DV_MAGIC_LE = 1681511377  # 0x6439d3d1 per Delta Protocol Deletion Vector spec
_DELTA_DV_MAGIC_LEGACY_BE = 1681511376  # 0x6439d3d0 inline spec example variant
_ROARING_COOKIE_NO_RUN = 12346
_ROARING_COOKIE_RUN = 12347


def z85_decode(encoded: str) -> bytes:
    """Decode ZeroMQ Z85 string without requiring Python 3.13 base64.z85decode."""
    if len(encoded) % 5 != 0:
        raise ValueError(f"Invalid Z85 length ({len(encoded)}); must be a multiple of 5.")
    out = bytearray()
    for i in range(0, len(encoded), 5):
        val = 0
        for ch in encoded[i : i + 5]:
            if ch not in _Z85_MAP:
                raise ValueError(f"Invalid Z85 character {ch!r}.")
            val = val * 85 + _Z85_MAP[ch]
        if val >= 2**32:
            raise ValueError(f"Invalid Z85 block overflows uint32: {encoded[i : i + 5]!r}")
        out.extend(val.to_bytes(4, "big"))
    return bytes(out)


def resolve_delta_dv_path(table_uri: str | Path, dv_desc: dict[str, Any]) -> str | None:
    """Resolve physical file location for Delta DeletionVectorDescriptor ('u', 'p', or None for inline 'i')."""
    storage_type = str(dv_desc.get("storageType", ""))
    raw_ref = str(dv_desc.get("pathOrInlineDv", ""))
    if storage_type == "i":
        return None
    norm_table = normalize_target(table_uri)
    if storage_type == "p":
        resolved_ref = raw_ref
    elif storage_type == "u":
        if len(raw_ref) < 20:
            raise ValueError(f"Delta 'u' deletionVector descriptor shorter than 20 Z85 UUID chars: {raw_ref!r}")
        prefix = raw_ref[:-20]
        uuid_b85 = raw_ref[-20:]
        uid = uuid.UUID(bytes=z85_decode(uuid_b85))
        rel = f"{prefix}/deletion_vector_{uid}.bin" if prefix else f"deletion_vector_{uid}.bin"
        resolved_ref = join_uri(table_uri, rel)
    else:
        raise ValueError(f"Unsupported Delta DeletionVector storageType: {storage_type!r}")

    if isinstance(norm_table, Path):
        if is_remote_uri(resolved_ref):
            raise ValueError(
                f"Delta Deletion Vector path '{resolved_ref}' uses a remote URI inside a local table '{table_uri}'."
            )
        norm_dv = normalize_target(resolved_ref)
        assert isinstance(norm_dv, Path)
        table_root = norm_table.resolve()
        dv_resolved = norm_dv.resolve()
        if not dv_resolved.is_relative_to(table_root):
            raise ValueError(
                f"Delta Deletion Vector path '{resolved_ref}' escapes local table root '{table_root}'."
            )
        return str(dv_resolved)
    return resolved_ref


def _decode_roaring32(buf: bytes, pos: int, *, high32: int = 0) -> tuple[set[int], int]:
    cookie_u32 = struct.unpack_from("<I", buf, pos)[0]
    low = cookie_u32 & 0xFFFF
    if low == _ROARING_COOKIE_NO_RUN:
        has_run = False
        size = struct.unpack_from("<I", buf, pos + 4)[0]
        pos += 8
        run_bits = b""
    elif low == _ROARING_COOKIE_RUN:
        has_run = True
        size = (cookie_u32 >> 16) + 1
        nb = (size + 7) // 8
        run_bits = buf[pos + 4 : pos + 4 + nb]
        pos += 4 + nb
    else:
        raise ValueError(f"Unsupported Roaring32 cookie: {low}")

    headers = [struct.unpack_from("<HH", buf, pos + 4 * i) for i in range(size)]
    pos += 4 * size
    if (not has_run) or size >= 4:
        pos += 4 * size  # skip offset header table

    out: set[int] = set()
    hi_shift = high32 << 32
    for idx, (ckey, card_m1) in enumerate(headers):
        card = card_m1 + 1
        prefix = hi_shift | (ckey << 16)
        is_run = has_run and bool((run_bits[idx >> 3] >> (idx & 7)) & 1)
        if is_run:
            n_runs = struct.unpack_from("<H", buf, pos)[0]
            pos += 2
            for _ in range(n_runs):
                st_val, ln_m1 = struct.unpack_from("<HH", buf, pos)
                pos += 4
                if st_val + ln_m1 > 0xFFFF:
                    raise ValueError(
                        f"Roaring32 run overflows 16-bit container (start={st_val}, len_m1={ln_m1})."
                    )
                for v in range(st_val, st_val + ln_m1 + 1):
                    out.add(prefix | v)
        elif card <= 4096:
            vals = struct.unpack_from(f"<{card}H", buf, pos)
            pos += 2 * card
            for v in vals:
                out.add(prefix | v)
        else:
            words = struct.unpack_from("<1024Q", buf, pos)
            pos += 8192
            for w_idx, w in enumerate(words):
                if w:
                    base_b = prefix | (w_idx << 6)
                    for b in range(64):
                        if (w >> b) & 1:
                            out.add(base_b | b)
    return out, pos


def decode_delta_dv_payload(raw: bytes) -> set[int]:
    """Decode raw Delta Deletion Vector bytes (without .bin length framing) into deleted row indices."""
    if len(raw) < 12:
        raise ValueError(f"Delta Deletion Vector payload too short ({len(raw)} bytes).")
    magic_le = struct.unpack_from("<I", raw, 0)[0]
    magic_be = struct.unpack_from(">I", raw, 0)[0]
    if magic_le == _DELTA_DV_MAGIC_LE:
        n_buckets = struct.unpack_from("<Q", raw, 4)[0]
        pos = 12
        all_rows: set[int] = set()
        for _ in range(n_buckets):
            hi = struct.unpack_from("<I", raw, pos)[0]
            pos += 4
            rows, pos = _decode_roaring32(raw, pos, high32=hi)
            all_rows.update(rows)
        return all_rows
    if magic_be == _DELTA_DV_MAGIC_LEGACY_BE:
        rows, _ = _decode_roaring32(raw, 12, high32=0)
        return rows
    raise ValueError(f"Unsupported Delta Deletion Vector magic: le={magic_le:#x}, be={magic_be:#x}")


def decode_delta_deletion_vector(
    dv_desc: dict[str, Any],
    *,
    table_uri: str | Path,
    storage_options: dict[str, Any] | None = None,
) -> set[int]:
    """Read and decode a Delta Lake DeletionVectorDescriptor ('i', 'u', or 'p') to 0-based row indices."""
    storage_type = str(dv_desc.get("storageType", ""))
    if storage_type == "i":
        payload = z85_decode(str(dv_desc.get("pathOrInlineDv", "")))
        decoded = decode_delta_dv_payload(payload)
    else:
        dv_path = resolve_delta_dv_path(table_uri, dv_desc)
        assert dv_path is not None
        offset = int(dv_desc.get("offset") or 0)
        size_in_bytes = int(dv_desc.get("sizeInBytes") or 0)
        if offset < 0:
            raise ValueError(f"Invalid negative Delta Deletion Vector offset: {offset}")
        if size_in_bytes <= 0 or size_in_bytes > _MAX_DV_BYTES:
            raise ValueError(
                f"Invalid Delta Deletion Vector sizeInBytes: {size_in_bytes} (max {_MAX_DV_BYTES})"
            )

        # Read 4-byte BE size prefix + payload + 4-byte BE CRC32 checksum per Delta Protocol
        chunk = read_uri_range(dv_path, offset, size_in_bytes + 8, storage_options=storage_options)
        if len(chunk) >= 4 + size_in_bytes and struct.unpack_from(">I", chunk, 0)[0] == size_in_bytes:
            if len(chunk) < 8 + size_in_bytes:
                raise ValueError(
                    f"Truncated Delta Deletion Vector CRC32 footer in '{dv_path}' "
                    f"(expected {8 + size_in_bytes} bytes, got {len(chunk)})."
                )
            payload = chunk[4 : 4 + size_in_bytes]
            expected_crc = struct.unpack_from(">I", chunk, 4 + size_in_bytes)[0]
            actual_crc = zlib.crc32(payload) & 0xFFFFFFFF
            if actual_crc != expected_crc:
                raise ValueError(
                    f"Delta Deletion Vector CRC32 mismatch in '{dv_path}' "
                    f"(expected {expected_crc:#010x}, computed {actual_crc:#010x})."
                )
            decoded = decode_delta_dv_payload(payload)
        else:
            decoded = decode_delta_dv_payload(chunk[:size_in_bytes])

    expected_card = dv_desc.get("cardinality")
    if expected_card is not None and len(decoded) != int(expected_card):
        raise ValueError(
            f"Delta Deletion Vector cardinality mismatch: decoded {len(decoded)} rows, "
            f"descriptor declared {int(expected_card)}."
        )
    return decoded
