"""Metamorphic tests: input changes that do not change the data must not change the verdict.

Relation, for every transform T and both read paths (eager CLI loader + firewall, and
streaming `audit_files_streaming`): tier(T(f)) == tier(f), and the set of triggered
detectors is the same.

Transforms: extra blank lines at end of file, CRLF/LF line endings, shuffled data rows,
and dropping the header line while passing the same names via has_header=False.

The CI fixtures are built deterministically in code. The 4 public files (imodels credit-card,
seaborn taxis and diamonds, UCI adult) run only when SILENTDRIFT_NETWORK_TESTS=1; they are
downloaded and checked against pinned SHA-256 hashes.
"""

from __future__ import annotations

import hashlib
import os
import random
import urllib.request
from collections.abc import Callable
from pathlib import Path

import pytest
from _vv_data import ADULT_HEADER, adult_like_rows, to_csv_bytes
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from silentdrift import SilentDriftFirewall
from silentdrift.cli import _build_builtin_golden, _load_dataset_frame
from silentdrift.firewall import TIER_1_DETERMINISTIC, TIER_2_PROBABILISTIC, TIER_3_HARD_REFUSAL
from silentdrift.lakehouse import audit_files_streaming
from silentdrift.lakehouse._streaming import _iter_csv_byte_chunks

Verdict = tuple[str, frozenset[str], int]


# --------------------------------------------------------------------------- evaluation


def _verdict(receipt: object) -> Verdict:
    trig = frozenset(f.detector for f in receipt.findings if f.triggered)  # type: ignore[attr-defined]
    return receipt.adjudication_tier, trig, receipt.row_count  # type: ignore[attr-defined]


def eval_eager(path: Path, has_header: bool = True, column_names: list[str] | None = None) -> Verdict:
    df = _load_dataset_frame(path, has_header=has_header, column_names=column_names)
    return _verdict(SilentDriftFirewall().evaluate_dataframe(df, dataset_name="vv", csv_header_inferred=has_header))


def eval_stream(path: Path, has_header: bool = True, column_names: list[str] | None = None) -> Verdict:
    res = audit_files_streaming(
        [path],
        engine="polars",
        table_uri=str(path),
        snapshot_id_or_version="vv",
        max_memory_mb=1,
        has_header=has_header,
        column_names=column_names,
    )
    return _verdict(res.receipt)


PATHS: dict[str, Callable[..., Verdict]] = {"eager": eval_eager, "streaming": eval_stream}


# --------------------------------------------------------------------------- transforms


def _split(body: bytes) -> tuple[bytes, list[bytes], bytes]:
    """Return (header, data lines, line terminator) for a file without multi-line fields."""
    term = b"\r\n" if b"\r\n" in body else b"\n"
    lines = body.split(term)
    while lines and lines[-1].strip() == b"":
        lines.pop()
    return lines[0], lines[1:], term


def t_eof_lf(b: bytes) -> bytes:
    return b + b"\n"


def t_eof_many(b: bytes) -> bytes:
    return b + b"\n\n\n"


def t_eof_crlf(b: bytes) -> bytes:
    return b + b"\r\n\r\n"


def t_eof_ws(b: bytes) -> bytes:
    return b + b" \n\t\n"


def t_crlf(b: bytes) -> bytes:
    return b.replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")


def t_lf(b: bytes) -> bytes:
    return b.replace(b"\r\n", b"\n")


def _shuffle(seed: int) -> Callable[[bytes], bytes]:
    def t(b: bytes) -> bytes:
        header, rows, term = _split(b)
        rng = random.Random(seed)
        rows = rows[:]
        rng.shuffle(rows)
        return term.join([header, *rows]) + term

    t.__name__ = f"shuffle_{seed}"
    return t


TRANSFORMS: list[Callable[[bytes], bytes]] = [
    t_eof_lf,
    t_eof_many,
    t_eof_crlf,
    t_eof_ws,
    t_crlf,
    t_lf,
    *[_shuffle(s) for s in range(5)],
]


def _header_names(body: bytes) -> list[str]:
    header, _, _ = _split(body)
    return header.decode("utf-8").split(",")


def _drop_header(body: bytes) -> bytes:
    header, rows, term = _split(body)
    return term.join(rows) + term


# --------------------------------------------------------------------------- fixtures


def _ledger_bytes(rows: int) -> bytes:
    return _build_builtin_golden(rows=rows).write_csv().encode("utf-8")


FIXTURES: dict[str, Callable[[], bytes]] = {
    "adult_like": lambda: to_csv_bytes(adult_like_rows(600), ADULT_HEADER),
    "ledger_2k": lambda: _ledger_bytes(2_000),
    # Big enough that the streaming reader splits it into several chunks.
    "ledger_12k": lambda: _ledger_bytes(12_000),
}


def _write(tmp_path: Path, name: str, data: bytes) -> Path:
    p = tmp_path / name
    p.write_bytes(data)
    return p


def test_big_fixture_streams_in_several_chunks(tmp_path: Path) -> None:
    path = _write(tmp_path, "big.csv", FIXTURES["ledger_12k"]())
    chunks = list(_iter_csv_byte_chunks(path, max_memory_mb=1))
    assert len(chunks) >= 2
    assert sum(len(c) for c in chunks) == 12_000


@pytest.mark.parametrize("path_name", PATHS)
@pytest.mark.parametrize("fixture", FIXTURES)
@pytest.mark.parametrize("transform", TRANSFORMS, ids=lambda t: t.__name__)
def test_transform_preserves_verdict(
    tmp_path: Path, fixture: str, path_name: str, transform: Callable[[bytes], bytes]
) -> None:
    evaluate = PATHS[path_name]
    body = FIXTURES[fixture]()
    base = evaluate(_write(tmp_path, "base.csv", body))
    got = evaluate(_write(tmp_path, "t.csv", transform(body)))
    assert got == base


@pytest.mark.parametrize("path_name", PATHS)
@pytest.mark.parametrize("fixture", FIXTURES)
def test_header_drop_with_names_preserves_verdict(tmp_path: Path, fixture: str, path_name: str) -> None:
    evaluate = PATHS[path_name]
    body = FIXTURES[fixture]()
    base = evaluate(_write(tmp_path, "base.csv", body))
    got = evaluate(
        _write(tmp_path, "nohdr.csv", _drop_header(body)),
        has_header=False,
        column_names=_header_names(body),
    )
    assert got == base


@pytest.mark.parametrize("path_name", PATHS)
def test_interior_blank_burst_refused_under_every_transform(tmp_path: Path, path_name: str) -> None:
    evaluate = PATHS[path_name]
    rows = adult_like_rows(600)
    lines = [",".join(ADULT_HEADER)] + [",".join(r) for r in rows[:300]] + ["", "", ""] + [
        ",".join(r) for r in rows[300:]
    ]
    body = ("\n".join(lines) + "\n").encode("utf-8")
    for transform in [t_eof_lf, t_eof_many, t_eof_crlf, t_eof_ws, t_crlf, t_lf]:
        tier, trig, _ = evaluate(_write(tmp_path, f"{transform.__name__}.csv", transform(body)))
        assert tier == TIER_3_HARD_REFUSAL, transform.__name__
        assert "inline_headers_and_nulls" in trig, transform.__name__


@pytest.mark.parametrize("path_name", PATHS)
def test_quoted_multiline_field_at_eof_is_kept(tmp_path: Path, path_name: str) -> None:
    evaluate = PATHS[path_name]
    rows = adult_like_rows(200)
    body = to_csv_bytes(rows, ADULT_HEADER)
    last = [*rows[-1][:-1], '"note\n\nwith blank lines"']
    with_quote = body + (",".join(last) + "\n").encode("utf-8")
    base = evaluate(_write(tmp_path, "q.csv", with_quote))
    padded = evaluate(_write(tmp_path, "qp.csv", with_quote + b"\n\n"))
    assert padded == base
    assert base[2] == len(rows) + 1
    df = _load_dataset_frame(_write(tmp_path, "q2.csv", with_quote + b"\n\n"))
    assert df["income"][-1] == "note\n\nwith blank lines"


@settings(max_examples=40, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture])
@given(tail=st.lists(st.sampled_from(["", " ", "\t", "  \t", "\r"]), min_size=1, max_size=6))
def test_random_trailing_whitespace_never_changes_verdict(tmp_path: Path, tail: list[str]) -> None:
    body = FIXTURES["adult_like"]()
    base = eval_eager(_write(tmp_path, "b.csv", body))
    got = eval_eager(_write(tmp_path, "t.csv", body + "\n".join(tail).encode("utf-8") + b"\n"))
    assert got == base


# --------------------------------------------------------------------------- 4 public files

NETWORK = os.environ.get("SILENTDRIFT_NETWORK_TESTS") == "1"
PUBLIC = {
    "imodels_train.csv": (
        "https://huggingface.co/datasets/imodels/credit-card/resolve/"
        "aa2d71d4fb7c056745552c6b401f626e601f22a4/train.csv",
        "3b3eee34a0ef860f91feda337a9d382faeecdbfb3a2a6982adf06fd5c81562c0",
    ),
    "taxis.csv": (
        "https://raw.githubusercontent.com/mwaskom/seaborn-data/master/taxis.csv",
        "08d6d71784dbaa2651fee37fc03389754194c05d72d2d19cbc2c799dea6ac09d",
    ),
    "diamonds.csv": (
        "https://raw.githubusercontent.com/mwaskom/seaborn-data/master/diamonds.csv",
        "9574730b03aba241d899c4a97511c5061b19358fab89510774fb6c24168345c4",
    ),
    "adult.data": (
        "https://archive.ics.uci.edu/ml/machine-learning-databases/adult/adult.data",
        "5b00264637dbfec36bdeaab5676b0b309ff9eb788d63554ca0a249491c86603d",
    ),
}
ADULT_HEADER_LINE = (",".join(ADULT_HEADER) + "\n").encode("utf-8")


@pytest.fixture(scope="module")
def public_files(tmp_path_factory: pytest.TempPathFactory) -> dict[str, bytes]:
    cache = Path(os.environ.get("SILENTDRIFT_VV_CACHE", str(tmp_path_factory.mktemp("vv_public"))))
    cache.mkdir(parents=True, exist_ok=True)
    out: dict[str, bytes] = {}
    for name, (url, sha) in PUBLIC.items():
        fp = cache / name
        if not fp.exists():
            fp.write_bytes(urllib.request.urlopen(url, timeout=120).read())  # noqa: S310 - pinned public URLs
        data = fp.read_bytes()
        assert hashlib.sha256(data).hexdigest() == sha, f"{name} changed upstream"
        out[name] = data
    # adult.data has no header row; the published bytes plus a header line is the file users load.
    out["adult_hdr.csv"] = ADULT_HEADER_LINE + out["adult.data"]
    return out


public = pytest.mark.skipif(not NETWORK, reason="set SILENTDRIFT_NETWORK_TESTS=1 to download the public files")
PUBLIC_HEADED = ["imodels_train.csv", "taxis.csv", "diamonds.csv", "adult_hdr.csv"]


@public
@pytest.mark.parametrize("path_name", PATHS)
@pytest.mark.parametrize("name", PUBLIC_HEADED)
def test_public_files_as_published_pass(
    tmp_path: Path, public_files: dict[str, bytes], name: str, path_name: str
) -> None:
    tier, trig, _ = PATHS[path_name](_write(tmp_path, name, public_files[name]))
    assert tier == TIER_1_DETERMINISTIC, trig


@public
@pytest.mark.parametrize("path_name", PATHS)
@pytest.mark.parametrize("name", PUBLIC_HEADED)
@pytest.mark.parametrize("transform", TRANSFORMS, ids=lambda t: t.__name__)
def test_public_files_metamorphic(
    tmp_path: Path,
    public_files: dict[str, bytes],
    name: str,
    path_name: str,
    transform: Callable[[bytes], bytes],
) -> None:
    evaluate = PATHS[path_name]
    body = public_files[name]
    base = evaluate(_write(tmp_path, "base_" + name, body))
    got = evaluate(_write(tmp_path, "t_" + name, transform(body)))
    assert got == base


@public
@pytest.mark.parametrize("path_name", PATHS)
def test_public_adult_headerless(tmp_path: Path, public_files: dict[str, bytes], path_name: str) -> None:
    evaluate = PATHS[path_name]
    raw = _write(tmp_path, "adult.data", public_files["adult.data"])
    tier_plain, trig_plain, _ = evaluate(raw)
    assert tier_plain == TIER_2_PROBABILISTIC
    assert trig_plain == {"header_row_looks_like_data"}
    assert evaluate(raw, has_header=False, column_names=ADULT_HEADER)[0] == TIER_1_DETERMINISTIC
