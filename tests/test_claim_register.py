"""Guards for docs/claims/register.yaml: claims in README.md and COMMERCIAL-LICENSE.md must stay
backed by evidence that exists, and claims without evidence must be labelled where they appear."""

from __future__ import annotations

import ast
import json
import re
import shutil
import subprocess
import tomllib
from functools import cache
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
REGISTER = ROOT / "docs" / "claims" / "register.yaml"
CLAIM_FILES = {"README.md", "COMMERCIAL-LICENSE.md"}
STATUSES = {"verified", "partial", "unverified", "contradicted", "commitment"}
NODE_RE = re.compile(r"tests/test_[A-Za-z0-9_]+\.py::test_[A-Za-z0-9_]+")
COMMIT_RE = re.compile(r"^([0-9a-f]{7,40}):(.+)$")


def _claims() -> list[dict[str, object]]:
    data = yaml.safe_load(REGISTER.read_text(encoding="utf-8"))
    claims = data["claims"]
    assert isinstance(claims, list)
    return claims


CLAIMS = _claims()


@cache
def _test_functions(rel_path: str) -> frozenset[str]:
    """Top-level test function names defined in a test module."""
    tree = ast.parse((ROOT / rel_path).read_text(encoding="utf-8"))
    return frozenset(
        n.name for n in tree.body if isinstance(n, ast.FunctionDef | ast.AsyncFunctionDef)
    )


def _node_exists(node_id: str) -> bool:
    rel_path, _, name = node_id.partition("::")
    return (ROOT / rel_path).is_file() and name in _test_functions(rel_path)


@cache
def _git_history_available() -> bool:
    git = shutil.which("git")
    if git is None or not (ROOT / ".git").exists():
        return False
    shallow = subprocess.run(
        [git, "rev-parse", "--is-shallow-repository"], cwd=ROOT, capture_output=True, text=True, check=False
    )
    return shallow.returncode == 0 and shallow.stdout.strip() == "false"


def _blob_exists(commit: str, path: str) -> bool:
    git = shutil.which("git")
    assert git is not None
    res = subprocess.run([git, "cat-file", "-e", f"{commit}:{path}"], cwd=ROOT, capture_output=True, check=False)
    return res.returncode == 0


def test_register_entries_are_well_formed() -> None:
    ids = [c["id"] for c in CLAIMS]
    assert len(ids) == len(set(ids)), "duplicate claim ids"
    for c in CLAIMS:
        assert set(c) <= {"id", "file", "quote", "evidence", "status", "note"}, c["id"]
        assert c["file"] in CLAIM_FILES, c["id"]
        assert c["status"] in STATUSES, c["id"]
        assert isinstance(c["quote"], str) and c["quote"].strip(), c["id"]
        assert isinstance(c["evidence"], list), c["id"]
        if c["status"] in {"partial", "unverified", "contradicted", "commitment"}:
            assert c.get("note"), f"{c['id']}: {c['status']} claims need a note"


@pytest.mark.parametrize("claim", CLAIMS, ids=lambda c: c["id"])
def test_quote_still_in_file(claim: dict[str, object]) -> None:
    text = (ROOT / str(claim["file"])).read_text(encoding="utf-8")
    assert text.count(str(claim["quote"])) >= 1, f"quote no longer in {claim['file']}; update the register"


@pytest.mark.parametrize("claim", CLAIMS, ids=lambda c: c["id"])
def test_evidence_exists(claim: dict[str, object]) -> None:
    evidence = claim["evidence"]
    assert isinstance(evidence, list)
    if claim["status"] in {"verified", "partial"}:
        assert evidence, f"{claim['id']}: {claim['status']} claims need evidence"
    for item in evidence:
        item = str(item)
        if "::" in item:
            assert _node_exists(item), f"{claim['id']}: test not found: {item}"
            continue
        m = COMMIT_RE.match(item)
        if m:
            if not _git_history_available():
                pytest.skip("full git history not available")
            assert _blob_exists(m.group(1), m.group(2)), f"{claim['id']}: not in git history: {item}"
            continue
        assert (ROOT / item).exists(), f"{claim['id']}: file not found: {item}"


@pytest.mark.parametrize(
    "claim",
    [c for c in CLAIMS if c["status"] in {"unverified", "contradicted"}],
    ids=lambda c: c["id"],
)
def test_unbacked_claims_are_labelled_in_place(claim: dict[str, object]) -> None:
    text = (ROOT / str(claim["file"])).read_text(encoding="utf-8")
    for line in text.splitlines():
        if str(claim["quote"]) in line:
            assert "unverified" in line.lower(), f"{claim['id']}: label the claim as unverified where it appears"


def test_every_test_cited_in_docs_is_collected() -> None:
    cited: set[str] = set()
    for doc in ["docs/07-SECURITY-FRAMEWORK.md", "documentation/tests.md"]:
        cited |= set(NODE_RE.findall((ROOT / doc).read_text(encoding="utf-8")))
    missing = sorted(n for n in cited if not _node_exists(n))
    assert cited and not missing, missing


def test_clopper_pearson_figures_in_readme() -> None:
    from scipy.stats import beta

    upper = float(beta.ppf(0.975, 1, 7))  # 0 events in 7 trials, two-sided 95%
    assert round(upper * 100) == 41
    assert "as high as about 41%" in (ROOT / "README.md").read_text(encoding="utf-8")


def test_auto_stream_threshold_is_64_mib() -> None:
    from silentdrift.cli import AUTO_STREAM_FILE_BYTES

    assert AUTO_STREAM_FILE_BYTES == 64 * 1024 * 1024


def test_registry_has_8_signatures() -> None:
    data = json.loads((ROOT / "registry" / "pathologies.json").read_text(encoding="utf-8"))
    assert data["count"] == 8
    assert len(data["signatures"]) == 8
    from silentdrift.registry import PathologyRegistry

    assert len(PathologyRegistry().list_summary()) == 8  # what `silentdrift registry` lists


def test_action_has_29_inputs() -> None:
    action = yaml.safe_load((ROOT / "action.yml").read_text(encoding="utf-8"))
    assert len(action["inputs"]) == 29


def test_core_dependencies_are_polars_and_numpy() -> None:
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    names = sorted(re.split(r"[<>=!~\[ ]", d, maxsplit=1)[0].lower() for d in project["dependencies"])
    assert names == ["numpy", "polars"]
