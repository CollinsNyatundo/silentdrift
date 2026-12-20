"""Unpatched release configuration, version parity, and GitHub Action manifest checks."""

from __future__ import annotations

import re
import tomllib
import uuid
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

import silentdrift
from silentdrift import licensing


def _metadata_field_violations(action_text: str) -> list[str]:
    """Scan YAML `name:` and `description:` scalars (including folded `>` / `|` / multiline) for `${{`."""
    violations: list[str] = []
    block_indent: int | None = None
    block_field = ""

    for lineno, raw_line in enumerate(action_text.splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))

        if block_indent is not None:
            if indent > block_indent:
                if "${{" in raw_line:
                    violations.append(f"line {lineno}: ${{{{ }}}} inside multiline {block_field}")
                continue
            block_indent = None
            block_field = ""

        m = re.match(r"^(?:-\s+)?(description|name)\s*:\s*(.*)$", stripped)
        if m:
            field_name, rest = m.group(1), m.group(2)
            if "${{" in rest:
                violations.append(f"line {lineno}: ${{{{ }}}} in {field_name}")
            if rest.startswith((">", "|")) or rest == "" or (
                rest.startswith(('"', "'")) and not rest.endswith(rest[0])
            ):
                block_indent = indent
                block_field = field_name

    return violations


def test_release_licensing_config_sanity() -> None:
    """Validate real shipped Polar IDs, issuer public keys, and version parity without fixtures."""
    org_uuid = uuid.UUID(licensing.POLAR_ORGANIZATION_ID)
    assert str(org_uuid) == licensing.POLAR_ORGANIZATION_ID
    assert licensing.BENEFIT_TIERS
    valid_modes = {licensing.MODE_TEAM, licensing.MODE_ENTERPRISE, licensing.MODE_COMMERCIAL}
    for benefit_id, mode in licensing.BENEFIT_TIERS.items():
        assert str(uuid.UUID(benefit_id)) == benefit_id
        assert mode in valid_modes

    assert licensing.ISSUER_PUBLIC_KEYS
    for kid, pub_b64 in licensing.ISSUER_PUBLIC_KEYS.items():
        assert kid.strip() == kid and len(kid) > 0
        raw = licensing._b64decode(pub_b64)
        assert len(raw) == 32
        Ed25519PublicKey.from_public_bytes(raw)

    root = Path(__file__).resolve().parents[1]
    ver_file = (root / "VERSION").read_text(encoding="utf-8").strip()
    pyproject = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))
    assert ver_file == pyproject["project"]["version"] == silentdrift.__version__
    assert re.fullmatch(r"\d+\.\d+\.\d+", ver_file)


def test_action_manifest_has_no_invalid_expressions_and_pins_uses() -> None:
    """Catch GitHub Actions metadata template traps and unpinned `uses:` references in action.yml."""
    root = Path(__file__).resolve().parents[1]
    action_text = (root / "action.yml").read_text(encoding="utf-8")

    # Verify the multiline parser catches folded descriptions (`description: >`)
    folded_sample = "inputs:\n  k:\n    description: >\n      Pass ${{ secrets.MY_KEY }}\n"
    assert _metadata_field_violations(folded_sample), "multiline metadata guard failed to catch folded ${{ }}"

    assert not _metadata_field_violations(action_text)

    for expr in re.findall(r"\$\{\{(.*?)\}\}", action_text, flags=re.DOTALL):
        assert "secrets." not in expr, f"action.yml expression must not reference secrets: {expr!r}"

    for uses_ref in re.findall(r"^\s*(?:-\s+)?uses:\s*([^\s#]+)", action_text, flags=re.MULTILINE):
        assert re.fullmatch(r"[^@]+@[0-9a-f]{40}", uses_ref), f"action.yml step must be SHA-pinned: {uses_ref}"

    for wf in sorted((root / ".github" / "workflows").glob("*.yml")):
        wf_text = wf.read_text(encoding="utf-8")
        for uses_ref in re.findall(r"^\s*(?:-\s+)?uses:\s*([^\s#]+)", wf_text, flags=re.MULTILINE):
            if uses_ref.startswith("./"):
                continue
            assert re.fullmatch(r"[^@]+@[0-9a-f]{40}", uses_ref), f"{wf.name} must SHA-pin: {uses_ref}"
