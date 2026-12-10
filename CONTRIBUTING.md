# Contributing to SilentDrift

We welcome contributions that strengthen silent-corruption detection, add new query engine benchmark targets, or harden the sidecar API.

## Development Setup
```bash
git clone https://github.com/CollinsNyatundo/silentdrift.git
cd silentdrift
uv venv .venv
uv pip install -e ".[dev,mlflow]"
pytest -v
```

## Standards
- **Type Safety:** Strict Python type hints everywhere; Pydantic v2 models with `extra="forbid"` on API boundaries.
- **Financial Arithmetic:** Always use `decimal.Decimal` for monetary ground truths — never `float`.
- **Security:** Every new endpoint or parser must satisfy `docs/07-SECURITY-FRAMEWORK.md` and include negative security tests in `tests/test_security_hardening.py`.
- **Commits:** Semantic prefixes (`feat:`, `fix:`, `docs:`, `refactor:`, `test:`, `chore:`).
