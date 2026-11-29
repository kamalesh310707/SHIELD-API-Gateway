# Contributing to S.H.I.E.L.D

Thank you for contributing to S.H.I.E.L.D!

## Development Setup

```bash
pip install -r requirements-dev.txt
```

## Running Checks

```bash
ruff check src tests
PYTHONPATH=src pytest -v
```

## Pull Request Guidelines

1. Keep changes focused and modular (`proxy`, `resilience`, `security`, `observability`).
2. Add unit and/or integration tests for all new features and bug fixes.
3. Update relevant docs (`README.md`, `docs/runbooks.md`, `CHANGELOG.md`).
4. Ensure CI (`ruff` + `pytest`) passes before requesting review.
