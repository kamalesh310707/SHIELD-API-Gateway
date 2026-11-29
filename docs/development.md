# Development Guide

## Setup

```bash
pip install -r requirements-dev.txt
export PYTHONPATH=src
```

## Run locally

```bash
make run
# or
PYTHONPATH=src uvicorn shield.main:app --reload --port 8080
```

## Tests

```bash
make test
# or
PYTHONPATH=src pytest tests/ -v
```

## Docker

```bash
make up
make logs
make health
```

## Config reload

After changing environment variables:

```bash
curl -X POST http://localhost:8081/admin/config/reload
```

## Project layout

```
src/shield/     application code
dashboard/      control plane UI
tests/unit/     unit tests
tests/integration/  API-level tests
docs/           architecture & roadmap
```
