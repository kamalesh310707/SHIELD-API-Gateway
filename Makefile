.PHONY: help install run up down logs health test lint clean

help:
	@echo "S.H.I.E.L.D – Available commands"
	@echo "  make install   Install dependencies"
	@echo "  make run       Run locally (uvicorn)"
	@echo "  make up        Build & start with Docker"
	@echo "  make down      Stop containers"
	@echo "  make logs      Follow gateway logs"
	@echo "  make health    Check /health"
	@echo "  make test      Run tests"
	@echo "  make lint      Run ruff"
	@echo "  make clean     Remove containers and cache"

install:
	pip install -r requirements-dev.txt

run:
	PYTHONPATH=src uvicorn shield.main:app --host 0.0.0.0 --port 8080 --reload

up:
	docker compose up --build -d
	@echo "Gateway: http://localhost:8081"
	@echo "Health:  http://localhost:8081/health"

down:
	docker compose down

logs:
	docker compose logs -f gateway

health:
	curl -s http://localhost:8081/health | python -m json.tool

test:
	PYTHONPATH=src pytest tests/ -v

lint:
	ruff check src/ tests/

clean:
	docker compose down -v --rmi local 2>/dev/null || true
	find . -type d -name __pycache__ -exec rm -rf {} + 2>/dev/null || true
	find . -type d -name .pytest_cache -exec rm -rf {} + 2>/dev/null || true
