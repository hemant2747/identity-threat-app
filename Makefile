# Same targets as tasks.ps1, for bash / WSL / macOS / Linux.
PY ?= python
PROFILE ?= offline

.PHONY: help setup env ingest doctor demo run test eval scale mongo-up mongo-down

help:
	@echo "make setup | env PROFILE=ollama-json | ingest | doctor | demo | run | test | eval | scale | mongo-up | mongo-down"

setup:
	$(PY) -m venv .venv && . .venv/bin/activate && pip install -e ".[all]" && [ -f .env ] || cp .env.example .env

env:
	cat .env.example env/$(PROFILE).env > .env && echo "Wrote .env from env/$(PROFILE).env; run 'make ingest' if embeddings changed"

ingest:
	$(PY) -m scripts.ingest_knowledge --force

doctor:
	$(PY) -m scripts.doctor

demo:
	$(PY) -m scripts.demo

run:
	$(PY) -m uvicorn app.main:app --reload --port 8000

test:
	$(PY) -m pytest -q

eval:
	$(PY) -m itdr.evaluate

scale:
	$(PY) -m scripts.a6_scale

mongo-up:
	docker compose up -d mongo

mongo-down:
	docker compose down
