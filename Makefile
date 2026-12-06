# =============================================================================
# Makefile - task shortcuts for bash / WSL / macOS / Linux (tasks.ps1 has the same targets for PowerShell)
# Usage   : make setup | make env PROFILE=ollama-json | make ingest | make doctor | make demo | make run | make test
# =============================================================================
# python executable to use (override: make test PY=python3.12)
PY ?= python
# default profile for "make env"
PROFILE ?= offline

.PHONY: help setup env ingest doctor demo run test eval scale mongo-up mongo-down

# list the targets
help:
	@echo "make setup | env PROFILE=ollama-json | ingest | doctor | demo | run | test | eval | scale | mongo-up | mongo-down"

# create .venv, install everything, create .env from the example if missing
setup:
	$(PY) -m venv .venv && . .venv/bin/activate && pip install -e ".[all]" && [ -f .env ] || cp .env.example .env

# .env = .env.example followed by the profile (later values win)
env:
	cat .env.example env/$(PROFILE).env > .env && echo "Wrote .env from env/$(PROFILE).env; run 'make ingest' if embeddings changed"

# rebuild the knowledge vectors with the current embedding settings
ingest:
	$(PY) -m scripts.ingest_knowledge --force

# check LLM, embeddings and vector store
doctor:
	$(PY) -m scripts.doctor

# end-to-end run in the terminal
demo:
	$(PY) -m scripts.demo

# API with auto-reload on http://localhost:8000/docs
run:
	$(PY) -m uvicorn app.main:app --reload --port 8000

# offline test suite
test:
	$(PY) -m pytest -q

# quality, false positives, gating, runbook retrieval
eval:
	$(PY) -m itdr.evaluate

# timings and false positives at 200 / 500 / 2,000 users
scale:
	$(PY) -m scripts.a6_scale

# start / stop MongoDB with vector search
mongo-up:
	docker compose up -d mongo

mongo-down:
	docker compose down
