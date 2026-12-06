# =============================================================================
# Makefile - task shortcuts for bash / WSL / macOS / Linux (tasks.ps1 has the same targets for PowerShell)
#
# Purpose : one short command per common job across the three services (ai/, backend/, frontend/).
# Usage   : make start | stop | status | logs | smoke        run the whole stack (start-all.sh / stop-all.sh)
#           make recreate                                    delete logs/ + data folders while running; check they return
#           make env PROFILE=ollama-json                     switch .env to a profile from env/ (keeps secrets)
#           make setup                                       create ai/.venv, backend/.venv, frontend/node_modules
#           make test                                        all tests: agent, backend, log runner, frontend
#           make ingest | doctor | demo | eval | scale       agent-service tools (run inside ai/)
#           make mongo-up | mongo-down | docker-up | docker-down
# Note    : recipe lines must start with a TAB character.
# =============================================================================
# system Python used to create the virtual environments and run env/apply.py
PY ?= python3
# default profile for "make env"
PROFILE ?= offline
# each service's own interpreter
AI_PY := ai/.venv/bin/python
BE_PY := backend/.venv/bin/python

.PHONY: help start stop status logs smoke recreate env setup test test-ai test-backend test-tools test-frontend ingest doctor demo eval scale mongo-up mongo-down docker-up docker-down

# list the targets
help:
	@sed -n '4,12p' Makefile

# start agent, backend and frontend (logs appended to logs/*.log)
start:
	./start-all.sh

# stop all three
stop:
	./stop-all.sh

# what is running
status:
	./start-all.sh --status

# follow the three logs
logs:
	tail -n 20 -F logs/agent.log logs/backend.log logs/frontend.log

# end-to-end check of the running stack (stdlib only)
smoke:
	$(PY) e2e/smoke.py

# delete logs/, ai/data/ and backend/data/ while the stack runs, then check they come back (destructive: --yes)
recreate:
	$(PY) e2e/recreate.py --yes

# .env = .env.example + env/$(PROFILE).env, keeping AGENT_SERVICE_TOKEN, JWT_SECRET and API keys
env:
	$(PY) env/apply.py $(PROFILE)

# create the virtual environments and install everything (start-all.sh does this on first run too)
setup:
	[ -f .env ] || cp .env.example .env
	[ -x $(AI_PY) ] || $(PY) -m venv ai/.venv
	$(AI_PY) -m pip install -e "ai[all]"
	[ -x $(BE_PY) ] || $(PY) -m venv backend/.venv
	$(BE_PY) -m pip install -e "backend[dev]"
	cd frontend && npm ci

# every test of every service
test: test-ai test-backend test-tools test-frontend

# agent service: offline tests (fake LLM, hash embeddings, JSON vectors, mongomock)
test-ai:
	cd ai && .venv/bin/python -m pytest -q

# backend: auth, roles, forwarding, error mapping (fake agent in-process)
test-backend:
	cd backend && .venv/bin/python -m pytest -q

# the log runner used by start-all (tools/run_logged.py); any Python with pytest will do
test-tools:
	$(BE_PY) -m pytest -q tools/tests

# frontend: lint, type check, production build
test-frontend:
	cd frontend && npm run lint && npm run typecheck && npm run build

# rebuild the knowledge vectors with the current embedding settings
ingest:
	cd ai && .venv/bin/python -m scripts.ingest_knowledge --force

# check LLM, embeddings and vector store
doctor:
	cd ai && .venv/bin/python -m scripts.doctor

# end-to-end run of the agents in the terminal (no HTTP)
demo:
	cd ai && .venv/bin/python -m scripts.demo

# evaluation report (ai/data/eval/a6_report.json)
eval:
	cd ai && .venv/bin/python -m itdr.evaluate

# detection latency at 200 / 500 / 2,000 users
scale:
	cd ai && .venv/bin/python -m scripts.a6_scale

# MongoDB with vector search (for VECTOR_BACKEND=mongo)
mongo-up:
	docker compose up -d mongo

mongo-down:
	docker compose down

# the whole stack in containers (agent, backend, frontend)
docker-up:
	docker compose --profile app up -d --build

docker-down:
	docker compose --profile app down
