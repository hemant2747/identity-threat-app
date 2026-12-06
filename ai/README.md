# ai/ - the A6 agent service

Everything AI lives here: the LangGraph detection and response graphs, the LLM and embedding factories, the vector store (JSON files or MongoDB), the LangGraph checkpointer, the audit log and the knowledge base. It runs as its own FastAPI service on **127.0.0.1:8100** and is called **only by the backend** (shared secret `AGENT_SERVICE_TOKEN` in the `X-Service-Token` header).

Paths in this folder's code comments (`core/...`, `itdr/...`) are relative to `ai/`.

## Run

`./start-all.sh` at the repository root does all of this. By hand (inside `ai/`):

```bash
python -m venv .venv && .venv/bin/pip install -e ".[all]"   # Windows: .venv\Scripts\pip
.venv/bin/python -m scripts.ingest_knowledge --if-needed      # data/ from seed/ + vectors for the embedding model
.venv/bin/python -m agent_api                                  # serve on AGENT_HOST:AGENT_PORT (add --reload while coding)
```

Settings come from the repository's `.env` (an optional `ai/.env` overrides it). Logs go to stderr; `start-all.*` append them to `../logs/agent.log`.

## API (all `/v1` routes need `X-Service-Token`)

| Route | What |
|---|---|
| `POST /v1/detect` | `{"days": 14, "attacks": true, "auto_respond": true, "wait": false}`: detection inline, response graphs on a background pool (`AGENT_WORKERS`) |
| `GET /v1/incidents` | summary rows, newest run first, most severe first; `responding` = graphs still running |
| `GET /v1/incidents/{id}` | incident, response state, pending approvals |
| `POST /v1/incidents/{id}/decision` | `{"approver": "<from the backend's token>", "decisions": {...}}`; 409 when nothing is pending |
| `GET /v1/knowledge/search?q=&k=&type=` | semantic search |
| `GET /health`, `GET /ready`, `GET /metrics` | liveness, readiness (knowledge built with the current embeddings), latency (token needed) |

Interactive docs: http://127.0.0.1:8100/docs.

## Layout

```text
agent_api/   HTTP layer: main.py (app, middleware, probes), routes.py (/v1), registry.py (incident index,
             background pool, atomic decisions), security.py (service token), datawatch.py (keeps data/ complete
             while running), __main__.py (start command)
core/        config.py (settings), bootstrap.py (data/ from seed/ + vector rebuild; missing()/heal()), llm.py, embeddings.py,
             vectorstore/ (json_store, mongo_store, retriever),
             checkpoint.py, audit.py, guardrails.py, chunking.py, text.py, telemetry.py, logs.py
itdr/        generator, normalize, detectors, identity_graph, correlation, knowledge, response, graph, evaluate
scripts/     ingest_knowledge (--force / --if-needed), doctor, demo, a6_scale
seed/        committed knowledge base (knowledge/*.md) + the data README, copied into data/ at start
data/        generated (safe to delete, also while running): knowledge copy, vectors*/, audit, eval, checkpoints.
             Checked before every request and every FOLDER_CHECK_SECONDS (default 5) and recreated - agent_api/datawatch.py
tests/       43 offline tests (conftest pins a fake LLM, hash embeddings, JSON vectors, a temp data dir)
```

## Tools

```bash
.venv/bin/python -m pytest -q              # offline test suite
.venv/bin/python -m scripts.doctor         # OK / FAIL for the LLM, embeddings and vector store in .env
.venv/bin/python -m scripts.demo           # the agents end to end in the terminal, no HTTP
.venv/bin/python -m itdr.evaluate          # quality report -> data/eval/a6_report.json
.venv/bin/python -m scripts.a6_scale       # detection latency at 200 / 500 / 2,000 users
```
