# A6 - Identity Threat Detection and Response (ITDR)

A multi-agent system built with **LangGraph** and **LangChain** that detects identity attack chains in Microsoft Entra ID and Okta logs, turns noisy alerts into incidents with MITRE ATT&CK techniques and attack paths, looks up the right response runbook in a **vector store**, contains automatically where it is safe, and waits for a human, durably, where it is not.

The repository holds three services, each in its own folder:

```text
 browser ──> frontend/  Next.js 16 console          127.0.0.1:3000   logs/frontend.log
               │  /api proxy (same request id)
               v
             backend/   FastAPI gateway: sign-in,    127.0.0.1:8000   logs/backend.log
               │        roles, approver from token
               │  X-Service-Token (shared secret)
               v
             ai/        FastAPI agent service:       127.0.0.1:8100   logs/agent.log
                        LangGraph agents, LLM, embeddings, vector store, checkpoints, audit
```

| Folder | What it is | Language | Tests |
|---|---|---|---|
| [`ai/`](ai/README.md) | the agents: detection and response graphs, LLM and embedding factories, JSON / MongoDB vector store, knowledge base | Python 3.10+ | 43 (offline) |
| [`backend/`](backend/README.md) | the public API: dev or Entra ID tokens, Admin role checks, forwards to the agent service | Python 3.10+ | 11 (fake agent) |
| [`frontend/`](frontend/README.md) | the console: incidents, evidence chain, approvals, knowledge search, system status | TypeScript, Next.js 16, React 19 | lint, types, build |

Everything that matters is switchable from the one `.env` at the repository root:

| What | Variable | Options |
|---|---|---|
| Chat model | `LLM_PROVIDER` | `fake` (offline), `ollama` (local), `openai`, `azure_openai`, `anthropic`, `openai_compatible` (LM Studio, vLLM, llama.cpp) |
| API key | `LLM_API_KEY` | your OpenAI / Azure / Anthropic key (not needed for `fake` and `ollama`) |
| Embeddings | `EMBEDDING_PROVIDER` | `hash` (offline), `ollama`, `openai`, `azure_openai`, `sentence_transformers` |
| Vector store | `VECTOR_BACKEND` | `json` (plain JSON files in `ai/data/vectors*/`), `mongo` (MongoDB `$vectorSearch`) |
| Paused approvals | `CHECKPOINTER` | `memory`, `sqlite`, `mongo` |
| Ports | `FRONTEND_PORT`, `BACKEND_PORT`, `AGENT_PORT` | 3000, 8000, 8100 |

---

## Quick start

Needs **Python 3.10+**, **Node.js 20.9+**, and **Ollama** if `.env` uses it (the `.env` on this machine does: `qwen3:8b` + `nomic-embed-text`).

```bash
ollama pull qwen3:8b             # once, if .env uses Ollama
ollama pull nomic-embed-text

./start-all.sh                   # Git Bash / WSL / Linux / macOS
.\start-all.ps1                  # Windows PowerShell
```

Then open **http://127.0.0.1:3000**, sign in as `frank` (admin), press **Run detection**, open an incident and approve or reject the high-risk steps. Sign in as `erin` in another tab to see the read-only view.

On the first run the script creates `.env` (if missing) and a shared `AGENT_SERVICE_TOKEN`, creates `ai/.venv` and `backend/.venv`, installs the frontend's `node_modules`, checks Ollama, builds the knowledge vectors for the embedding model in use, then starts **agent → backend → frontend** and waits until each answers its health check. Later starts take seconds.

**Models that are not pulled.** If the chat or embedding model named in `.env` is not installed in Ollama, `start-all` uses the best installed one for that run and says so (for example `qwen3:8b is not installed - using llama3.2:3b for this run`); with no chat model at all it uses the built-in offline model, with no embedding model the offline hash embeddings. `.env` is not changed, so after `ollama pull qwen3:8b` the next start uses it. The choice is made by `env/pick_ollama_models.py`.

| Command | What it does |
|---|---|
| `./start-all.sh` | start all three in the background (returns when they are healthy) |
| `./start-all.sh -f` | start, then follow the three logs; **Ctrl+C stops everything** |
| `./start-all.sh backend frontend` | start only some services |
| `./start-all.sh --status` | what is running, with pids and ports |
| `./start-all.sh --prod` | frontend as a production build (`next build` + `next start`) |
| `./stop-all.sh` | stop all three (whole process trees) |
| `python e2e/smoke.py` | end-to-end check of the running stack, the way a browser uses it |
| `python e2e/recreate.py --yes` | delete `logs/`, `ai/data/`, `backend/data/` while the stack runs and check they come back |

PowerShell has the same switches: `.\start-all.ps1 -Follow`, `-Status`, `-Prod`, `.\stop-all.ps1`. (If scripts are blocked: `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`.) The task runners wrap the same commands: `make start|stop|status|logs|smoke|test` and `.\tasks.ps1 start|stop|status|logs|smoke|test`.

## Logs

Each service appends to its own file in `logs/` ([docs/LOGS.md](docs/LOGS.md)); every start adds a `===== ... starting =====` line, every stop a `stopped` line.

| File | Contents |
|---|---|
| `logs/agent.log` | knowledge ingestion, one line per request, agent and LLM errors with stack traces |
| `logs/backend.log` | one line per request **with the signed-in user**, agent-call failures |
| `logs/frontend.log` | Next.js start, page requests, one line per `/api` call, server errors, browser console errors (dev) |

The same request id travels through all three, so one action can be followed end to end:

```text
$ grep rid=7f3a9c01d2e4 logs/*.log
logs/frontend.log: ... INFO  [frontend] proxy: rid=7f3a9c01d2e4 POST /a6/detect 200 470.2ms
logs/backend.log:  ... INFO  [backend] api: rid=7f3a9c01d2e4 user=frank POST /a6/detect 200 455.1ms
logs/agent.log:    ... INFO  [agent] api: rid=7f3a9c01d2e4 POST /v1/detect 200 412.8ms
```

## Generated folders (safe to delete, also while running)

`logs/`, `ai/data/` and `backend/data/` are not in git and rebuild themselves. Delete any of them at any time: while the stack runs it comes back within a few seconds, without a restart (each one is checked continuously, not only at start-up); a stopped stack recreates it at the next start.

| Folder | Checked by | When | Comes back with |
|---|---|---|---|
| `logs/` | `tools/run_logged.py` (every service runs through it) | with every log line, and every `FOLDER_CHECK_SECONDS` | the folder and one file per service; the first line of a recreated file says so |
| `ai/data/` | `ai/core/bootstrap.py`, `ai/agent_api/datawatch.py` | at start-up, before every request to the agent, and every `FOLDER_CHECK_SECONDS` | `README.md` and `knowledge/*.md` from `ai/seed/`, the knowledge vectors re-embedded with the model in use, `audit/`, a new `checkpoints.sqlite` |
| `backend/data/` | `backend/app/bootstrap.py`, `backend/app/datawatch.py` | at start-up, before every request to the backend, and every `FOLDER_CHECK_SECONDS` | `users.json` and `README.md` from `backend/seed/` |

`FOLDER_CHECK_SECONDS` is in `.env` (default 5; 0 turns the periodic check off, the per-request and per-line checks stay). What was repaired is logged with a `data:` line in `logs/agent.log` / `logs/backend.log`.

Edits are kept: a seed file you changed in `data/` is never overwritten, and a runbook you add to `ai/data/knowledge/` is indexed at the next start. Runtime state does not come back: deleting `ai/data/` drops the audit chain, the memory of past incidents and approvals that were still pending (those incidents turn to "error" with the reason, so nobody approves something that can no longer run). On Windows the agent's open `checkpoints.sqlite` cannot be deleted while the agent runs - Windows refuses to delete files in use - but everything around it is deleted and recreated. `.run/` holds the process ids `stop-all` needs; if they are lost (deleted, or `logs/` deleted with an older version that kept them in `logs/.pids/`), `stop-all` finds the A6 services by their ports instead and stops only processes of this repository.

Try it on the running stack: `python e2e/recreate.py --yes` deletes all three folders, waits for them to come back without sending a request, then checks that detection, search and logging still work.

---

## Switching the LLM

Ready-made profiles live in `env/`. Applying one rewrites `.env` from `.env.example` plus the profile, and keeps this machine's secrets (service token, JWT secret, API keys):

```bash
python env/apply.py ollama-json        # or: make env PROFILE=ollama-json  /  .\tasks.ps1 env ollama-json
./stop-all.sh && ./start-all.sh        # restart; vectors are rebuilt if the embedding model changed
```

| Profile | Chat model | Embeddings | Vectors |
|---|---|---|---|
| `offline` | fake (deterministic) | hash | `ai/data/vectors/` |
| `ollama-json` | Ollama `qwen3:8b` | Ollama `nomic-embed-text` (768) | `ai/data/vectors-ollama/` |
| `ollama-mongo` | Ollama `qwen3:8b` | Ollama `nomic-embed-text` (768) | MongoDB `$vectorSearch` |
| `openai` | OpenAI `gpt-4.1-mini` (API key) | `text-embedding-3-small` (1536) | `ai/data/vectors-openai/` |
| `azure-openai` | Azure OpenAI deployment (key or Entra ID) | Azure embedding deployment | `ai/data/vectors-azure/` |
| `anthropic-ollama` | Anthropic (API key) | Ollama `nomic-embed-text` | `ai/data/vectors-ollama/` |
| `lmstudio` | any OpenAI-compatible server on `LLM_BASE_URL` | hash | `ai/data/vectors/` |

For a hosted model, edit `.env` (never commit it; it is in `.gitignore`):

```ini
LLM_PROVIDER=openai
LLM_MODEL=gpt-4.1-mini
LLM_API_KEY=sk-...
```

A missing key fails at start-up with a clear message, not at the first request. Only the incident **narrative** uses the chat model: detection, correlation, attack paths and the containment plan are deterministic code, so switching models never changes what gets contained.

## Switching the vector store

- **JSON files (default)**: `<VECTOR_DIR>/knowledge.json` (for example `ai/data/vectors-ollama/knowledge.json`) holds the knowledge base - a manifest (embedding fingerprint, dimensions, count) and one record per line. It is built automatically from `ai/data/knowledge/*.md` at start. Each embedding model writes to its own folder (`VECTOR_DIR`), so switching profiles does not throw away another model's vectors.
- **MongoDB**: `docker compose up -d mongo`, then `python env/apply.py ollama-mongo` and `./start-all.sh`. `MONGO_VECTOR_MODE=atlas` uses `$vectorSearch` with filter fields; `client` works on any MongoDB. MongoDB Atlas works the same with your connection string in `MONGO_URI`.
- **Changing embeddings**: every collection records the embedding fingerprint (`provider:model:dim`) it was built with and refuses to search with another. `start-all.*` rebuild it automatically (`ingest_knowledge --if-needed`); by hand: `cd ai && .venv/bin/python -m scripts.ingest_knowledge --force`.

---

## What it does

```mermaid
flowchart LR
  subgraph Detection graph
    A[Entra ID + Okta logs] --> B[ingest / normalise]
    B -->|Send x8| C[8 detector agents]
    C --> D[correlation agent<br/>incidents + MITRE]
  end
  subgraph Response graph: one durable thread per incident
    D --> E[attack-path agent]
    D --> F[forensics agent] --> G[memory agent<br/>similar incidents]
    D --> H[playbook agent<br/>runbook RAG]
    G --> I[narrative agent<br/>LLM, cites kb:ids]
    H --> I
    E --> J[response planner]
    I --> J
    J --> K[auto: low/medium risk]
    K --> L{{approval gate<br/>interrupt}}
    L --> M[execute approved] --> N[close + remember]
  end
  V[(vector store<br/>JSON or MongoDB)] -.-> H
  V -.-> G
  N -.-> V
```

- **Detection graph** (fast, answered inline): normalises Entra sign-in, Entra audit and Okta System Log events onto one schema; eight detector agents run in parallel with LangGraph `Send`; the correlation agent groups signals into incidents.
- **Response graph** (one checkpointed thread per incident, run on a background pool so a slow local LLM never blocks the UI): attack paths, rarity-weighted forensics, the **playbook agent** (runbooks from the vector store through a LangChain retriever), the **memory agent** (similar closed incidents), and an LLM narrative that cites runbooks as `[kb:<id>]`. Low-risk actions run immediately; high-risk ones pause on `interrupt()` until an admin decides in the console.
- **Safety**: only the backend can call the agent service (shared secret, loopback only); the approver is the signed-in admin from the token, never the request body; silence rejects; a second decision returns 409; every step is in a hash-chained audit log; attacker-controlled log strings are clipped and scanned before the LLM sees them and rendered as text (never HTML) in the console; a narrative that downplays a real incident is replaced.

## The API

The browser uses the frontend's `/api` proxy; scripts can call the backend directly:

```powershell
$t = (Invoke-RestMethod -Method Post "http://127.0.0.1:8000/auth/dev-token?user=frank").access_token
$h = @{Authorization = "Bearer $t"}
Invoke-RestMethod -Method Post http://127.0.0.1:8000/a6/detect -Headers $h -ContentType "application/json" -Body '{"days": 14}'
(Invoke-RestMethod http://127.0.0.1:8000/a6/incidents -Headers $h).incidents | Format-Table incident_id, risk, status, pending_approvals
```

| Backend endpoint | Who | What |
|---|---|---|
| `GET /auth/dev-users`, `POST /auth/dev-token?user=frank` | anyone (ENV=local only) | test users; `frank` and `hemant` are admins, `erin` is read-only |
| `GET /auth/me` | signed in | id, roles, `is_admin` |
| `POST /a6/detect` | admin | detect; response graphs start in the background (`"wait": true` to block) |
| `GET /a6/incidents` | signed in | summary rows; `responding` tells how many are still running |
| `GET /a6/incidents/{id}` | signed in | incident, narrative, runbooks, similar incidents, attack paths, actions, pending approvals |
| `POST /a6/incidents/{id}/decision` | admin | `{"decisions": {"<action_id>": "approve"}}`; anything not approved is rejected |
| `GET /a6/knowledge/search?q=...` | signed in | semantic search over the knowledge base |
| `GET /health`, `/ready`, `/metrics` | ops | backend + agent readiness and configuration (never secrets), latency per agent step |

Interactive docs: http://127.0.0.1:8000/docs (backend) and http://127.0.0.1:8100/docs (agent service; needs the service token).

## Tests and evaluation

```bash
make test                         # or .\tasks.ps1 test - every service
cd ai && .venv/bin/python -m pytest -q        # 43 tests: detection, interrupt/resume, restart durability, injection,
                                              #   both vector backends, every LLM switch, the agent HTTP API, data/ rebuild
cd backend && .venv/bin/python -m pytest -q   # 11 tests: auth, roles, approver from token, error mapping, request ids, data/ rebuild
backend/.venv/bin/python -m pytest -q tools/tests   # 5 tests: the log runner (recreated logs/, rotation, stop signals)
cd frontend && npm run lint && npm run typecheck && npm run build
python e2e/smoke.py               # the whole running stack, through the frontend
python e2e/recreate.py --yes      # delete the generated folders while it runs; they come back
cd ai && .venv/bin/python -m itdr.evaluate    # incident F1, false positives per day, evasive variants, gating, hit@k
```

Offline results on the synthetic tenant: 4/4 attack chains (incident F1 1.0), 0 false incidents in 30 clean days, 2/4 held-out evasive variants detected, 100% of high-risk actions human-approved, and the right runbook ranked first for all four chains. All data is synthetic; re-run the evaluation with a real model before quoting model-quality numbers.

## Project layout

```text
.env / .env.example     one configuration for all three services (.env is git-ignored)
env/                    profiles + apply.py (switch .env, keep secrets)
start-all.sh/.ps1       start agent -> backend -> frontend, logs appended to logs/
stop-all.sh/.ps1        stop them
tools/run_logged.py     runs each service and appends its output to logs/ (recreates logs/ if deleted)
logs/                   generated: agent.log, backend.log, frontend.log (docs/LOGS.md); safe to delete any time
.run/                   generated: pid files of the running services (stop-all reads them)
e2e/smoke.py            end-to-end check through the frontend
e2e/recreate.py         deletes the generated folders on the running stack and checks they come back
ai/                     AI agent service (Python)        -> ai/README.md
  agent_api/              FastAPI app: /v1 routes, background response pool, service-token check
  core/                   config, LLM + embedding factories, vector stores, guardrails, audit, checkpoints, logs
  itdr/                   the A6 agents: generator, detectors, correlation, knowledge, response, graphs, evaluate
  scripts/                ingest_knowledge, doctor, demo, a6_scale
  seed/                   committed knowledge base (copied into data/ at start) -> ai/seed/README.md
  data/                   generated: knowledge copy, JSON vectors, audit, checkpoints (safe to delete any time)
  tests/                  offline test suite
backend/                API gateway (Python)             -> backend/README.md
  app/                    FastAPI app, auth, routes, agent client, config, logs
  seed/users.json         local test users (copied to data/ at start; data/ is safe to delete)
  tests/                  tests with a fake agent
frontend/               Next.js console (TypeScript)     -> frontend/README.md
  app/                    routes: /, /incidents/[id], /knowledge, /system, /login, /api/[...path] proxy
  components/             IncidentList, IncidentView, EvidenceChain, DecisionRail, ...
  lib/                    API client, session, types, formatting, server log format
docs/CODE_GUIDE.md      detailed code guide (start here to understand the code)
docker-compose.yml      MongoDB, Ollama, and the three services in containers (--profile app)
```

## Adding knowledge

Drop a markdown file in `ai/data/knowledge/` (your machine only) or `ai/seed/knowledge/` (shipped with the repo) with front matter (`id`, `title`, `type: runbook | technique | policy`, `techniques`, `signals`), then restart with `./start-all.sh`: the knowledge vectors are rebuilt because the files changed.

## Troubleshooting

| Symptom | Fix |
|---|---|
| `Ollama is not answering at http://localhost:11434` | start the Ollama app (or `ollama serve`), then `./start-all.sh` again |
| `qwen3:8b is not installed - using <model> for this run` | Works as is; `ollama pull qwen3:8b` to use the configured model (about 5 GB; `qwen3:4b` is lighter - set `LLM_MODEL` in `.env`) |
| `port 8000 is already in use` | another program uses it: stop it, or change `BACKEND_PORT` and `BACKEND_URL` in `.env` |
| console says "agent service unavailable" | the agent is down: `./start-all.sh --status`, then read the end of `logs/agent.log` |
| "backend and agent service tokens do not match" | `AGENT_SERVICE_TOKEN` differs (an `ai/.env` or `backend/.env` override?) - keep one value in the root `.env` |
| `EmbeddingMismatch` | embedding settings changed: `./start-all.sh` rebuilds; by hand `ingest_knowledge --force` in `ai/` |
| `LLM_PROVIDER=openai needs LLM_API_KEY` | put the key in `.env` |
| Ollama answers include `<think>` blocks | stripped automatically; or use a non-reasoning model such as `llama3.1:8b` |
| `$'\r': command not found` from `start-all.sh` | the file got Windows line endings: `git checkout -- start-all.sh` (`.gitattributes` keeps `*.sh` on LF) |
| `git` says "dubious ownership" | `git config --global --add safe.directory E:/DEC-PROJECT-2026/a6-identity-threat-response` |

## Documentation

- **[docs/CODE_GUIDE.md](docs/CODE_GUIDE.md)**: architecture, every file's purpose, outcome and dependencies, end-to-end call chains, the LangGraph graphs node by node, the three services and how they talk, every configuration variable, security design, tests, and how to extend the system.
- Service READMEs: [ai/](ai/README.md), [backend/](backend/README.md), [frontend/](frontend/README.md); data folders: [ai/seed/README.md](ai/seed/README.md), [backend/seed/README.md](backend/seed/README.md); logs: [docs/LOGS.md](docs/LOGS.md).
- Every source file starts with a header (Purpose, Outcome, Used by, Uses) and has line-level comments.
