# A6 - Identity Threat Detection and Response (ITDR)

A multi-agent system built with **LangGraph** and **LangChain** that detects identity attack chains in Microsoft Entra ID and Okta logs, turns noisy alerts into incidents with MITRE ATT&CK techniques and attack paths, looks up the right response runbook in a **vector store**, contains automatically where it is safe, and waits for a human, durably, where it is not.

Everything that matters is switchable from `.env`:

| What | Variable | Options |
|---|---|---|
| Chat model | `LLM_PROVIDER` | `fake` (offline), `ollama` (local), `openai`, `azure_openai`, `anthropic`, `openai_compatible` (LM Studio, vLLM, llama.cpp) |
| API key | `LLM_API_KEY` | your OpenAI / Azure / Anthropic key (not needed for `fake` and `ollama`) |
| Embeddings | `EMBEDDING_PROVIDER` | `hash` (offline), `ollama`, `openai`, `azure_openai`, `sentence_transformers` |
| Vector store | `VECTOR_BACKEND` | `json` (plain JSON files in `data/vectors/`, committed in the repo), `mongo` (MongoDB `$vectorSearch`) |
| Paused approvals | `CHECKPOINTER` | `memory`, `sqlite`, `mongo` |
| Audit log | `AUDIT_BACKEND` | `file`, `mongo` |

The default is fully offline: no key, no model download, no database. It runs in seconds and is what the tests use.

---

## Quick start (Windows PowerShell)

```powershell
cd E:\DEC-PROJECT-2026\a6-identity-threat-response
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -e ".[all]"
copy .env.example .env

python -m pytest -q              # 32 tests, offline
python -m scripts.demo           # detect -> enrich -> contain -> approve, in the terminal
python -m uvicorn app.main:app --reload --port 8000    # then open http://localhost:8000/docs
```

Or use the task runner: `.\tasks.ps1 setup`, `.\tasks.ps1 demo`, `.\tasks.ps1 run`, `.\tasks.ps1 test`.
(If PowerShell blocks scripts: `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`.)

On bash / WSL / macOS: `python -m venv .venv && source .venv/bin/activate`, then the same commands, or `make setup`, `make demo`, `make run`.

Requires Python 3.10 or newer.

---

## Switching the LLM

Ready-made profiles live in `env/`. A profile is `.env.example` plus a few overrides:

```powershell
.\tasks.ps1 env ollama-json        # PowerShell
make env PROFILE=ollama-json       # bash
```

| Profile | Chat model | Embeddings | Vector store |
|---|---|---|---|
| `offline` | fake (deterministic) | hash | JSON files |
| `ollama-json` | Ollama `qwen3:8b` | Ollama `nomic-embed-text` (768) | JSON files |
| `ollama-mongo` | Ollama `qwen3:8b` | Ollama `nomic-embed-text` (768) | MongoDB `$vectorSearch` |
| `openai` | OpenAI `gpt-4.1-mini` (API key) | `text-embedding-3-small` (1536) | JSON files |
| `azure-openai` | Azure OpenAI deployment (key or Entra ID) | Azure embedding deployment | JSON files |
| `anthropic-ollama` | Anthropic (API key) | Ollama `nomic-embed-text` | JSON files |
| `lmstudio` | any OpenAI-compatible server on `LLM_BASE_URL` | hash | JSON files |

### Local LLM with Ollama

```powershell
ollama pull qwen3:8b             # or qwen3:4b / llama3.1:8b on smaller machines
ollama pull nomic-embed-text
.\tasks.ps1 env ollama-json
python -m scripts.ingest_knowledge --force     # re-embed the knowledge base with the new embedding model
python -m scripts.doctor                       # checks the model, the embeddings and the vector store
python -m scripts.demo
```

### Hosted model with an API key

Edit `.env` (never commit it; it is in `.gitignore`):

```ini
LLM_PROVIDER=openai
LLM_MODEL=gpt-4.1-mini
LLM_API_KEY=sk-...
```

Embeddings can stay local (`EMBEDDING_PROVIDER=ollama` or `hash`) or move to the same provider; `EMBEDDING_API_KEY` defaults to `LLM_API_KEY`. A missing key fails at start-up with a clear message, not at the first request.

Only the incident **narrative** uses the chat model. Detection, correlation, attack paths and the containment plan are deterministic code, so switching models never changes what gets contained.

---

## Switching the vector store

### JSON files in the repo (default)

`data/vectors/knowledge.json` holds the knowledge base: a manifest (embedding fingerprint, dimensions, count) and one record per line with its text, metadata and embedding. It is committed, so a fresh clone works immediately, and a changed runbook shows up as a readable diff. Closed incidents are written to `data/vectors/incident_memory.json` (git-ignored).

### MongoDB with vector search

```powershell
docker compose up -d mongo                    # mongodb/mongodb-atlas-local: mongod + mongot, supports $vectorSearch
.\tasks.ps1 env ollama-mongo                  # or set VECTOR_BACKEND=mongo in your own .env
python -m scripts.ingest_knowledge --force    # writes the collection and creates the vector index (waits until queryable)
python -m scripts.demo
```

`MONGO_VECTOR_MODE=atlas` uses `$vectorSearch` with the metadata filters declared as filter fields in the index; `client` works on any MongoDB (filter in MongoDB, cosine in Python). MongoDB Atlas works the same way with your Atlas connection string in `MONGO_URI`.

### When you change embeddings

Vectors from two different models are not comparable. Every collection records the embedding **fingerprint** (`provider:model:dim`) it was built with, and the store refuses to search with a different configuration. The error tells you what to run:

```text
EmbeddingMismatch: knowledge.json was built with embeddings 'hash:feature-hash-v1:384' but the current config
is 'ollama:nomic-embed-text:768'. Rebuild it: python -m scripts.ingest_knowledge --force
```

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

- **Detection graph**: normalises Entra sign-in, Entra audit and Okta System Log events onto one schema; eight detector agents run in parallel with LangGraph `Send` (impossible travel, MFA fatigue, password spray, token reuse, privilege escalation, OAuth consent, service-principal persistence, anomalous service-principal sign-in); the correlation agent groups signals into incidents with union-find and time-bounded indicator links.
- **Response graph** (one checkpointed thread per incident): attack paths on the identity graph, rarity-weighted forensics, the **playbook agent** (retrieves runbooks and MITRE notes from the vector store through a LangChain retriever), the **memory agent** (finds similar closed incidents in the vector store), and a narrative written by the LLM through an LCEL chain that cites runbooks as `[kb:<id>]`. Low-risk actions run immediately; high-risk ones pause on `interrupt()` until an admin decides, from any replica, even after a restart (with `CHECKPOINTER=sqlite` or `mongo`).
- **Safety**: the approver comes from the token, silence rejects, a second decision returns 409, every step is in a hash-chained audit log, attacker-controlled strings (app names, user agents) are clipped and scanned before the LLM sees them, a narrative that downplays a real incident is replaced, and the knowledge agents are fail-open so containment never waits on retrieval.

## The API

```powershell
$t = (Invoke-RestMethod -Method Post "http://localhost:8000/auth/dev-token?user=frank").access_token
$h = @{Authorization = "Bearer $t"}
$r = Invoke-RestMethod -Method Post http://localhost:8000/a6/detect -Headers $h -ContentType "application/json" -Body '{"days": 14}'
$r.incidents | Format-Table incident_id, risk, identity, pending_approvals
Invoke-RestMethod "http://localhost:8000/a6/knowledge/search?q=MFA%20push%20bombing&k=3" -Headers $h
```

| Endpoint | Who | What |
|---|---|---|
| `POST /auth/dev-token?user=frank` | anyone (ENV=local only) | dev token; `frank` and `hemant` are admins, `erin` is read-only |
| `POST /a6/detect` | admin | generate 14 days of telemetry, detect, start a response thread per incident |
| `GET /a6/incidents/{id}` | any user | incident, runbooks, similar incidents, attack paths, actions, pending approvals |
| `POST /a6/incidents/{id}/decision` | admin | `{"decisions": {"<action_id>": "approve"}}`; anything not approved is rejected |
| `GET /a6/knowledge/search?q=...` | any user | semantic search over the runbook knowledge base |
| `GET /ready`, `/health`, `/metrics` | ops | readiness (shows the active backends, never secrets), latency per agent |

## Tests and evaluation

```powershell
python -m pytest -q          # 32 tests: detection quality, interrupt/resume, restart durability, injection, both vector backends, every LLM switch
python -m itdr.evaluate      # incident F1, false positives per day, evasive variants, gating, runbook hit@k
python -m scripts.a6_scale   # timings and false positives at 200 / 500 / 2,000 users
```

Offline results on the synthetic tenant: 4/4 attack chains (incident F1 1.0), 0 false incidents in 30 clean days, 2/4 held-out evasive variants detected, 100% of high-risk actions human-approved, and the right runbook ranked first for all four chains. All data is synthetic; re-run the evaluation with a real model before quoting model-quality numbers.

## Project layout

```text
docs/CODE_GUIDE.md    detailed code guide (start here to understand the code)
core/                 platform: config (.env), LLM factory, embeddings, guardrails, audit, checkpoints, telemetry, chunking
core/vectorstore/     VectorStore contract, JsonVectorStore, MongoVectorStore, LangChain retriever adapter
itdr/                 the A6 agents: generator, normalize, detectors, identity_graph, correlation (narrative chain),
                      knowledge (runbook RAG + incident memory), response, graph (LangGraph), api, evaluate
app/                  FastAPI app and authentication
scripts/              ingest_knowledge, doctor, demo, a6_scale
data/knowledge/       runbooks, MITRE technique notes, approval policy (markdown with front matter)
data/vectors/         JSON vector store (knowledge.json is committed)
env/                  .env profiles
tests/                offline test suite
```

## Adding knowledge

Drop a markdown file in `data/knowledge/` with front matter:

```yaml
---
id: rb-mailbox-rule-abuse
title: Runbook - Malicious inbox rules
type: runbook                 # runbook | technique | policy
techniques: [T1564.008]
signals: [token_reuse]
---
```

then run `python -m scripts.ingest_knowledge --force` and commit the updated `data/vectors/knowledge.json`.

## Troubleshooting

| Symptom | Fix |
|---|---|
| `EmbeddingMismatch` | Embedding settings changed: `python -m scripts.ingest_knowledge --force` |
| `LLM_PROVIDER=openai needs LLM_API_KEY` | Put the key in `.env` |
| `ModuleNotFoundError: langchain_ollama` (or openai, anthropic, pymongo) | `pip install -e ".[all]"` |
| Doctor says the model returns 768 dims but `EMBEDDING_DIM=384` | Set `EMBEDDING_DIM` to the model's size and re-ingest |
| `$vectorSearch` errors or returns nothing right after ingest | The index is still building; ingest waits for it, otherwise retry after a few seconds |
| Ollama answers include `<think>` blocks | Stripped automatically; or use a non-reasoning model such as `llama3.1:8b` |
| `git` says "dubious ownership" | `git config --global --add safe.directory E:/DEC-PROJECT-2026/a6-identity-threat-response` |

## Documentation

- **[docs/CODE_GUIDE.md](docs/CODE_GUIDE.md)**: the detailed code guide - architecture, every file's purpose, outcome and dependencies, end-to-end call chains, the LangGraph graphs node by node, LangChain usage, the vector store, every configuration variable, data models, security design, tests, and how to extend the system.
- **[data/README.md](data/README.md)**: what every data file is, the knowledge front matter and the JSON vector file format.
- Every source file starts with a header (Purpose, Outcome, Used by, Uses) and has line-level comments.
- The design, measurements, security model and interview kit are in the guide *Project A6 - Identity Threat Detection and Response* and the companion book *Agentic AI Systems in Production*.
