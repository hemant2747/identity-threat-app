# A6 Identity Threat Detection and Response - Code Guide

This guide explains the whole repository: what every file is for, what it produces, which files use it, how a request flows through the code, how the LangGraph graphs and LangChain pieces fit together, how the vector store and the LLM are switched from `.env`, and how to extend the system.

Every source file also carries its own header (Purpose, Outcome, Used by, Uses) and line-level comments. This guide is the map; the files are the detail.

**Contents**

1. [The system in one page](#1-the-system-in-one-page)
2. [Architecture](#2-architecture)
3. [File map: purpose, outcome, dependencies](#3-file-map-purpose-outcome-dependencies)
4. [End-to-end flows (call chains)](#4-end-to-end-flows-call-chains)
5. [The LangGraph graphs in detail](#5-the-langgraph-graphs-in-detail)
6. [How LangChain is used](#6-how-langchain-is-used)
7. [The vector store](#7-the-vector-store)
8. [Switching the LLM](#8-switching-the-llm)
9. [Configuration reference](#9-configuration-reference)
10. [Data models](#10-data-models)
11. [Detectors, correlation patterns and the response policy](#11-detectors-correlation-patterns-and-the-response-policy)
12. [Security design](#12-security-design)
13. [Tests, evaluation and CI](#13-tests-evaluation-and-ci)
14. [How to extend](#14-how-to-extend)
15. [Troubleshooting](#15-troubleshooting)
16. [Glossary](#16-glossary)

---

## 1. The system in one page

**Problem.** Attackers rarely break in; they log in. Password sprays, MFA push bombing, stolen session tokens (AiTM phishing), malicious OAuth app consents and backdoored service principals all look like normal identity events one by one.

**What the code does.**

1. `itdr/generator.py` creates 14 days of realistic Entra ID and Okta logs for a 200-user company and injects four labelled attack chains (plus four held-out evasive variants).
2. The **detection graph** (`itdr/graph.py`) normalises the logs (`itdr/normalize.py`), runs eight deterministic detectors in parallel (`itdr/detectors.py`) and correlates their signals into incidents with MITRE ATT&CK techniques (`itdr/correlation.py`).
3. The **response graph** runs once per incident as a durable thread. In parallel it computes attack paths (`itdr/identity_graph.py`), forensics, and - from the **vector store** - the matching runbooks and similar past incidents (`itdr/knowledge.py`). An LLM writes a narrative that cites the runbooks (LangChain LCEL chain in `itdr/correlation.py`). A deterministic planner tiers containment actions (`itdr/response.py`): low risk runs immediately, high risk pauses on LangGraph `interrupt()` until an admin approves through the API.
4. Every step is written to a hash-chained audit log (`core/audit.py`).

**What you can switch in `.env`.** The LLM (`LLM_PROVIDER`: fake, ollama, openai, azure_openai, anthropic, openai_compatible) with `LLM_API_KEY`; the embeddings (`EMBEDDING_PROVIDER`); the vector store (`VECTOR_BACKEND`: `json` files in `data/vectors/` or `mongo`); where paused approvals live (`CHECKPOINTER`); where the audit log lives (`AUDIT_BACKEND`).

**Design rule that runs through everything.** Language models never decide what gets contained. Detectors, correlation, attack paths and the plan are code; the LLM only writes the analyst narrative, and its input and output are guarded.

---

## 2. Architecture

### Layers

```mermaid
flowchart TB
  subgraph Entry points
    API["app/main.py + itdr/api.py<br/>FastAPI"]
    CLI["scripts/*.py<br/>demo, ingest, doctor, scale"]
    TESTS["tests/*.py"]
  end
  subgraph "itdr/ - the A6 agents"
    GRAPH["graph.py<br/>LangGraph detection + response graphs"]
    GEN[generator.py] --> NORM[normalize.py] --> DET[detectors.py] --> COR["correlation.py<br/>correlate, forensics, narrate"]
    IDG[identity_graph.py]
    KN["knowledge.py<br/>playbooks + memory"]
    RESP[response.py]
    EVAL[evaluate.py]
  end
  subgraph "core/ - platform"
    CFG[config.py]
    LLM[llm.py]
    EMB[embeddings.py]
    VS["vectorstore/<br/>json_store, mongo_store, retriever"]
    AUD[audit.py]
    CKP[checkpoint.py]
    GRD[guardrails.py]
    TEL[telemetry.py]
    CHK[chunking.py]
  end
  subgraph External, chosen in .env
    PROV["LLM: fake / Ollama / OpenAI / Azure OpenAI / Anthropic / LM Studio"]
    EPROV["Embeddings: hash / Ollama / OpenAI / Azure / sentence-transformers"]
    STORE["Vectors: data/vectors/*.json or MongoDB"]
    STATE["Checkpoints: memory / SQLite / MongoDB"]
  end
  API --> GRAPH
  CLI --> GRAPH
  TESTS --> GRAPH
  GRAPH --> GEN
  GRAPH --> IDG
  GRAPH --> KN
  GRAPH --> RESP
  GRAPH --> AUD
  GRAPH --> CKP
  COR --> LLM --> PROV
  COR --> GRD
  KN --> VS --> STORE
  KN --> EMB --> EPROV
  CKP --> STATE
  CFG -.-> LLM
  CFG -.-> EMB
  CFG -.-> VS
  CFG -.-> CKP
  CFG -.-> AUD
```

Dependencies point one way: `app` and `scripts` use `itdr`; `itdr` uses `core`; `core` never imports `itdr`. That keeps the platform reusable for the next projects (K1, A7).

### The two graphs

```mermaid
flowchart LR
  subgraph "Detection graph (per batch)"
    S1((START)) --> ING[ingest] -->|Send x8| D[detect] --> C[correlate] --> E1((END))
  end
  subgraph "Response graph (per incident, checkpointed)"
    S2((START)) --> AP[attack_path]
    S2 --> FX[forensics] --> SIM[similar]
    S2 --> PB[playbooks]
    PB --> NAR[narrate]
    SIM --> NAR
    AP --> PL[plan]
    NAR --> PL
    PL --> EA[execute_auto] --> AG{{approval_gate<br/>interrupt}} --> EX[execute_approved] --> CL[close] --> E2((END))
  end
```

---

## 3. File map: purpose, outcome, dependencies

Generated from the real import graph of the code ("Uses" = internal modules a file imports; "Used by" = internal modules that import it).

| File | Lines | Purpose | Outcome / main API | Uses (internal) | Used by |
|---|---|---|---|---|---|
| `app/__init__.py` | 1 | HTTP layer package | - | - | - |
| `app/auth.py` | 126 | Token validation (dev JWT or Entra ID) -> `Principal` | `get_principal`, `require_admin`, `mint_dev_token` | `core/config.py` | `app/main.py`, `itdr/api.py` |
| `app/main.py` | 105 | FastAPI application, middleware, ops endpoints | `app` for uvicorn; `/health`, `/ready`, `/metrics`, `/auth/dev-token` | `app/auth.py`, `core/config.py`, `core/telemetry.py`, `core/vectorstore/__init__.py`, `itdr/api.py` | `tests/test_api.py` |
| `core/__init__.py` | 28 | Platform package; cache reset | `reset_all()` clears every cached singleton | `core/checkpoint.py`, `core/config.py`, `core/embeddings.py`, `core/llm.py`, `core/vectorstore/__init__.py` | `tests/conftest.py`, `tests/test_knowledge.py`, `tests/test_platform.py` |
| `core/audit.py` | 127 | Hash-chained, append-only audit log (file or MongoDB) | `AuditLog(stream).append()`, `.verify()` | `core/config.py`, `core/vectorstore/__init__.py` | `itdr/graph.py`, `scripts/demo.py`, `tests/test_knowledge.py`, `tests/test_platform.py` |
| `core/checkpoint.py` | 66 | LangGraph checkpointer factory (memory / sqlite / mongo) | `get_checkpointer()`, `reset_checkpointer()` | `core/config.py` | `core/__init__.py`, `itdr/graph.py`, `tests/test_itdr.py` |
| `core/chunking.py` | 90 | Markdown front matter + heading-aware chunking with breadcrumbs | `load_markdown()`, `chunk_markdown()` -> `Chunk` | - | `scripts/ingest_knowledge.py`, `tests/test_platform.py` |
| `core/config.py` | 159 | All settings from env vars/.env, typed and validated | `get_settings()` -> `Settings`; fails fast on bad values or missing keys | - | `app/auth.py`, `app/main.py`, `core/__init__.py`, `core/audit.py`, `core/checkpoint.py`, `core/embeddings.py`, `core/guardrails.py`, `core/llm.py`, `core/telemetry.py`, `core/vectorstore/__init__.py`, `itdr/evaluate.py`, `itdr/graph.py`, `itdr/knowledge.py`, `itdr/response.py`, `scripts/demo.py`, `scripts/doctor.py`, `scripts/ingest_knowledge.py`, `tests/test_itdr.py`, `tests/test_platform.py` |
| `core/embeddings.py` | 175 | Embedding factory for every `EMBEDDING_PROVIDER`; prefixes, normalisation, fingerprint | `get_embeddings()`, `fingerprint()`, `HashEmbeddings` | `core/config.py`, `core/text.py` | `core/__init__.py`, `core/vectorstore/__init__.py`, `core/vectorstore/retriever.py`, `itdr/knowledge.py`, `scripts/doctor.py`, `scripts/ingest_knowledge.py`, `tests/test_platform.py` |
| `core/guardrails.py` | 116 | Prompt-injection rules and fencing of untrusted text | `scan_injection()` -> `ScanResult`, `fence_untrusted()` | `core/config.py` | `itdr/correlation.py`, `tests/test_platform.py` |
| `core/llm.py` | 193 | Chat-model factory for every `LLM_PROVIDER`; offline heuristic model | `get_chat_model()`, `ask()`, `@heuristic(task)`, `strip_thinking()` | `core/config.py` | `core/__init__.py`, `itdr/correlation.py`, `scripts/doctor.py`, `tests/test_platform.py` |
| `core/telemetry.py` | 106 | Spans, latency percentiles, counters, optional OpenTelemetry | `@traced`, `span()`, `incr()`, `latency_summary()` | `core/config.py` | `app/main.py`, `itdr/correlation.py`, `itdr/graph.py`, `itdr/knowledge.py` |
| `core/text.py` | 91 | Tokenizer, stop-words, stemmer, sentence splitter | `tokenize()`, `sentences()`, `overlap_score()` | - | `core/embeddings.py` |
| `core/vectorstore/__init__.py` | 70 | Vector store factory selected by `VECTOR_BACKEND` | `get_store(collection)`, `get_mongo_db()`, `reset_stores()` | `core/config.py`, `core/embeddings.py`, `core/vectorstore/base.py`, `core/vectorstore/json_store.py`, `core/vectorstore/mongo_store.py` | `app/main.py`, `core/__init__.py`, `core/audit.py`, `core/vectorstore/retriever.py`, `itdr/knowledge.py`, `scripts/doctor.py`, `scripts/ingest_knowledge.py`, `tests/test_platform.py` |
| `core/vectorstore/base.py` | 126 | Store contract, data types, MongoDB-style filter language | `Record`, `Hit`, `VectorStore`, `match_filter()`, `prefix_filter()`, `EmbeddingMismatch` | - | `core/vectorstore/__init__.py`, `core/vectorstore/json_store.py`, `core/vectorstore/mongo_store.py` |
| `core/vectorstore/json_store.py` | 179 | Vector store as plain JSON files in `data/vectors/` | `JsonVectorStore`: exact cosine search, atomic writes, fingerprint check | `core/vectorstore/base.py` | `core/vectorstore/__init__.py`, `tests/test_platform.py` |
| `core/vectorstore/mongo_store.py` | 180 | Vector store on MongoDB (`$vectorSearch` or client cosine) | `MongoVectorStore`, `ensure_indexes()`, `mongo_client()` | `core/vectorstore/base.py` | `core/vectorstore/__init__.py`, `tests/test_platform.py` |
| `core/vectorstore/retriever.py` | 50 | LangChain `BaseRetriever` adapter over any store | `StoreRetriever(...).invoke(q)` -> `Document`s, `format_docs()` | `core/embeddings.py`, `core/vectorstore/__init__.py` | `itdr/knowledge.py`, `tests/test_knowledge.py` |
| `itdr/__init__.py` | 14 | Package index of the A6 agents | - | - | `tests/test_itdr.py` |
| `itdr/api.py` | 95 | FastAPI routes under `/a6` | detect, incident, decision, knowledge search endpoints | `app/auth.py`, `itdr/graph.py`, `itdr/knowledge.py` | `app/main.py` |
| `itdr/correlation.py` | 297 | Correlation, forensics and the LCEL narrative agent | `correlate()` -> `Incident`s, `forensics()`, `narrate()` | `core/guardrails.py`, `core/llm.py`, `core/telemetry.py`, `itdr/detectors.py`, `itdr/normalize.py` | `itdr/graph.py`, `itdr/knowledge.py`, `itdr/response.py`, `scripts/a6_scale.py`, `tests/test_itdr.py`, `tests/test_knowledge.py` |
| `itdr/detectors.py` | 271 | Eight deterministic detector agents | `run_detector()` -> `Signal`s, `DETECTORS` | `itdr/generator.py`, `itdr/normalize.py` | `itdr/correlation.py`, `itdr/evaluate.py`, `itdr/graph.py`, `scripts/a6_scale.py`, `tests/test_itdr.py` |
| `itdr/evaluate.py` | 152 | Evaluation suites and metrics | `evaluate()` -> report, `data/eval/a6_report.json` | `core/config.py`, `itdr/detectors.py`, `itdr/graph.py` | `tests/test_itdr.py` |
| `itdr/generator.py` | 323 | Synthetic Entra ID + Okta telemetry with labelled attack chains | `generate()` -> (directory, raw records) | - | `itdr/detectors.py`, `itdr/graph.py`, `scripts/a6_scale.py` |
| `itdr/graph.py` | 340 | The LangGraph detection and response graphs | `run_detection()`, `start_response()`, `pending_approvals()`, `resume_response()` | `core/audit.py`, `core/checkpoint.py`, `core/config.py`, `core/telemetry.py`, `itdr/correlation.py`, `itdr/detectors.py`, `itdr/generator.py`, `itdr/identity_graph.py`, `itdr/knowledge.py`, `itdr/normalize.py`, `itdr/response.py` | `itdr/api.py`, `itdr/evaluate.py`, `scripts/demo.py`, `tests/test_itdr.py`, `tests/test_knowledge.py` |
| `itdr/identity_graph.py` | 113 | Identity graph and attack-path agent | `build_identity_graph()`, `attack_paths()` | `itdr/normalize.py` | `itdr/graph.py` |
| `itdr/knowledge.py` | 143 | Playbook agent (runbook RAG) and memory agent on the vector store | `retrieve_playbooks()`, `remember_incident()`, `similar_incidents()`, `search_knowledge()` | `core/config.py`, `core/embeddings.py`, `core/telemetry.py`, `core/vectorstore/__init__.py`, `core/vectorstore/retriever.py`, `itdr/correlation.py` | `itdr/api.py`, `itdr/graph.py`, `scripts/doctor.py`, `scripts/ingest_knowledge.py`, `tests/test_knowledge.py` |
| `itdr/normalize.py` | 114 | Ingestion agent: vendor records -> `Event` | `normalize()`, `normalize_all()`, `Event` | - | `itdr/correlation.py`, `itdr/detectors.py`, `itdr/graph.py`, `itdr/identity_graph.py`, `scripts/a6_scale.py`, `tests/test_itdr.py` |
| `itdr/response.py` | 131 | Response agent: risk-tiered plan and guarded executor | `plan_containment()` -> `Action`s, `IdentityActionExecutor` | `core/config.py`, `itdr/correlation.py` | `itdr/graph.py`, `tests/test_itdr.py` |
| `scripts/__init__.py` | 7 | Command-line tools package | - | - | - |
| `scripts/a6_scale.py` | 83 | Scale and false-positive benchmark | timings and counts at 200 / 500 / 2,000 users | `itdr/correlation.py`, `itdr/detectors.py`, `itdr/generator.py`, `itdr/normalize.py` | - |
| `scripts/demo.py` | 82 | End-to-end terminal demo | incidents, runbooks, narrative, actions, approval, audit verification | `core/audit.py`, `core/config.py`, `itdr/graph.py` | - |
| `scripts/doctor.py` | 71 | Health check of LLM, embeddings, vector store | OK/FAIL lines, exit code | `core/config.py`, `core/embeddings.py`, `core/llm.py`, `core/vectorstore/__init__.py`, `itdr/knowledge.py` | - |
| `scripts/ingest_knowledge.py` | 63 | Build the knowledge collection | `data/vectors/knowledge.json` or the MongoDB collection + index | `core/chunking.py`, `core/config.py`, `core/embeddings.py`, `core/vectorstore/__init__.py`, `itdr/knowledge.py` | `tests/conftest.py`, `tests/test_knowledge.py` |
| `tests/conftest.py` | 48 | Offline test environment | temp DATA_DIR, pinned env, ingested knowledge base | `core/__init__.py`, `scripts/ingest_knowledge.py` | - |
| `tests/test_api.py` | 61 | HTTP API tests | auth, approvals, replay protection, search, readiness | `app/main.py` | - |
| `tests/test_itdr.py` | 117 | ITDR end-to-end tests | quality gates, approvals, restart, forensics, injection | `core/checkpoint.py`, `core/config.py`, `itdr/__init__.py`, `itdr/correlation.py`, `itdr/detectors.py`, `itdr/evaluate.py`, `itdr/graph.py`, `itdr/normalize.py`, `itdr/response.py` | - |
| `tests/test_knowledge.py` | 102 | Knowledge-agent tests | runbook ranking, retriever, memory, fail-open, MongoDB parity | `core/__init__.py`, `core/audit.py`, `core/vectorstore/retriever.py`, `itdr/correlation.py`, `itdr/graph.py`, `itdr/knowledge.py`, `scripts/ingest_knowledge.py` | - |
| `tests/test_platform.py` | 165 | Platform tests | switches, stores, chunking, guardrails, audit, provider factory | `core/__init__.py`, `core/audit.py`, `core/chunking.py`, `core/config.py`, `core/embeddings.py`, `core/guardrails.py`, `core/llm.py`, `core/vectorstore/__init__.py`, `core/vectorstore/json_store.py`, `core/vectorstore/mongo_store.py` | - |

Non-Python files:

| File | Purpose | Used by |
|---|---|---|
| `.env.example` | Every setting with comments and offline defaults; copy to `.env` | you, `tasks.ps1 env`, `make env` |
| `env/*.env` | Profiles: overrides appended after `.env.example` (offline, ollama-json, ollama-mongo, openai, azure-openai, anthropic-ollama, lmstudio) | `tasks.ps1 env <profile>`, `make env PROFILE=...` |
| `pyproject.toml` | Package, dependencies, optional extras per provider, pytest and ruff settings | pip, pytest, ruff, Dockerfile, CI |
| `tasks.ps1` | PowerShell task runner (setup, env, ingest, doctor, demo, run, test, eval, scale, mongo-up/down) | you on Windows |
| `Makefile` | Same tasks for bash / WSL / macOS / Linux | you |
| `docker-compose.yml` | MongoDB with vector search (`mongodb-atlas-local`), optional Ollama and API containers | `tasks.ps1 mongo-up`, `make mongo-up` |
| `Dockerfile` | API container image, non-root | `docker-compose.yml` (profile api) |
| `.github/workflows/ci.yml`, `.gitlab-ci.yml` | Run tests on Python 3.10/3.12 and gate on evaluation metrics | GitHub / GitLab |
| `.gitignore`, `.gitattributes` | Keep secrets and runtime data out of git; LF line endings everywhere | git |
| `data/README.md` | What every data file is (JSON cannot hold comments) | you |
| `data/knowledge/*.md` | Runbooks, MITRE technique notes, approval policy (the RAG corpus) | `scripts/ingest_knowledge.py` |
| `data/vectors/knowledge.json` | Prebuilt JSON vector collection (offline hash embeddings) | `itdr/knowledge.py`, `app/main.py`, `scripts/doctor.py` |
| `data/users.json` | Dev users and roles for `AUTH_MODE=dev` | `app/auth.py` |

---

## 4. End-to-end flows (call chains)

Each step names the function and file, in the order the code runs.

### 4.1 Start-up and configuration

1. Something calls `get_settings()` (`core/config.py`) for the first time.
2. `Settings()` reads real environment variables, then `.env` at the repo root, then defaults. Field validators anchor relative paths (`DATA_DIR`, `VECTOR_DIR`) at the repo root; the model validator rejects missing keys (for example `LLM_PROVIDER=openai` without `LLM_API_KEY`).
3. The object is cached (`lru_cache`). Factories read it lazily: `get_chat_model()` (`core/llm.py`), `get_embeddings()` (`core/embeddings.py`), `get_store()` (`core/vectorstore/__init__.py`), `get_checkpointer()` (`core/checkpoint.py`), `AuditLog()` (`core/audit.py`).
4. `core.reset_all()` clears all caches; tests use it to switch backends inside one process.

### 4.2 Building the knowledge base: `python -m scripts.ingest_knowledge --force`

```text
scripts/ingest_knowledge.py: ingest(force)
 ├─ core/vectorstore/__init__.py: get_store("knowledge")            -> JsonVectorStore or MongoVectorStore
 ├─ store.stored_fingerprint vs core/embeddings.py: fingerprint()   -> refuse to mix models unless --force
 ├─ store.reset()                                                   -> empty collection, adopt new fingerprint
 ├─ for each data/knowledge/*.md:
 │    core/chunking.py: load_markdown(path)                        -> (front matter, body)
 │    core/chunking.py: chunk_markdown(id, title, body, metadata)   -> Chunks "rb-...#0", "#1", ...
 ├─ core/embeddings.py: get_embeddings().embed_documents(texts)     -> one vector per chunk (doc prefix added)
 ├─ store.upsert(Records)                                           -> json_store._save(): atomic write of data/vectors/knowledge.json
 └─ store.ensure_indexes()   (MongoDB only)                         -> filter-field indexes + $vectorSearch index, waits until queryable
```

### 4.3 Detection: `POST /a6/detect`

```text
app/main.py: request_context middleware          request id, timing, error safety net
itdr/api.py: detect(req)
 ├─ app/auth.py: require_admin -> get_principal -> _decode -> principal_from_claims     401 / 403 / Principal
 ├─ itdr/graph.py: run_detection(days, attacks)
 │   ├─ itdr/generator.py: generate()            -> directory + ~4,100 raw vendor records
 │   ├─ BLACKBOARD[batch_id] = {raw, directory}
 │   └─ build_detection_graph().invoke({batch_id})
 │       ├─ ingest:     itdr/normalize.py: normalize_all(raw) -> Events; labels moved aside; label=None on events
 │       ├─ fan_out:    one Send("detect", {batch_id, detector}) per name in DETECTORS (8)
 │       ├─ detect x8:  itdr/detectors.py: run_detector(name, events, directory) -> Signals (appended via reducer)
 │       └─ correlate:  itdr/correlation.py: correlate(signals) -> Incidents; core/audit.py: append("a6.incident")
 └─ for each incident: itdr/graph.py: start_response(batch_id, incident)    (see 4.4)
```

### 4.4 Response: one thread per incident

```text
itdr/graph.py: start_response(batch_id, incident)
 └─ response_graph() (compiled once with core/checkpoint.py: get_checkpointer())
     .invoke({batch_id, incident, started}, config={"thread_id": incident_id})
     superstep 1 (parallel):
       attack_path: itdr/identity_graph.py build_identity_graph(directory, events) + attack_paths(identity and pivots)
       forensics:   itdr/correlation.py forensics(incident, events)   -> IOCs + rarity-ranked related identities
       playbooks:   itdr/knowledge.py retrieve_playbooks(incident)
                      -> core/vectorstore/retriever.py StoreRetriever.invoke(query)
                         -> core/embeddings.py embed_query -> store.search(vector, k*3, filter type in runbook/technique/policy)
                      -> metadata rerank + at most 2 chunks per document
     superstep 2:
       similar:     itdr/knowledge.py similar_incidents(incident, forensics) -> store("incident_memory").search(...)
     superstep 3 (join of playbooks + similar):
       narrate:     itdr/correlation.py narrate(incident, playbooks, similar)
                      -> core/guardrails.py scan_injection(facts)  (withhold if flagged)
                      -> narrative_chain() = ChatPromptTemplate | core/llm.py get_chat_model() | StrOutputParser
                      -> downplay check on the output (replace if it talks the analyst out of the incident)
     superstep 4 (join of attack_path + narrate):
       plan:        itdr/response.py plan_containment(incident) -> Actions with risk tier and auto flag; audit "a6.plan"
       execute_auto: IdentityActionExecutor(TENANT).execute(action) for auto actions -> "dry_run"; audit "a6.action"
       approval_gate: interrupt({...pending actions, runbooks, attack paths, narrative...})
                      -> state saved by the checkpointer; invoke() returns; the thread is PAUSED
itdr/api.py: pending_approvals(incident_id) -> graph.get_state(thread).tasks[].interrupts -> shown to the caller
```

### 4.5 Approval: `POST /a6/incidents/{id}/decision`

```text
itdr/api.py: decide(incident_id, body)
 ├─ app/auth.py: require_admin                         approver = authenticated user (p.id), never the body
 ├─ itdr/graph.py: pending_approvals(id)               nothing pending -> HTTP 409
 └─ itdr/graph.py: resume_response(id, approver, decisions)
     response_graph().invoke(Command(resume={approver, decisions}), thread_id=id)
       approval_gate (re-runs up to interrupt(), which now RETURNS the decision)
         each pending action: "approve" -> approved; anything else or missing -> rejected; audit "a6.approval"
       execute_approved: execute the approved ones (dry run by default); audit "a6.action"
       close: audit "a6.closed"; itdr/knowledge.py remember_incident() -> store("incident_memory").upsert(...)
```

Because the thread lives in the checkpointer, the decision may arrive from another process or after a restart when `CHECKPOINTER=sqlite` or `mongo` (`tests/test_itdr.py::test_paused_approval_survives_a_restart_with_sqlite`).

### 4.6 The same flows from the terminal

`python -m scripts.demo` calls `run_detection`, `start_response`, `pending_approvals` and `resume_response` directly (no HTTP) and prints each agent's output, then verifies the audit chain.

---

## 5. The LangGraph graphs in detail

### 5.1 Detection graph (`build_detection_graph` in `itdr/graph.py`)

| State key (`DetectState`) | Type | Reducer | Written by |
|---|---|---|---|
| `batch_id` | str | replace | caller |
| `stats` | dict | replace | `ingest` |
| `signals` | list[dict] | `operator.add` (each parallel branch appends) | `detect` x8 |
| `incidents` | list[dict] | replace | `correlate` |

| Node | Function | Reads | Writes | Calls |
|---|---|---|---|---|
| `ingest` | `ingest` | blackboard raw records | `stats`; blackboard events + labels | `normalize_all` |
| (edge) | `fan_out` | `batch_id` | 8 `Send` objects | - |
| `detect` | `detect(payload)` | payload `{batch_id, detector}` | `signals` | `run_detector` |
| `correlate` | `correlate_node` | `signals` | `incidents` | `correlate`, `audit.append` |

Why a **blackboard**: the 4,000+ events are stored once in `BLACKBOARD[batch_id]`; each `Send` carries only two small fields. In production the blackboard is Redis or MongoDB.

### 5.2 Response graph (`build_response_graph` in `itdr/graph.py`)

| State key (`ResponseState`) | Written by | Read by |
|---|---|---|
| `batch_id`, `incident`, `started` | `start_response` | all nodes |
| `attack_paths` | `attack_path` | `approval_gate` |
| `forensics` | `forensics` | `similar`, `close` |
| `playbooks` | `playbooks` | `narrate`, `approval_gate` |
| `similar_incidents` | `similar` | `narrate`, `approval_gate` |
| `narrative` | `narrate` | `approval_gate` |
| `actions` | `plan`, `execute_auto`, `approval_gate`, `execute_approved` | the next of those, `close` |
| `timings` (reducer `_merge`) | `execute_auto`, `close` | callers |

Edges and joins:

```python
for n in ("attack_path", "forensics", "playbooks"):
    g.add_edge(START, n)                              # three agents start in parallel
g.add_edge("forensics", "similar")                    # memory search uses the forensics IOCs
g.add_edge(["playbooks", "similar"], "narrate")       # join: narrate runs ONCE, after both
g.add_edge(["attack_path", "narrate"], "plan")        # join: plan waits for every enrichment agent
g.add_edge("plan", "execute_auto")
g.add_edge("execute_auto", "approval_gate")           # low-risk containment never waits for a human
g.add_edge("approval_gate", "execute_approved")
g.add_edge("execute_approved", "close")
```

A list as the start of `add_edge` makes a **join**: the target runs once, after all listed nodes finished. With separate edges, `plan` would run twice (once after `attack_path`, again after `narrate`).

### 5.3 The approval gate (`interrupt` and `Command`)

```python
decision = interrupt({...payload for the approver...})   # first run: pauses here, payload goes to the caller
# ... after Command(resume={"approver": ..., "decisions": {...}}) the node re-runs and interrupt() returns that dict
```

Rules the code follows:

- Code **before** `interrupt()` re-runs on resume, so it is pure (it only builds lists).
- `thread_id = incident_id`: one thread per incident; `pending_approvals()` reads `get_state(thread).tasks[].interrupts`.
- Missing decisions mean **reject** (`decision.get("decisions", {}).get(action_id, "reject")`).
- Durability depends on `CHECKPOINTER`: `memory` (lost on restart), `sqlite` (`data/checkpoints.sqlite`), `mongo` (shared by replicas).

### 5.4 Telemetry on every node

Each node is decorated with `@traced("a6.<node>")` (`core/telemetry.py`). Durations are kept in memory for `/metrics` and, with `OTEL_ENDPOINT` set, exported as OpenTelemetry spans.

---

## 6. How LangChain is used

| LangChain piece | Where | Why |
|---|---|---|
| `BaseChatModel` | `core/llm.py` (`get_chat_model`) | One interface for Ollama, OpenAI, Azure OpenAI, Anthropic and OpenAI-compatible servers |
| Custom chat model | `core/llm.py` (`HeuristicChatModel`) | Offline deterministic model; dispatches on the `## task: <name>` header |
| `ChatPromptTemplate` + LCEL | `itdr/correlation.py` (`NARRATIVE_PROMPT | get_chat_model() | StrOutputParser()`) | The narrative chain; swapping the model changes nothing else |
| `Embeddings` | `core/embeddings.py` | One interface for hash, Ollama, OpenAI, Azure, sentence-transformers |
| `BaseRetriever` + `Document` | `core/vectorstore/retriever.py` (`StoreRetriever`) | Our JSON/Mongo stores behave like any LangChain retriever (`.invoke`, pipe into LCEL) |
| `RunnableLambda` | `tests/test_itdr.py` | Replace the chain with a fake "downplaying" model in a test |

The offline model: every prompt starts with `## task: <name>`. `@heuristic("itdr_narrative")` in `itdr/correlation.py` registers what the fake model answers for that task, next to the real prompt. Real models ignore the header.

Reasoning models served locally (qwen3, deepseek-r1) may wrap thoughts in `<think>...</think>`; `strip_thinking()` removes them before the text is checked or shown.

---

## 7. The vector store

### 7.1 Contract (`core/vectorstore/base.py`)

```python
store = get_store("knowledge")             # JsonVectorStore or MongoVectorStore, by VECTOR_BACKEND
store.upsert([Record(id, text, metadata, vector)])
hits = store.search(query_vector, k=4, filter={"type": {"$in": ["runbook"]}, "techniques": {"$in": ["T1557"]}})
hits[0].record.id, hits[0].score         # score = cosine similarity on both backends
```

Filters use a subset of MongoDB syntax (`$eq $ne $in $nin $lt $lte $gt $gte $exists $and $or`, array fields match if any element matches). The same dict is evaluated in Python by the JSON store and passed to MongoDB (`find` or `$vectorSearch.filter`) after `prefix_filter` adds `metadata.`.

### 7.2 JSON backend (`VECTOR_BACKEND=json`)

- One file per collection: `data/vectors/<collection>.json`, format in `data/README.md`.
- Loaded into memory as a NumPy matrix; search is exact cosine (`matrix @ query`), filters applied as a mask.
- Writes rewrite the file atomically (temp file + `os.replace`), one record per line so changes diff cleanly.
- Good up to roughly 100k records; one writer process at a time.

### 7.3 MongoDB backend (`VECTOR_BACKEND=mongo`)

Document shape:

```json
{"_id": "rb-aitm-session-theft#0", "text": "...", "metadata": {"type": "runbook", "techniques": ["T1557"], "...": "..."},
 "embedding": [0.012, -0.08], "embedding_fp": "ollama:nomic-embed-text:768"}
```

Vector index created by `ensure_indexes()` (atlas mode):

```json
{"fields": [
  {"type": "vector", "path": "embedding", "numDimensions": 768, "similarity": "cosine"},
  {"type": "filter", "path": "metadata.type"}, {"type": "filter", "path": "metadata.techniques"},
  {"type": "filter", "path": "metadata.signals"}, {"type": "filter", "path": "metadata.source"},
  {"type": "filter", "path": "metadata.risk_level"}]}
```

`MONGO_VECTOR_MODE=atlas` runs `$vectorSearch` (HNSW, with `numCandidates = max(20k, 100)`) and converts its score `(1 + cos) / 2` back to cosine. `client` mode filters with ordinary indexes and computes exact cosine in Python, so it works on any MongoDB (and on mongomock in tests).

### 7.4 Fingerprints

`fingerprint()` returns `provider:model:dim` (for example `hash:feature-hash-v1:384` or `ollama:nomic-embed-text:768`). Both backends store it and refuse searches or inserts from a different configuration with `EmbeddingMismatch`, whose message tells you to run `python -m scripts.ingest_knowledge --force`. `/ready` and `scripts/doctor.py` show stored versus current fingerprints.

### 7.5 The two collections and how the agents use them

| Collection | Built by | Content | Used by |
|---|---|---|---|
| `knowledge` | `scripts/ingest_knowledge.py` | Chunks of `data/knowledge/*.md` with type, techniques, signals, section | Playbook agent, `/a6/knowledge/search`, `/ready`, doctor |
| `incident_memory` | `close` node -> `remember_incident()` | One record per closed incident: hypothesis, techniques, signals, identity, attacker IP/ASN/app | Memory agent (`similar_incidents`) |

Playbook retrieval (`retrieve_playbooks`):

1. Query = hypothesis + MITRE ids + signal names + "containment and response steps".
2. Retrieve 3 x k candidates restricted to `type in [runbook, technique, policy]`.
3. Rerank: score + 0.15 per matching technique + 0.10 per matching signal + 0.05 if it is a runbook.
4. Keep at most two chunks per document, return the top k (`RETRIEVAL_TOP_K`, default 4).

Both agents are **fail-open**: any exception is logged and counted (`a6.kb_unavailable`, `a6.memory_unavailable`) and the agent returns nothing; containment still runs (`tests/test_knowledge.py::test_knowledge_agents_fail_open`).

---

## 8. Switching the LLM

| `LLM_PROVIDER` | Class built in `core/llm.py` | Needs | Package extra |
|---|---|---|---|
| `fake` | `HeuristicChatModel` | nothing | - |
| `ollama` | `ChatOllama` | `ollama pull <LLM_MODEL>`; `OLLAMA_BASE_URL` | `[ollama]` |
| `openai` | `ChatOpenAI` | `LLM_API_KEY`, `LLM_MODEL` | `[openai]` |
| `openai_compatible` | `ChatOpenAI(base_url=LLM_BASE_URL)` | a running LM Studio / vLLM / llama.cpp server | `[openai]` |
| `azure_openai` | `AzureChatOpenAI` | `AZURE_OPENAI_ENDPOINT`, `AZURE_OPENAI_DEPLOYMENT`, `LLM_API_KEY` or `AZURE_USE_ENTRA_AUTH=true` | `[openai]` |
| `anthropic` | `ChatAnthropic` | `LLM_API_KEY`, `LLM_MODEL` | `[anthropic]` |

Steps: pick a profile (`.\tasks.ps1 env ollama-json`) or edit `.env`; if embeddings changed, `.\tasks.ps1 ingest`; then `.\tasks.ps1 doctor`. Validation in `core/config.py` stops start-up when a key or URL is missing. `tests/test_platform.py::test_model_factory_builds_every_provider` builds each provider's class without contacting a server.

---

## 9. Configuration reference

Every setting is a field of `Settings` in `core/config.py` (the env var is the field name in upper case). "Read by" lists the files that use the value.

| Variable | Default | Options / meaning | Read by |
|---|---|---|---|
| `ENV` | `local` | local, dev, staging, prod; dev tokens only in `local` | `app/auth.py` |
| `LOG_LEVEL` | `INFO` | Python logging level | `app/main.py` |
| `DATA_DIR` | `data` | knowledge, users, audit, eval, sqlite (relative = repo root) | `app/auth.py`, `core/audit.py`, `core/checkpoint.py`, `itdr/evaluate.py`, `scripts/ingest_knowledge.py` |
| `LLM_PROVIDER` | `fake` | see section 8 | `core/llm.py` |
| `LLM_MODEL` | `qwen3:8b` | model name / tag | `core/llm.py` |
| `LLM_TEMPERATURE` | `0.0` | sampling temperature | `core/llm.py` |
| `LLM_MAX_TOKENS` | `800` | max answer length | `core/llm.py` |
| `LLM_TIMEOUT_S` | `120` | seconds per call | `core/llm.py` |
| `LLM_API_KEY` | empty | key for openai / anthropic / azure | `core/llm.py`, `core/embeddings.py` (fallback) |
| `LLM_BASE_URL` | empty | OpenAI-compatible server URL | `core/llm.py` |
| `OLLAMA_BASE_URL` | `http://localhost:11434` | Ollama server | `core/llm.py`, `core/embeddings.py` |
| `AZURE_OPENAI_ENDPOINT` | empty | `https://<resource>.openai.azure.com` | `core/llm.py`, `core/embeddings.py` |
| `AZURE_OPENAI_DEPLOYMENT` | empty | chat deployment name | `core/llm.py` |
| `AZURE_OPENAI_API_VERSION` | `2024-10-21` | REST API version | `core/llm.py`, `core/embeddings.py` |
| `AZURE_USE_ENTRA_AUTH` | `false` | managed identity / az login instead of a key | `core/llm.py` |
| `EMBEDDING_PROVIDER` | `hash` | hash, ollama, openai, azure_openai, sentence_transformers | `core/embeddings.py` |
| `EMBEDDING_MODEL` | `nomic-embed-text` | model or Azure deployment | `core/embeddings.py` |
| `EMBEDDING_DIM` | `384` | must match the model | `core/embeddings.py`, `core/vectorstore/__init__.py`, `scripts/doctor.py` |
| `EMBEDDING_API_KEY` | empty | separate key; empty = `LLM_API_KEY` | `core/embeddings.py` (via `Settings.embedding_key`) |
| `EMBEDDING_BATCH_SIZE` | `32` | texts per request | `core/embeddings.py` |
| `VECTOR_BACKEND` | `json` | json, mongo | `core/vectorstore/__init__.py`, `scripts/ingest_knowledge.py`, `scripts/doctor.py` |
| `VECTOR_DIR` | `data/vectors` | JSON collections folder | `core/vectorstore/__init__.py` |
| `MONGO_URI` | `mongodb://localhost:27017/?directConnection=true` | connection string | `core/vectorstore/__init__.py`, `core/checkpoint.py` |
| `MONGO_DB` | `itdr` | database | `core/vectorstore/__init__.py`, `core/checkpoint.py` |
| `MONGO_VECTOR_MODE` | `atlas` | atlas ($vectorSearch), client (any MongoDB) | `core/vectorstore/__init__.py` |
| `MONGO_VECTOR_INDEX` | `vector_index` | search index name | `core/vectorstore/__init__.py` |
| `MONGO_FILTER_FIELDS` | `type,techniques,signals,source,risk_level` | metadata fields declared as filters | `core/vectorstore/__init__.py` (via `Settings.filter_fields`) |
| `RETRIEVAL_TOP_K` | `4` | runbook chunks per incident | `itdr/knowledge.py`, `itdr/evaluate.py` |
| `CHECKPOINTER` | `memory` | memory, sqlite, mongo | `core/checkpoint.py` |
| `AUDIT_BACKEND` | `file` | file, mongo | `core/audit.py` |
| `INJECTION_THRESHOLD` | `0.5` | scan score that flags text | `core/guardrails.py` |
| `AUTH_MODE` | `dev` | dev, entra | `app/auth.py` |
| `JWT_SECRET` | dev value | dev token signing key | `app/auth.py` |
| `ENTRA_TENANT_ID` / `ENTRA_AUDIENCE` | empty | Entra token validation | `app/auth.py` |
| `ITDR_DRY_RUN` | `true` | record calls instead of making them | `itdr/response.py` |
| `ITDR_ACTION_SCOPE` | `contoso-test` | the only tenant the executor may act on | `itdr/response.py` |
| `ITDR_SEED` | `7` | synthetic tenant seed | `itdr/graph.py`, `itdr/evaluate.py` |
| `ITDR_MEMORY` | `true` | store closed incidents in the vector store | `itdr/knowledge.py` |
| `OTEL_ENDPOINT` / `SERVICE_NAME` | empty / `a6-itdr` | OpenTelemetry export | `core/telemetry.py` |

---

## 10. Data models

| Model | File | Fields | Flows from -> to |
|---|---|---|---|
| `Event` | `itdr/normalize.py` | event_id, ts, source, actor, event_type, result, ip, asn, country, lat, lon, user_agent, session_id, token_id, mfa_method, mfa_result, target, details, label | normaliser -> detectors, identity graph, forensics |
| `Signal` | `itdr/detectors.py` | type, actor, confidence, ts, evidence, indicators, summary | detectors -> correlation, narrative, planner |
| `Incident` | `itdr/correlation.py` | incident_id, primary_identity, risk_level, confidence, signals, hypothesis, mitre, evidence_events, first_seen, last_seen | correlation -> response graph, API, memory |
| `Action` | `itdr/response.py` | action_id, action, target, risk, auto, reason, status, approver, result | planner -> executor, approval gate, audit |
| `Record` / `Hit` | `core/vectorstore/base.py` | id, text, metadata, vector / record, score | ingest and memory -> stores -> retriever |
| `Chunk` | `core/chunking.py` | id, text, metadata | chunker -> ingest |
| `ScanResult` | `core/guardrails.py` | score, flagged, reasons | guardrails -> narrative |
| `Principal` | `app/auth.py` | id, tenant, groups, roles | auth -> API (approver identity) |

Action status lifecycle: `planned` -> (`approved` or `rejected` at the gate) -> `dry_run` / `executed` (or `failed`). Auto actions go straight from `planned` to `dry_run`/`executed` with approver `policy:auto`.

---

## 11. Detectors, correlation patterns and the response policy

### Detectors (`itdr/detectors.py`)

| Detector | Fires when | Main indicators | Typical MITRE |
|---|---|---|---|
| `impossible_travel` | >= 500 km between consecutive successful sign-ins and speed > 2,000 km/h, or > 1,000 km/h with a new device or network | ip, asn, country | T1078.004 |
| `mfa_fatigue` | >= 5 MFA denials within 15 min, then an approval | ip, asn | T1621 |
| `password_spray` | >= 10 distinct accounts with password failures from one IP within 60 min | ip, asn, targets | T1110.003 |
| `token_reuse` | the same token id used again from a different ASN and user agent | token, ip, asn | T1539, T1550.004 |
| `privilege_escalation` | a privileged role assigned; confidence up for non-admins, Global Admin, off-hours | role, assignee | T1098.003 |
| `oauth_consent` | consent to an unverified app with high-risk scopes | app, scopes | T1528 |
| `sp_persistence` | new service principal + dangerous app role within 24 h (credential optional) | app, app_role | T1098.001, T1136.003 |
| `sp_anomalous_signin` | a service principal signs in from outside the company's countries | app, ip, asn | (with consent) T1528, T1114.002 |

### Correlation (`itdr/correlation.py`)

- Link two signals if same actor within 24 h, or a shared indicator (ip, token, app, assignee, sprayed account) within 6 h; union-find gives the groups.
- Hypothesis and MITRE come from the first matching entry of `PATTERNS`.
- Confidence = `1 - prod(1 - c_i)`; risk: critical (> 0.97 with several signal types), high (> 0.85), medium (> 0.6), low.
- Incident id = `INC-` + first 8 hex characters of the SHA-1 of the sorted evidence ids.

### Response policy (`itdr/response.py`)

| Tier | Actions | Runs automatically when |
|---|---|---|
| low | revoke_sessions | confidence >= 0.8 |
| medium | reset_password, require_mfa_reregistration, block_ip | confidence >= 0.9 |
| high | disable_account, revoke_oauth_grant, disable_service_principal, remove_role_assignment | never (human approval) |

---

## 12. Security design

| Concern | Control | Code |
|---|---|---|
| Who may act | Only tokens with the `Admin` role may run detection or decide | `app/auth.py::require_admin`, `itdr/api.py` |
| Approval forgery | Approver = authenticated caller; never read from the body | `itdr/api.py::decide` |
| Partial / malformed decisions | Missing decision = reject | `itdr/graph.py::approval_gate` |
| Replayed approvals | Second decision -> 409 | `itdr/api.py::decide` |
| Wrong tenant | Executor refuses tenants outside `ITDR_ACTION_SCOPE` | `itdr/response.py::IdentityActionExecutor.__init__` |
| Accidental real changes | `ITDR_DRY_RUN=true` by default | `itdr/response.py::execute` |
| Duplicate calls on retry | `action_id` used as idempotency key | `itdr/response.py::execute` |
| Prompt injection via log fields | attacker strings clipped (`_q`), facts scanned and fenced, downplaying output replaced; LLM output never reaches the planner | `itdr/detectors.py::_q`, `itdr/correlation.py::narrate`, `core/guardrails.py` |
| Tampering with evidence | Hash-chained audit log, `verify()` | `core/audit.py` |
| Secrets | `.env` git-ignored; `/ready` and doctor show only whether a key is set | `.gitignore`, `core/config.py::describe` |
| Mixed embedding spaces | Fingerprint check on every search and insert | `core/vectorstore/*_store.py` |
| Retrieval outage | Knowledge agents fail open; containment continues | `itdr/knowledge.py` |

---

## 13. Tests, evaluation and CI

Run: `python -m pytest -q` (32 tests, about 6 seconds, fully offline).

| Test file | Tests | Covers |
|---|---|---|
| `tests/test_platform.py` | filter semantics, JSON vs Mongo parity, JSON file format, fingerprint mismatch, chunking, injection rules, audit tampering, config validation, every LLM provider class | `core/*` |
| `tests/test_knowledge.py` | right runbook first, retriever filters, narrative citations, incident memory, fail-open, MongoDB parity | `itdr/knowledge.py`, `core/vectorstore/*` |
| `tests/test_itdr.py` | quality gates via `evaluate()`, interrupt/resume with silence = reject, restart durability (SQLite), forensics ranking, log-field injection | `itdr/*` |
| `tests/test_api.py` | 401 / 403, approve with approver from token, 409 on replay, search endpoint, readiness without secrets | `app/*`, `itdr/api.py` |

`tests/conftest.py` pins the offline environment at import time, uses a temporary `DATA_DIR` and ingests the knowledge base once per session, so a developer's `.env` (for example Ollama) never affects the tests and nothing is written to `data/`.

Evaluation: `python -m itdr.evaluate` writes `data/eval/a6_report.json` (incident F1, per-detector precision/recall, evasive recall, false positives per day on 30 clean days, time to first alert, containment latency, % of high-risk actions gated, runbook hit@k). CI (`.github/workflows/ci.yml`, `.gitlab-ci.yml`) runs the tests on Python 3.10 and 3.12 and fails if F1 < 0.9, false positives > 0.1/day, any high-risk action is ungated, or runbook hit@k < 1.0.

---

## 14. How to extend

### 14.1 Add a detector

1. Write a function in `itdr/detectors.py` that takes `events` (and extra context if needed) and returns `Signal`s with evidence ids, indicators and a summary (clip attacker strings with `_q`).
2. Add its name to `DETECTORS`; if it needs extra arguments, add a branch in `run_detector`. The graph's `fan_out` picks it up automatically.
3. Add a pattern to `PATTERNS` in `itdr/correlation.py` (signal types, hypothesis, MITRE ids).
4. Add plan steps for it in `plan_containment` (`itdr/response.py`) if it implies new actions.
5. Add a runbook in `data/knowledge/` with `signals: [your_detector]`, then `python -m scripts.ingest_knowledge --force`.
6. Add a unit test with positive and negative events, and run `python -m scripts.a6_scale` to check the false-positive budget at 2,000 users.

### 14.2 Add an LLM provider (example: Google Gemini)

```python
# core/config.py
llm_provider: Literal["fake", "ollama", "openai", "azure_openai", "anthropic", "openai_compatible", "google"] = "fake"

# core/llm.py, inside get_chat_model()
elif p == "google":
    from langchain_google_genai import ChatGoogleGenerativeAI
    llm = ChatGoogleGenerativeAI(model=s.llm_model, google_api_key=s.llm_api_key, temperature=temperature,
                                 max_output_tokens=s.llm_max_tokens)
```

Then add the package as an extra in `pyproject.toml`, a profile in `env/`, the key check in `_check_provider_settings`, and a case in `test_model_factory_builds_every_provider`.

### 14.3 Add a vector backend (example: Chroma or pgvector)

1. Create `core/vectorstore/<name>_store.py` with a class that implements `upsert`, `search`, `get`, `iter_records`, `delete`, `count`, `reset` and `stored_fingerprint` (see `base.py`). Translate the filter dict to the backend's filter syntax.
2. Add the option to `vector_backend` in `core/config.py` and a branch in `get_store()`.
3. Copy `test_json_and_mongo_backends_agree` to prove the new backend returns the same ranking.

Nothing in `itdr/` changes.

### 14.4 Add knowledge

Drop a markdown file into `data/knowledge/` with the front matter described in `data/README.md`, run `python -m scripts.ingest_knowledge --force`, and commit the updated `data/vectors/knowledge.json`.

### 14.5 Add a node to the response graph (example: open a ticket)

```python
@traced("a6.ticket")
def ticket_node(state: ResponseState) -> dict:
    ticket_id = create_ticket(state["incident"], state.get("narrative", ""))   # your ITSM client
    return {"ticket_id": ticket_id}

# in build_response_graph(): add the state key "ticket_id" to ResponseState, then
g.add_node("ticket", ticket_node)
g.add_edge("plan", "ticket")    # runs in parallel with execute_auto; keep side effects out of approval_gate
g.add_edge("ticket", END)       # this branch ends here; the main branch continues to the approval gate
```

### 14.6 Make the executor call Microsoft Graph for real

Replace the `else` branch in `IdentityActionExecutor.execute` (`itdr/response.py`) with an HTTP call using a workload-identity token, retries with backoff on 429/5xx and the `action_id` as idempotency key; keep `ITDR_DRY_RUN=true` until the policy has been validated in shadow mode. Use only the least-privilege Graph permission for each action (for example `User.RevokeSessions.All` for `revoke_sessions`).

---

## 15. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `EmbeddingMismatch: ... was built with embeddings ...` | Embedding settings changed since the collection was built | `python -m scripts.ingest_knowledge --force` |
| `ValueError: LLM_PROVIDER=openai needs LLM_API_KEY` | Hosted provider without a key | Set `LLM_API_KEY` in `.env` |
| `ModuleNotFoundError: langchain_ollama` (or openai, anthropic, pymongo) | Provider extra not installed | `pip install -e ".[all]"` |
| doctor: model returns 768 dims but `EMBEDDING_DIM=384` | Dimension does not match the model | Set `EMBEDDING_DIM`, re-ingest |
| `$vectorSearch` error right after ingest | Index still building | Ingest waits; otherwise retry after a few seconds |
| `GET /a6/incidents/{id}` 404 after restart | The demo incident index is in memory | Decisions still work with `CHECKPOINTER=sqlite` or `mongo` |
| Narrative starts with `[LLM narrative withheld` | Instruction-like text in a signal summary | Inspect the raw evidence; containment is unaffected |
| Narrative contains `<think>` | Reasoning model output | Already stripped; or use a non-reasoning model |
| PowerShell blocks `tasks.ps1` | Execution policy | `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` |
| git: "dubious ownership" | Repo created by another account | `git config --global --add safe.directory E:/DEC-PROJECT-2026/a6-identity-threat-response` |

---

## 16. Glossary

| Term | Meaning |
|---|---|
| AiTM | Adversary-in-the-middle phishing: a proxy relays the real login and steals the session token after MFA |
| ASN | Autonomous system number: identifies the network (ISP, hosting provider) an IP belongs to |
| UPN | User principal name, e.g. `user002@contoso.example` |
| Service principal (SP) | The identity of an application in Entra ID |
| MITRE ATT&CK | Public catalogue of attacker techniques (T1557, T1621, ...) |
| Signal | One detector finding |
| Incident | A correlated group of signals with a hypothesis, risk and MITRE techniques |
| Union-find | Data structure that merges linked items into groups efficiently |
| Blackboard | Shared store the parallel detectors read events from (`BLACKBOARD` in `itdr/graph.py`) |
| `Send` | LangGraph message that starts a parallel branch with its own payload |
| Reducer | Function that merges state updates from parallel nodes (`operator.add`, `_merge`) |
| Checkpointer | LangGraph component that saves thread state after every step |
| `interrupt()` / `Command(resume=)` | Pause a thread for a human / continue it with the human's answer |
| LCEL | LangChain Expression Language: `prompt | model | parser` pipelines |
| RAG | Retrieval-augmented generation: retrieve documents, give them to the model, cite them |
| Embedding | Vector representing a text; similar texts have close vectors |
| Fingerprint | `provider:model:dim` of the embeddings that built a collection |
| Cosine similarity | Similarity of two vectors (-1..1); equals the dot product for normalised vectors |
| HNSW | Graph index for approximate nearest-neighbour search (used by `$vectorSearch`) |
| Dry run | Record the API call that would be made instead of making it |
| Idempotency key | An id sent with a call so a retry is not executed twice |
| Fail-open | On error, skip the optional step and continue (used for retrieval, never for authorisation) |
