# A6 Identity Threat Detection and Response - Code Guide

This guide explains the whole repository: the three services and how they talk, what every file is for, what it produces, which files use it, how a request flows from the browser to the agents and back, how the LangGraph graphs and LangChain pieces fit together, how the vector store and the LLM are switched from `.env`, how the stack is started and logged, and how to extend it.

Every source file also carries its own header (Purpose, Outcome, Used by, Uses) and line-level comments. This guide is the map; the files are the detail.

**Paths.** The repository has three service folders. Inside each one, code comments use paths relative to that folder: `core/config.py` in a comment under `ai/` means `ai/core/config.py`; `app/auth.py` under `backend/` means `backend/app/auth.py`. This guide writes full paths from the repository root.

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
17. [The backend (API gateway)](#17-the-backend-api-gateway)
18. [The frontend (Next.js)](#18-the-frontend-nextjs)
19. [Running the stack: .env, start-all, logs](#19-running-the-stack-env-start-all-logs)

---

## 1. The system in one page

**Problem.** Attackers rarely break in; they log in. Password sprays, MFA push bombing, stolen session tokens (AiTM phishing), malicious OAuth app consents and backdoored service principals all look like normal identity events one by one.

**Three services.**

| Service | Folder | Port | Job |
|---|---|---|---|
| Frontend | `frontend/` | 3000 | Next.js 16 console: incidents, evidence chain, approvals, knowledge search, status. Proxies `/api/*` to the backend. |
| Backend | `backend/` | 8000 | FastAPI gateway: validates tokens (dev or Entra ID), checks the Admin role, sets the approver from the token, forwards to the agent service. No AI libraries, no incident state. |
| Agent service | `ai/` | 8100 | FastAPI around the LangGraph agents: detection, response threads, LLM, embeddings, vector store, checkpoints, audit. Only the backend may call it (shared secret). |

**What the agents do.**

1. `ai/itdr/generator.py` creates 14 days of realistic Entra ID and Okta logs for a 200-user company and injects four labelled attack chains (plus four held-out evasive variants).
2. The **detection graph** (`ai/itdr/graph.py`) normalises the logs (`ai/itdr/normalize.py`), runs eight deterministic detectors in parallel (`ai/itdr/detectors.py`) and correlates their signals into incidents with MITRE ATT&CK techniques (`ai/itdr/correlation.py`). It answers in milliseconds.
3. The **response graph** runs once per incident as a durable thread, on a background pool in the agent service (`ai/agent_api/registry.py`), so a slow local LLM never blocks the console. In parallel it computes attack paths (`ai/itdr/identity_graph.py`), forensics, and - from the **vector store** - the matching runbooks and similar past incidents (`ai/itdr/knowledge.py`). An LLM writes a narrative that cites the runbooks (LangChain LCEL chain in `ai/itdr/correlation.py`). A deterministic planner tiers containment actions (`ai/itdr/response.py`): low risk runs immediately, high risk pauses on LangGraph `interrupt()` until an admin approves in the console.
4. Every step is written to a hash-chained audit log (`ai/core/audit.py`).

**What you can switch in `.env`** (one file at the repository root, read by all three services): the LLM (`LLM_PROVIDER`: fake, ollama, openai, azure_openai, anthropic, openai_compatible) with `LLM_API_KEY`; the embeddings (`EMBEDDING_PROVIDER`); the vector store (`VECTOR_BACKEND`: `json` files in `ai/data/vectors*/` or `mongo`); where paused approvals live (`CHECKPOINTER`); where the audit log lives (`AUDIT_BACKEND`); ports and addresses of the services.

**Design rule that runs through everything.** Language models never decide what gets contained. Detectors, correlation, attack paths and the plan are code; the LLM only writes the analyst narrative, and its input and output are guarded. People decide on high-risk steps, and the system records who.

---

## 2. Architecture

### Services and trust boundaries

```mermaid
flowchart LR
  B["Browser<br/>sessionStorage token"] -->|"/api/* + Bearer token<br/>x-request-id"| F["frontend/ Next.js :3000<br/>app/api/[...path]/route.ts proxy"]
  F -->|"same path, Authorization,<br/>x-request-id"| BE["backend/ FastAPI :8000<br/>auth, roles, approver = token user"]
  BE -->|"/v1/* + X-Service-Token<br/>x-request-id, no user token"| AG["ai/ agent service :8100<br/>LangGraph agents"]
  AG --> LLM[("LLM<br/>Ollama / OpenAI / ...")]
  AG --> VS[("vectors<br/>JSON / MongoDB")]
  AG --> CK[("checkpoints<br/>memory / SQLite / MongoDB")]
  F -. "logs/frontend.log" .-> L[(logs/)]
  BE -. "logs/backend.log" .-> L
  AG -. "logs/agent.log" .-> L
```

| Boundary | Who may cross | How it is enforced |
|---|---|---|
| browser -> frontend | anyone who can reach port 3000 | only `/a6`, `/auth`, `/ready`, `/health`, `/metrics` are forwarded; security headers (no framing, no sniffing) |
| frontend -> backend | the proxy | backend validates the bearer token on every `/a6` route; Admin role for detection and decisions |
| backend -> agent | the backend only | `X-Service-Token` (constant-time compare), agent bound to 127.0.0.1, refuses to start without a token outside `ENV=local` |

### Layers inside the agent service

```mermaid
flowchart TB
  subgraph Entry points
    API["ai/agent_api/<br/>main.py, routes.py, registry.py"]
    CLI["ai/scripts/*.py<br/>demo, ingest, doctor, scale"]
    TESTS["ai/tests/*.py"]
  end
  subgraph "ai/itdr/ - the A6 agents"
    GRAPH["graph.py<br/>LangGraph detection + response graphs"]
    GEN[generator.py] --> NORM[normalize.py] --> DET[detectors.py] --> COR["correlation.py<br/>correlate, forensics, narrate"]
    IDG[identity_graph.py]
    KN["knowledge.py<br/>playbooks + memory"]
    RESP[response.py]
    EVAL[evaluate.py]
  end
  subgraph "ai/core/ - platform"
    CFG[config.py]
    LLM[llm.py]
    EMB[embeddings.py]
    VS["vectorstore/<br/>json_store, mongo_store, retriever"]
    AUD[audit.py]
    CKP[checkpoint.py]
    GRD[guardrails.py]
    TEL[telemetry.py]
    CHK[chunking.py]
    LOGS[logs.py]
  end
  subgraph External, chosen in .env
    PROV["LLM: fake / Ollama / OpenAI / Azure OpenAI / Anthropic / LM Studio"]
    EPROV["Embeddings: hash / Ollama / OpenAI / Azure / sentence-transformers"]
    STORE["Vectors: ai/data/vectors*/*.json or MongoDB"]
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

Dependencies point one way: `agent_api` and `scripts` use `itdr`; `itdr` uses `core`; `core` never imports `itdr`. The backend imports nothing from `ai/` - it only speaks HTTP to it - so either side can be deployed, scaled or replaced on its own. That also keeps the platform in `ai/core/` reusable for the next projects (K1, A7).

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

Generated from the real import graph of the code: Python imports for `ai/` and `backend/`, TypeScript imports for `frontend/`. "Purpose" is the first line of each file's header; "Uses" are the internal files it imports and "Used by" the files that import it, both relative to the service folder. The three services never import each other - they talk over HTTP (section 2).

### ai/ - the agent service

| File | Lines | Purpose | Uses (internal) | Used by |
|---|---|---|---|---|
| `ai/agent_api/__init__.py` | 10 | The HTTP layer of the AI agent service (ai/) | - | `agent_api/datawatch.py`, `agent_api/main.py`, `agent_api/routes.py`, `tests/test_agent_api.py` |
| `ai/agent_api/__main__.py` | 38 | `python -m agent_api` starts the agent service | `core/config.py`, `core/logs.py` | - |
| `ai/agent_api/datawatch.py` | 93 | Keep ai/data/ complete while the agent service runs | `agent_api/__init__.py`, `agent_api/registry.py`, `core/bootstrap.py` | `agent_api/main.py`, `tests/test_agent_api.py` |
| `ai/agent_api/main.py` | 140 | The AI agent service (FastAPI app) that runs the LangGraph agents | `agent_api/__init__.py`, `agent_api/datawatch.py`, `agent_api/routes.py`, `agent_api/security.py`, `core/bootstrap.py`, `core/config.py`, `core/logs.py`, `core/telemetry.py`, `core/vectorstore/__init__.py`, `itdr/graph.py` | `tests/test_agent_api.py` |
| `ai/agent_api/registry.py` | 153 | The agent service's list of incidents and their response threads | `core/config.py`, `itdr/graph.py` | `agent_api/datawatch.py`, `agent_api/routes.py`, `tests/test_agent_api.py` |
| `ai/agent_api/routes.py` | 110 | The agent service's /v1 API: detection, incidents, approvals, knowledge search | `agent_api/__init__.py`, `agent_api/registry.py`, `agent_api/security.py`, `itdr/graph.py`, `itdr/knowledge.py` | `agent_api/main.py` |
| `ai/agent_api/security.py` | 49 | Only the backend may call the agent service | `core/config.py` | `agent_api/main.py`, `agent_api/routes.py` |
| `ai/core/__init__.py` | 29 | The platform layer shared by the ITDR agents | `core/checkpoint.py`, `core/config.py`, `core/embeddings.py`, `core/llm.py`, `core/vectorstore/__init__.py` | `tests/conftest.py`, `tests/test_agent_api.py`, `tests/test_knowledge.py`, `tests/test_platform.py` |
| `ai/core/audit.py` | 128 | Append-only, hash-chained audit log (AUDIT_BACKEND=file|mongo) | `core/config.py`, `core/vectorstore/__init__.py` | `itdr/graph.py`, `scripts/demo.py`, `tests/test_knowledge.py`, `tests/test_platform.py` |
| `ai/core/bootstrap.py` | 296 | Recreate ai/data/ from ai/seed/ and keep the knowledge vectors up to date | `core/checkpoint.py`, `core/chunking.py`, `core/config.py`, `core/embeddings.py`, `core/vectorstore/__init__.py` | `agent_api/datawatch.py`, `agent_api/main.py`, `itdr/evaluate.py`, `scripts/demo.py`, `scripts/ingest_knowledge.py`, `tests/conftest.py`, `tests/test_agent_api.py`, `tests/test_knowledge.py`, `tests/test_platform.py` |
| `ai/core/checkpoint.py` | 91 | LangGraph checkpointer factory: CHECKPOINTER=memory|sqlite|mongo | `core/config.py` | `core/__init__.py`, `core/bootstrap.py`, `itdr/graph.py`, `tests/test_itdr.py`, `tests/test_platform.py` |
| `ai/core/chunking.py` | 90 | Load markdown knowledge files and split them into retrievable chunks | - | `core/bootstrap.py`, `tests/test_platform.py` |
| `ai/core/config.py` | 170 | Every setting of the AI agent service, read from environment variables and .env | - | `agent_api/__main__.py`, `agent_api/main.py`, `agent_api/registry.py`, `agent_api/security.py`, `core/__init__.py`, `core/audit.py`, `core/bootstrap.py`, `core/checkpoint.py`, `core/embeddings.py`, `core/guardrails.py`, `core/llm.py`, `core/telemetry.py`, `core/vectorstore/__init__.py`, `itdr/evaluate.py`, `itdr/graph.py`, `itdr/knowledge.py`, `itdr/response.py`, `scripts/demo.py`, `scripts/doctor.py`, `tests/test_itdr.py`, `tests/test_platform.py` |
| `ai/core/embeddings.py` | 175 | Embedding factory: switch with EMBEDDING_PROVIDER / EMBEDDING_MODEL / EMBEDDING_DIM | `core/config.py`, `core/text.py` | `core/__init__.py`, `core/bootstrap.py`, `core/vectorstore/__init__.py`, `core/vectorstore/retriever.py`, `itdr/knowledge.py`, `scripts/doctor.py`, `scripts/ingest_knowledge.py`, `tests/test_platform.py` |
| `ai/core/guardrails.py` | 116 | Prompt-injection scanning and fencing of untrusted text | `core/config.py` | `itdr/correlation.py`, `tests/test_platform.py` |
| `ai/core/llm.py` | 193 | Chat-model factory: switch the LLM with LLM_PROVIDER / LLM_MODEL / LLM_API_KEY in .env | `core/config.py` | `core/__init__.py`, `itdr/correlation.py`, `scripts/doctor.py`, `tests/test_platform.py` |
| `ai/core/logs.py` | 53 | One log format for the agent service, including uvicorn's own messages | - | `agent_api/__main__.py`, `agent_api/main.py` |
| `ai/core/telemetry.py` | 106 | Tracing spans and lightweight in-process metrics | `core/config.py` | `agent_api/main.py`, `itdr/correlation.py`, `itdr/graph.py`, `itdr/knowledge.py` |
| `ai/core/text.py` | 91 | Small, dependency-free text helpers | - | `core/embeddings.py` |
| `ai/core/vectorstore/__init__.py` | 76 | Vector store factory: VECTOR_BACKEND=json|mongo picks the implementation | `core/config.py`, `core/embeddings.py`, `core/vectorstore/base.py`, `core/vectorstore/json_store.py`, `core/vectorstore/mongo_store.py` | `agent_api/main.py`, `core/__init__.py`, `core/audit.py`, `core/bootstrap.py`, `core/vectorstore/retriever.py`, `itdr/knowledge.py`, `scripts/doctor.py`, `tests/test_platform.py` |
| `ai/core/vectorstore/base.py` | 126 | The vector store contract shared by the JSON and MongoDB backends | - | `core/vectorstore/__init__.py`, `core/vectorstore/json_store.py`, `core/vectorstore/mongo_store.py` |
| `ai/core/vectorstore/json_store.py` | 179 | VECTOR_BACKEND=json: each collection is one plain JSON file in the repo | `core/vectorstore/base.py` | `core/vectorstore/__init__.py`, `tests/test_platform.py` |
| `ai/core/vectorstore/mongo_store.py` | 180 | VECTOR_BACKEND=mongo: MongoDB collections with vector search | `core/vectorstore/base.py` | `core/vectorstore/__init__.py`, `tests/test_platform.py` |
| `ai/core/vectorstore/retriever.py` | 50 | LangChain adapter: expose any of our vector stores as a BaseRetriever | `core/embeddings.py`, `core/vectorstore/__init__.py` | `itdr/knowledge.py`, `tests/test_knowledge.py` |
| `ai/itdr/__init__.py` | 14 | The A6 identity threat detection and response agents | - | `tests/test_itdr.py` |
| `ai/itdr/correlation.py` | 297 | Correlation agent (alerts -> incidents), forensics agent and the narrative agent | `core/guardrails.py`, `core/llm.py`, `core/telemetry.py`, `itdr/detectors.py`, `itdr/normalize.py` | `itdr/graph.py`, `itdr/knowledge.py`, `itdr/response.py`, `scripts/a6_scale.py`, `tests/test_itdr.py`, `tests/test_knowledge.py` |
| `ai/itdr/detectors.py` | 271 | Anomaly agents: one deterministic detector per identity-attack signal | `itdr/generator.py`, `itdr/normalize.py` | `itdr/correlation.py`, `itdr/evaluate.py`, `itdr/graph.py`, `scripts/a6_scale.py`, `tests/test_itdr.py` |
| `ai/itdr/evaluate.py` | 155 | A6 evaluation: detection quality, false positives, gating, latency, runbook retrieval | `core/bootstrap.py`, `core/config.py`, `itdr/detectors.py`, `itdr/graph.py` | `tests/test_itdr.py` |
| `ai/itdr/generator.py` | 323 | Synthetic Entra ID + Okta telemetry for a ~200-user company, with labelled attack chains | - | `itdr/detectors.py`, `itdr/graph.py`, `scripts/a6_scale.py` |
| `ai/itdr/graph.py` | 347 | The two LangGraph graphs that orchestrate every A6 agent | `core/audit.py`, `core/checkpoint.py`, `core/config.py`, `core/telemetry.py`, `itdr/correlation.py`, `itdr/detectors.py`, `itdr/generator.py`, `itdr/identity_graph.py`, `itdr/knowledge.py`, `itdr/normalize.py`, `itdr/response.py` | `agent_api/main.py`, `agent_api/registry.py`, `agent_api/routes.py`, `itdr/evaluate.py`, `scripts/demo.py`, `tests/test_itdr.py`, `tests/test_knowledge.py` |
| `ai/itdr/identity_graph.py` | 113 | Graph builder + attack-path agent: "from this identity, what can an attacker reach?" | `itdr/normalize.py` | `itdr/graph.py` |
| `ai/itdr/knowledge.py` | 143 | Knowledge agents backed by the vector store (VECTOR_BACKEND=json|mongo) | `core/config.py`, `core/embeddings.py`, `core/telemetry.py`, `core/vectorstore/__init__.py`, `core/vectorstore/retriever.py`, `itdr/correlation.py` | `agent_api/routes.py`, `itdr/graph.py`, `scripts/doctor.py`, `tests/test_knowledge.py` |
| `ai/itdr/normalize.py` | 114 | Ingestion agent: Entra ID sign-in/audit + Okta System Log -> one Event schema | - | `itdr/correlation.py`, `itdr/detectors.py`, `itdr/graph.py`, `itdr/identity_graph.py`, `scripts/a6_scale.py`, `tests/test_itdr.py` |
| `ai/itdr/response.py` | 131 | Response agent (containment plan), approval policy and the action executor | `core/config.py`, `itdr/correlation.py` | `itdr/graph.py`, `tests/test_itdr.py` |
| `ai/scripts/__init__.py` | 7 | Command-line tools, run as modules from the repository root: | - | - |
| `ai/scripts/a6_scale.py` | 83 | Scale and false-positive benchmark | `itdr/correlation.py`, `itdr/detectors.py`, `itdr/generator.py`, `itdr/normalize.py` | - |
| `ai/scripts/demo.py` | 85 | End-to-end demo in the terminal (no curl needed; same in PowerShell and bash) | `core/audit.py`, `core/bootstrap.py`, `core/config.py`, `itdr/graph.py` | - |
| `ai/scripts/doctor.py` | 71 | Check that the configured LLM, embeddings and vector store actually work | `core/config.py`, `core/embeddings.py`, `core/llm.py`, `core/vectorstore/__init__.py`, `itdr/knowledge.py` | - |
| `ai/scripts/ingest_knowledge.py` | 54 | Command line for building the "knowledge" collection from data/knowledge/*.md | `core/bootstrap.py`, `core/embeddings.py` | - |
| `ai/tests/conftest.py` | 51 | Shared pytest setup for the agent service: every test runs offline against a copy of data/ | `core/__init__.py`, `core/bootstrap.py` | - |
| `ai/tests/test_agent_api.py` | 151 | The agent service's HTTP API (agent_api/), called the way the backend calls it | `agent_api/__init__.py`, `agent_api/datawatch.py`, `agent_api/main.py`, `agent_api/registry.py`, `core/__init__.py`, `core/bootstrap.py` | - |
| `ai/tests/test_itdr.py` | 168 | The ITDR agents end to end: quality gates, approvals, restart durability, forensics, injection | `core/checkpoint.py`, `core/config.py`, `itdr/__init__.py`, `itdr/correlation.py`, `itdr/detectors.py`, `itdr/evaluate.py`, `itdr/graph.py`, `itdr/normalize.py`, `itdr/response.py` | - |
| `ai/tests/test_knowledge.py` | 102 | Knowledge agents on the vector store: runbook RAG, LangChain retriever, memory, fail-open | `core/__init__.py`, `core/audit.py`, `core/bootstrap.py`, `core/vectorstore/retriever.py`, `itdr/correlation.py`, `itdr/graph.py`, `itdr/knowledge.py` | - |
| `ai/tests/test_platform.py` | 323 | Platform tests: env switches, vector store backends, chunking, guardrails, audit | `core/__init__.py`, `core/audit.py`, `core/bootstrap.py`, `core/checkpoint.py`, `core/chunking.py`, `core/config.py`, `core/embeddings.py`, `core/guardrails.py`, `core/llm.py`, `core/vectorstore/__init__.py`, `core/vectorstore/json_store.py`, `core/vectorstore/mongo_store.py` | - |

### backend/ - the API gateway

| File | Lines | Purpose | Uses (internal) | Used by |
|---|---|---|---|---|
| `backend/app/__init__.py` | 12 | The A6 backend (public API gateway) | - | `app/main.py`, `app/routes.py`, `tests/conftest.py`, `tests/test_api.py` |
| `backend/app/__main__.py` | 37 | `python -m app` starts the backend | `app/config.py`, `app/logs.py` | - |
| `backend/app/agent_client.py` | 97 | The backend's HTTP client for the AI agent service | `app/config.py` | `app/main.py`, `app/routes.py`, `tests/conftest.py`, `tests/test_api.py` |
| `backend/app/auth.py` | 144 | Authentication: every request becomes a Principal; only admins may detect or approve | `app/bootstrap.py`, `app/config.py` | `app/main.py`, `app/routes.py` |
| `backend/app/bootstrap.py` | 114 | Recreate backend/data/ from backend/seed/ whenever it is missing | `app/config.py` | `app/auth.py`, `app/datawatch.py`, `app/main.py`, `tests/test_api.py` |
| `backend/app/config.py` | 102 | Every setting of the backend (API gateway), read from environment variables and .env | - | `app/__main__.py`, `app/agent_client.py`, `app/auth.py`, `app/bootstrap.py`, `app/main.py`, `tests/conftest.py`, `tests/test_api.py` |
| `backend/app/datawatch.py` | 78 | Keep backend/data/ complete while the backend runs | `app/bootstrap.py` | `app/main.py`, `tests/test_api.py` |
| `backend/app/logs.py` | 50 | One log format for the backend, including uvicorn's own messages | - | `app/__main__.py`, `app/main.py` |
| `backend/app/main.py` | 143 | The backend: the public API that the Next.js frontend calls | `app/__init__.py`, `app/agent_client.py`, `app/auth.py`, `app/bootstrap.py`, `app/config.py`, `app/datawatch.py`, `app/logs.py`, `app/routes.py` | `tests/test_api.py` |
| `backend/app/routes.py` | 92 | The public /a6 API: who may do what, then forward to the agent service | `app/__init__.py`, `app/agent_client.py`, `app/auth.py` | `app/main.py` |
| `backend/tests/conftest.py` | 124 | Backend test setup: pinned settings and an in-process fake agent service | `app/__init__.py`, `app/agent_client.py`, `app/config.py` | - |
| `backend/tests/test_api.py` | 182 | The backend: authentication, roles, forwarding to the agent, error translation | `app/__init__.py`, `app/agent_client.py`, `app/bootstrap.py`, `app/config.py`, `app/datawatch.py`, `app/main.py` | - |

### frontend/ - the Next.js console

| File | Lines | Purpose | Uses (internal) | Used by |
|---|---|---|---|---|
| `frontend/app/api/[...path]/route.ts` | 65 | The frontend server's proxy to the backend | `lib/log.ts` | - |
| `frontend/app/incidents/[id]/page.tsx` | 29 | Route "/incidents/<incident id>": one incident | `components/IncidentView.tsx`, `components/Protected.tsx` | - |
| `frontend/app/knowledge/page.tsx` | 21 | Route "/knowledge": search the knowledge base | `components/KnowledgeSearch.tsx`, `components/Protected.tsx` | - |
| `frontend/app/layout.tsx` | 30 | The root layout: fonts, global styles, and the app shell around every page | `components/AppShell.tsx` | - |
| `frontend/app/login/page.tsx` | 88 | Sign in as one of the local test users | `lib/api.ts`, `lib/session.tsx`, `lib/types.ts` | - |
| `frontend/app/not-found.tsx` | 19 | Shown for unknown routes | - | - |
| `frontend/app/page.tsx` | 19 | Route "/": the incident list | `components/IncidentList.tsx`, `components/Protected.tsx` | - |
| `frontend/app/system/page.tsx` | 21 | Route "/system": service status and configuration | `components/Protected.tsx`, `components/SystemStatus.tsx` | - |
| `frontend/components/AppShell.tsx` | 95 | The session provider and the top bar around every page | `lib/session.tsx` | `app/layout.tsx` |
| `frontend/components/DecisionRail.tsx` | 165 | The containment plan and the approval controls, beside the evidence | `components/RiskTag.tsx`, `lib/api.ts`, `lib/format.ts`, `lib/session.tsx`, `lib/types.ts` | `components/IncidentView.tsx` |
| `frontend/components/EvidenceChain.tsx` | 74 | The incident's signals as a chain, with the time between each link | `lib/format.ts`, `lib/types.ts` | `components/IncidentView.tsx` |
| `frontend/components/IncidentList.tsx` | 157 | The incident list and the "Run detection" control | `components/RiskTag.tsx`, `lib/api.ts`, `lib/format.ts`, `lib/session.tsx`, `lib/types.ts`, `lib/useApi.ts` | `app/page.tsx` |
| `frontend/components/IncidentView.tsx` | 205 | One incident: what happened, the evidence, and the decision | `components/DecisionRail.tsx`, `components/EvidenceChain.tsx`, `components/Narrative.tsx`, `components/RiskTag.tsx`, `lib/api.ts`, `lib/format.ts`, `lib/types.ts`, `lib/useApi.ts` | `app/incidents/[id]/page.tsx` |
| `frontend/components/KnowledgeSearch.tsx` | 120 | Semantic search over the runbooks, technique notes and policy | `lib/api.ts`, `lib/types.ts` | `app/knowledge/page.tsx` |
| `frontend/components/Narrative.tsx` | 31 | The agent's written summary, with knowledge-base citations marked | `lib/format.ts` | `components/IncidentView.tsx` |
| `frontend/components/Protected.tsx` | 25 | The sign-in gate for a page | `lib/session.tsx` | `app/incidents/[id]/page.tsx`, `app/knowledge/page.tsx`, `app/page.tsx`, `app/system/page.tsx` |
| `frontend/components/RiskTag.tsx` | 14 | The risk label ("Critical", "High", ...) in its risk colour | `lib/format.ts` | `components/DecisionRail.tsx`, `components/IncidentList.tsx`, `components/IncidentView.tsx` |
| `frontend/components/SystemStatus.tsx` | 133 | Are the three services up, and which LLM / vector store is in use? | `lib/format.ts`, `lib/useApi.ts` | `app/system/page.tsx` |
| `frontend/instrumentation.ts` | 25 | Next.js server hooks: a start-up line and server errors in logs/frontend.log | `lib/log.ts` | - |
| `frontend/lib/api.ts` | 75 | How the browser talks to the backend | `lib/session-store.ts` | `app/login/page.tsx`, `components/DecisionRail.tsx`, `components/IncidentList.tsx`, `components/IncidentView.tsx`, `components/KnowledgeSearch.tsx`, `lib/session.tsx`, `lib/useApi.ts` |
| `frontend/lib/format.ts` | 70 | Small formatting helpers so every screen writes times, gaps and names the same way | `lib/types.ts` | `components/DecisionRail.tsx`, `components/EvidenceChain.tsx`, `components/IncidentList.tsx`, `components/IncidentView.tsx`, `components/Narrative.tsx`, `components/RiskTag.tsx`, `components/SystemStatus.tsx` |
| `frontend/lib/log.ts` | 35 | Server-side log lines in the same format as the backend and the agent service | - | `app/api/[...path]/route.ts`, `instrumentation.ts` |
| `frontend/lib/session-store.ts` | 46 | Where the browser keeps the access token | - | `lib/api.ts`, `lib/session.tsx` |
| `frontend/lib/session.tsx` | 84 | Who is signed in, shared with every page through React context | `lib/api.ts`, `lib/session-store.ts`, `lib/types.ts` | `app/login/page.tsx`, `components/AppShell.tsx`, `components/DecisionRail.tsx`, `components/IncidentList.tsx`, `components/Protected.tsx` |
| `frontend/lib/types.ts` | 162 | TypeScript shapes of the backend's JSON (which passes the agent service's JSON through) | - | `app/login/page.tsx`, `components/DecisionRail.tsx`, `components/EvidenceChain.tsx`, `components/IncidentList.tsx`, `components/IncidentView.tsx`, `components/KnowledgeSearch.tsx`, `lib/format.ts`, `lib/session.tsx` |
| `frontend/lib/useApi.ts` | 62 | Load JSON from the backend in a component, with reload and optional polling | `lib/api.ts` | `components/IncidentList.tsx`, `components/IncidentView.tsx`, `components/SystemStatus.tsx` |
| `frontend/next.config.ts` | 39 | Next.js settings for the A6 frontend | - | - |

Also in `frontend/`: `app/globals.css` (the whole visual system: tokens and component styles), `app/icon.svg` (tab icon), `eslint.config.mjs`, `tsconfig.json`, `package.json` / `package-lock.json`, `AGENTS.md` (note for coding agents: Next.js 16 differs from older versions; read `node_modules/next/dist/docs/` first).

### Non-Python files

| File | Purpose | Used by |
|---|---|---|
| `.env.example` | Every setting of all three services with comments and offline defaults | `start-all.*` (copied to `.env` on first run), `env/apply.py` |
| `.env` | This machine's settings (git-ignored): the Ollama profile, a generated `AGENT_SERVICE_TOKEN` and `JWT_SECRET` | `ai/core/config.py`, `backend/app/config.py`, `start-all.*` (exports it for the frontend) |
| `env/*.env` | Profiles (offline, ollama-json, ollama-mongo, openai, azure-openai, anthropic-ollama, lmstudio) | `env/apply.py` |
| `env/apply.py` | Writes `.env` from `.env.example` + a profile, keeping secrets; `.env.bak` = previous file | `make env`, `tasks.ps1 env`, you |
| `env/pick_ollama_models.py` | Chooses the Ollama models for a run: configured if pulled, else the best installed (measures the embedding size), else offline fallbacks | `start-all.sh`, `start-all.ps1` |
| `start-all.sh`, `start-all.ps1` | First-run setup and start of agent -> backend -> frontend through `tools/run_logged.py`, health waits, pid files in `.run/` | you, CI (e2e job) |
| `stop-all.sh`, `stop-all.ps1` | Stop the services and their child processes (pid files from `.run/`, or `logs/.pids/` from an older start; without a pid file, the A6 service of this repository listening on its port) | you, `start-all.* -f` on Ctrl+C |
| `tools/run_logged.py` | Runs one service and appends its output to `logs/<name>.log`, opening the file per line: a deleted `logs/` comes back with the next line or within `FOLDER_CHECK_SECONDS`; rotation at `LOG_MAX_MB`; passes a stop on to the service (stdlib only) | `start-all.sh`, `start-all.ps1` |
| `tools/tests/test_run_logged.py` | 5 tests of the runner with real processes: output + exit code, deleted folder recreated by the next line and by the periodic check, rotation, stop signal | `make test-tools`, `tasks.ps1 test`, CI (backend job) |
| `docs/LOGS.md` | What each log file holds, how a deleted `logs/` comes back, and how to follow one request through all three (`logs/` itself is generated) | you |
| `e2e/smoke.py` | End-to-end check of the running stack through the frontend (stdlib only) | CI, `make smoke`, you |
| `e2e/recreate.py` | Deletes `logs/`, `ai/data/`, `backend/data/` on the running stack (only with `--yes`), waits for them to come back without a request, then checks detection, search and logging | CI, `make recreate`, you |
| `.run/` | Generated: pid files (`<service>.pid`, `.winpid` under Git Bash) and the runner's own messages (`<service>.out`) | `stop-all.*`, `start-all.* --status` |
| `ai/pyproject.toml`, `backend/pyproject.toml` | Each Python service's package, dependencies, extras, pytest and ruff settings | pip, pytest, `start-all.*`, Dockerfiles, CI |
| `frontend/package.json` | Next.js 16, React 19, fonts; scripts `dev`, `build`, `start`, `lint`, `typecheck` | npm, `start-all.*`, CI |
| `tasks.ps1`, `Makefile` | Task shortcuts (start, stop, status, logs, smoke, env, setup, test, ingest, doctor, demo, eval, scale, docker) | you |
| `ai/Dockerfile`, `backend/Dockerfile`, `frontend/Dockerfile` | One image per service, non-root; the frontend uses Next.js standalone output | `docker-compose.yml` (profile app) |
| `docker-compose.yml` | MongoDB with vector search, optional Ollama, and the three services (agent not published) | `make docker-up`, `tasks.ps1 mongo-up` |
| `.github/workflows/ci.yml`, `.gitlab-ci.yml` | Jobs ai (3.10/3.12 + quality gate), backend (+ log runner tests), frontend (lint, types, build), e2e (start-all + smoke + recreate) | GitHub / GitLab |
| `.gitignore`, `.gitattributes` | Keep secrets, `logs/`, `.run/`, `ai/data/`, `backend/data/`, venvs and node_modules out of git; LF line endings (`*.sh` must stay LF) | git |
| `ai/seed/README.md`, `backend/seed/README.md` | What every file in the generated `data/` folders is; copied there as `data/README.md` | you |
| `ai/seed/knowledge/*.md` | Runbooks, MITRE technique notes, approval policy (the RAG corpus), copied to `ai/data/knowledge/` | `ai/core/bootstrap.py` |
| `ai/data/vectors*/knowledge.json` | Generated JSON vector collection for the embedding model in use (not in git; rebuilt when missing) | `ai/itdr/knowledge.py`, `ai/agent_api/main.py`, `ai/scripts/doctor.py` |
| `backend/seed/users.json` | Test users and roles for `AUTH_MODE=dev`, copied to `backend/data/users.json` | `backend/app/bootstrap.py`, `backend/app/auth.py` |

---

## 4. End-to-end flows (call chains)

Each step names the function and file, in the order the code runs. Paths are from the repository root.

### 4.1 Start-up: `./start-all.sh` and configuration

```text
start-all.sh
 ├─ ensure_env: .env missing -> copy .env.example; AGENT_SERVICE_TOKEN empty -> generate one into .env
 ├─ load_env:   export KEY=VALUE lines of .env (values already set in the shell win)
 ├─ setup_python ai  "[ollama,openai,anthropic,mongo,sqlite]"  -> ai/.venv + pip install -e   (only when pyproject/extras changed)
 ├─ setup_python backend "[dev]"                               -> backend/.venv + pip install -e
 ├─ npm ci in frontend/                                        (only when package-lock.json changed)
 ├─ Ollama (LLM_PROVIDER or EMBEDDING_PROVIDER = ollama): env/pick_ollama_models.py -> configured models if pulled,
 │    else the best installed ones (or offline fallbacks), exported for this run only; .env unchanged
 ├─ agent:    ai/scripts/ingest_knowledge.py --if-needed, then
 │            tools/run_logged.py logs/agent.log -- python -m agent_api              pid -> .run/agent.pid     wait /health
 ├─ backend:  tools/run_logged.py logs/backend.log -- python -m app                  pid -> .run/backend.pid   wait /health
 └─ frontend: tools/run_logged.py logs/frontend.log -- npm run dev (BACKEND_URL)     pid -> .run/frontend.pid  wait /login
```

Each service runs as a child of `tools/run_logged.py` (same process group / process tree, so `stop-all.*` stops both). The runner appends the service's merged stdout + stderr to the log, opening the file for every line instead of keeping it open like `>> file` would: a deleted `logs/` is recreated with the next line (after a "was missing (deleted) - recreated" marker), a periodic check every `FOLDER_CHECK_SECONDS` recreates it while the service is quiet, and Windows can delete the folder while everything runs.

Inside each Python service, the first `get_settings()` call builds the settings object:

1. `ai/core/config.py` / `backend/app/config.py`: `Settings()` reads real environment variables, then the repository's `.env`, then an optional `ai/.env` / `backend/.env`, then defaults. Each service ignores the other's variables (`extra="ignore"`).
2. Validators anchor relative paths at the service folder (`DATA_DIR`, `VECTOR_DIR` at `ai/`; `USERS_FILE` at `backend/`) and reject unsafe or incomplete combinations (for example `LLM_PROVIDER=openai` without `LLM_API_KEY`, `AUTH_MODE=dev` outside `ENV=local`, a missing `AGENT_SERVICE_TOKEN` outside `ENV=local`).
3. The object is cached (`lru_cache`). In the agent service, factories read it lazily: `get_chat_model()` (`ai/core/llm.py`), `get_embeddings()` (`ai/core/embeddings.py`), `get_store()` (`ai/core/vectorstore/__init__.py`), `get_checkpointer()` (`ai/core/checkpoint.py`), `AuditLog()` (`ai/core/audit.py`). `core.reset_all()` clears them; tests use it to switch backends inside one process.
4. `python -m agent_api` / `python -m app` (`__main__.py`) call `setup_logging()` (`core/logs.py` / `app/logs.py`) so uvicorn's own lines share the service's format, then `uvicorn.run()` on the configured host and port.

### 4.2 Recreating `ai/data/` and building the knowledge base

`ai/data/` is generated, so every entry point first calls `ensure_ready()` (start-all through `ingest_knowledge --if-needed`, the agent's start-up hook, `scripts.demo`, `itdr.evaluate`; the tests call `ensure_data()` + `ingest()` on a temp folder).

```text
ai/core/bootstrap.py: ensure_ready()
 ├─ ensure_data()                                    recreate DATA_DIR, knowledge/, audit/, VECTOR_DIR
 │    for each file in ai/seed/ (README.md, knowledge/*.md), compared with DATA_DIR/.seed-state.json:
 │      missing in data/                       -> copy                           ("restored knowledge/rb-...md")
 │      identical to the seed                  -> nothing
 │      unchanged since copied, seed changed   -> copy the new seed version      ("updated ... from the seed")
 │      edited by you                          -> keep
 ├─ needs_ingest()
 │    store.count() == 0                       -> "collection is empty"
 │    store.stored_fingerprint != fingerprint() -> "built with X, config is Y"
 │    hash(data/knowledge/*.md) != DATA_DIR/.ingest-state.json[backend|location|fingerprint]
 │                                             -> "knowledge files changed since the last build"
 └─ ingest(force=True) when a reason was found
      ├─ ai/core/vectorstore/__init__.py: get_store("knowledge")       -> JsonVectorStore (VECTOR_DIR) or MongoVectorStore
      ├─ store.reset()                                                 -> empty collection, adopt the new fingerprint
      ├─ for each ai/data/knowledge/*.md: load_markdown + chunk_markdown -> Chunks "rb-...#0", "#1", ...
      ├─ get_embeddings().embed_documents(texts)                       -> one vector per chunk (doc prefix added)
      ├─ store.upsert(Records)                                         -> atomic write of <VECTOR_DIR>/knowledge.json
      ├─ store.ensure_indexes()   (MongoDB only)                       -> $vectorSearch index, waits until queryable
      └─ DATA_DIR/.ingest-state.json[key] = hash of the files          -> the next start skips the rebuild
```

The backend does the same for its folder: `backend/app/bootstrap.py: ensure_data()` copies `backend/seed/users.json` and `README.md` into the folder of `USERS_FILE` (default `backend/data/`) at start-up and before every test-user lookup.

#### While the services run: deleted folders come back by themselves

Both Python services check their data folder continuously, not only at start-up - before every request, and on a background thread every `FOLDER_CHECK_SECONDS` (default 5):

```text
every request (agent_api/main.py, backend/app/main.py: request_context middleware, except /health)
 └─ datawatch.needs_repair()          -> bootstrap.missing(): a few file-exists checks (~0.1 ms agent, ~0.02 ms backend)
      └─ something missing: await run_in_threadpool(datawatch.check)   repaired BEFORE the route reads the folder
every FOLDER_CHECK_SECONDS (thread "data-check", started in the lifespan hook, stopped at shutdown)
 └─ datawatch.check()

ai/agent_api/datawatch.py: check()
 └─ ai/core/bootstrap.py: heal()      one repair at a time (_HEAL_LOCK); after a failure, next try in RETRY_SECONDS (30)
      ├─ missing(): the whole folder, a seed file (README.md, knowledge/*.md), .seed-state.json, .ingest-state.json,
      │             audit/, <VECTOR_DIR>/knowledge.json, the file of a cached collection that still has records
      │             (incident_memory.json), checkpoints.sqlite (while the SQLite saver is in use)
      ├─ vector file of a cached collection deleted -> core/vectorstore: reset_stores()   (deleted memory stays empty)
      ├─ checkpoints.sqlite deleted                 -> core/checkpoint.py: reset_checkpointer(); new file after ensure_ready
      │                                                itdr/graph.py: response_graph() recompiles for the new saver
      ├─ ensure_ready()                             -> seed files copied, knowledge vectors re-embedded (as at start-up)
      └─ returns {"missing", "seeded", "ingest", "checkpoints_reset"}; "data: ..." lines in logs/agent.log
 └─ checkpoints_reset -> agent_api/registry.py: drop_paused(LOST)   incidents waiting for approval -> "error" + reason

backend/app/datawatch.py: check() -> backend/app/bootstrap.py: heal() -> ensure_data()   (users.json, README.md)
```

On Windows a file that a process holds open cannot be deleted: deleting `ai/data/` while the agent runs leaves `checkpoints.sqlite` (and its `-wal`/`-shm`) in place and removes everything else, which is then recreated. The logs never block a delete (the runner does not keep them open). `e2e/recreate.py --yes` runs the whole scenario on a live stack.

### 4.3 Detection: the admin presses "Run detection"

```text
frontend/components/IncidentList.tsx: DetectControl.run()
 └─ frontend/lib/api.ts: api("/a6/detect", POST)          adds Bearer token + new x-request-id (rid)
     └─ frontend/app/api/[...path]/route.ts: proxy()      allow-list check; forwards Authorization, Content-Type, rid
         │                                                logs "[frontend] proxy: rid=... POST /a6/detect 200 ..."
         └─ backend/app/main.py: request_context          rid kept; timing; error safety net; access log with user
             └─ backend/app/routes.py: detect()
                 ├─ backend/app/auth.py: require_admin -> get_principal -> _decode -> principal_from_claims   401 / 403
                 └─ backend/app/agent_client.py: call("POST", "/v1/detect", rid)   X-Service-Token, rid; 502/503/504 mapping
                     └─ ai/agent_api/main.py: request_context -> ai/agent_api/security.py: require_service_token
                         └─ ai/agent_api/routes.py: detect(req)
                             ├─ ai/itdr/graph.py: run_detection(days, attacks)
                             │   ├─ ai/itdr/generator.py: generate()     -> directory + ~4,100 raw vendor records
                             │   └─ build_detection_graph().invoke({batch_id})
                             │       ├─ ingest:     ai/itdr/normalize.py: normalize_all(raw) -> Events
                             │       ├─ fan_out:    one Send("detect", {batch_id, detector}) per detector (8)
                             │       ├─ detect x8:  ai/itdr/detectors.py: run_detector(...) -> Signals (reducer)
                             │       └─ correlate:  ai/itdr/correlation.py: correlate(signals) -> Incidents; audit
                             ├─ ai/agent_api/registry.py: register(batch_id, incident, batch_time)   status "detected"
                             └─ ai/agent_api/registry.py: respond(id, wait=False) -> status "responding", pool.submit(_run)
                         <- summary rows (status "responding") in milliseconds
frontend/lib/useApi.ts: polls GET /a6/incidents every 2 s while "responding" > 0 (same path through the proxy and backend)
```

### 4.4 Response: one thread per incident, on the agent's background pool

```text
ai/agent_api/registry.py: _run(incident_id)            (thread "respond-N", AGENT_WORKERS threads)
 └─ ai/itdr/graph.py: start_response(batch_id, incident)
     └─ response_graph() (compiled once with ai/core/checkpoint.py: get_checkpointer())
         .invoke({batch_id, incident, started}, config={"thread_id": incident_id})
         superstep 1 (parallel):
           attack_path: ai/itdr/identity_graph.py build_identity_graph + attack_paths
           forensics:   ai/itdr/correlation.py forensics(incident, events)   -> IOCs + rarity-ranked related identities
           playbooks:   ai/itdr/knowledge.py retrieve_playbooks(incident)
                          -> ai/core/vectorstore/retriever.py StoreRetriever.invoke(query)
                             -> embed_query -> store.search(vector, k*3, filter type in runbook/technique/policy)
                          -> metadata rerank + at most 2 chunks per document
         superstep 2:
           similar:     ai/itdr/knowledge.py similar_incidents(...) -> store("incident_memory").search(...)
         superstep 3 (join of playbooks + similar):
           narrate:     ai/itdr/correlation.py narrate(incident, playbooks, similar)
                          -> ai/core/guardrails.py scan_injection(facts)  (withhold if flagged)
                          -> ChatPromptTemplate | get_chat_model() | StrOutputParser   (Ollama qwen3:8b with this .env)
                          -> downplay check on the output
         superstep 4 (join of attack_path + narrate):
           plan:          ai/itdr/response.py plan_containment(incident) -> Actions with risk tier and auto flag
           execute_auto:  IdentityActionExecutor(TENANT).execute(action) for auto actions -> "dry_run"
           approval_gate: interrupt({...pending actions...}) -> state saved by the checkpointer; thread PAUSED
 └─ registry: status = "awaiting_approval" if pending_approvals(id) else "closed"; response = final state
    (an exception -> status "error", message kept for the console, trace in logs/agent.log)
```

### 4.5 Approval: the admin presses "Send decision"

```text
frontend/components/DecisionRail.tsx: send()      body {"decisions": {action_id: "approve" | "reject"}}
 └─ /api proxy -> backend/app/routes.py: decide()
     ├─ backend/app/auth.py: require_admin               approver = authenticated user (p.id); a body "approver" is dropped
     └─ agent_client.call("POST", "/v1/incidents/{id}/decision", json={"approver": p.id, "decisions": ...})
         └─ ai/agent_api/routes.py: decide() -> ai/agent_api/registry.py: decide(id, approver, decisions)
             with _DECIDE_LOCK:                          two simultaneous approvals cannot both run
               pending_approvals(id) empty -> NothingPending -> HTTP 409 (passed through to the console)
               ai/itdr/graph.py: resume_response(id, approver, decisions)
                 response_graph().invoke(Command(resume={approver, decisions}), thread_id=id)
                   approval_gate: interrupt() now RETURNS the decision; missing = rejected; audit "a6.approval"
                   execute_approved: run the approved actions (dry run by default); audit "a6.action"
                   close: audit "a6.closed"; remember_incident() -> store("incident_memory").upsert(...)
             registry status -> "closed"
frontend: DecisionRail shows "Decision sent. N approved, M rejected." and reloads the incident
```

Because the thread lives in the checkpointer, the decision may arrive after a restart of the agent service when `CHECKPOINTER=sqlite` (this machine's `.env`) or `mongo` (`ai/tests/test_itdr.py::test_paused_approval_survives_a_restart_with_sqlite`). The in-memory incident list (`registry.INCIDENTS`) does not survive a restart; the console then says the incident is unknown.

### 4.6 The same flows without HTTP

`cd ai && python -m scripts.demo` calls `run_detection`, `start_response`, `pending_approvals` and `resume_response` directly and prints each agent's output, then verifies the audit chain. `python e2e/smoke.py` drives the whole HTTP path from the outside (section 13).

---

## 5. The LangGraph graphs in detail

### 5.1 Detection graph (`build_detection_graph` in `ai/itdr/graph.py`)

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

### 5.2 Response graph (`build_response_graph` in `ai/itdr/graph.py`)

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
- Durability depends on `CHECKPOINTER`: `memory` (lost on restart), `sqlite` (`ai/data/checkpoints.sqlite`), `mongo` (shared by replicas).

### 5.4 Telemetry on every node

Each node is decorated with `@traced("a6.<node>")` (`ai/core/telemetry.py`). Durations are kept in memory for `/metrics` and, with `OTEL_ENDPOINT` set, exported as OpenTelemetry spans.

---

## 6. How LangChain is used

| LangChain piece | Where | Why |
|---|---|---|
| `BaseChatModel` | `ai/core/llm.py` (`get_chat_model`) | One interface for Ollama, OpenAI, Azure OpenAI, Anthropic and OpenAI-compatible servers |
| Custom chat model | `ai/core/llm.py` (`HeuristicChatModel`) | Offline deterministic model; dispatches on the `## task: <name>` header |
| `ChatPromptTemplate` + LCEL | `ai/itdr/correlation.py` (`NARRATIVE_PROMPT | get_chat_model() | StrOutputParser()`) | The narrative chain; swapping the model changes nothing else |
| `Embeddings` | `ai/core/embeddings.py` | One interface for hash, Ollama, OpenAI, Azure, sentence-transformers |
| `BaseRetriever` + `Document` | `ai/core/vectorstore/retriever.py` (`StoreRetriever`) | Our JSON/Mongo stores behave like any LangChain retriever (`.invoke`, pipe into LCEL) |
| `RunnableLambda` | `ai/tests/test_itdr.py` | Replace the chain with a fake "downplaying" model in a test |

The offline model: every prompt starts with `## task: <name>`. `@heuristic("itdr_narrative")` in `ai/itdr/correlation.py` registers what the fake model answers for that task, next to the real prompt. Real models ignore the header.

Reasoning models served locally (qwen3, deepseek-r1) may wrap thoughts in `<think>...</think>`; `strip_thinking()` removes them before the text is checked or shown.

---

## 7. The vector store

### 7.1 Contract (`ai/core/vectorstore/base.py`)

```python
store = get_store("knowledge")             # JsonVectorStore or MongoVectorStore, by VECTOR_BACKEND
store.upsert([Record(id, text, metadata, vector)])
hits = store.search(query_vector, k=4, filter={"type": {"$in": ["runbook"]}, "techniques": {"$in": ["T1557"]}})
hits[0].record.id, hits[0].score         # score = cosine similarity on both backends
```

Filters use a subset of MongoDB syntax (`$eq $ne $in $nin $lt $lte $gt $gte $exists $and $or`, array fields match if any element matches). The same dict is evaluated in Python by the JSON store and passed to MongoDB (`find` or `$vectorSearch.filter`) after `prefix_filter` adds `metadata.`.

### 7.2 JSON backend (`VECTOR_BACKEND=json`)

- One file per collection: `<VECTOR_DIR>/<collection>.json` (generated; `ai/data/vectors*/`), format in `ai/seed/README.md` (copied to `ai/data/README.md`).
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

`fingerprint()` returns `provider:model:dim` (for example `hash:feature-hash-v1:384` or `ollama:nomic-embed-text:768`). Both backends store it and refuse searches or inserts from a different configuration with `EmbeddingMismatch`, whose message tells you to run `python -m scripts.ingest_knowledge --force` (inside `ai/`). The agent's `/ready` (shown on the console's System page) and `ai/scripts/doctor.py` report whether they match.

### 7.5 The two collections and how the agents use them

| Collection | Built by | Content | Used by |
|---|---|---|---|
| `knowledge` | `ai/scripts/ingest_knowledge.py` | Chunks of `ai/data/knowledge/*.md` with type, techniques, signals, section | Playbook agent, `/a6/knowledge/search`, `/ready`, doctor |
| `incident_memory` | `close` node -> `remember_incident()` | One record per closed incident: hypothesis, techniques, signals, identity, attacker IP/ASN/app | Memory agent (`similar_incidents`) |

Playbook retrieval (`retrieve_playbooks`):

1. Query = hypothesis + MITRE ids + signal names + "containment and response steps".
2. Retrieve 3 x k candidates restricted to `type in [runbook, technique, policy]`.
3. Rerank: score + 0.15 per matching technique + 0.10 per matching signal + 0.05 if it is a runbook.
4. Keep at most two chunks per document, return the top k (`RETRIEVAL_TOP_K`, default 4).

Both agents are **fail-open**: any exception is logged and counted (`a6.kb_unavailable`, `a6.memory_unavailable`) and the agent returns nothing; containment still runs (`ai/tests/test_knowledge.py::test_knowledge_agents_fail_open`).

---

## 8. Switching the LLM

| `LLM_PROVIDER` | Class built in `ai/core/llm.py` | Needs | Package extra |
|---|---|---|---|
| `fake` | `HeuristicChatModel` | nothing | - |
| `ollama` | `ChatOllama` | `ollama pull <LLM_MODEL>`; `OLLAMA_BASE_URL` | `[ollama]` |
| `openai` | `ChatOpenAI` | `LLM_API_KEY`, `LLM_MODEL` | `[openai]` |
| `openai_compatible` | `ChatOpenAI(base_url=LLM_BASE_URL)` | a running LM Studio / vLLM / llama.cpp server | `[openai]` |
| `azure_openai` | `AzureChatOpenAI` | `AZURE_OPENAI_ENDPOINT`, `AZURE_OPENAI_DEPLOYMENT`, `LLM_API_KEY` or `AZURE_USE_ENTRA_AUTH=true` | `[openai]` |
| `anthropic` | `ChatAnthropic` | `LLM_API_KEY`, `LLM_MODEL` | `[anthropic]` |

Steps: pick a profile (`python env/apply.py ollama-json`, or `.\tasks.ps1 env ollama-json`) or edit `.env`; restart with `./start-all.sh` (it rebuilds the vectors when the embeddings changed); `.\tasks.ps1 doctor` (or `make doctor`) checks the model, the embeddings and the store. Validation in `ai/core/config.py` stops start-up when a key or URL is missing. `ai/tests/test_platform.py::test_model_factory_builds_every_provider` builds each provider's class without contacting a server.

---

## 9. Configuration reference

All settings live in the one `.env` at the repository root. The agent service reads its fields through `Settings` in `ai/core/config.py`, the backend through `Settings` in `backend/app/config.py` (the env var is the field name in upper case); the frontend gets its few values from the environment that `start-all.*` export. "Read by" lists the files that use the value.

| Variable | Default | Options / meaning | Read by |
|---|---|---|---|
| **Shared** | | | |
| `ENV` | `local` | local, dev, staging, prod; dev tokens only in `local`; outside `local` the service token is mandatory | `backend/app/config.py`, `backend/app/auth.py`, `ai/core/config.py` |
| `LOG_LEVEL` | `INFO` | Python logging level of the backend and the agent service | `backend/app/logs.py`, `ai/core/logs.py` |
| `FOLDER_CHECK_SECONDS` | `5` | how often `ai/data/`, `backend/data/` and `logs/` are checked and recreated if deleted (they are also checked on every request / log line); `0` = no periodic check | `ai/agent_api/datawatch.py` (via `ai/core/config.py`), `backend/app/datawatch.py` (via `backend/app/config.py`), `tools/run_logged.py` |
| `LOG_MAX_MB` | `20` | a log over this size is moved to `<name>.log.1` (at start and while running) | `start-all.*`, `tools/run_logged.py` |
| **Services** | | | |
| `FRONTEND_HOST` / `FRONTEND_PORT` | `127.0.0.1` / `3000` | where Next.js listens | `start-all.sh`, `start-all.ps1` |
| `BACKEND_URL` | `http://127.0.0.1:8000` | where the frontend's `/api` proxy forwards | `frontend/app/api/[...path]/route.ts`, `frontend/instrumentation.ts` |
| `BACKEND_TIMEOUT_MS` | `330000` | proxy timeout per call | `frontend/app/api/[...path]/route.ts` |
| `BACKEND_HOST` / `BACKEND_PORT` | `127.0.0.1` / `8000` | where the backend listens | `backend/app/config.py`, `backend/app/__main__.py`, `start-all.*` |
| `CORS_ORIGINS` | `http://localhost:3000,...` | browser origins allowed to call the backend directly | `backend/app/main.py` |
| `AGENT_HOST` / `AGENT_PORT` | `127.0.0.1` / `8100` | where the agent service listens (keep loopback) | `ai/core/config.py`, `ai/agent_api/__main__.py`, `start-all.*` |
| `AGENT_URL` | `http://127.0.0.1:8100` | where the backend calls the agent | `backend/app/agent_client.py` |
| `AGENT_SERVICE_TOKEN` | empty (generated into `.env` by `start-all.*`) | shared secret, `X-Service-Token` | `ai/agent_api/security.py`, `backend/app/agent_client.py` |
| `AGENT_TIMEOUT_S` | `300` | backend's timeout per agent call | `backend/app/agent_client.py` |
| `AGENT_WORKERS` | `2` | background threads running response graphs | `ai/agent_api/registry.py` |
| `LOG_MAX_MB` | `20` | a log over this size is moved to `.log.1` at the next start | `start-all.*` |
| **Agent service** | | | |
| `DATA_DIR` | `data` | agent data: knowledge copy, audit, eval, sqlite (relative = `ai/`); generated from `ai/seed/`, safe to delete | `ai/core/bootstrap.py`, `ai/core/audit.py`, `ai/core/checkpoint.py`, `ai/itdr/evaluate.py` |
| `LLM_PROVIDER` | `fake` | see section 8 | `ai/core/llm.py` |
| `LLM_MODEL` | `qwen3:8b` | model name / tag | `ai/core/llm.py` |
| `LLM_TEMPERATURE` | `0.0` | sampling temperature | `ai/core/llm.py` |
| `LLM_MAX_TOKENS` | `800` | max answer length | `ai/core/llm.py` |
| `LLM_TIMEOUT_S` | `120` | seconds per call | `ai/core/llm.py` |
| `LLM_API_KEY` | empty | key for openai / anthropic / azure | `ai/core/llm.py`, `ai/core/embeddings.py` (fallback) |
| `LLM_BASE_URL` | empty | OpenAI-compatible server URL | `ai/core/llm.py` |
| `OLLAMA_BASE_URL` | `http://localhost:11434` | Ollama server | `ai/core/llm.py`, `ai/core/embeddings.py` |
| `AZURE_OPENAI_ENDPOINT` | empty | `https://<resource>.openai.azure.com` | `ai/core/llm.py`, `ai/core/embeddings.py` |
| `AZURE_OPENAI_DEPLOYMENT` | empty | chat deployment name | `ai/core/llm.py` |
| `AZURE_OPENAI_API_VERSION` | `2024-10-21` | REST API version | `ai/core/llm.py`, `ai/core/embeddings.py` |
| `AZURE_USE_ENTRA_AUTH` | `false` | managed identity / az login instead of a key | `ai/core/llm.py` |
| `EMBEDDING_PROVIDER` | `hash` | hash, ollama, openai, azure_openai, sentence_transformers | `ai/core/embeddings.py` |
| `EMBEDDING_MODEL` | `nomic-embed-text` | model or Azure deployment | `ai/core/embeddings.py` |
| `EMBEDDING_DIM` | `384` | must match the model | `ai/core/embeddings.py`, `ai/core/vectorstore/__init__.py`, `ai/scripts/doctor.py` |
| `EMBEDDING_API_KEY` | empty | separate key; empty = `LLM_API_KEY` | `ai/core/embeddings.py` (via `Settings.embedding_key`) |
| `EMBEDDING_BATCH_SIZE` | `32` | texts per request | `ai/core/embeddings.py` |
| `VECTOR_BACKEND` | `json` | json, mongo | `ai/core/vectorstore/__init__.py`, `ai/scripts/ingest_knowledge.py`, `ai/scripts/doctor.py` |
| `VECTOR_DIR` | `data/vectors` | JSON collections folder (relative = `ai/`); the env profiles use `data/vectors-ollama`, `-openai`, `-azure` | `ai/core/vectorstore/__init__.py`, `ai/scripts/ingest_knowledge.py` |
| `MONGO_URI` | `mongodb://localhost:27017/?directConnection=true` | connection string | `ai/core/vectorstore/__init__.py`, `ai/core/checkpoint.py` |
| `MONGO_DB` | `itdr` | database | `ai/core/vectorstore/__init__.py`, `ai/core/checkpoint.py` |
| `MONGO_VECTOR_MODE` | `atlas` | atlas ($vectorSearch), client (any MongoDB) | `ai/core/vectorstore/__init__.py` |
| `MONGO_VECTOR_INDEX` | `vector_index` | search index name | `ai/core/vectorstore/__init__.py` |
| `MONGO_FILTER_FIELDS` | `type,techniques,signals,source,risk_level` | metadata fields declared as filters | `ai/core/vectorstore/__init__.py` (via `Settings.filter_fields`) |
| `RETRIEVAL_TOP_K` | `4` | runbook chunks per incident | `ai/itdr/knowledge.py`, `ai/itdr/evaluate.py` |
| `CHECKPOINTER` | `memory` | memory, sqlite, mongo | `ai/core/checkpoint.py` |
| `AUDIT_BACKEND` | `file` | file, mongo | `ai/core/audit.py` |
| `INJECTION_THRESHOLD` | `0.5` | scan score that flags text | `ai/core/guardrails.py` |
| `ITDR_DRY_RUN` | `true` | record calls instead of making them | `ai/itdr/response.py` |
| `ITDR_ACTION_SCOPE` | `contoso-test` | the only tenant the executor may act on | `ai/itdr/response.py` |
| `ITDR_SEED` | `7` | synthetic tenant seed | `ai/itdr/graph.py`, `ai/itdr/evaluate.py` |
| `ITDR_MEMORY` | `true` | store closed incidents in the vector store | `ai/itdr/knowledge.py` |
| `OTEL_ENDPOINT` / `SERVICE_NAME` | empty / `a6-itdr` | OpenTelemetry export | `ai/core/telemetry.py` |
| **Backend** | | | |
| `AUTH_MODE` | `dev` | dev, entra | `backend/app/auth.py` |
| `JWT_SECRET` | dev value | dev token signing key | `backend/app/auth.py` |
| `ENTRA_TENANT_ID` / `ENTRA_AUDIENCE` | empty | Entra token validation | `backend/app/auth.py` |
| `USERS_FILE` / `GROUP_MAP_FILE` | `data/users.json` / `data/group_map.json` | test users (recreated from `backend/seed/users.json`); Entra group-id mapping (relative = `backend/`) | `backend/app/auth.py`, `backend/app/bootstrap.py` |

---

## 10. Data models

| Model | File | Fields | Flows from -> to |
|---|---|---|---|
| `Event` | `ai/itdr/normalize.py` | event_id, ts, source, actor, event_type, result, ip, asn, country, lat, lon, user_agent, session_id, token_id, mfa_method, mfa_result, target, details, label | normaliser -> detectors, identity graph, forensics |
| `Signal` | `ai/itdr/detectors.py` | type, actor, confidence, ts, evidence, indicators, summary | detectors -> correlation, narrative, planner |
| `Incident` | `ai/itdr/correlation.py` | incident_id, primary_identity, risk_level, confidence, signals, hypothesis, mitre, evidence_events, first_seen, last_seen | correlation -> response graph, API, memory |
| `Action` | `ai/itdr/response.py` | action_id, action, target, risk, auto, reason, status, approver, result | planner -> executor, approval gate, audit |
| `Record` / `Hit` | `ai/core/vectorstore/base.py` | id, text, metadata, vector / record, score | ingest and memory -> stores -> retriever |
| `Chunk` | `ai/core/chunking.py` | id, text, metadata | chunker -> ingest |
| `ScanResult` | `ai/core/guardrails.py` | score, flagged, reasons | guardrails -> narrative |
| `Principal` | `backend/app/auth.py` | id, tenant, groups, roles | backend auth -> routes (the approver sent to the agent) |

Action status lifecycle: `planned` -> (`approved` or `rejected` at the gate) -> `dry_run` / `executed` (or `failed`). Auto actions go straight from `planned` to `dry_run`/`executed` with approver `policy:auto`.

Incident status lifecycle in the agent service (`ai/agent_api/registry.py`, shown in the console): `detected` -> `responding` (response graph on the background pool) -> `awaiting_approval` (paused at the gate) -> `closed`; or `responding` -> `closed` when nothing needs a human; or `error` when the graph raised (message kept, trace in `logs/agent.log`).

The frontend's TypeScript copies of these shapes (what the console reads) are in `frontend/lib/types.ts`.

---

## 11. Detectors, correlation patterns and the response policy

### Detectors (`ai/itdr/detectors.py`)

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

### Correlation (`ai/itdr/correlation.py`)

- Link two signals if same actor within 24 h, or a shared indicator (ip, token, app, assignee, sprayed account) within 6 h; union-find gives the groups.
- Hypothesis and MITRE come from the first matching entry of `PATTERNS`.
- Confidence = `1 - prod(1 - c_i)`; risk: critical (> 0.97 with several signal types), high (> 0.85), medium (> 0.6), low.
- Incident id = `INC-` + first 8 hex characters of the SHA-1 of the sorted evidence ids.

### Response policy (`ai/itdr/response.py`)

| Tier | Actions | Runs automatically when |
|---|---|---|
| low | revoke_sessions | confidence >= 0.8 |
| medium | reset_password, require_mfa_reregistration, block_ip | confidence >= 0.9 |
| high | disable_account, revoke_oauth_grant, disable_service_principal, remove_role_assignment | never (human approval) |

---

## 12. Security design

| Concern | Control | Code |
|---|---|---|
| Who may act | Only tokens with the `Admin` role may run detection or decide; checked in the backend before the agent is called | `backend/app/auth.py::require_admin`, `backend/app/routes.py` |
| Approval forgery | Approver = authenticated caller; the backend builds the agent's body itself and drops any `approver` the client sent | `backend/app/routes.py::decide` |
| Calling the agent directly | Agent bound to 127.0.0.1; every `/v1` route needs `X-Service-Token` (constant-time compare); no token outside `ENV=local` = refuses to start; not published by docker compose | `ai/agent_api/security.py`, `ai/core/config.py`, `docker-compose.yml` |
| Token leakage to the agent | The user's bearer token is not forwarded to the agent service | `backend/app/agent_client.py` |
| What the browser can reach | The frontend proxy forwards only `/a6`, `/auth`, `/ready`, `/health`, `/metrics`, rejects `..` segments, and passes three headers | `frontend/app/api/[...path]/route.ts` |
| Clickjacking an approval screen | `X-Frame-Options: DENY`, `nosniff`, `Referrer-Policy: same-origin` on every page | `frontend/next.config.ts` |
| XSS from attacker-controlled log fields | App names, user agents and narratives are rendered as React text, never as HTML | `frontend/components/Narrative.tsx`, `EvidenceChain.tsx` |
| Partial / malformed decisions | Verdicts validated in backend and agent; missing decision = reject | `backend/app/routes.py::Decision`, `ai/itdr/graph.py::approval_gate` |
| Replayed or simultaneous approvals | Check-and-resume under one lock; second decision -> 409 | `ai/agent_api/registry.py::decide` |
| Wrong tenant | Executor refuses tenants outside `ITDR_ACTION_SCOPE` | `ai/itdr/response.py::IdentityActionExecutor.__init__` |
| Accidental real changes | `ITDR_DRY_RUN=true` by default | `ai/itdr/response.py::execute` |
| Duplicate calls on retry | `action_id` used as idempotency key | `ai/itdr/response.py::execute` |
| Prompt injection via log fields | attacker strings clipped (`_q`), facts scanned and fenced, downplaying output replaced; LLM output never reaches the planner | `ai/itdr/detectors.py::_q`, `ai/itdr/correlation.py::narrate`, `ai/core/guardrails.py` |
| Tampering with evidence | Hash-chained audit log, `verify()` | `ai/core/audit.py` |
| Secrets | `.env` git-ignored; `start-all.*` generate the service token; `/ready` and the System page show only whether a key or token is set | `.gitignore`, `ai/core/config.py::describe`, `backend/app/config.py::describe` |
| Stack traces | Generic 500 body with a request id in both Python services; the trace goes to the service's log only | `ai/agent_api/main.py`, `backend/app/main.py` |
| Mixed embedding spaces | Fingerprint check on every search and insert | `ai/core/vectorstore/*_store.py` |
| Retrieval outage | Knowledge agents fail open; containment continues | `ai/itdr/knowledge.py` |

---

## 13. Tests, evaluation and CI

| Where | Run | Tests | Covers |
|---|---|---|---|
| `ai/tests/test_platform.py` | `cd ai && .venv/bin/python -m pytest -q` (43 tests, offline) | filter semantics, JSON vs Mongo parity, JSON file format, fingerprint mismatch, chunking, injection rules, audit tampering, config validation, every LLM provider class, deleted `data/` rebuilt from the seed, edits kept / seed updates applied, new knowledge files trigger a rebuild, `heal()` in a running process (files, vectors, incident memory, a new checkpoints.sqlite, retry after a failure) | `ai/core/*` |
| `ai/tests/test_knowledge.py` | (same run) | right runbook first, retriever filters, narrative citations, incident memory, fail-open, MongoDB parity | `ai/itdr/knowledge.py`, `ai/core/vectorstore/*` |
| `ai/tests/test_itdr.py` | (same run) | quality gates via `evaluate()`, interrupt/resume with silence = reject, restart durability (SQLite), parallel responses sharing one SQLite checkpointer, forensics ranking, log-field injection | `ai/itdr/*` |
| `ai/tests/test_agent_api.py` | (same run) | probes without token, 401 without the service token, inline and background responses, approver recorded as sent by the backend, 409 on replay, 422 on bad bodies, search, `ai/data/` deleted under a running service is back before the next request is served and without any request (background check), paused incidents marked when their checkpoints are lost | `ai/agent_api/*` |
| `backend/tests/test_api.py` | `cd backend && .venv/bin/python -m pytest -q` (11 tests) | 401 / 403 before the agent is called, service token + request id forwarded, user token not forwarded, approver from token, 409 / 404 pass-through, 503 / 502 / 504 mapping, token-mismatch hint, dev users, readiness, `data/` deleted while running is recreated by a sign-in, by any request, and by the background check | `backend/app/*` (fake agent through `httpx.ASGITransport`) |
| `tools/tests/test_run_logged.py` | `backend/.venv/bin/python -m pytest -q tools/tests` (5 tests) | output and exit code passed through, a deleted `logs/` recreated by the next line and by the periodic check, rotation, a stop signal to the runner stops the service | `tools/run_logged.py` |
| `frontend/` | `npm run lint && npm run typecheck && npm run build` | ESLint (React rules), strict TypeScript, a production build that also validates the Next.js 16 Cache Components rules | `frontend/*` |
| `e2e/smoke.py` | `python e2e/smoke.py` against a running stack | sign-in list and tokens, readiness, 403 for read-only detection and approval, background responses finish, approver = token user, 409 replay, search, one request id in all three logs | the three services together |
| `e2e/recreate.py` | `python e2e/recreate.py --yes` against a running stack | deletes `logs/`, `ai/data/`, `backend/data/`; all files back without a request; detection, search and logging work afterwards | the three services + the log runner |

`ai/tests/conftest.py` and `backend/tests/conftest.py` pin their environment at import time, so the repository's `.env` (Ollama on this machine) never affects the tests and nothing is written to `ai/data/`.

Evaluation: `cd ai && python -m itdr.evaluate` writes `ai/data/eval/a6_report.json` (incident F1, per-detector precision/recall, evasive recall, false positives per day on 30 clean days, time to first alert, containment latency, % of high-risk actions gated, runbook hit@k).

CI (`.github/workflows/ci.yml`, `.gitlab-ci.yml`) has four jobs: **ai** (tests on Python 3.10 and 3.12, then fails if F1 < 0.9, false positives > 0.1/day, any high-risk action is ungated, or runbook hit@k < 1.0), **backend** (with the log runner tests), **frontend** (lint, types, build) and **e2e** (`./start-all.sh` with the offline defaults, `python e2e/smoke.py`, `python e2e/recreate.py --yes`, the three logs uploaded as an artifact).

---

## 14. How to extend

### 14.1 Add a detector

1. Write a function in `ai/itdr/detectors.py` that takes `events` (and extra context if needed) and returns `Signal`s with evidence ids, indicators and a summary (clip attacker strings with `_q`).
2. Add its name to `DETECTORS`; if it needs extra arguments, add a branch in `run_detector`. The graph's `fan_out` picks it up automatically.
3. Add a pattern to `PATTERNS` in `ai/itdr/correlation.py` (signal types, hypothesis, MITRE ids).
4. Add plan steps for it in `plan_containment` (`ai/itdr/response.py`) if it implies new actions.
5. Add a runbook in `ai/seed/knowledge/` with `signals: [your_detector]`; the next start indexes it.
6. Add a unit test with positive and negative events, and run `python -m scripts.a6_scale` (inside `ai/`) to check the false-positive budget at 2,000 users.
7. The console needs nothing: `frontend/lib/format.ts::signalName` turns the detector name into a label, and the evidence chain shows its summary and indicators.

### 14.2 Add an LLM provider (example: Google Gemini)

```python
# ai/core/config.py
llm_provider: Literal["fake", "ollama", "openai", "azure_openai", "anthropic", "openai_compatible", "google"] = "fake"

# ai/core/llm.py, inside get_chat_model()
elif p == "google":
    from langchain_google_genai import ChatGoogleGenerativeAI
    llm = ChatGoogleGenerativeAI(model=s.llm_model, google_api_key=s.llm_api_key, temperature=temperature,
                                 max_output_tokens=s.llm_max_tokens)
```

Then add the package as an extra in `ai/pyproject.toml` (and to `AI_EXTRAS` in `start-all.sh` / `start-all.ps1`), a profile in `env/`, the key check in `_check_provider_settings`, and a case in `test_model_factory_builds_every_provider`.

### 14.3 Add a vector backend (example: Chroma or pgvector)

1. Create `ai/core/vectorstore/<name>_store.py` with a class that implements `upsert`, `search`, `get`, `iter_records`, `delete`, `count`, `reset` and `stored_fingerprint` (see `base.py`). Translate the filter dict to the backend's filter syntax.
2. Add the option to `vector_backend` in `ai/core/config.py` and a branch in `get_store()`.
3. Copy `test_json_and_mongo_backends_agree` to prove the new backend returns the same ranking.

Nothing in `ai/itdr/` changes.

### 14.4 Add knowledge

Drop a markdown file into `ai/data/knowledge/` (this machine only) or `ai/seed/knowledge/` (shipped with the repo) with the front matter described in `ai/seed/README.md`, and restart: `ensure_ready()` sees that the files changed and rebuilds the vectors.

### 14.5 Add a node to the response graph (example: open a ticket)

```python
@traced("a6.ticket")
def ticket_node(state: ResponseState) -> dict:
    ticket_id = create_ticket(state["incident"], state.get("narrative", ""))   # your ITSM client
    return {"ticket_id": ticket_id}

# ai/itdr/graph.py, in build_response_graph(): add the state key "ticket_id" to ResponseState, then
g.add_node("ticket", ticket_node)
g.add_edge("plan", "ticket")    # runs in parallel with execute_auto; keep side effects out of approval_gate
g.add_edge("ticket", END)       # this branch ends here; the main branch continues to the approval gate
```

### 14.6 Make the executor call Microsoft Graph for real

Replace the `else` branch in `IdentityActionExecutor.execute` (`ai/itdr/response.py`) with an HTTP call using a workload-identity token, retries with backoff on 429/5xx and the `action_id` as idempotency key; keep `ITDR_DRY_RUN=true` until the policy has been validated in shadow mode. Use only the least-privilege Graph permission for each action (for example `User.RevokeSessions.All` for `revoke_sessions`).

### 14.7 Add a backend route (example: export an incident)

1. In `backend/app/routes.py`, add an `async def` route with `Depends(get_principal)` (or `require_admin`), validate input with a Pydantic model, and forward with `agent_client.call(method, "/v1/...", _rid(request), ...)`. Never accept identity fields (approver, user) from the body.
2. If the agent needs a new endpoint, add it to `ai/agent_api/routes.py` (it inherits the service-token check from the router).
3. Add a case to the fake agent in `backend/tests/conftest.py` and a test in `backend/tests/test_api.py`; add one to `ai/tests/test_agent_api.py` for the agent side.
4. If the browser needs it under a new top-level path, add that path to `ALLOWED` in `frontend/app/api/[...path]/route.ts` (paths under `/a6` are already allowed).

### 14.8 Add a page to the frontend (example: audit log)

1. Create `frontend/app/audit/page.tsx` that renders `<Protected><AuditView /></Protected>` (a server component; keep URL params inside `<Suspense>` as in `app/incidents/[id]/page.tsx`).
2. Create `frontend/components/AuditView.tsx` with `"use client"` and load data with `useApi<YourType>("/a6/...")` from `lib/useApi.ts`; add the response type to `lib/types.ts`. Render every server string as text, never with `dangerouslySetInnerHTML`.
3. Add the link to `NAV` in `components/AppShell.tsx`; style with existing classes in `app/globals.css` before adding new ones.
4. Run `npm run lint && npm run typecheck && npm run build`. Next.js 16 differs from older versions: read `frontend/node_modules/next/dist/docs/` before using a feature you know from Next 13-15 (`frontend/AGENTS.md`).

---

## 15. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `start-all`: "Ollama is not answering" | Ollama is not running | Start the Ollama app or `ollama serve`, then start again (or `python env/apply.py offline`) |
| `start-all`: "qwen3:8b is not installed - using X for this run" | Model in `.env` not pulled; an installed one is used | Fine as is; `ollama pull qwen3:8b` to use the configured model next start |
| `start-all`: "no Ollama chat model installed - using the built-in offline model" | No chat model in Ollama | Narratives are template text until you `ollama pull qwen3:8b` (or `qwen3:4b`, `llama3.2:3b`) |
| `start-all`: "port 8000 is already in use" | Another program, or an old run started by hand | Stop it, or change `BACKEND_PORT` + `BACKEND_URL` (same for 8100 / 3000) |
| `start-all`: "<service> stopped while starting" | The service crashed on start | The script prints the last 25 lines of its log; read the full `logs/<service>.log` |
| Console: "agent service unavailable - is it running?" | Agent process stopped | `./start-all.sh --status`; `./start-all.sh agent`; read `logs/agent.log` |
| Console: "backend and agent service tokens do not match" | `AGENT_SERVICE_TOKEN` differs between the services (an `ai/.env` or `backend/.env` override, or a shell variable) | Keep a single value in the root `.env`; restart both |
| Console: "The backend is not reachable" | Backend stopped | `./start-all.sh backend`; read `logs/backend.log` |
| Incident stays "Agents working" for minutes | The local LLM is slow (CPU-only), or stuck | Watch `logs/agent.log`; a smaller model (`qwen3:4b`, `llama3.1:8b`) or `AGENT_WORKERS=1` on small machines |
| Incident shows "Response failed" | The response graph raised (LLM error, store error) | The message is on the page; the stack trace is in `logs/agent.log` under the same time |
| I deleted `ai/data/`, `backend/data/` or `logs/` | Expected; they are generated | Nothing to do: running services recreate them within `FOLDER_CHECK_SECONDS` (default 5) or with the next request / log line, a stopped stack at the next start. Seed data comes back and the vectors are re-embedded; pending approvals, audit chain and incident memory in `ai/data/` start fresh (`data:` lines in the logs say what was repaired) |
| An incident shows "checkpoints.sqlite was deleted while this response waited for approval" | `ai/data/` (or its `checkpoints.sqlite`) was deleted while the incident was paused at the approval gate | Run detection again; the new run pauses in the new database |
| Windows: deleting `ai/data/` while running leaves `checkpoints.sqlite` | Windows does not delete files that a process holds open | Expected; everything else is deleted and recreated. Stop the stack first to delete it too |
| `start-all`: "port 8100 is already in use. If A6 is still running from an earlier start ..." | A6 is still running, but its pid files are gone (`logs/` deleted with a version that kept them in `logs/.pids/`, or `.run/` deleted) | `./stop-all.sh` (or `.\stop-all.ps1`): without a pid file it finds each service by its port and stops it if it is this repository's A6 service; then start again |
| `stop-all`: "not stopped: port 3000 is used by another program" | Something else listens on that port | Stop that program yourself, or change `FRONTEND_PORT` (`BACKEND_PORT`, `AGENT_PORT`) in `.env` |
| `sqlite3.OperationalError: database is locked` in `logs/agent.log` | Two processes use `ai/data/checkpoints.sqlite` (a second agent service started by hand), or a version before the start-up fix | One agent at a time (`./start-all.sh --status`); the agent now opens SQLite once at start-up and waits up to 30 s for a lock |
| Console says the incident is not known | The agent service restarted; its incident list is in memory | Run detection again; paused decisions still work with `CHECKPOINTER=sqlite` |
| `EmbeddingMismatch: ... was built with embeddings ...` | Embedding settings changed since the collection was built | `./start-all.sh` rebuilds it; by hand `python -m scripts.ingest_knowledge --force` (inside `ai/`) |
| `ValueError: LLM_PROVIDER=openai needs LLM_API_KEY` | Hosted provider without a key | Set `LLM_API_KEY` in `.env` |
| `ModuleNotFoundError: langchain_ollama` (or openai, anthropic, pymongo) | Provider extra not installed in `ai/.venv` | `./start-all.sh` (reinstalls when extras change) or `ai/.venv/bin/pip install -e "ai[all]"` |
| `$'\r': command not found` from `start-all.sh` | The script got Windows line endings | `git checkout -- start-all.sh stop-all.sh` (`.gitattributes` keeps `*.sh` on LF) |
| Narrative starts with `[LLM narrative withheld` | Instruction-like text in a signal summary | Inspect the raw evidence; containment is unaffected |
| Narrative contains `<think>` | Reasoning model output | Already stripped; or use a non-reasoning model |
| PowerShell blocks the `.ps1` scripts | Execution policy | `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` |
| git: "dubious ownership" | Repo created by another account | `git config --global --add safe.directory E:/DEC-PROJECT-2026/a6-identity-threat-response` |

To follow one failing click through all three services, copy the request id from the error message in the console and run `grep <id> logs/*.log`.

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
| Blackboard | Shared store the parallel detectors read events from (`BLACKBOARD` in `ai/itdr/graph.py`) |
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
| Service token | Shared secret (`AGENT_SERVICE_TOKEN`) that proves a call to the agent service comes from the backend |
| Request id | `x-request-id`, created by the browser (or the first service) and passed along, so one action can be found in every log |
| Route Handler | A Next.js file (`route.ts`) that answers HTTP requests on the frontend server; ours is the `/api` proxy |
| Cache Components | Next.js 16 rendering model: static shell prerendered, request-time data (URL params, pathname) inside `<Suspense>` |
| Protected page | A page wrapped in `components/Protected.tsx`: shows nothing but a loading line until the session is known |

---

## 17. The backend (API gateway)

The backend is the only service that faces users. Its job is small on purpose: decide who is calling, decide whether they may, and forward the work. It has no AI libraries and holds no incident state, so it starts in a second and can be scaled or replaced without touching the agents.

| Step for every request | Where | What happens |
|---|---|---|
| request id | `backend/app/main.py::request_context` | take `x-request-id` from the frontend (or create one); echo it back in the response |
| authenticate | `backend/app/auth.py::get_principal` | dev HS256 token (`AUTH_MODE=dev`, `ENV=local` only) or Entra ID access token (JWKS, issuer, audience, expiry) -> `Principal`; records the user for the access log |
| authorise | `backend/app/auth.py::require_admin` | `Admin` role needed for `POST /a6/detect` and decisions -> 403 before the agent is called |
| validate | Pydantic models in `backend/app/routes.py` | day range, attack mode, allowed verdicts, query length -> 422 |
| forward | `backend/app/agent_client.py::call` | pooled `httpx.AsyncClient`, base `AGENT_URL`, `X-Service-Token`, the request id; never the user's token |
| translate errors | `backend/app/agent_client.py::call` | agent 4xx -> same status and detail; 5xx -> 502 with the request id; unreachable -> 503; timeout -> 504; agent says 401 -> 502 "tokens do not match" (a configuration error, not the user's) |
| log | `backend/app/main.py::request_context` | `rid=... user=... METHOD path status ms` to stderr -> `logs/backend.log` |

Readiness (`GET /ready`) asks the agent's `/ready` and answers 503 until the agent has a knowledge base built with the configured embeddings, so the console's System page and an orchestrator see one answer for the whole chain.

Tests (`backend/tests/`) replace the agent with a small FastAPI app reached through `httpx.ASGITransport` (`use_transport()` in `agent_client.py`), so they check the gateway's rules without any AI code: no agent call happens on 401/403, the approver is the token user, the user's token is not forwarded, errors map as above.

---

## 18. The frontend (Next.js)

`frontend/` is a **Next.js 16** app (App Router, React 19, strict TypeScript). Pages are small server components that render client components; all data is loaded in the browser with the user's token, through the frontend server's `/api` proxy.

| Route | Page file | Client component | Data |
|---|---|---|---|
| `/login` | `app/login/page.tsx` | (itself) | `GET /auth/dev-users`, `POST /auth/dev-token` |
| `/` | `app/page.tsx` | `components/IncidentList.tsx` | `GET /a6/incidents` (polls every 2 s while `responding > 0`), `POST /a6/detect` |
| `/incidents/[id]` | `app/incidents/[id]/page.tsx` | `components/IncidentView.tsx` (+ `EvidenceChain`, `Narrative`, `DecisionRail`) | `GET /a6/incidents/{id}` (polls while responding), `POST /a6/incidents/{id}/decision` |
| `/knowledge` | `app/knowledge/page.tsx` | `components/KnowledgeSearch.tsx` | `GET /a6/knowledge/search` |
| `/system` | `app/system/page.tsx` | `components/SystemStatus.tsx` | `GET /ready` (503 accepted), `GET /metrics` |
| `/api/*` | `app/api/[...path]/route.ts` | - | proxy to `BACKEND_URL` |

**Session.** `lib/session-store.ts` keeps the token in `sessionStorage` (per tab). `lib/session.tsx` asks `GET /auth/me` who it belongs to and shares `{user, loading, signIn, signOut}` through React context. A 401 anywhere clears the token and fires an `a6:signed-out` event; the session clears the user and `components/Protected.tsx` sends the visitor to `/login`. Admin-only controls are hidden for read-only users, and the backend enforces the same rule.

**Data loading.** `lib/useApi.ts` is the one pattern: start the request in an effect, set state only when it resolves, ignore late answers, keep the last good data on errors, and poll while a predicate is true. `lib/api.ts` adds the token and a fresh request id and turns FastAPI errors into readable messages with that id.

**Next.js 16 rules this code follows.** `cacheComponents` is on (the create-next-app default): layouts must always render their children (the sign-in gate is in the pages, not in `AppShell`); request-time data - route params, `usePathname` - is read inside `<Suspense>`; Route Handlers cannot export `dynamic`/`runtime`. `next build` enforces all of this, which is why it runs in CI.

**Design.** Daylight console: cool paper `#f2f4f6`, navy ink `#16213a`, cobalt for interaction, one colour per risk level used only for risk (row rule, risk tag). Atkinson Hyperlegible Next for all text and its Mono sibling for machine identifiers, both self-hosted from `@fontsource` packages (no request to Google). The evidence chain - signals on a vertical line with the elapsed time between them, ending in the containment step - is the one strong element; the decision rail beside it stays sticky so the approver keeps the evidence in view. Responsive to phone width, visible focus, reduced motion respected. All styles are in `app/globals.css`.

**Logging.** `lib/log.ts` prints the same line format as the Python services; the proxy logs one line per `/api` call with the request id; `instrumentation.ts` logs the server start and server-side errors; in development, browser console warnings/errors are forwarded to the terminal (`logging.browserToTerminal` in `next.config.ts`). All of it goes to `logs/frontend.log` through `start-all.*`.

---

## 19. Running the stack: .env, start-all, logs

**One `.env`.** The root `.env` configures all three services; each ignores what is not its own. `start-all.*` create it from `.env.example` when it is missing and generate `AGENT_SERVICE_TOKEN` when it is empty. `python env/apply.py <profile>` switches provider profiles and keeps the machine's secrets (`.env.bak` holds the previous file). This machine's `.env` uses Ollama (`qwen3:8b`, `nomic-embed-text`), JSON vectors in `ai/data/vectors-ollama/`, and SQLite checkpoints.

**Start order and health.** `start-all.sh` / `start-all.ps1` start the agent service, then the backend, then the frontend, and wait for each one's health URL (`/health`, `/health`, `/login`) before starting the next. If a process exits while starting, the script prints the end of its log and stops. Each service runs under `tools/run_logged.py`; the process ids are kept in `.run/` (outside `logs/`, so deleting `logs/` never loses track of a service); `stop-all.*` end each runner with its service and children (process group / `pgrep` tree on Linux and macOS, `taskkill /T` on Windows), and still read `logs/.pids/` for a stack started by an older version. Without any pid file they find each service by its port (`/proc/net/tcp` or `lsof` on Linux/macOS, `Get-NetTCPConnection` on Windows) and stop it only if its command line names the service and it - or a parent process - runs from this repository; another program on the port is reported and left alone.

**Logs.** Output is appended, never truncated, to `logs/agent.log`, `logs/backend.log`, `logs/frontend.log`, with a `===== <time> <service> starting =====` line per start and a `stopped` line per stop; a file over `LOG_MAX_MB` is moved to `.log.1` (at start, and by the runner while running). All three use the format `<time> <LEVEL> [<service>] <logger>: <message>`, and the request id links them:

```text
2026-12-06 11:02:13,095 INFO  [frontend] proxy: rid=7f3a9c01d2e4 POST /a6/detect 200 470.2ms
2026-12-06 11:02:13,102 INFO  [backend] api: rid=7f3a9c01d2e4 user=frank POST /a6/detect 200 455.1ms
2026-12-06 11:02:13,481 INFO  [agent] api: rid=7f3a9c01d2e4 POST /v1/detect 200 412.8ms
```

**Generated folders.** `logs/`, `ai/data/` and `backend/data/` are not in git. Delete any of them at any time - also while the stack runs - and it comes back within `FOLDER_CHECK_SECONDS` (default 5) without a restart: `logs/` through `tools/run_logged.py` (with the next line, or by its periodic check), `ai/data/` by `ai/agent_api/datawatch.py` -> `ai/core/bootstrap.py: heal()` from `ai/seed/` (vectors re-embedded, a new `checkpoints.sqlite`), `backend/data/` by `backend/app/datawatch.py` -> `backend/app/bootstrap.py: heal()` from `backend/seed/` (section 4.2). A stopped stack recreates them at the next start. Seed files you edited inside `data/` are kept; untouched ones follow the seed.

**Containers.** `docker compose --profile app up -d --build` runs the same three services from `ai/Dockerfile`, `backend/Dockerfile` and `frontend/Dockerfile` (Next.js standalone output); the agent publishes no port, and Ollama on the host is reached as `host.docker.internal`.
