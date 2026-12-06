# ai/data/ - the agent service's working data (safe to delete)

This folder is **generated**. Delete it at any time - also while the agent service runs. It comes back by itself:

- **while the agent service runs**, it checks this folder before every request and every `FOLDER_CHECK_SECONDS`
  (default 5, in `.env`) and recreates whatever is missing within a few seconds, without a restart
  (`ai/agent_api/datawatch.py` -> `ai/core/bootstrap.py: heal()`);
- **at every start** (`./start-all.sh`, `python -m agent_api`, or any `scripts.*` / `itdr.evaluate` command) the
  same steps run before anything else.

Either way:

1. `ai/core/bootstrap.py: ensure_data()` copies the committed seed `ai/seed/` into `ai/data/`
   (this README and `knowledge/*.md`) and recreates the empty folders the agents write to.
2. `ai/core/bootstrap.py: ensure_ready()` then rebuilds the knowledge vectors with the configured
   embedding model when they are missing, built by another model, or older than the knowledge files.
3. While running, a deleted `checkpoints.sqlite` is replaced by a new, empty one; incidents that were waiting for
   approval in the old one are marked as errors ("run detection again"). On Windows the open `checkpoints.sqlite`
   cannot be deleted while the agent runs; everything else can.

Your changes are safe: a seed file you edited in `data/` is never overwritten, and a file you added
(a new runbook in `data/knowledge/`) is indexed at the next start. A seed file you did not touch is updated when
the seed changes (after a `git pull`). To change the shipped knowledge for everyone, edit `ai/seed/knowledge/`.

Paths are relative to `ai/`. The backend's test users live in `backend/data/` (recreated from `backend/seed/`).

| Path | From | Written by | Read by | What it is |
|---|---|---|---|---|
| `README.md` | `ai/seed/README.md` | `core/bootstrap.py` | you | this file |
| `knowledge/*.md` | `ai/seed/knowledge/` (+ your own files) | `core/bootstrap.py`, you | `core/bootstrap.py` (ingest) | The knowledge base: 6 runbooks (`rb-*`), 3 MITRE ATT&CK technique notes (`tech-*`), 1 approval policy (`policy-*`). Markdown with YAML front matter. |
| `vectors/knowledge.json` | generated | `core/bootstrap.py: ingest` via `core/vectorstore/json_store.py` | `itdr/knowledge.py` (playbook agent, search), `agent_api/main.py` (/ready), `scripts/doctor.py` | The JSON vector collection "knowledge" for the offline hash embeddings (`VECTOR_DIR=data/vectors`): manifest + one record per chunk with its embedding. |
| `vectors-ollama/`, `vectors-openai/`, `vectors-azure/` | generated | same | same | The same collections built with other embedding models (`VECTOR_DIR` in the env profiles), so switching models does not throw away another model's vectors. |
| `vectors*/incident_memory.json` | generated | `itdr/knowledge.py::remember_incident` (when an incident closes) | `itdr/knowledge.py::similar_incidents` | The JSON collection "incident_memory": one record per closed incident. Deleting it forgets past incidents. |
| `audit/a6.jsonl` | generated | `core/audit.py` (via `itdr/graph.py`) | `core/audit.py::verify`, `scripts/demo.py` | Hash-chained audit log when `AUDIT_BACKEND=file`: one JSON entry per line. Deleting it starts a new chain. |
| `eval/a6_report.json` | generated | `itdr/evaluate.py` | you, CI | Latest evaluation report. |
| `checkpoints.sqlite` | generated | LangGraph `SqliteSaver` (`core/checkpoint.py`) | the response graph | Paused approval threads when `CHECKPOINTER=sqlite`. Deleting it drops pending approvals. |
| `.seed-state.json` | generated | `core/bootstrap.py` | `core/bootstrap.py` | Which seed version of each file was copied (so edits are kept and untouched files can be updated). |
| `.ingest-state.json` | generated | `core/bootstrap.py` | `core/bootstrap.py` | Hash of the knowledge files at the last build, per vector store and embedding model. |

## Front matter of a knowledge file

```yaml
---
id: rb-aitm-session-theft            # becomes the chunk id prefix: rb-aitm-session-theft#0, #1, ...
title: Runbook - AiTM phishing and session token theft   # first part of every chunk's breadcrumb
type: runbook                        # runbook | technique | policy   (filterable)
techniques: [T1557, T1539, T1550.004, T1098.003]          # MITRE ids; matching ones boost the rerank
signals: [token_reuse, impossible_travel, privilege_escalation]   # detector names; matching ones boost the rerank
severity: critical                   # informational
---
```

## Record format in `vectors*/<collection>.json`

```json
{"manifest": {"collection": "knowledge", "fingerprint": "hash:feature-hash-v1:384", "dim": 384, "count": 30,
              "version": 2, "updated": "2026-12-06T03:07:24+00:00"},
 "records": [
  {"id": "rb-aitm-session-theft#1",
   "text": "Runbook - AiTM phishing and session token theft > Contain\nRevoke all sign-in sessions ...",
   "metadata": {"title": "...", "type": "runbook", "techniques": ["T1557", "..."], "signals": ["token_reuse", "..."],
                "source": "rb-aitm-session-theft.md", "doc_id": "rb-aitm-session-theft", "section": "Contain"},
   "embedding": [0.012345, -0.067891, "... 384 numbers ..."]}
 ]}
```

`fingerprint` is `provider:model:dim` of the embeddings that built the file. If `.env` selects different embeddings,
the next start rebuilds the collection (by hand: `python -m scripts.ingest_knowledge --force` inside `ai/`).
