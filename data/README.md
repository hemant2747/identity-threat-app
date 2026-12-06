# data/ - what every file here is

JSON files cannot hold comments, so they are documented here.

| Path | Committed | Written by | Read by | What it is |
|---|---|---|---|---|
| `knowledge/*.md` | yes | you | `scripts/ingest_knowledge.py` | The knowledge base: 6 runbooks (`rb-*`), 3 MITRE ATT&CK technique notes (`tech-*`), 1 approval policy (`policy-*`). Markdown with YAML front matter. |
| `vectors/knowledge.json` | yes | `scripts/ingest_knowledge.py` via `core/vectorstore/json_store.py` | `itdr/knowledge.py` (playbook agent, search), `app/main.py` (/ready), `scripts/doctor.py` | The JSON vector store collection "knowledge": manifest + one record per chunk with its embedding. Built with the offline hash embeddings so a fresh clone works. Rebuild with `python -m scripts.ingest_knowledge --force` after changing embeddings. |
| `vectors/incident_memory.json` | no (git-ignored) | `itdr/knowledge.py::remember_incident` (when an incident closes) | `itdr/knowledge.py::similar_incidents` | The JSON collection "incident_memory": one record per closed incident. |
| `users.json` | yes | you | `app/auth.py::mint_dev_token` | Dev users for `AUTH_MODE=dev`. `frank` and `hemant` have the `Admin` role (may run detection and approve); `erin` is read-only. |
| `audit/a6.jsonl` | no | `core/audit.py` (via `itdr/graph.py`) | `core/audit.py::verify`, `scripts/demo.py` | Hash-chained audit log when `AUDIT_BACKEND=file`: one JSON entry per line. |
| `eval/a6_report.json` | no | `itdr/evaluate.py` | you, CI | Latest evaluation report. |
| `checkpoints.sqlite` | no | LangGraph `SqliteSaver` (`core/checkpoint.py`) | the response graph | Paused approval threads when `CHECKPOINTER=sqlite`. |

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

## Record format in `vectors/<collection>.json`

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

`fingerprint` is `provider:model:dim` of the embeddings that built the file. If your `.env` selects different embeddings, every search raises `EmbeddingMismatch` until you re-ingest.
