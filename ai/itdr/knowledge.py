"""itdr/knowledge.py - knowledge agents backed by the vector store (VECTOR_BACKEND=json|mongo).

Purpose
    Two collections in the vector store:

    knowledge        Response runbooks, MITRE ATT&CK technique notes and the approval policy, chunked from
                     data/knowledge/*.md by `python -m scripts.ingest_knowledge`. The playbook agent retrieves
                     the chunks that match an incident's hypothesis, techniques and signals; the narrative
                     cites them as [kb:<chunk id>].

    incident_memory  Every closed incident is embedded (hypothesis, techniques, signals, attacker IPs, ASNs,
                     apps). The memory agent finds similar past incidents for a new one, so the analyst sees
                     "the same infrastructure hit us last week".

    Both agents are FAIL-OPEN: if the store is unreachable or was built with different embeddings, they
    log a warning, count it, and return nothing. Containment is planned by deterministic code and never
    waits on retrieval.

Outcome
    retrieve_playbooks(incident)  -> [{"id", "doc_id", "title", "type", "section", "score", "text"}] (top k, <=2 per doc)
    remember_incident(incident, forensics, executed) -> True if stored
    similar_incidents(incident, forensics) -> [{"incident_id", "hypothesis", "closed_at", "score"}]
    search_knowledge(query, k, type) -> results for the /a6/knowledge/search endpoint

Used by
    itdr/graph.py (playbooks, similar, close nodes), agent_api/routes.py (search), scripts/ingest_knowledge.py (KB name),
    scripts/doctor.py, tests/test_knowledge.py.

Uses
    core/vectorstore (get_store, Record), core/vectorstore/retriever.py (LangChain retriever),
    core/embeddings.py, core/config.py, core/telemetry.py, itdr/correlation.py (Incident).
"""
from __future__ import annotations  # postponed annotations

import logging  # warnings when the store is unavailable
from datetime import datetime, timezone  # closed_at timestamp

from core.config import get_settings  # RETRIEVAL_TOP_K, ITDR_MEMORY
from core.embeddings import get_embeddings  # embeds incident memory texts
from core.telemetry import incr  # counters for fail-open events
from core.vectorstore import Record, get_store  # store factory and record type
from core.vectorstore.retriever import StoreRetriever  # LangChain retriever over our store

from .correlation import Incident  # the incident being enriched

log = logging.getLogger(__name__)  # logger "itdr.knowledge"
KB = "knowledge"  # collection with runbooks / technique notes / policy
MEMORY = "incident_memory"  # collection with closed incidents


def playbook_query(inc: Incident) -> str:
    """Build the retrieval query from the incident: hypothesis + MITRE ids + signal names."""
    signals = ", ".join(sorted({s.type.replace("_", " ") for s in inc.signals}))  # "token reuse, ..."
    # one sentence the embedding model can match against runbooks
    return f"{inc.hypothesis}. Techniques {' '.join(inc.mitre)}. Signals: {signals}. Containment and response steps."


def retrieve_playbooks(inc: Incident, k: int | None = None) -> list[dict]:
    """Dense retrieval over the knowledge collection, then a small metadata rerank.

    The rerank adds a bonus when a chunk's front-matter techniques or signals match the incident, which is
    cheap, explainable and keeps the right runbook on top even with purely lexical offline embeddings.
    """
    k = k or get_settings().retrieval_top_k  # how many chunks to return
    try:  # retrieval may fail (store down, mismatch)
        # fetch 3x more candidates than needed so the rerank and the per-document cap have room
        docs = StoreRetriever(collection=KB, k=k * 3, filter={"type": {"$in": ["runbook", "technique", "policy"]}}
                              ).invoke(playbook_query(inc))
    except Exception as exc:  # fail open: retrieval must never block containment
        log.warning("playbook retrieval unavailable: %s", exc)  # visible in logs
        incr("a6.kb_unavailable")  # visible in /metrics
        return []  # no runbooks, but the graph continues
    techniques, signals = set(inc.mitre), {s.type for s in inc.signals}  # what the incident is about
    ranked = []  # candidates with adjusted scores
    for d in docs:  # each retrieved chunk
        m = d.metadata  # front matter + id + score
        # +0.15 per matching technique, +0.10 per matching signal
        bonus = 0.15 * len(techniques & set(m.get("techniques", []))) + 0.1 * len(signals & set(m.get("signals", [])))
        bonus += 0.05 if m.get("type") == "runbook" else 0.0  # analysts want the runbook first
        # keep what the narrative and API need
        ranked.append({"id": m["id"], "doc_id": m.get("doc_id"), "title": m.get("title", ""), "type": m.get("type"),
                       "section": m.get("section"), "score": round(m["score"] + bonus, 4), "text": d.page_content})
    ranked.sort(key=lambda r: -r["score"])  # best first
    out, per_doc = [], {}  # result list, chunks taken per document
    for r in ranked:  # at most two chunks per document, so technique notes and policy can surface too
        if per_doc.get(r["doc_id"], 0) < 2:  # fewer than two chunks of this document so far
            out.append(r)  # take it
            per_doc[r["doc_id"]] = per_doc.get(r["doc_id"], 0) + 1  # count it
    return out[:k]  # top k after diversification


def _memory_text(inc: Incident, forensics: dict | None) -> str:
    """Text that represents an incident in memory: hypothesis, techniques, signals, identity, IPs/ASNs/apps."""
    iocs = (forensics or {}).get("iocs", {})  # indicators from the forensics agent (if available)
    parts = [inc.hypothesis, "techniques " + " ".join(inc.mitre),  # what the incident is
             "signals " + " ".join(sorted({s.type for s in inc.signals})),
             "identity " + inc.primary_identity]
    for key in ("ip", "asn", "app"):  # attacker infrastructure makes campaigns look alike
        if iocs.get(key):  # this indicator type exists
            parts.append(f"{key} " + " ".join(iocs[key]))  # e.g. 'ip 185.220.101.47'
    return ". ".join(parts)  # one text, sentences joined


def remember_incident(inc: Incident, forensics: dict | None, executed: list[str]) -> bool:
    """Embed a closed incident into incident_memory. Fail-open like retrieval."""
    if not get_settings().itdr_memory:  # ITDR_MEMORY=false disables memory
        return False  # memory disabled
    try:  # storing may fail
        text = _memory_text(inc, forensics)  # text to embed
        vec = get_embeddings().embed_documents([text])[0]  # document embedding (with the doc prefix)
        get_store(MEMORY).upsert([Record(inc.incident_id, text, {
            "type": "incident", "incident_id": inc.incident_id, "hypothesis": inc.hypothesis,
            "techniques": inc.mitre, "signals": sorted({s.type for s in inc.signals}), "risk_level": inc.risk_level,
            "identity": inc.primary_identity, "executed": executed,
            "closed_at": datetime.now(timezone.utc).isoformat(timespec="seconds")}, vec)])  # id = incident id
        return True  # stored
    except Exception as exc:  # store down or mismatched embeddings: log and carry on
        log.warning("incident memory unavailable: %s", exc)  # visible in logs
        incr("a6.memory_unavailable")  # visible in /metrics
        return False  # not stored; nothing else is affected


def similar_incidents(inc: Incident, forensics: dict | None = None, k: int = 3, min_score: float = 0.35) -> list[dict]:
    """Closed incidents most similar to this one (excluding itself), above min_score cosine similarity."""
    if not get_settings().itdr_memory:  # memory disabled
        return []  # nothing to compare
    try:  # search may fail
        vec = get_embeddings().embed_query(_memory_text(inc, forensics))  # query embedding
        hits = get_store(MEMORY).search(vec, k, {"incident_id": {"$ne": inc.incident_id}})  # never match itself
    except Exception as exc:  # fail open
        log.warning("incident memory unavailable: %s", exc)  # visible in logs
        return []  # no similar incidents
    return [{"incident_id": h.record.id, "hypothesis": h.record.metadata.get("hypothesis"),  # summary of each similar incident
             "closed_at": h.record.metadata.get("closed_at"), "score": round(h.score, 3)}
            for h in hits if h.score >= min_score]


def search_knowledge(query: str, k: int = 4, doc_type: str | None = None) -> list[dict]:
    """Free-text search over the knowledge collection (optionally only runbooks / techniques / policy)."""
    flt = {"type": doc_type} if doc_type else None  # optional type filter
    docs = StoreRetriever(collection=KB, k=k, filter=flt).invoke(query)  # LangChain retriever over the store
    return [{"id": d.metadata["id"], "title": d.metadata.get("title"), "type": d.metadata.get("type"),  # plain dicts for the API
             "section": d.metadata.get("section"), "score": d.metadata["score"], "text": d.page_content} for d in docs]
