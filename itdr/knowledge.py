"""Knowledge agents backed by the vector store (VECTOR_BACKEND=json|mongo).

Two collections:

knowledge        Response runbooks, MITRE ATT&CK technique notes and the approval policy, chunked from
                 data/knowledge/*.md by ``python -m scripts.ingest_knowledge``. The playbook agent
                 retrieves the chunks that match an incident's hypothesis, techniques and signals, and the
                 narrative cites them as [kb:<chunk id>].

incident_memory  Every closed incident is embedded (hypothesis, techniques, signals, attacker IPs, ASNs,
                 apps). The memory agent finds similar past incidents for a new one, so the analyst sees
                 "the same infrastructure hit us last week".

Both agents are *fail-open*: if the store is unreachable or was built with different embeddings, they
log a warning and return nothing. Containment is planned by deterministic code and never waits on retrieval.
"""
from __future__ import annotations

import logging
from datetime import datetime, timezone

from core.config import get_settings
from core.embeddings import get_embeddings
from core.telemetry import incr
from core.vectorstore import Record, get_store
from core.vectorstore.retriever import StoreRetriever

from .correlation import Incident

log = logging.getLogger(__name__)
KB = "knowledge"
MEMORY = "incident_memory"


def playbook_query(inc: Incident) -> str:
    signals = ", ".join(sorted({s.type.replace("_", " ") for s in inc.signals}))
    return f"{inc.hypothesis}. Techniques {' '.join(inc.mitre)}. Signals: {signals}. Containment and response steps."


def retrieve_playbooks(inc: Incident, k: int | None = None) -> list[dict]:
    """Dense retrieval over the knowledge collection, then a small metadata rerank.

    The rerank adds a bonus when a chunk's front-matter techniques or signals match the incident, which is
    cheap, explainable and keeps the right runbook on top even with purely lexical offline embeddings.
    """
    k = k or get_settings().retrieval_top_k
    try:
        docs = StoreRetriever(collection=KB, k=k * 3, filter={"type": {"$in": ["runbook", "technique", "policy"]}}
                              ).invoke(playbook_query(inc))
    except Exception as exc:  # fail open: retrieval must never block containment
        log.warning("playbook retrieval unavailable: %s", exc)
        incr("a6.kb_unavailable")
        return []
    techniques, signals = set(inc.mitre), {s.type for s in inc.signals}
    ranked = []
    for d in docs:
        m = d.metadata
        bonus = 0.15 * len(techniques & set(m.get("techniques", []))) + 0.1 * len(signals & set(m.get("signals", [])))
        bonus += 0.05 if m.get("type") == "runbook" else 0.0
        ranked.append({"id": m["id"], "doc_id": m.get("doc_id"), "title": m.get("title", ""), "type": m.get("type"),
                       "section": m.get("section"), "score": round(m["score"] + bonus, 4), "text": d.page_content})
    ranked.sort(key=lambda r: -r["score"])
    out, per_doc = [], {}
    for r in ranked:  # at most two chunks per document, so technique notes and policy can surface too
        if per_doc.get(r["doc_id"], 0) < 2:
            out.append(r)
            per_doc[r["doc_id"]] = per_doc.get(r["doc_id"], 0) + 1
    return out[:k]


def _memory_text(inc: Incident, forensics: dict | None) -> str:
    iocs = (forensics or {}).get("iocs", {})
    parts = [inc.hypothesis, "techniques " + " ".join(inc.mitre),
             "signals " + " ".join(sorted({s.type for s in inc.signals})),
             "identity " + inc.primary_identity]
    for key in ("ip", "asn", "app"):
        if iocs.get(key):
            parts.append(f"{key} " + " ".join(iocs[key]))
    return ". ".join(parts)


def remember_incident(inc: Incident, forensics: dict | None, executed: list[str]) -> bool:
    """Embed a closed incident into incident_memory. Fail-open like retrieval."""
    if not get_settings().itdr_memory:
        return False
    try:
        text = _memory_text(inc, forensics)
        vec = get_embeddings().embed_documents([text])[0]
        get_store(MEMORY).upsert([Record(inc.incident_id, text, {
            "type": "incident", "incident_id": inc.incident_id, "hypothesis": inc.hypothesis,
            "techniques": inc.mitre, "signals": sorted({s.type for s in inc.signals}), "risk_level": inc.risk_level,
            "identity": inc.primary_identity, "executed": executed,
            "closed_at": datetime.now(timezone.utc).isoformat(timespec="seconds")}, vec)])
        return True
    except Exception as exc:
        log.warning("incident memory unavailable: %s", exc)
        incr("a6.memory_unavailable")
        return False


def similar_incidents(inc: Incident, forensics: dict | None = None, k: int = 3, min_score: float = 0.35) -> list[dict]:
    if not get_settings().itdr_memory:
        return []
    try:
        vec = get_embeddings().embed_query(_memory_text(inc, forensics))
        hits = get_store(MEMORY).search(vec, k, {"incident_id": {"$ne": inc.incident_id}})
    except Exception as exc:
        log.warning("incident memory unavailable: %s", exc)
        return []
    return [{"incident_id": h.record.id, "hypothesis": h.record.metadata.get("hypothesis"),
             "closed_at": h.record.metadata.get("closed_at"), "score": round(h.score, 3)}
            for h in hits if h.score >= min_score]


def search_knowledge(query: str, k: int = 4, doc_type: str | None = None) -> list[dict]:
    flt = {"type": doc_type} if doc_type else None
    docs = StoreRetriever(collection=KB, k=k, filter=flt).invoke(query)
    return [{"id": d.metadata["id"], "title": d.metadata.get("title"), "type": d.metadata.get("type"),
             "section": d.metadata.get("section"), "score": d.metadata["score"], "text": d.page_content} for d in docs]
