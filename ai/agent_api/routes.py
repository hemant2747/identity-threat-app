"""agent_api/routes.py - the agent service's /v1 API: detection, incidents, approvals, knowledge search.

Purpose
    Expose the LangGraph graphs to the backend over HTTP. Only the backend calls these routes (shared secret,
    agent_api/security.py); end users never reach them directly. The approval route resumes a PAUSED
    LangGraph thread (thread_id = incident_id) with Command(resume=...). Because the thread lives in the
    checkpointer, the approval can arrive hours later, even after a restart with CHECKPOINTER=sqlite.

Outcome (all under /v1, all require X-Service-Token)
    POST /v1/detect                       run detection; register incidents; start their response graphs
                                          (in the background by default, inline with "wait": true)
    GET  /v1/incidents                    one summary row per incident, newest first
    GET  /v1/incidents/{id}               incident, response state (narrative, playbooks, actions...), pending approvals
    POST /v1/incidents/{id}/decision      resume the thread; 409 if nothing is pending
    GET  /v1/knowledge/search?q=...       semantic search over the runbook knowledge base

Security rules
    * the "approver" in a decision is set by the backend from the caller's validated token; the backend never
      forwards a user-supplied approver, and only the backend holds the service token;
    * a second decision on the same incident returns 409 (nothing pending) - no replayed approvals.

Used by
    agent_api/main.py (include_router); called by backend/app/agent_client.py.

Uses
    agent_api/registry.py, agent_api/security.py, itdr/graph.py (run_detection, pending_approvals),
    itdr/knowledge.py (search_knowledge), FastAPI.

Tested by
    tests/test_agent_api.py.
"""
from __future__ import annotations  # postponed annotations

import time  # detection run timestamp
from typing import Literal  # allowed values

from fastapi import APIRouter, Depends, HTTPException, Query  # routing, dependencies, errors, query validation
from pydantic import BaseModel, Field  # request bodies

from itdr.graph import pending_approvals, run_detection  # detection graph, interrupt payloads
from itdr.knowledge import search_knowledge  # vector store search

from . import registry  # incident index and background responses
from .security import require_service_token  # shared-secret check

# every route below starts with /v1 and requires the service token
router = APIRouter(prefix="/v1", tags=["agent"], dependencies=[Depends(require_service_token)])


class DetectRequest(BaseModel):
    """Body of POST /v1/detect."""

    days: int = Field(14, ge=1, le=90)  # synthetic tenant: days of telemetry to generate
    attacks: bool | Literal["evasive", "both"] = True  # True | "evasive" | "both" | False (clean data)
    auto_respond: bool = True  # start a response graph per incident
    wait: bool = False  # True = respond inline and return when done/paused (tests, scripts); False = background


class Decision(BaseModel):
    """Body of POST /v1/incidents/{id}/decision (built by the backend)."""

    approver: str = Field(..., min_length=1, max_length=200)  # the admin from the backend's validated token
    decisions: dict[str, Literal["approve", "reject"]]  # action_id -> verdict (anything missing is rejected)


@router.post("/detect")
def detect(req: DetectRequest) -> dict:
    """Run detection, register every incident, and start (or run) its response graph."""
    batch_time = time.time()  # one timestamp for the whole run (list order)
    out = run_detection(req.days, req.attacks)  # detection graph (fast)
    for inc in out["incidents"]:  # each detected incident
        registry.register(out["batch_id"], inc, batch_time)  # add to the index
        if req.auto_respond:  # start its response graph
            registry.respond(inc["incident_id"], wait=req.wait)  # inline or on the pool
    rows = [registry.summary(registry.get(i["incident_id"])) for i in out["incidents"]]  # one row per incident
    # batch summary
    return {"batch_id": out["batch_id"], "stats": out["stats"], "detection_ms": out["detection_ms"], "incidents": rows}


@router.get("/incidents")
def list_incidents() -> dict:
    """Every known incident as a summary row (newest first)."""
    rows = [registry.summary(r) for r in registry.all_records()]  # summary rows
    return {"incidents": rows, "responding": sum(r["status"] == "responding" for r in rows)}  # count for polling


@router.get("/incidents/{incident_id}")
def get_incident(incident_id: str) -> dict:
    """Incident details, response state and whatever is waiting for approval."""
    rec = registry.get(incident_id)  # look up the index
    if rec is None:  # unknown incident
        raise HTTPException(404, "unknown incident")  # (or created before a restart: the index is in memory)
    return {**rec, "summary": registry.summary(rec), "pending": pending_approvals(incident_id)}  # full detail


@router.post("/incidents/{incident_id}/decision")
def decide(incident_id: str, body: Decision) -> dict:
    """Resume the paused thread with the admin's decision."""
    try:  # NothingPending -> 409
        out = registry.decide(incident_id, approver=body.approver, decisions=body.decisions)  # approved actions run
    except registry.NothingPending:  # already decided, still responding, or never paused
        raise HTTPException(409, "nothing pending for this incident") from None  # no replayed approvals
    return {"actions": out["actions"], "timings": out.get("timings")}  # final actions and timings


@router.get("/knowledge/search")
def knowledge_search(q: str = Query(..., min_length=3, max_length=500), k: int = Query(4, ge=1, le=20),
                     type: Literal["runbook", "technique", "policy"] | None = Query(None)) -> dict:
    """Semantic search over the runbook knowledge base (whichever VECTOR_BACKEND is configured)."""
    return {"query": q, "results": search_knowledge(q, k, type)}  # query echo + results
