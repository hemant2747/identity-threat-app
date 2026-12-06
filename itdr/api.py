"""itdr/api.py - A6 HTTP endpoints: run detection, inspect incidents, approve/reject containment, search knowledge.

Purpose
    Expose the graphs over HTTP. The approval endpoint resumes a PAUSED LangGraph thread
    (thread_id = incident_id) with Command(resume=...). Because the thread lives in the checkpointer,
    the approval can come from any replica, hours later.

Outcome (routes, all under /a6)
    POST /a6/detect                      admin  -> run detection + start a response thread per incident
    GET  /a6/incidents/{id}              any    -> incident, response state, pending approvals
    POST /a6/incidents/{id}/decision     admin  -> resume the thread; 409 if nothing is pending
    GET  /a6/knowledge/search?q=...      any    -> semantic search over the runbook knowledge base

Security rules enforced here
    * only admins (role "Admin" in the token) may run detection or decide (require_admin)
    * the approver recorded in the audit log is the authenticated caller (p.id), never a request field
    * a second decision on the same incident returns 409 (nothing pending) - no replayed approvals

Used by
    app/main.py (include_router), tests/test_api.py.

Uses
    app/auth.py (Principal, get_principal, require_admin), itdr/graph.py, itdr/knowledge.py, FastAPI.
"""
from __future__ import annotations  # postponed annotations

from fastapi import APIRouter, Depends, HTTPException, Query  # routing, dependencies, errors, query validation
from pydantic import BaseModel  # request bodies

from app.auth import Principal, get_principal, require_admin  # who is calling, and are they an admin

from .graph import pending_approvals, resume_response, run_detection, start_response  # graph entry points
from .knowledge import search_knowledge  # vector store search

router = APIRouter(prefix="/a6", tags=["A6 ITDR"])  # all routes below start with /a6
INCIDENTS: dict[str, dict] = {}  # demo index of incidents for GET; in production a MongoDB "incidents" collection


class DetectRequest(BaseModel):
    """Body of POST /a6/detect."""

    days: int = 14  # synthetic tenant: days of telemetry to generate
    attacks: bool | str = True  # True | "evasive" | "both" | False (clean data)
    auto_respond: bool = True  # also start a response thread per incident


class Decision(BaseModel):
    """Body of POST /a6/incidents/{id}/decision."""

    decisions: dict[str, str]  # action_id -> "approve" | "reject" (anything missing is rejected)


@router.post("/detect")
def detect(req: DetectRequest, _: Principal = Depends(require_admin)) -> dict:
    """Run detection and (optionally) start the response threads; returns one summary line per incident."""
    out = run_detection(req.days, req.attacks)  # detection graph
    summary = []  # one line per incident
    for inc in out["incidents"]:  # each detected incident
        rec = {"incident": inc, "batch_id": out["batch_id"], "response": None}  # demo index record
        if req.auto_respond:  # start its response thread
            rec["response"] = start_response(out["batch_id"], inc)  # runs until done or paused at the gate
        INCIDENTS[inc["incident_id"]] = rec  # keep for GET /incidents/{id}
        summary.append({"incident_id": inc["incident_id"], "risk": inc["risk_level"], "identity": inc["primary_identity"],
                        "hypothesis": inc["hypothesis"],
                        "pending_approvals": len(pending_approvals(inc["incident_id"])[0]["pending"])  # actions awaiting a human
                        if req.auto_respond and pending_approvals(inc["incident_id"]) else 0})
    # batch summary
    return {"batch_id": out["batch_id"], "stats": out["stats"], "detection_ms": out["detection_ms"], "incidents": summary}


@router.get("/incidents/{incident_id}")
def get_incident(incident_id: str, _: Principal = Depends(get_principal)) -> dict:
    """Incident details plus whatever is waiting for approval (any authenticated user may look)."""
    rec = INCIDENTS.get(incident_id)  # look up the demo index
    if rec is None:  # unknown incident
        raise HTTPException(404)  # unknown (or created before a restart: the demo index is in memory)
    return {**rec, "pending": pending_approvals(incident_id)}  # incident + current interrupt payloads


@router.post("/incidents/{incident_id}/decision")
def decide(incident_id: str, body: Decision, p: Principal = Depends(require_admin)) -> dict:
    """Resume the paused thread with the admin's decision."""
    if not pending_approvals(incident_id):  # already decided, or never paused
        raise HTTPException(409, "nothing pending for this incident")  # no replayed approvals
    out = resume_response(incident_id, approver=p.id, decisions=body.decisions)  # approver = authenticated admin
    INCIDENTS.setdefault(incident_id, {})["response"] = out  # refresh the demo index
    return {"actions": out["actions"], "timings": out.get("timings")}  # final actions and timings


@router.get("/knowledge/search")
def knowledge_search(q: str = Query(..., min_length=3), k: int = Query(4, ge=1, le=20),
                     type: str | None = Query(None, pattern="^(runbook|technique|policy)$"),
                     _: Principal = Depends(get_principal)) -> dict:
    """Semantic search over the runbook knowledge base (whichever VECTOR_BACKEND is configured)."""
    return {"query": q, "results": search_knowledge(q, k, type)}  # query echo + results
