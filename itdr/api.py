"""A6 HTTP API: run detection, inspect incidents, approve/reject containment.

The approval endpoint resumes a *paused LangGraph thread* (thread_id =
incident_id) with ``Command(resume=...)``. Because the thread lives in the
checkpointer, the approval can come from any replica, hours later.
"""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel

from app.auth import Principal, get_principal, require_admin

from .graph import pending_approvals, resume_response, run_detection, start_response
from .knowledge import search_knowledge

router = APIRouter(prefix="/a6", tags=["A6 ITDR"])
INCIDENTS: dict[str, dict] = {}


class DetectRequest(BaseModel):
    days: int = 14  # synthetic tenant: days of telemetry to generate
    attacks: bool | str = True
    auto_respond: bool = True


class Decision(BaseModel):
    decisions: dict[str, str]  # action_id -> approve | reject


@router.post("/detect")
def detect(req: DetectRequest, _: Principal = Depends(require_admin)) -> dict:
    out = run_detection(req.days, req.attacks)
    summary = []
    for inc in out["incidents"]:
        rec = {"incident": inc, "batch_id": out["batch_id"], "response": None}
        if req.auto_respond:
            rec["response"] = start_response(out["batch_id"], inc)
        INCIDENTS[inc["incident_id"]] = rec
        summary.append({"incident_id": inc["incident_id"], "risk": inc["risk_level"], "identity": inc["primary_identity"],
                        "hypothesis": inc["hypothesis"],
                        "pending_approvals": len(pending_approvals(inc["incident_id"])[0]["pending"])
                        if req.auto_respond and pending_approvals(inc["incident_id"]) else 0})
    return {"batch_id": out["batch_id"], "stats": out["stats"], "detection_ms": out["detection_ms"], "incidents": summary}


@router.get("/incidents/{incident_id}")
def get_incident(incident_id: str, _: Principal = Depends(get_principal)) -> dict:
    rec = INCIDENTS.get(incident_id)
    if rec is None:
        raise HTTPException(404)
    return {**rec, "pending": pending_approvals(incident_id)}


@router.post("/incidents/{incident_id}/decision")
def decide(incident_id: str, body: Decision, p: Principal = Depends(require_admin)) -> dict:
    if not pending_approvals(incident_id):
        raise HTTPException(409, "nothing pending for this incident")
    out = resume_response(incident_id, approver=p.id, decisions=body.decisions)  # approver = authenticated admin
    INCIDENTS.setdefault(incident_id, {})["response"] = out
    return {"actions": out["actions"], "timings": out.get("timings")}


@router.get("/knowledge/search")
def knowledge_search(q: str = Query(..., min_length=3), k: int = Query(4, ge=1, le=20),
                     type: str | None = Query(None, pattern="^(runbook|technique|policy)$"),
                     _: Principal = Depends(get_principal)) -> dict:
    """Semantic search over the runbook knowledge base (whichever VECTOR_BACKEND is configured)."""
    return {"query": q, "results": search_knowledge(q, k, type)}
