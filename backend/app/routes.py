"""app/routes.py - the public /a6 API: who may do what, then forward to the agent service.

Purpose
    The frontend calls these routes (through its /api proxy). Each route checks the caller's token and role
    (app/auth.py) and forwards the work to the agent service (app/agent_client.py). The backend holds no
    incident state of its own; the agent service owns it.

Outcome (all under /a6)
    POST /a6/detect                      admin  -> run detection; response graphs start in the background
    GET  /a6/incidents                   any    -> summary rows (the frontend polls while some are "responding")
    GET  /a6/incidents/{id}              any    -> incident, response (narrative, runbooks, paths, actions), pending
    POST /a6/incidents/{id}/decision     admin  -> approve/reject pending actions; 409 if nothing is pending
    GET  /a6/knowledge/search?q=...      any    -> semantic search over the runbook knowledge base

Security rules enforced here
    * only admins (role "Admin" in the token) may run detection or decide (require_admin)
    * the approver sent to the agent is the authenticated caller (p.id); the request body cannot set it
    * input is validated here too (ranges, allowed verdicts), so bad requests never reach the agent

Used by
    app/main.py (include_router), tests/test_api.py.

Uses
    app/auth.py (Principal, get_principal, require_admin), app/agent_client.py (call), FastAPI.
"""
from __future__ import annotations  # postponed annotations

from typing import Literal  # allowed values

from fastapi import APIRouter, Depends, Query, Request  # routing, dependencies, query validation, request
from pydantic import BaseModel, Field  # request bodies

from . import agent_client  # calls to the agent service
from .auth import Principal, get_principal, require_admin  # who is calling, and are they an admin

router = APIRouter(prefix="/a6", tags=["A6 ITDR"])  # all routes below start with /a6


class DetectRequest(BaseModel):
    """Body of POST /a6/detect."""

    days: int = Field(14, ge=1, le=90)  # synthetic tenant: days of telemetry to generate
    attacks: bool | Literal["evasive", "both"] = True  # True | "evasive" | "both" | False (clean data)
    auto_respond: bool = True  # start a response graph per incident
    wait: bool = False  # True = return after the response graphs finish/pause (scripts); False = background (UI)


class Decision(BaseModel):
    """Body of POST /a6/incidents/{id}/decision. There is deliberately no approver field."""

    decisions: dict[str, Literal["approve", "reject"]]  # action_id -> verdict (anything missing is rejected)


def _rid(request: Request) -> str:
    """The request id set by the middleware in app/main.py."""
    return request.state.rid  # same id in backend and agent logs


@router.post("/detect")
async def detect(req: DetectRequest, request: Request, p: Principal = Depends(require_admin)) -> dict:
    """Run detection on the agent service (admins only)."""
    return await agent_client.call("POST", "/v1/detect", _rid(request), json=req.model_dump())  # forward


@router.get("/incidents")
async def list_incidents(request: Request, p: Principal = Depends(get_principal)) -> dict:
    """All incidents as summary rows (any authenticated user)."""
    return await agent_client.call("GET", "/v1/incidents", _rid(request))  # forward


@router.get("/incidents/{incident_id}")
async def get_incident(incident_id: str, request: Request, p: Principal = Depends(get_principal)) -> dict:
    """One incident in full (any authenticated user)."""
    return await agent_client.call("GET", f"/v1/incidents/{incident_id}", _rid(request))  # forward (404 passes through)


@router.post("/incidents/{incident_id}/decision")
async def decide(incident_id: str, body: Decision, request: Request, p: Principal = Depends(require_admin)) -> dict:
    """Approve or reject the pending actions; the approver is the authenticated admin."""
    payload = {"approver": p.id, "decisions": body.decisions}  # approver from the token, never from the body
    # forward; 409 passes through
    return await agent_client.call("POST", f"/v1/incidents/{incident_id}/decision", _rid(request), json=payload)


@router.get("/knowledge/search")
async def knowledge_search(request: Request, q: str = Query(..., min_length=3, max_length=500),
                           k: int = Query(4, ge=1, le=20),
                           type: Literal["runbook", "technique", "policy"] | None = Query(None),
                           p: Principal = Depends(get_principal)) -> dict:
    """Semantic search over the knowledge base (any authenticated user)."""
    params = {"q": q, "k": k} | ({"type": type} if type else {})  # only send type when given
    return await agent_client.call("GET", "/v1/knowledge/search", _rid(request), params=params)  # forward
