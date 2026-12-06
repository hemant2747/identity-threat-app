"""tests/conftest.py - backend test setup: pinned settings and an in-process fake agent service.

Purpose
    The backend's job is authentication, roles and forwarding. These tests check exactly that, without the AI
    service: the agent is replaced by a small FastAPI app (FAKE_AGENT) reached through httpx.ASGITransport.
    The fake records what it received, so tests can assert that the backend sent the service token, the
    request id and an approver taken from the token.

    Settings are pinned at IMPORT time (before app.main is imported) so the repo's shared .env never leaks in.

Outcome
    FAKE_AGENT, CALLS (list of received requests), PENDING (incident id -> pending actions), and an autouse
    fixture that resets them and wires the transport for every test.

Used by
    pytest (tests/test_api.py).

Uses
    app/agent_client.py (use_transport), app/config.py (get_settings cache).
"""
import os  # environment variables

os.environ.update({  # real env vars win over .env
    "ENV": "local", "AUTH_MODE": "dev", "JWT_SECRET": "test-secret-at-least-32-bytes-long!!",  # dev tokens
    "AGENT_URL": "http://agent.test", "AGENT_SERVICE_TOKEN": "test-service-token", "LOG_LEVEL": "WARNING",  # agent
    "FOLDER_CHECK_SECONDS": "0",  # no background data check unless a test starts one (requests still check)
})

import httpx  # noqa: E402  ASGI transport
import pytest  # noqa: E402  fixtures
from fastapi import FastAPI, Header, HTTPException, Request  # noqa: E402  the fake agent

CALLS: list[dict] = []  # every request the fake agent received
PENDING: dict[str, list[dict]] = {}  # incident id -> actions waiting for approval
FAKE_AGENT = FastAPI()  # stands in for the agent service (ai/agent_api)


@FAKE_AGENT.middleware("http")
async def _record(request: Request, call_next):
    """Record method, path, headers and body of every call."""
    body = await request.body()  # raw body
    CALLS.append({"method": request.method, "path": request.url.path, "headers": dict(request.headers),  # one entry
                  "body": body.decode() if body else "", "query": dict(request.query_params)})
    return await call_next(request)  # handle it


def _auth(token: str | None) -> None:
    """The real agent rejects calls without the shared secret; so does the fake."""
    if token != "test-service-token":  # wrong or missing
        raise HTTPException(401, "invalid or missing X-Service-Token")  # same as agent_api/security.py


@FAKE_AGENT.post("/v1/detect")
async def _detect(x_service_token: str | None = Header(None)):
    """Two incidents; INC-1 pauses for approval."""
    _auth(x_service_token)  # shared secret
    # two actions wait for approval
    PENDING["INC-1"] = [{"action_id": "a1", "action": "revoke_sessions"}, {"action_id": "a2", "action": "disable_account"}]
    # both start responding
    rows = [{"incident_id": "INC-1", "status": "responding"}, {"incident_id": "INC-2", "status": "responding"}]
    return {"batch_id": "b1", "stats": {"events": 10}, "detection_ms": 1.0, "incidents": rows}  # summary


@FAKE_AGENT.get("/v1/incidents/{iid}")
async def _incident(iid: str, x_service_token: str | None = Header(None)):
    """Detail of a known incident, 404 otherwise."""
    _auth(x_service_token)  # shared secret
    if iid not in PENDING:  # unknown
        raise HTTPException(404, "unknown incident")  # passed through by the backend
    # pending payload in the agent shape
    return {"incident": {"incident_id": iid}, "pending": [{"pending": PENDING[iid]}] if PENDING[iid] else []}


@FAKE_AGENT.post("/v1/incidents/{iid}/decision")
async def _decide(iid: str, request: Request, x_service_token: str | None = Header(None)):
    """Apply a decision once; 409 afterwards (like the real agent)."""
    _auth(x_service_token)  # shared secret
    body = await request.json()  # {"approver", "decisions"}
    if not PENDING.get(iid):  # nothing pending
        raise HTTPException(409, "nothing pending for this incident")  # replay
    acts = [{"action_id": a["action_id"], "status": "approved" if body["decisions"].get(a["action_id"]) == "approve"
             else "rejected", "approver": body["approver"]} for a in PENDING[iid]]  # silence = reject
    PENDING[iid] = []  # decided
    return {"actions": acts, "timings": {}}  # final actions


@FAKE_AGENT.get("/v1/knowledge/search")
async def _search(q: str, k: int = 4, x_service_token: str | None = Header(None)):
    """Echo the query."""
    _auth(x_service_token)  # shared secret
    return {"query": q, "results": [{"id": "rb-x#0", "score": 0.9}][:k]}  # one result


@FAKE_AGENT.get("/v1/boom")
async def _boom():
    """Simulate an agent crash."""
    raise HTTPException(500, "boom")  # 5xx from the agent


@FAKE_AGENT.get("/ready")
async def _ready():
    """The agent is ready."""
    return {"ready": True, "checks": {"knowledge_chunks": 30}}  # readiness


@FAKE_AGENT.get("/metrics")
async def _metrics(x_service_token: str | None = Header(None)):
    """Agent metrics."""
    _auth(x_service_token)  # shared secret
    return {"latency": {}, "counters": {"http.200": 1}}  # metrics


@pytest.fixture(autouse=True)  # every test
def fake_agent():
    """Fresh fake-agent state and the backend wired to it."""
    from app import agent_client  # the client to rewire
    from app.config import get_settings  # settings cache

    get_settings.cache_clear()  # re-read the pinned env
    CALLS.clear()  # no calls yet
    PENDING.clear()  # nothing pending
    agent_client.use_transport(httpx.ASGITransport(app=FAKE_AGENT))  # route agent calls in-process
    yield FAKE_AGENT  # run the test
    agent_client.use_transport(None)  # back to the network
