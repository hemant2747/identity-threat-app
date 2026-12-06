"""app/agent_client.py - the backend's HTTP client for the AI agent service.

Purpose
    The backend never imports the agents; it calls the agent service (ai/, agent_api/) over HTTP. This module
    is the single place that knows how:
      * base URL AGENT_URL, shared secret AGENT_SERVICE_TOKEN in X-Service-Token;
      * the request id travels with the call (x-request-id), so one id links logs/backend.log and logs/agent.log;
      * errors are translated for the backend's callers:
            agent answered 4xx            -> same status and detail (404 unknown incident, 409 nothing pending, 422)
            agent answered 5xx            -> 502 "agent service error"
            agent not reachable           -> 503 "agent service unavailable" (is it running? see logs/agent.log)
            agent too slow (> AGENT_TIMEOUT_S) -> 504
    One httpx.AsyncClient is reused for all calls (connection pooling).

Outcome
    await call(method, path, rid, json=..., params=...) -> parsed JSON body, or HTTPException as above
    await probe(path) -> (status_code, body) without raising (readiness checks)
    use_transport(transport) -> tests swap the network for an in-process fake agent

Used by
    app/routes.py (/a6 routes), app/main.py (/ready, /metrics, shutdown).

Uses
    app/config.py (AGENT_URL, AGENT_SERVICE_TOKEN, AGENT_TIMEOUT_S), httpx.

Tested by
    tests/test_api.py (fake agent over httpx.ASGITransport).
"""
from __future__ import annotations  # postponed annotations

import logging  # error logs

import httpx  # async HTTP client
from fastapi import HTTPException  # errors for the routes

from .config import get_settings  # agent URL, token, timeout

log = logging.getLogger("agent_client")  # logger "agent_client"
_client: httpx.AsyncClient | None = None  # shared client (created on first call)
_transport: httpx.AsyncBaseTransport | None = None  # None = real network; tests set an ASGI transport


def use_transport(transport: httpx.AsyncBaseTransport | None) -> None:
    """Route agent calls through `transport` (tests) or back to the network (None)."""
    global _transport, _client  # module-level state
    _transport, _client = transport, None  # the next call builds a client with it


def _get_client() -> httpx.AsyncClient:
    """The shared client, created with the current settings."""
    global _client  # module-level singleton
    if _client is None:  # first call (or after use_transport)
        s = get_settings()  # agent URL, token, timeout
        _client = httpx.AsyncClient(base_url=s.agent_url, timeout=s.agent_timeout_s, transport=_transport,  # pooled client
                                    headers={"X-Service-Token": s.agent_service_token})  # sent on every call
    return _client  # shared client


async def close() -> None:
    """Close the shared client (app shutdown)."""
    global _client  # module-level singleton
    if _client is not None:  # only if it was created
        await _client.aclose()  # release connections
        _client = None  # rebuilt on next use


async def call(method: str, path: str, rid: str, **kw) -> dict:
    """Call the agent service and return its JSON, or raise an HTTPException the frontend can show."""
    try:  # network errors become 503/504
        r = await _get_client().request(method, path, headers={"x-request-id": rid}, **kw)  # one agent call
    except httpx.TimeoutException:  # slower than AGENT_TIMEOUT_S
        log.warning("rid=%s agent timeout %s %s", rid, method, path)  # note it in logs/backend.log
        raise HTTPException(504, "agent service timed out") from None  # gateway timeout
    except httpx.TransportError as exc:  # connection refused, DNS, reset...
        log.error("rid=%s agent unreachable %s %s: %s", rid, method, path, exc)  # note it
        raise HTTPException(503, "agent service unavailable - is it running? see logs/agent.log") from None  # service unavailable
    if r.status_code >= 500:  # the agent failed; its log has the trace (same rid)
        log.error("rid=%s agent error %s %s -> %s", rid, method, path, r.status_code)  # note it
        raise HTTPException(502, f"agent service error (request id {rid})")  # bad gateway
    if r.status_code >= 400:  # the agent refused: pass the reason through
        detail = r.json().get("detail", r.text) if r.headers.get("content-type", "").startswith("application/json") \
            else r.text  # FastAPI puts the reason in "detail"
        if r.status_code == 401:  # the agent rejected OUR service token: a configuration problem, not the user's
            # config problem, not the caller
            log.error("rid=%s agent rejected the service token - AGENT_SERVICE_TOKEN differs between services", rid)
            raise HTTPException(502, "backend and agent service tokens do not match (check .env)")  # not a user 401
        raise HTTPException(r.status_code, detail)  # 404, 409, 422 ...
    return r.json()  # success


async def probe(path: str) -> tuple[int, dict]:
    """GET an agent path without raising (status 0 = unreachable)."""
    try:  # readiness must not fail the request
        r = await _get_client().get(path)  # e.g. /ready
        return r.status_code, r.json()  # status + body
    except Exception as exc:  # unreachable or not JSON
        return 0, {"error": f"{type(exc).__name__}: {exc}"}  # 0 = could not reach it
