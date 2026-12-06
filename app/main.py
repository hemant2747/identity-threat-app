"""app/main.py - the FastAPI application.

Purpose
    One HTTP service for the A6 agents. Cross-cutting concerns live here, not in the agents: request ids,
    access logs, error handling that never leaks stack traces, health and readiness probes, metrics and
    dev tokens.

Outcome
    `uvicorn app.main:app --reload --port 8000` serves:
        /docs                 interactive API documentation (Swagger UI)
        /a6/...               the ITDR routes (itdr/api.py)
        /health               liveness: the process is up
        /ready                readiness: knowledge base present and built with the current embeddings
                              (also shows the active backends - never secrets)
        /metrics              per-node latency percentiles and counters (authenticated)
        /auth/dev-token       dev tokens (ENV=local only)

Used by
    uvicorn (tasks.ps1 run / make run / Dockerfile CMD), tests/test_api.py.

Uses
    core/config.py, core/telemetry.py, core/vectorstore (readiness), app/auth.py, itdr/api.py.
"""
from __future__ import annotations  # postponed annotations

import logging  # access and error logs
import time  # request duration
import uuid  # request ids

from fastapi import Depends, FastAPI, Request  # app, dependencies, request object
from fastapi.responses import JSONResponse  # explicit status codes

from core.config import get_settings  # log level, backend description
from core.telemetry import COUNTERS, incr, latency_summary, setup_tracing  # metrics and tracing
from core.vectorstore import get_store  # readiness check of the knowledge collection

from .auth import Principal, get_principal, mint_dev_token  # authentication

log = logging.getLogger("api")  # logger "api"


def create_app() -> FastAPI:
    """Application factory: build and configure the FastAPI app."""
    s = get_settings()  # current configuration
    logging.basicConfig(level=s.log_level, format="%(asctime)s %(levelname)s %(name)s %(message)s")  # console logs
    setup_tracing()  # OpenTelemetry export if OTEL_ENDPOINT is set
    app = FastAPI(title="A6 - Identity Threat Detection and Response", version="0.1.0",  # the application object
                  description="Multi-agent ITDR with LangGraph and LangChain; switchable LLM and vector store")

    @app.middleware("http")
    async def request_context(request: Request, call_next):
        """Request id, timing, error safety net and access log for every request."""
        rid = request.headers.get("x-request-id") or uuid.uuid4().hex[:12]  # reuse the caller's id or create one
        t0 = time.perf_counter()  # start timer
        try:  # the route may raise
            resp = await call_next(request)  # run the route
        except Exception:  # never leak stack traces to clients
            log.exception("unhandled error rid=%s", rid)  # full trace goes to the log only
            # generic error body with the request id
            resp = JSONResponse({"error": "internal_error", "request_id": rid}, status_code=500)
        resp.headers["x-request-id"] = rid  # lets a client quote the id in a bug report
        incr(f"http.{resp.status_code}")  # count responses per status code
        # one access-log line per request
        log.info("rid=%s %s %s %s %.1fms", rid, request.method, request.url.path, resp.status_code,
                 (time.perf_counter() - t0) * 1000)
        return resp  # response with the x-request-id header

    from itdr.api import router  # imported here so importing app.main does not import the graphs twice

    app.include_router(router)  # mount the /a6 routes

    @app.get("/health", tags=["ops"])
    def health() -> dict:
        """Liveness probe: the process is running."""
        return {"status": "ok"}  # process is up

    @app.get("/ready", tags=["ops"])
    def ready() -> JSONResponse:
        """Readiness probe: the knowledge base exists and matches the configured embeddings."""
        checks: dict = {}  # results of each check
        try:  # the store may be unreachable
            kb = get_store("knowledge")  # JSON file or MongoDB collection
            checks["knowledge_chunks"] = kb.count()  # number of chunks
            checks["knowledge_fingerprint_ok"] = kb.stored_fingerprint in (None, kb.fingerprint)  # same embedding space?
        except Exception as exc:  # backend unreachable or misconfigured
            checks["knowledge"] = f"error: {exc}"  # report the error
        # ready only with chunks and matching embeddings
        ok = checks.get("knowledge_chunks", 0) > 0 and checks.get("knowledge_fingerprint_ok") is True
        # 503 tells the orchestrator not to send traffic
        return JSONResponse({"ready": ok, "checks": checks, "config": s.describe()}, status_code=200 if ok else 503)

    @app.get("/metrics", tags=["ops"])
    def metrics(_: Principal = Depends(get_principal)) -> dict:
        """Latency percentiles per agent node and counters (requires a valid token)."""
        return {"latency": latency_summary(), "counters": dict(COUNTERS)}  # latency per node + counters

    @app.post("/auth/dev-token", tags=["auth"])
    def dev_token(user: str) -> dict:
        """Dev token for a user in data/users.json (ENV=local and AUTH_MODE=dev only)."""
        return {"access_token": mint_dev_token(user), "token_type": "bearer"}  # token for the Authorization header

    return app  # configured app


app = create_app()  # module-level app object that uvicorn imports ("app.main:app")
