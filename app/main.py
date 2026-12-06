"""FastAPI application for A6.

    uvicorn app.main:app --reload --port 8000        (local; open http://localhost:8000/docs)

Cross-cutting concerns live here, not in the agents: request IDs, access logs, health and
readiness probes, metrics and dev tokens.
"""
from __future__ import annotations

import logging
import time
import uuid

from fastapi import Depends, FastAPI, Request
from fastapi.responses import JSONResponse

from core.config import get_settings
from core.telemetry import COUNTERS, incr, latency_summary, setup_tracing
from core.vectorstore import get_store

from .auth import Principal, get_principal, mint_dev_token

log = logging.getLogger("api")


def create_app() -> FastAPI:
    s = get_settings()
    logging.basicConfig(level=s.log_level, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    setup_tracing()
    app = FastAPI(title="A6 - Identity Threat Detection and Response", version="0.1.0",
                  description="Multi-agent ITDR with LangGraph and LangChain; switchable LLM and vector store")

    @app.middleware("http")
    async def request_context(request: Request, call_next):
        rid = request.headers.get("x-request-id") or uuid.uuid4().hex[:12]
        t0 = time.perf_counter()
        try:
            resp = await call_next(request)
        except Exception:  # never leak stack traces to clients
            log.exception("unhandled error rid=%s", rid)
            resp = JSONResponse({"error": "internal_error", "request_id": rid}, status_code=500)
        resp.headers["x-request-id"] = rid
        incr(f"http.{resp.status_code}")
        log.info("rid=%s %s %s %s %.1fms", rid, request.method, request.url.path, resp.status_code,
                 (time.perf_counter() - t0) * 1000)
        return resp

    from itdr.api import router

    app.include_router(router)

    @app.get("/health", tags=["ops"])
    def health() -> dict:
        return {"status": "ok"}

    @app.get("/ready", tags=["ops"])
    def ready() -> JSONResponse:
        checks: dict = {}
        try:
            kb = get_store("knowledge")
            checks["knowledge_chunks"] = kb.count()
            checks["knowledge_fingerprint_ok"] = kb.stored_fingerprint in (None, kb.fingerprint)
        except Exception as exc:
            checks["knowledge"] = f"error: {exc}"
        ok = checks.get("knowledge_chunks", 0) > 0 and checks.get("knowledge_fingerprint_ok") is True
        return JSONResponse({"ready": ok, "checks": checks, "config": s.describe()}, status_code=200 if ok else 503)

    @app.get("/metrics", tags=["ops"])
    def metrics(_: Principal = Depends(get_principal)) -> dict:
        return {"latency": latency_summary(), "counters": dict(COUNTERS)}

    @app.post("/auth/dev-token", tags=["auth"])
    def dev_token(user: str) -> dict:
        return {"access_token": mint_dev_token(user), "token_type": "bearer"}

    return app


app = create_app()
