# backend/ - the A6 public API

The only service users reach (through the Next.js frontend's `/api` proxy). It authenticates every request, checks roles, and forwards the work to the agent service in `ai/`. It holds no incident state and no AI libraries: FastAPI, httpx and PyJWT only. Listens on **127.0.0.1:8000**.

Paths in this folder's code comments (`app/...`, `data/...`) are relative to `backend/`.

## What it enforces

- **Who you are**: `AUTH_MODE=dev` mints HS256 tokens for the test users in `data/users.json` (recreated from `seed/users.json` when missing; only with `ENV=local`); `AUTH_MODE=entra` validates Microsoft Entra ID access tokens (signature, issuer, audience, expiry) against the tenant's published keys.
- **What you may do**: running detection and deciding on actions need the `Admin` role; everything else needs any valid token.
- **Who approved**: the approver sent to the agent is the authenticated user. A body field called `approver` is ignored.
- **What the agent sees**: the shared `X-Service-Token`, the request id, and validated input; never the user's token.
- **Clear failures**: agent stopped → 503, agent too slow → 504, agent crashed → 502 (with the request id), service tokens differ → 502 with a configuration hint; 404/409/422 from the agent pass through.

## Run

`./start-all.sh` at the repository root does this. By hand (inside `backend/`):

```bash
python -m venv .venv && .venv/bin/pip install -e ".[dev]"   # Windows: .venv\Scripts\pip
.venv/bin/python -m app                                      # serve on BACKEND_HOST:BACKEND_PORT (add --reload while coding)
.venv/bin/python -m pytest -q                                # 11 tests against an in-process fake agent
```

Settings come from the repository's `.env` (an optional `backend/.env` overrides it): `BACKEND_HOST`, `BACKEND_PORT`, `AGENT_URL`, `AGENT_SERVICE_TOKEN`, `AGENT_TIMEOUT_S`, `AUTH_MODE`, `JWT_SECRET`, `ENTRA_TENANT_ID`, `ENTRA_AUDIENCE`, `CORS_ORIGINS`. Logs go to stderr; `start-all.*` append them to `../logs/backend.log`, one line per request with the user.

## Layout

```text
app/main.py           FastAPI app: request ids, access log, CORS, /health, /ready, /metrics, /auth/*
app/routes.py         /a6 routes: role checks, then forward to the agent service
app/agent_client.py   httpx client for the agent: service token, request id, error mapping
app/auth.py           dev JWT / Entra ID validation -> Principal; require_admin
app/config.py         settings
app/logs.py           log format ([backend] tag, shared with uvicorn)
app/__main__.py       start command (python -m app)
app/bootstrap.py      recreates data/ from seed/ when it is missing (start-up and before reading users)
app/datawatch.py      keeps data/ complete while running: checked before every request and every FOLDER_CHECK_SECONDS
seed/users.json       test users (frank and hemant: Admin; erin: read-only), copied to data/users.json
tests/                conftest.py (fake agent over httpx.ASGITransport) and test_api.py
```
