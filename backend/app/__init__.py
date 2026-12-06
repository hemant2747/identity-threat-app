"""app - the A6 backend (public API gateway).

Modules
    main.py          FastAPI app: middleware, CORS, /health, /ready, /metrics, /auth/*   (python -m app starts it)
    routes.py        /a6 routes: role checks, then forward to the agent service
    agent_client.py  HTTP client for the agent service (service token, request id, error mapping)
    auth.py          dev JWT / Entra ID token validation -> Principal; require_admin
    config.py        settings from the shared .env (BACKEND_*, AGENT_*, AUTH_*)
    bootstrap.py     recreates backend/data/ (test users, README) from backend/seed/ when it is missing
    logs.py          log format shared with uvicorn ([backend] tag)
    __main__.py      start command
"""
