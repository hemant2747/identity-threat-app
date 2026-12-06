"""agent_api - the HTTP layer of the AI agent service (ai/).

Modules
    main.py       FastAPI app: middleware, /health, /ready, /metrics      (python -m agent_api starts it)
    routes.py     /v1 routes: detect, incidents, decision, knowledge search
    registry.py   in-memory incident index + background response graphs
    security.py   X-Service-Token check (only the backend may call this service)
    __main__.py   start command (uvicorn with host/port/log format from the settings)
"""
