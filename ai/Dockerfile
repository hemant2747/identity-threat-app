# =============================================================================
# ai/Dockerfile - container image of the AI agent service
# Purpose : package the agent service (agent_api, itdr, core, scripts + knowledge base) with every provider
#           extra, run as a non-root user. On start it builds the knowledge vectors if the configured
#           embedding model needs them (ingest --if-needed), then serves the API.
# Outcome : docker build -t a6-agent ai/
#           docker run -p 8100:8100 --env-file .env -e AGENT_HOST=0.0.0.0 a6-agent
# Used by : docker-compose.yml (service "agent", profile "app"); a starting point for Kubernetes / Container Apps.
# =============================================================================
# small official Python image
FROM python:3.12-slim
WORKDIR /app
# no .pyc files, unbuffered logs (visible immediately in docker logs)
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
# copy the package metadata and source first, so dependency installation is cached between builds
COPY pyproject.toml ./
COPY data/README.md data/README.md
COPY core core
COPY itdr itdr
COPY agent_api agent_api
COPY scripts scripts
# install with every provider extra (the active one is chosen at runtime by the environment)
RUN pip install --no-cache-dir ".[ollama,openai,anthropic,mongo,sqlite]"
# knowledge base and prebuilt JSON vectors
COPY data data
# never run as root inside the container
RUN useradd --create-home appuser && chown -R appuser /app
USER appuser
# inside a container the service must listen on all interfaces (the compose network, not the internet)
ENV AGENT_HOST=0.0.0.0 AGENT_PORT=8100
EXPOSE 8100
# build vectors if needed, then serve (python -m agent_api reads host/port/log level from the environment)
CMD ["sh", "-c", "python -m scripts.ingest_knowledge --if-needed && exec python -m agent_api"]
