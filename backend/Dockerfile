# =============================================================================
# backend/Dockerfile - container image of the backend (public API gateway)
# Purpose : package the backend (package "app" + dev users) - small image, no AI libraries.
# Outcome : docker build -t a6-backend backend/
#           docker run -p 8000:8000 --env-file .env -e BACKEND_HOST=0.0.0.0 -e AGENT_URL=http://agent:8100 a6-backend
# Used by : docker-compose.yml (service "backend", profile "app").
# =============================================================================
FROM python:3.12-slim
WORKDIR /app
# no .pyc files, unbuffered logs
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
# dependencies first (cached between builds)
COPY pyproject.toml ./
COPY app app
RUN pip install --no-cache-dir .
# dev users for AUTH_MODE=dev (ENV=local only)
COPY data data
# never run as root
RUN useradd --create-home appuser && chown -R appuser /app
USER appuser
# listen on all interfaces inside the container
ENV BACKEND_HOST=0.0.0.0 BACKEND_PORT=8000
EXPOSE 8000
CMD ["python", "-m", "app"]
