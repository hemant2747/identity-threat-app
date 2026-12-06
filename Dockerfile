# =============================================================================
# Dockerfile - container image for the API
# Purpose : package the service with every provider extra, run as a non-root user.
# Outcome : docker build -t a6-itdr . && docker run -p 8000:8000 --env-file .env a6-itdr
# Used by : docker-compose.yml (profile "api"); a starting point for Kubernetes / Azure Container Apps.
# =============================================================================
# small official Python image
FROM python:3.12-slim
WORKDIR /app
# no .pyc files, unbuffered logs (visible immediately in docker logs)
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
# copy the package metadata and source first, so dependency installation is cached between builds
COPY pyproject.toml README.md ./
COPY core core
COPY itdr itdr
COPY app app
COPY scripts scripts
# install the app with every provider extra (the active one is chosen at runtime by .env)
RUN pip install --no-cache-dir ".[ollama,openai,anthropic,mongo,sqlite]"
# knowledge base, prebuilt JSON vectors and dev users
COPY data data
# never run as root inside the container
RUN useradd --create-home appuser && chown -R appuser /app
USER appuser
EXPOSE 8000
# serve the FastAPI app on all interfaces
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
