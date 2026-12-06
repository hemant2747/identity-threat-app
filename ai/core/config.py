"""core/config.py - every setting of the AI agent service, read from environment variables and .env.

Purpose
    One typed place for configuration. Nothing else in the code base reads os.environ; every
    module calls get_settings(). The switches you will use most:

        LLM_PROVIDER        fake | ollama | openai | azure_openai | anthropic | openai_compatible
        EMBEDDING_PROVIDER  hash | ollama | openai | azure_openai | sentence_transformers
        VECTOR_BACKEND      json (files in data/vectors/) | mongo (MongoDB vector search)
        CHECKPOINTER        memory | sqlite | mongo       (where paused approvals live)
        AUDIT_BACKEND       file | mongo                  (hash-chained audit log)

Outcome
    get_settings() returns one cached Settings object. Invalid values (LLM_PROVIDER=olama) or
    missing keys (LLM_PROVIDER=openai without LLM_API_KEY) fail at start-up with a clear message.
    Load order, highest wins: real environment variables > ai/.env (optional override) > the shared
    .env at the repository root > defaults written below. Variables meant for the backend or the
    frontend are ignored here (extra="ignore").

Used by
    Almost every module: core/llm.py, core/embeddings.py, core/vectorstore/__init__.py, core/audit.py,
    core/checkpoint.py, core/guardrails.py, core/telemetry.py, core/logs.py, agent_api/*.py,
    itdr/graph.py, itdr/knowledge.py, itdr/response.py, itdr/evaluate.py, scripts/*.py.

Uses
    pydantic-settings (reads .env), the .env file at the repository root (shared by ai/, backend/ and
    frontend/). Paths in this service's comments (core/..., itdr/...) are relative to ai/.

Tested by
    tests/test_platform.py::test_provider_switches_validate_at_startup and every test (via tests/conftest.py).
"""
from __future__ import annotations  # allow "str | None" style annotations on Python 3.10

from functools import lru_cache  # caches get_settings() so .env is parsed once per process
from pathlib import Path  # file-system paths that work on Windows and Linux
from typing import Literal  # restricts a setting to a fixed set of allowed strings

from pydantic import field_validator, model_validator  # hooks that clean or check values after loading
from pydantic_settings import BaseSettings, SettingsConfigDict  # loads fields from env vars and .env

ROOT = Path(__file__).resolve().parent.parent  # the ai/ service folder (core/config.py -> core -> ai)
REPO_ROOT = ROOT.parent  # the repository root, where the shared .env lives


class Settings(BaseSettings):
    """All settings. Each field name maps to an UPPER_CASE environment variable (llm_provider -> LLM_PROVIDER)."""

    # shared repo .env first, then an optional ai/.env that overrides it; unknown variables are ignored
    model_config = SettingsConfigDict(env_file=(REPO_ROOT / ".env", ROOT / ".env"), env_file_encoding="utf-8",
                                      extra="ignore")

    # ------------------------------------------------------------------ runtime
    env: Literal["local", "dev", "staging", "prod"] = "local"  # dev tokens (/auth/dev-token) only work in "local"
    log_level: str = "INFO"  # Python logging level of the agent service (core/logs.py)
    data_dir: Path = ROOT / "data"  # knowledge markdown, audit log, sqlite checkpoints live here (ai/data)
    # how often (seconds) the agent service checks that data_dir is complete and recreates it from ai/seed/ if it was
    # deleted (agent_api/datawatch.py); it is also checked before every request. 0 = only at start-up and on requests
    folder_check_seconds: float = 5.0

    # ------------------------------------------------------------------ chat model (core/llm.py)
    llm_provider: Literal["fake", "ollama", "openai", "azure_openai", "anthropic", "openai_compatible"] = "fake"
    llm_model: str = "qwen3:8b"  # model name: Ollama tag, OpenAI/Anthropic model id, or the local server's model name
    llm_temperature: float = 0.0  # 0 = most deterministic answers (best for security summaries)
    llm_max_tokens: int = 800  # upper bound on the length of one model answer
    llm_timeout_s: float = 120.0  # seconds before a model call is abandoned
    llm_api_key: str = ""  # API key for openai / anthropic / azure_openai (empty for fake and ollama)
    llm_base_url: str = ""  # openai_compatible only: e.g. http://localhost:1234/v1 (LM Studio), :8000/v1 (vLLM)
    ollama_base_url: str = "http://localhost:11434"  # where Ollama listens (chat and embeddings)
    azure_openai_endpoint: str = ""  # https://<resource>.openai.azure.com
    azure_openai_deployment: str = ""  # Azure chat deployment name (falls back to llm_model when empty)
    azure_openai_api_version: str = "2024-10-21"  # Azure OpenAI REST API version
    azure_use_entra_auth: bool = False  # True = managed identity / az login instead of an API key

    # ------------------------------------------------------------------ embeddings (core/embeddings.py)
    embedding_provider: Literal["hash", "ollama", "openai", "azure_openai", "sentence_transformers"] = "hash"
    embedding_model: str = "nomic-embed-text"  # embedding model or Azure embedding deployment name
    embedding_dim: int = 384  # vector size; must match the model (nomic-embed-text 768, text-embedding-3-small 1536)
    embedding_api_key: str = ""  # optional separate key for embeddings; empty = reuse llm_api_key
    embedding_batch_size: int = 32  # texts sent per embedding request (fewer round trips)

    # ------------------------------------------------------------------ vector store (core/vectorstore/)
    vector_backend: Literal["json", "mongo"] = "json"  # json = files in the repo; mongo = MongoDB collections
    vector_dir: Path = ROOT / "data" / "vectors"  # json backend: one <collection>.json file per collection
    mongo_uri: str = "mongodb://localhost:27017/?directConnection=true"  # MongoDB connection string
    mongo_db: str = "itdr"  # database name for vectors, audit and checkpoints
    # atlas  -> $vectorSearch (MongoDB Atlas, the mongodb-atlas-local Docker image, MongoDB 8.2+ with mongot)
    # client -> any MongoDB: metadata filter in MongoDB, exact cosine in Python (fine for small collections)
    mongo_vector_mode: Literal["atlas", "client"] = "atlas"
    mongo_vector_index: str = "vector_index"  # name of the Atlas vector search index
    mongo_filter_fields: str = "type,techniques,signals,source,risk_level"  # metadata fields usable as filters
    retrieval_top_k: int = 4  # how many knowledge chunks the playbook agent returns per incident

    # ------------------------------------------------------------------ state, audit, safety
    checkpointer: Literal["memory", "sqlite", "mongo"] = "memory"  # LangGraph checkpointer (core/checkpoint.py)
    audit_backend: Literal["file", "mongo"] = "file"  # hash-chained audit log destination (core/audit.py)
    injection_threshold: float = 0.5  # prompt-injection score at or above which text is flagged (core/guardrails.py)

    # ------------------------------------------------------------------ agent service (agent_api/)
    agent_host: str = "127.0.0.1"  # bind address; loopback = only processes on this machine can call it
    agent_port: int = 8100  # port of the agent service (the backend's AGENT_URL points here)
    agent_service_token: str = ""  # shared secret: the backend sends it in X-Service-Token on every call
    agent_workers: int = 2  # background threads that run response graphs (LLM calls) in parallel

    # ------------------------------------------------------------------ ITDR behaviour (itdr/)
    itdr_dry_run: bool = True  # True = record the Graph/Okta call instead of making it (itdr/response.py)
    itdr_action_scope: str = "contoso-test"  # the only tenant the executor may act on (itdr/response.py)
    itdr_seed: int = 7  # random seed of the synthetic tenant generator (itdr/generator.py)
    itdr_memory: bool = True  # store closed incidents in the vector store for similarity search (itdr/knowledge.py)

    # ------------------------------------------------------------------ observability (core/telemetry.py)
    otel_endpoint: str = ""  # OTLP gRPC endpoint for traces, e.g. http://localhost:4317; empty = off
    service_name: str = "a6-itdr"  # service name shown in traces

    @field_validator("data_dir", "vector_dir")  # run for these two fields after they are read
    @classmethod
    def _anchor_relative_paths(cls, v: Path) -> Path:
        """DATA_DIR=data works from any working directory: relative paths are relative to the repo root."""
        return v if v.is_absolute() else ROOT / v  # absolute paths are kept; relative ones are anchored at ROOT

    @model_validator(mode="after")  # run once all fields are loaded, so fields can be checked together
    def _check_provider_settings(self) -> "Settings":
        """Fail fast when a provider is selected without the settings it needs."""
        if self.llm_provider in ("openai", "anthropic") and not self.llm_api_key:  # hosted APIs need a key
            raise ValueError(f"LLM_PROVIDER={self.llm_provider} needs LLM_API_KEY")  # message names the missing setting
        if self.llm_provider == "azure_openai":  # Azure needs an endpoint and either a key or Entra auth
            if not self.azure_openai_endpoint:  # no endpoint
                raise ValueError("LLM_PROVIDER=azure_openai needs AZURE_OPENAI_ENDPOINT")  # stop at start-up
            if not (self.llm_api_key or self.azure_use_entra_auth):  # neither key nor Entra auth
                raise ValueError("azure_openai needs LLM_API_KEY or AZURE_USE_ENTRA_AUTH=true")  # stop at start-up
        if self.llm_provider == "openai_compatible" and not self.llm_base_url:  # local server needs its URL
            raise ValueError("LLM_PROVIDER=openai_compatible needs LLM_BASE_URL")  # stop at start-up
        if self.env != "local" and len(self.agent_service_token) < 16:  # shared environments need a real secret
            raise ValueError("AGENT_SERVICE_TOKEN must be set (16+ characters) outside ENV=local")  # stop at start-up
        return self  # validators must return the (possibly modified) object

    # ------------------------------------------------------------------ helpers
    @property
    def filter_fields(self) -> list[str]:
        """MONGO_FILTER_FIELDS as a list: 'type,techniques' -> ['type', 'techniques'] (used by the Mongo store)."""
        return [f.strip() for f in self.mongo_filter_fields.split(",") if f.strip()]  # trimmed, empty entries dropped

    @property
    def embedding_key(self) -> str:
        """The key used for embedding APIs: EMBEDDING_API_KEY if set, otherwise LLM_API_KEY."""
        return self.embedding_api_key or self.llm_api_key  # fallback to the chat key

    @property
    def is_offline(self) -> bool:
        """True when nothing needs the network: fake model, hash embeddings, JSON vectors."""
        # all three offline
        return self.llm_provider == "fake" and self.embedding_provider == "hash" and self.vector_backend == "json"

    def describe(self) -> dict:
        """Safe summary for /ready and scripts/doctor.py. Never includes secrets (only whether a key is set)."""
        # model name to display
        model = {"fake": "heuristic", "azure_openai": self.azure_openai_deployment or self.llm_model}.get(self.llm_provider,
                                                                                                    self.llm_model)
        return {"llm": f"{self.llm_provider}:{model}",  # Azure shows the deployment name actually called
                "embeddings": f"{self.embedding_provider}:"
                              f"{self.embedding_model if self.embedding_provider != 'hash' else 'feature-hash'}:{self.embedding_dim}",
                "vector_backend": self.vector_backend + (f":{self.mongo_vector_mode}" if self.vector_backend == "mongo" else ""),
                "checkpointer": self.checkpointer, "audit": self.audit_backend,
                "api_key_set": bool(self.llm_api_key), "dry_run": self.itdr_dry_run,
                "service_token_set": bool(self.agent_service_token)}  # whether the backend secret is configured


@lru_cache(maxsize=1)  # build Settings once; later calls return the same object (cleared by core.reset_all())
def get_settings() -> Settings:
    """The one way the rest of the code reads configuration."""
    return Settings()  # reads environment variables and .env, validates, returns the object
