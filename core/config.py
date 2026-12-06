"""All configuration in one place, read from the environment and .env.

Nothing else in the code base reads ``os.environ``. Every module asks for
``get_settings()``, so the full list of things you can switch lives here:

    LLM_PROVIDER        fake | ollama | openai | azure_openai | anthropic | openai_compatible
    EMBEDDING_PROVIDER  hash | ollama | openai | azure_openai | sentence_transformers
    VECTOR_BACKEND      json (files in data/vectors/) | mongo (MongoDB vector search)
    CHECKPOINTER        memory | sqlite | mongo       (where paused approvals live)
    AUDIT_BACKEND       file | mongo                  (hash-chained audit log)

Load order (highest wins): real environment variables > .env file > defaults below.
A typo such as ``LLM_PROVIDER=olama`` fails at start-up with a clear error.
"""
from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

ROOT = Path(__file__).resolve().parent.parent


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=ROOT / ".env", env_file_encoding="utf-8", extra="ignore")

    # ------------------------------------------------------------------ runtime
    env: Literal["local", "dev", "staging", "prod"] = "local"
    log_level: str = "INFO"
    data_dir: Path = ROOT / "data"

    # ------------------------------------------------------------------ chat model
    llm_provider: Literal["fake", "ollama", "openai", "azure_openai", "anthropic", "openai_compatible"] = "fake"
    llm_model: str = "qwen3:8b"            # ollama tag, OpenAI model, Anthropic model, or server model name
    llm_temperature: float = 0.0
    llm_max_tokens: int = 800
    llm_timeout_s: float = 120.0
    llm_api_key: str = ""                  # OpenAI / Anthropic / Azure key (leave empty for fake and ollama)
    llm_base_url: str = ""                 # openai_compatible: http://localhost:8000/v1 (vLLM, LM Studio, llama.cpp)
    ollama_base_url: str = "http://localhost:11434"
    azure_openai_endpoint: str = ""        # https://<resource>.openai.azure.com
    azure_openai_deployment: str = ""      # chat deployment name
    azure_openai_api_version: str = "2024-10-21"
    azure_use_entra_auth: bool = False     # managed identity / az login instead of an API key

    # ------------------------------------------------------------------ embeddings
    embedding_provider: Literal["hash", "ollama", "openai", "azure_openai", "sentence_transformers"] = "hash"
    embedding_model: str = "nomic-embed-text"
    embedding_dim: int = 384               # must match the model: nomic-embed-text 768, text-embedding-3-small 1536 (or less)
    embedding_api_key: str = ""            # empty = reuse LLM_API_KEY
    embedding_batch_size: int = 32

    # ------------------------------------------------------------------ vector store
    vector_backend: Literal["json", "mongo"] = "json"
    vector_dir: Path = ROOT / "data" / "vectors"   # json backend: one <collection>.json file per collection
    mongo_uri: str = "mongodb://localhost:27017/?directConnection=true"
    mongo_db: str = "itdr"
    # atlas  -> $vectorSearch (MongoDB Atlas, mongodb-atlas-local Docker image, Community 8.2+ with mongot)
    # client -> any MongoDB: metadata filter in MongoDB, exact cosine in Python (fine for small collections)
    mongo_vector_mode: Literal["atlas", "client"] = "atlas"
    mongo_vector_index: str = "vector_index"
    mongo_filter_fields: str = "type,techniques,signals,source,risk_level"
    retrieval_top_k: int = 4

    # ------------------------------------------------------------------ state, audit, safety
    checkpointer: Literal["memory", "sqlite", "mongo"] = "memory"
    audit_backend: Literal["file", "mongo"] = "file"
    injection_threshold: float = 0.5

    # ------------------------------------------------------------------ API / auth
    auth_mode: Literal["dev", "entra"] = "dev"
    jwt_secret: str = "change-me-local-only-32-bytes-minimum!!"
    entra_tenant_id: str = ""
    entra_audience: str = ""

    # ------------------------------------------------------------------ ITDR
    itdr_dry_run: bool = True              # record the Graph/Okta call instead of making it
    itdr_action_scope: str = "contoso-test"  # the only tenant the executor may act on
    itdr_seed: int = 7
    itdr_memory: bool = True               # store closed incidents in the vector store for similarity search

    # ------------------------------------------------------------------ observability
    otel_endpoint: str = ""
    service_name: str = "a6-itdr"

    @field_validator("data_dir", "vector_dir")
    @classmethod
    def _anchor_relative_paths(cls, v: Path) -> Path:
        """DATA_DIR=data works from any working directory: relative paths are relative to the repo root."""
        return v if v.is_absolute() else ROOT / v

    @model_validator(mode="after")
    def _check_provider_settings(self) -> "Settings":
        if self.llm_provider in ("openai", "anthropic") and not self.llm_api_key:
            raise ValueError(f"LLM_PROVIDER={self.llm_provider} needs LLM_API_KEY")
        if self.llm_provider == "azure_openai":
            if not self.azure_openai_endpoint:
                raise ValueError("LLM_PROVIDER=azure_openai needs AZURE_OPENAI_ENDPOINT")
            if not (self.llm_api_key or self.azure_use_entra_auth):
                raise ValueError("azure_openai needs LLM_API_KEY or AZURE_USE_ENTRA_AUTH=true")
        if self.llm_provider == "openai_compatible" and not self.llm_base_url:
            raise ValueError("LLM_PROVIDER=openai_compatible needs LLM_BASE_URL")
        return self

    # ------------------------------------------------------------------ helpers
    @property
    def filter_fields(self) -> list[str]:
        return [f.strip() for f in self.mongo_filter_fields.split(",") if f.strip()]

    @property
    def embedding_key(self) -> str:
        return self.embedding_api_key or self.llm_api_key

    @property
    def is_offline(self) -> bool:
        return self.llm_provider == "fake" and self.embedding_provider == "hash" and self.vector_backend == "json"

    def describe(self) -> dict:
        """Safe summary for /ready and the doctor script (never includes secrets)."""
        return {"llm": f"{self.llm_provider}:{self.llm_model if self.llm_provider != 'fake' else 'heuristic'}",
                "embeddings": f"{self.embedding_provider}:{self.embedding_model if self.embedding_provider != 'hash' else 'feature-hash'}:{self.embedding_dim}",
                "vector_backend": self.vector_backend + (f":{self.mongo_vector_mode}" if self.vector_backend == "mongo" else ""),
                "checkpointer": self.checkpointer, "audit": self.audit_backend,
                "api_key_set": bool(self.llm_api_key), "dry_run": self.itdr_dry_run}


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
