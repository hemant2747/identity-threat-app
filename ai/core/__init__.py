"""core/ - the platform layer shared by the ITDR agents.

Purpose
    Holds everything that is not specific to identity security: configuration (config.py), the chat-model
    factory (llm.py), embeddings (embeddings.py), vector stores (vectorstore/), the audit log (audit.py),
    LangGraph checkpointers (checkpoint.py), guardrails (guardrails.py), telemetry (telemetry.py),
    markdown chunking (chunking.py), text helpers (text.py), log format (logs.py) and the data/ bootstrap
    (bootstrap.py: recreates ai/data/ from ai/seed/ and keeps the knowledge vectors current).

Outcome
    reset_all() clears every cached singleton so new environment variables take effect without
    restarting Python.

Used by
    tests/conftest.py, tests/test_platform.py, tests/test_knowledge.py (they switch backends at runtime).
"""
from __future__ import annotations  # postponed annotations (Python 3.10 compatible typing)


def reset_all() -> None:
    """Forget every cached singleton. Call after changing environment variables (tests, notebooks)."""
    # imported inside the function so importing "core" stays cheap and free of circular imports
    from . import checkpoint, config, embeddings, llm, vectorstore

    config.get_settings.cache_clear()  # next get_settings() re-reads env vars and .env
    embeddings.get_embeddings.cache_clear()  # next get_embeddings() builds the provider from the new settings
    llm.reset_models()  # drop cached chat models (provider or model may have changed)
    vectorstore.reset_stores()  # drop cached store objects and the MongoDB client (backend may have changed)
    checkpoint.reset_checkpointer()  # next graph build gets a checkpointer for the new CHECKPOINTER value
