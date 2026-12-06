"""Platform layer: configuration, model and embedding factories, vector stores, audit, guardrails."""
from __future__ import annotations


def reset_all() -> None:
    """Forget every cached singleton. Call after changing environment variables (tests, notebooks)."""
    from . import checkpoint, config, embeddings, llm, vectorstore

    config.get_settings.cache_clear()
    embeddings.get_embeddings.cache_clear()
    llm.reset_models()
    vectorstore.reset_stores()
    checkpoint.reset_checkpointer()
