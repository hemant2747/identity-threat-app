"""Vector store factory: VECTOR_BACKEND=json|mongo picks the implementation.

Application code only calls ``get_store("knowledge")`` and talks to the ``VectorStore``
protocol, so moving from JSON files in the repo to MongoDB is a .env change plus a re-ingest.
"""
from __future__ import annotations

from functools import lru_cache

from ..config import get_settings
from ..embeddings import fingerprint
from .base import EmbeddingMismatch, Hit, Record, VectorStore, match_filter, prefix_filter

__all__ = ["get_store", "get_mongo_db", "reset_stores", "Hit", "Record", "VectorStore", "EmbeddingMismatch",
           "match_filter", "prefix_filter"]


@lru_cache(maxsize=1)
def _client():
    from .mongo_store import mongo_client

    return mongo_client(get_settings().mongo_uri)


def get_mongo_db():
    """Shared MongoDB database handle (vector store, audit log, checkpoints use the same client)."""
    return _client()[get_settings().mongo_db]


_STORES: dict[str, VectorStore] = {}


def get_store(collection: str) -> VectorStore:
    if collection in _STORES:
        return _STORES[collection]
    s = get_settings()
    if s.vector_backend == "json":
        from .json_store import JsonVectorStore

        store: VectorStore = JsonVectorStore(collection, s.vector_dir, fingerprint(), s.embedding_dim)
    else:
        from .mongo_store import MongoVectorStore

        store = MongoVectorStore(collection, client=_client(), db=s.mongo_db, fingerprint=fingerprint(),
                                 dim=s.embedding_dim, mode=s.mongo_vector_mode, index_name=s.mongo_vector_index,
                                 filter_fields=s.filter_fields)
    _STORES[collection] = store
    return store


def reset_stores() -> None:
    _STORES.clear()
    _client.cache_clear()
