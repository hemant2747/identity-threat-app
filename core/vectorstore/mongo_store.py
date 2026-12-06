"""MongoDB vector store - VECTOR_BACKEND=mongo.

One collection per logical index; document shape::

    {"_id": "rb-aitm#0", "text": "...", "metadata": {"type": "runbook", "techniques": ["T1557"], ...},
     "embedding": [0.012, -0.08, ...], "embedding_fp": "ollama:nomic-embed-text:768"}

MONGO_VECTOR_MODE
    atlas   ``$vectorSearch`` (HNSW, approximate). Works on MongoDB Atlas, on the local Docker image
            ``mongodb/mongodb-atlas-local`` (see docker-compose.yml), and on MongoDB 8.2+ with ``mongot``.
            Fields used in filters must be declared in the index (MONGO_FILTER_FIELDS); that is what lets
            the filter run *inside* the approximate search instead of after it.
    client  any MongoDB: MongoDB applies the metadata filter with ordinary indexes, Python computes exact
            cosine on the survivors. Good for development and small collections.
"""
from __future__ import annotations

import logging
import time
from typing import Iterator

import numpy as np

from .base import EmbeddingMismatch, Hit, Record, prefix_filter

log = logging.getLogger(__name__)


def mongo_client(uri: str):
    if uri.startswith("mongomock://"):  # unit tests without a server
        import mongomock

        return mongomock.MongoClient()
    from pymongo import MongoClient

    return MongoClient(uri, maxPoolSize=50, serverSelectionTimeoutMS=5000, retryWrites=True, appname="a6-itdr")


class MongoVectorStore:
    def __init__(self, collection: str, *, client, db: str, fingerprint: str, dim: int, mode: str = "atlas",
                 index_name: str = "vector_index", filter_fields: list[str] | None = None):
        self.collection = collection
        self.db = client[db]
        self.coll = self.db[collection]
        self.fingerprint, self.dim, self.mode = fingerprint, dim, mode
        self.index_name = index_name
        self.filter_fields = filter_fields or []
        self._indexes_ok = False

    # ------------------------------------------------------------------ setup
    def _check(self) -> None:
        doc = self.coll.find_one({"embedding_fp": {"$exists": True}}, {"embedding_fp": 1})
        if doc and doc["embedding_fp"] != self.fingerprint:
            raise EmbeddingMismatch(
                f"MongoDB collection '{self.collection}' holds vectors from '{doc['embedding_fp']}', the current config is "
                f"'{self.fingerprint}'. Rebuild it: python -m scripts.ingest_knowledge --force")

    @property
    def stored_fingerprint(self) -> str | None:
        doc = self.coll.find_one({"embedding_fp": {"$exists": True}}, {"embedding_fp": 1})
        return doc["embedding_fp"] if doc else None

    def ensure_indexes(self) -> None:
        """Idempotent: B-tree indexes for the filter fields, plus the vector search index in atlas mode."""
        if self._indexes_ok:
            return
        for f in self.filter_fields:
            self.coll.create_index(f"metadata.{f}")
        if self.mode == "atlas":
            from pymongo.operations import SearchIndexModel

            existing = {i["name"] for i in self.coll.list_search_indexes()}
            if self.index_name not in existing:
                fields = [{"type": "vector", "path": "embedding", "numDimensions": self.dim, "similarity": "cosine"}]
                fields += [{"type": "filter", "path": f"metadata.{f}"} for f in self.filter_fields]
                self.coll.create_search_index(SearchIndexModel(definition={"fields": fields}, name=self.index_name,
                                                               type="vectorSearch"))
            self._wait_queryable()
        self._indexes_ok = True

    def _wait_queryable(self, timeout_s: int = 120) -> None:
        deadline = time.time() + timeout_s
        while time.time() < deadline:
            idx = list(self.coll.list_search_indexes(self.index_name))
            if idx and idx[0].get("queryable"):
                return
            time.sleep(2)
        log.warning("vector index %s not queryable after %ss", self.index_name, timeout_s)

    # ------------------------------------------------------------------ writes
    def upsert(self, records: list[Record]) -> int:
        self._check()
        for r in records:
            if len(r.vector or []) != self.dim:
                raise EmbeddingMismatch(f"vector has {len(r.vector or [])} dims, EMBEDDING_DIM is {self.dim}")
            self.coll.replace_one({"_id": r.id}, {"_id": r.id, "text": r.text, "metadata": r.metadata,
                                                  "embedding": [float(x) for x in r.vector],
                                                  "embedding_fp": self.fingerprint}, upsert=True)
        if records and self.mode == "atlas" and not type(self.coll).__module__.startswith("mongomock"):
            self.ensure_indexes()
        return len(records)

    def delete(self, filter: dict) -> int:
        return self.coll.delete_many(prefix_filter(filter)).deleted_count

    def reset(self) -> None:
        self.coll.delete_many({})

    # ------------------------------------------------------------------ reads
    def search(self, vector: list[float], k: int, filter: dict | None = None) -> list[Hit]:
        self._check()
        mf = prefix_filter(filter)
        if self.mode == "atlas":
            stage = {"index": self.index_name, "path": "embedding", "queryVector": [float(x) for x in vector],
                     "numCandidates": max(20 * k, 100), "limit": k}
            if mf:
                stage["filter"] = mf
            pipeline = [{"$vectorSearch": stage},
                        {"$project": {"text": 1, "metadata": 1, "score": {"$meta": "vectorSearchScore"}}}]
            # vectorSearchScore for cosine is (1 + cos) / 2; convert back so both backends report cosine
            return [Hit(Record(str(d["_id"]), d["text"], d.get("metadata", {})), 2 * float(d["score"]) - 1)
                    for d in self.coll.aggregate(pipeline)]
        docs = list(self.coll.find(mf, {"text": 1, "metadata": 1, "embedding": 1}))
        if not docs:
            return []
        m = np.asarray([d["embedding"] for d in docs], dtype=np.float32)
        q = np.asarray(vector, dtype=np.float32)
        q /= np.linalg.norm(q) or 1.0
        scores = m @ q / (np.linalg.norm(m, axis=1) + 1e-9)
        top = np.argsort(-scores, kind="stable")[:k]
        return [Hit(Record(str(docs[i]["_id"]), docs[i]["text"], docs[i].get("metadata", {})), float(scores[i])) for i in top]

    def get(self, ids: list[str]) -> list[Record]:
        docs = {d["_id"]: d for d in self.coll.find({"_id": {"$in": ids}})}
        return [Record(str(docs[i]["_id"]), docs[i]["text"], docs[i].get("metadata", {}), docs[i].get("embedding"))
                for i in ids if i in docs]

    def iter_records(self, filter: dict | None = None) -> Iterator[Record]:
        for d in self.coll.find(prefix_filter(filter), {"text": 1, "metadata": 1}):
            yield Record(str(d["_id"]), d["text"], d.get("metadata", {}))

    def count(self, filter: dict | None = None) -> int:
        return self.coll.count_documents(prefix_filter(filter))
