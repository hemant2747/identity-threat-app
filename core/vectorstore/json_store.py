"""JSON vector store: each collection is one plain JSON file inside the repository.

    data/vectors/<collection>.json
    {"manifest": {"collection": "knowledge", "fingerprint": "hash:feature-hash-v1:384", "dim": 384,
                  "count": 57, "version": 3, "updated": "2026-12-06T08:30:00+00:00"},
     "records": [
      {"id": "rb-aitm#0", "text": "...", "metadata": {"type": "runbook", ...}, "embedding": [0.0123, ...]},
      ...
     ]}

Why a JSON file:
* zero infrastructure - clone the repo and the knowledge base is already there;
* reviewable - one record per line, so a changed runbook shows up as a small diff in a merge request;
* exact search - brute-force cosine over a NumPy matrix is exact (recall 1.0) and takes well under
  a millisecond for hundreds of records, and a few milliseconds for tens of thousands.
  Beyond ~100k records switch to VECTOR_BACKEND=mongo; nothing else changes.

Writes are atomic (write a temp file, then ``os.replace``), so a crash never leaves a half-written
file. One process writes at a time; for several writers use the MongoDB backend.
"""
from __future__ import annotations

import json
import os
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator

import numpy as np

from .base import EmbeddingMismatch, Hit, Record, match_filter


class JsonVectorStore:
    def __init__(self, collection: str, directory: Path, fingerprint: str, dim: int):
        self.collection = collection
        self.path = Path(directory) / f"{collection}.json"
        self.fingerprint, self.dim = fingerprint, dim
        self._lock = threading.RLock()
        self._records: list[Record] = []
        self._index: dict[str, int] = {}
        self._matrix = np.zeros((0, dim), dtype=np.float32)
        self._stored_fp: str | None = None
        self._version = 0
        self._load()

    # ------------------------------------------------------------------ io
    def _load(self) -> None:
        if not self.path.exists():
            return
        data = json.loads(self.path.read_text(encoding="utf-8"))
        man = data.get("manifest", {})
        self._stored_fp = man.get("fingerprint")
        self._version = int(man.get("version", 0))
        self._records = [Record(r["id"], r["text"], r.get("metadata", {}), r.get("embedding")) for r in data.get("records", [])]
        self._rebuild()

    def _rebuild(self) -> None:
        self._index = {r.id: i for i, r in enumerate(self._records)}
        vecs = [r.vector for r in self._records]
        self._matrix = np.asarray(vecs, dtype=np.float32) if vecs else np.zeros((0, self.dim), dtype=np.float32)

    def _check(self) -> None:
        if self._stored_fp and self._stored_fp != self.fingerprint:
            raise EmbeddingMismatch(
                f"{self.path.name} was built with embeddings '{self._stored_fp}' but the current config is "
                f"'{self.fingerprint}'. Rebuild it: python -m scripts.ingest_knowledge --force")

    def _save(self) -> None:
        self._version += 1
        manifest = {"collection": self.collection, "fingerprint": self.fingerprint, "dim": self.dim,
                    "count": len(self._records), "version": self._version,
                    "updated": datetime.now(timezone.utc).isoformat(timespec="seconds")}
        lines = [json.dumps({"id": r.id, "text": r.text, "metadata": r.metadata,
                             "embedding": [round(float(x), 6) for x in (r.vector or [])]}, ensure_ascii=False)
                 for r in self._records]
        body = '{"manifest": ' + json.dumps(manifest) + ',\n "records": [\n  ' + ",\n  ".join(lines) + "\n ]}\n"
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".json.tmp")
        tmp.write_text(body, encoding="utf-8")
        os.replace(tmp, self.path)  # atomic on Windows and POSIX
        self._stored_fp = self.fingerprint

    # ------------------------------------------------------------------ writes
    def upsert(self, records: list[Record]) -> int:
        with self._lock:
            self._check()
            for r in records:
                if len(r.vector or []) != self.dim:
                    raise EmbeddingMismatch(f"vector has {len(r.vector or [])} dims, EMBEDDING_DIM is {self.dim}")
                if r.id in self._index:
                    self._records[self._index[r.id]] = r
                else:
                    self._index[r.id] = len(self._records)
                    self._records.append(r)
            self._rebuild()
            self._save()
            return len(records)

    def delete(self, filter: dict) -> int:
        with self._lock:
            keep = [r for r in self._records if not match_filter(r.metadata, filter)]
            n = len(self._records) - len(keep)
            if n:
                self._records = keep
                self._rebuild()
                self._save()
            return n

    def reset(self) -> None:
        with self._lock:
            self._records, self._stored_fp = [], None
            self._rebuild()
            self._save()

    # ------------------------------------------------------------------ reads
    def search(self, vector: list[float], k: int, filter: dict | None = None) -> list[Hit]:
        with self._lock:
            self._check()
            if not self._records:
                return []
            q = np.asarray(vector, dtype=np.float32)
            q /= np.linalg.norm(q) or 1.0
            scores = self._matrix @ q  # vectors are stored L2-normalised: dot product == cosine
            if filter:
                mask = np.fromiter((match_filter(r.metadata, filter) for r in self._records), bool, len(self._records))
                scores = np.where(mask, scores, -np.inf)
            order = np.argsort(-scores, kind="stable")[:k]
            return [Hit(self._records[i], float(scores[i])) for i in order if np.isfinite(scores[i])]

    def get(self, ids: list[str]) -> list[Record]:
        return [self._records[self._index[i]] for i in ids if i in self._index]

    def iter_records(self, filter: dict | None = None) -> Iterator[Record]:
        for r in list(self._records):
            if match_filter(r.metadata, filter):
                yield r

    def count(self, filter: dict | None = None) -> int:
        return sum(1 for _ in self.iter_records(filter)) if filter else len(self._records)

    @property
    def stored_fingerprint(self) -> str | None:
        return self._stored_fp
