"""Vector store contract shared by the JSON backend and the MongoDB backend.

The filter language is a *subset of MongoDB query syntax* so the exact same
filter dict works in three places:
    * the JSON store (evaluated in Python by ``match_filter``)
    * MongoDB ``find()`` (client mode)
    * MongoDB ``$vectorSearch.filter`` / Cosmos ``cosmosSearch.filter``
Supported: equality, $eq $ne $in $nin $lt $lte $gt $gte $exists, $and $or.
Array fields follow Mongo semantics: {"techniques": {"$in": ["T1557"]}}
matches when ANY element of the stored array is in the list.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Iterator, Protocol, runtime_checkable


@dataclass
class Record:
    id: str
    text: str
    metadata: dict[str, Any] = field(default_factory=dict)
    vector: list[float] | None = None


@dataclass
class Hit:
    record: Record
    score: float


@runtime_checkable
class VectorStore(Protocol):
    collection: str

    def upsert(self, records: list[Record]) -> int: ...
    def search(self, vector: list[float], k: int, filter: dict | None = None) -> list[Hit]: ...
    def get(self, ids: list[str]) -> list[Record]: ...
    def iter_records(self, filter: dict | None = None) -> Iterator[Record]: ...
    def delete(self, filter: dict) -> int: ...
    def count(self, filter: dict | None = None) -> int: ...
    def reset(self) -> None: ...  # drop everything, adopt the current embedding fingerprint


class EmbeddingMismatch(RuntimeError):
    """Raised when an index was built with a different embedding model."""


# --------------------------------------------------------------------------- #
# Filter evaluation (Python side)                                              #
# --------------------------------------------------------------------------- #
def _cmp(stored: Any, op: str, arg: Any) -> bool:
    values = stored if isinstance(stored, list) else [stored]
    if op == "$eq":
        return any(v == arg for v in values) or stored == arg
    if op == "$ne":
        return not _cmp(stored, "$eq", arg)
    if op == "$in":
        return any(v in arg for v in values)
    if op == "$nin":
        return not any(v in arg for v in values)
    if op == "$exists":
        return (stored is not None) == bool(arg)
    try:
        if op == "$lt":
            return any(v is not None and v < arg for v in values)
        if op == "$lte":
            return any(v is not None and v <= arg for v in values)
        if op == "$gt":
            return any(v is not None and v > arg for v in values)
        if op == "$gte":
            return any(v is not None and v >= arg for v in values)
    except TypeError:
        return False
    raise ValueError(f"unsupported filter operator {op}")


def match_filter(meta: dict[str, Any], flt: dict | None) -> bool:
    if not flt:
        return True
    for key, cond in flt.items():
        if key == "$and":
            if not all(match_filter(meta, c) for c in cond):
                return False
        elif key == "$or":
            if not any(match_filter(meta, c) for c in cond):
                return False
        else:
            stored = meta.get(key)
            if isinstance(cond, dict) and cond and all(k.startswith("$") for k in cond):
                if not all(_cmp(stored, op, arg) for op, arg in cond.items()):
                    return False
            elif not _cmp(stored, "$eq", cond):
                return False
    return True


def prefix_filter(flt: dict | None, prefix: str = "metadata.") -> dict:
    """Rewrite {"type": "runbook"} -> {"metadata.type": "runbook"} for MongoDB."""
    if not flt:
        return {}
    out: dict[str, Any] = {}
    for k, v in flt.items():
        if k in ("$and", "$or"):
            out[k] = [prefix_filter(c, prefix) for c in v]
        else:
            out[prefix + k] = v
    return out
