"""Append-only, hash-chained audit log (file or MongoDB backend).

Each entry stores ``prev_hash`` and ``hash = sha256(prev_hash || canonical_json(entry))``.
Changing or deleting any historical entry breaks every hash after it, so
``verify()`` can prove the log was not edited. This is the same idea as a
blockchain without the consensus - which is all an auditor needs.

Production hardening (see the book's security chapter):
* ship entries to WORM storage (Azure immutable blob / S3 Object Lock)
* periodically anchor the head hash somewhere the app cannot write (a ticket,
  a separate account, an RFC 3161 timestamping service)
* never log raw prompts with PII - log IDs and hashes; keep content separately
  under a shorter retention policy.
"""
from __future__ import annotations

import hashlib
import json
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from .config import get_settings

GENESIS = "0" * 64


def canonical(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str, ensure_ascii=False)


def sha256(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


class AuditLog:
    def __init__(self, stream: str):
        self.stream = stream
        self.s = get_settings()
        self._lock = threading.Lock()
        if self.s.audit_backend == "mongo":
            from .vectorstore import get_mongo_db

            self.coll = get_mongo_db()[f"audit_{stream}"]
            self.coll.create_index("seq", unique=True)  # unique seq = no forked chains
            self.path = None
        else:
            self.coll = None
            self.path = Path(self.s.data_dir) / "audit" / f"{stream}.jsonl"
            self.path.parent.mkdir(parents=True, exist_ok=True)

    def _tail(self) -> tuple[int, str]:
        if self.coll is not None:
            last = self.coll.find_one(sort=[("seq", -1)])
            return (last["seq"], last["hash"]) if last else (0, GENESIS)
        if not self.path.exists():
            return 0, GENESIS
        last_line = ""
        with open(self.path, "rb") as fh:
            for line in fh:
                if line.strip():
                    last_line = line.decode()
        if not last_line:
            return 0, GENESIS
        d = json.loads(last_line)
        return d["seq"], d["hash"]

    def append(self, event_type: str, payload: dict[str, Any], actor: str = "system") -> dict:
        with self._lock:
            seq, prev = self._tail()
            entry = {
                "seq": seq + 1,
                "ts": datetime.now(timezone.utc).isoformat(),
                "stream": self.stream,
                "type": event_type,
                "actor": actor,
                "payload": payload,
                "prev_hash": prev,
            }
            entry["hash"] = sha256(prev + canonical(entry))
            if self.coll is not None:
                self.coll.insert_one(dict(entry))
            else:
                with open(self.path, "a", encoding="utf-8") as fh:
                    fh.write(canonical(entry) + "\n")
            return entry

    def entries(self) -> Iterator[dict]:
        if self.coll is not None:
            for d in self.coll.find({}, {"_id": 0}).sort("seq", 1):
                yield d
        elif self.path.exists():
            with open(self.path, encoding="utf-8") as fh:
                for line in fh:
                    if line.strip():
                        yield json.loads(line)

    def verify(self) -> tuple[bool, int | None]:
        """Return (ok, first_bad_seq)."""
        prev = GENESIS
        for e in self.entries():
            body = {k: v for k, v in e.items() if k != "hash"}
            if e["prev_hash"] != prev or sha256(prev + canonical(body)) != e["hash"]:
                return False, e["seq"]
            prev = e["hash"]
        return True, None
