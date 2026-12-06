"""core/audit.py - append-only, hash-chained audit log (AUDIT_BACKEND=file|mongo).

Purpose
    Record every security-relevant step (incident created, plan, automatic action, human approval,
    executed action, incident closed) so that later tampering is detectable.

    Each entry stores prev_hash and hash = sha256(prev_hash + canonical_json(entry)). Changing or
    deleting any historical entry breaks every hash after it, so verify() can prove the log was not
    edited - a blockchain without the consensus, which is all an auditor needs.

Outcome
    AuditLog("a6").append(type, payload, actor) -> the stored entry (seq, ts, type, actor, payload, hashes)
    AuditLog("a6").verify()                     -> (True, None) or (False, first_bad_seq)
    file backend:  data/audit/<stream>.jsonl (one JSON entry per line)
    mongo backend: collection audit_<stream> in MONGO_DB, unique index on seq

Production hardening (not in this repo)
    ship entries to WORM storage (Azure immutable blob / S3 Object Lock); periodically anchor the head
    hash somewhere the application cannot write; log IDs and hashes, not raw personal data.

Used by
    itdr/graph.py (module-level `audit = AuditLog("a6")`), scripts/demo.py (verify), tests.

Uses
    core/config.py (AUDIT_BACKEND, DATA_DIR), core/vectorstore (get_mongo_db for the mongo backend).
"""
from __future__ import annotations  # postponed annotations

import hashlib  # sha256
import json  # canonical serialisation
import threading  # lock so concurrent appends in one process cannot fork the chain
from datetime import datetime, timezone  # UTC timestamps
from pathlib import Path  # file backend path
from typing import Any, Iterator  # type hints

from .config import get_settings  # AUDIT_BACKEND, DATA_DIR

GENESIS = "0" * 64  # the "previous hash" of the very first entry


def canonical(obj: Any) -> str:
    """Deterministic JSON: sorted keys, no spaces. The same entry always gives the same string (and hash)."""
    # sorted keys, compact separators, non-JSON values as strings
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str, ensure_ascii=False)


def sha256(s: str) -> str:
    """Hex SHA-256 of a string."""
    return hashlib.sha256(s.encode("utf-8")).hexdigest()  # 64 hex characters


class AuditLog:
    """One named stream of hash-chained entries (A6 uses the stream "a6")."""

    def __init__(self, stream: str):  # stream = log name, e.g. 'a6'
        self.stream = stream  # stream name: file name or collection suffix
        self.s = get_settings()  # settings at construction time
        self._lock = threading.Lock()  # serialises append() within this process
        if self.s.audit_backend == "mongo":  # MongoDB backend selected
            from .vectorstore import get_mongo_db  # shared MongoDB client (imported lazily)

            self.coll = get_mongo_db()[f"audit_{stream}"]  # e.g. collection "audit_a6"
            self.coll.create_index("seq", unique=True)  # a unique sequence number = no forked chains
            self.path = None  # not used in mongo mode
        else:
            self.coll = None  # not used in file mode
            self.path = Path(self.s.data_dir) / "audit" / f"{stream}.jsonl"  # e.g. data/audit/a6.jsonl
            self.path.parent.mkdir(parents=True, exist_ok=True)  # create data/audit/ if needed

    def _tail(self) -> tuple[int, str]:
        """(sequence number, hash) of the last entry, or (0, GENESIS) for an empty log."""
        if self.coll is not None:  # mongo: highest seq
            last = self.coll.find_one(sort=[("seq", -1)])  # entry with the highest seq
            return (last["seq"], last["hash"]) if last else (0, GENESIS)  # its seq and hash, or the genesis values
        if not self.path.exists():  # file: no file yet means empty log
            return 0, GENESIS  # empty log
        last_line = ""  # last non-empty line seen
        with open(self.path, "rb") as fh:  # read all lines, keep the last non-empty one
            for line in fh:  # scan the file
                if line.strip():  # ignore blank lines
                    last_line = line.decode()  # keep the latest
        if not last_line:  # file has only blank lines
            return 0, GENESIS  # treat as empty
        d = json.loads(last_line)  # parse the last entry
        return d["seq"], d["hash"]  # where the chain ends

    def append(self, event_type: str, payload: dict[str, Any], actor: str = "system") -> dict:
        """Add one entry chained to the previous one; returns the stored entry."""
        with self._lock:  # read tail + write must not interleave with another append
            seq, prev = self._tail()  # where the chain currently ends
            entry = {
                "seq": seq + 1,  # next sequence number
                "ts": datetime.now(timezone.utc).isoformat(),  # when (UTC)
                "stream": self.stream,  # which log
                "type": event_type,  # e.g. "a6.incident", "a6.approval"
                "actor": actor,  # "system" or the approving admin (from the token)
                "payload": payload,  # event details
                "prev_hash": prev,  # link to the previous entry
            }
            entry["hash"] = sha256(prev + canonical(entry))  # hash covers the previous hash and this entry
            if self.coll is not None:  # MongoDB backend
                self.coll.insert_one(dict(entry))  # copy: insert_one adds an _id field to the dict it gets
            else:
                self.path.parent.mkdir(parents=True, exist_ok=True)  # data/audit/ may have been deleted while running
                with open(self.path, "a", encoding="utf-8") as fh:  # append-only file
                    fh.write(canonical(entry) + "\n")  # one JSON line per entry
            return entry  # the stored entry (with its hash)

    def entries(self) -> Iterator[dict]:
        """All entries in order."""
        if self.coll is not None:  # MongoDB backend
            for d in self.coll.find({}, {"_id": 0}).sort("seq", 1):  # without Mongo's _id, ordered by seq
                yield d  # one entry at a time
        elif self.path.exists():  # file backend
            with open(self.path, encoding="utf-8") as fh:  # read the JSON-lines file
                for line in fh:  # each entry
                    if line.strip():  # skip blank lines
                        yield json.loads(line)  # parsed entry

    def verify(self) -> tuple[bool, int | None]:
        """Recompute the chain. Returns (ok, first_bad_seq)."""
        prev = GENESIS  # expected previous hash of the first entry
        for e in self.entries():  # walk the chain in order
            body = {k: v for k, v in e.items() if k != "hash"}  # the entry as it was when hashed
            if e["prev_hash"] != prev or sha256(prev + canonical(body)) != e["hash"]:  # link broken or content changed
                return False, e["seq"]  # first broken entry
            prev = e["hash"]  # next entry must point to this hash
        return True, None  # every link checked out
