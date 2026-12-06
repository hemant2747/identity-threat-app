"""agent_api/registry.py - the agent service's list of incidents and their response threads.

Purpose
    Detection is fast (milliseconds); the response graph is slow when a real LLM writes the narrative
    (seconds per incident with Ollama). So detection returns at once and each incident's response graph
    runs on a small background thread pool. The registry tracks where every incident stands:

        detected -> responding -> awaiting_approval -> closed
                              \\-> closed               (nothing needed a human)
                              \\-> error                (the graph raised; message kept for the UI)

    The frontend polls GET /a6/incidents until nothing is "responding".

    The paused graph itself lives in the LangGraph checkpointer (CHECKPOINTER=sqlite keeps it across
    restarts); this registry is an in-memory index for listing. In production it would be a MongoDB
    "incidents" collection.

Outcome
    register(batch_id, incident, batch_time) -> record (status "detected")
    respond(incident_id, wait)    -> runs the response graph now (wait=True) or on the pool (wait=False)
    decide(incident_id, approver, decisions) -> resumes the paused thread; raises NothingPending when there is
                                     nothing to decide (the route turns that into HTTP 409)
    summary(record) / get(id) / all_records()   (newest detection run first, then most severe first)
    drop_paused(reason)           -> incidents waiting for approval become "error" with the reason (their paused
                                     graph was in a checkpoint database that was deleted - agent_api/datawatch.py)

Used by
    agent_api/routes.py, agent_api/datawatch.py (drop_paused).

Uses
    itdr/graph.py (start_response, resume_response, pending_approvals), core/config.py (AGENT_WORKERS).

Tested by
    tests/test_agent_api.py.
"""
from __future__ import annotations  # postponed annotations

import logging  # error and status logs
import threading  # lock for the registry
import time  # timestamps
from concurrent.futures import ThreadPoolExecutor  # background response graphs

from core.config import get_settings  # AGENT_WORKERS
from itdr.graph import pending_approvals, resume_response, start_response  # graph entry points

log = logging.getLogger("registry")  # logger "registry"
_LOCK = threading.Lock()  # guards INCIDENTS (routes and pool threads both write)
_DECIDE_LOCK = threading.Lock()  # two simultaneous approvals of one incident: the second one must see "nothing pending"
INCIDENTS: dict[str, dict] = {}  # incident_id -> record (see register)
_POOL: ThreadPoolExecutor | None = None  # created on first use, sized by AGENT_WORKERS
RISK_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}  # list order inside one detection run


class NothingPending(Exception):
    """Raised by decide() when the incident is not waiting for a decision (already decided, or never paused)."""


def _pool() -> ThreadPoolExecutor:
    """The background pool (created lazily so tests and scripts that never respond do not start threads)."""
    global _POOL  # module-level singleton
    if _POOL is None:  # first use
        # AGENT_WORKERS threads named respond-N
        _POOL = ThreadPoolExecutor(max_workers=get_settings().agent_workers, thread_name_prefix="respond")
    return _POOL  # shared pool


def register(batch_id: str, incident: dict, batch_time: float | None = None) -> dict:
    """Add a newly detected incident; returns its record. batch_time groups the incidents of one run."""
    now = time.time()  # creation time
    rec = {"incident": incident, "batch_id": batch_id, "status": "detected", "response": None,  # the record
           "error": None, "created": batch_time or now, "updated": now}
    with _LOCK:  # one writer at a time
        INCIDENTS[incident["incident_id"]] = rec  # newer detections of the same evidence replace older ones
    return rec  # the stored record


def _set(incident_id: str, **fields) -> None:
    """Update fields of a record and its 'updated' time."""
    with _LOCK:  # one writer at a time
        INCIDENTS[incident_id].update(fields, updated=time.time())  # merge the new values


def _run(incident_id: str) -> None:
    """Run the response graph for one incident until it finishes or pauses at the approval gate."""
    rec = INCIDENTS[incident_id]  # the record
    _set(incident_id, status="responding")  # the UI shows a spinner
    try:  # the graph may fail (LLM down, store error) - keep the service alive
        out = start_response(rec["batch_id"], rec["incident"])  # runs until done or paused
        status = "awaiting_approval" if pending_approvals(incident_id) else "closed"  # paused = needs a human
        _set(incident_id, status=status, response=out)  # store the result
        log.info("incident %s -> %s", incident_id, status)  # one line per finished response
    except Exception as exc:  # anything the graph raised
        log.exception("response graph failed for %s", incident_id)  # full trace in logs/agent.log
        _set(incident_id, status="error", error=f"{type(exc).__name__}: {exc}"[:500])  # short message for the UI


def respond(incident_id: str, wait: bool) -> None:
    """Start the incident's response graph: inline (wait=True, used by tests and scripts) or on the pool."""
    if wait:  # caller wants the final state in the HTTP response
        _run(incident_id)  # run here
    else:  # return at once; the frontend polls
        _set(incident_id, status="responding")  # visible immediately, before the pool picks it up
        _pool().submit(_run, incident_id)  # queue it


def decide(incident_id: str, approver: str, decisions: dict[str, str]) -> dict:
    """Resume a paused thread with a human decision; the approver comes from the backend (the caller's token)."""
    with _DECIDE_LOCK:  # check-then-resume must be atomic
        if not pending_approvals(incident_id):  # already decided, still running, or never paused
            raise NothingPending(incident_id)  # -> 409, so a replayed approval cannot run twice
        out = resume_response(incident_id, approver=approver, decisions=decisions)  # approved actions run now
    if incident_id in INCIDENTS:  # known to this process (it may not be after a restart)
        _set(incident_id, status="closed", response=out)  # final state
    return out  # final graph state


def drop_paused(reason: str) -> list[str]:
    """Mark every incident that waits for approval as "error" (its paused graph is gone). Returns their ids."""
    with _LOCK:  # one writer at a time
        ids = [i for i, r in INCIDENTS.items() if r["status"] == "awaiting_approval"]  # paused at the approval gate
        for i in ids:  # each one
            INCIDENTS[i].update(status="error", error=reason, updated=time.time())  # the UI shows the reason
    return ids  # for the log line


def get(incident_id: str) -> dict | None:
    """The record for an incident, or None."""
    return INCIDENTS.get(incident_id)  # dict lookup


def all_records() -> list[dict]:
    """Every record: newest detection run first; inside a run, most severe first, then earliest first."""
    with _LOCK:  # consistent snapshot
        # newest run first, then most severe, then earliest
        return sorted(INCIDENTS.values(), key=lambda r: (-r["created"], RISK_ORDER.get(r["incident"]["risk_level"], 9),
                                                         r["incident"]["first_seen"]))


def summary(rec: dict) -> dict:
    """One list row for the UI: what, who, how bad, where it stands."""
    inc = rec["incident"]  # the incident dict
    pend = pending_approvals(inc["incident_id"]) if rec["status"] == "awaiting_approval" else []  # interrupt payloads
    return {"incident_id": inc["incident_id"], "risk": inc["risk_level"], "identity": inc["primary_identity"],
            "hypothesis": inc["hypothesis"], "mitre": inc["mitre"], "confidence": inc["confidence"],
            "first_seen": inc["first_seen"], "status": rec["status"], "batch_id": rec["batch_id"],
            "pending_approvals": len(pend[0]["pending"]) if pend else 0,  # actions waiting for a human
            "error": rec["error"], "updated": rec["updated"]}  # error text when status == "error"


def reset() -> None:
    """Forget every incident (tests)."""
    with _LOCK:  # one writer at a time
        INCIDENTS.clear()  # empty the index
