"""A6 LangGraph: two graphs, mirroring how a SOC actually works.

1. DETECTION graph (batch / streaming window)
     START -> ingest -> Send per detector (fan-out) -> correlate -> END
   Detectors share the normalised events through a *blackboard* (keyed by
   batch_id) instead of copying thousands of events into every message.

2. RESPONSE graph (one durable thread per incident, thread_id = incident_id)

     START -+-> attack_path ------------------------------------+
            +-> forensics --> similar (incident memory) --+       +-> plan -> execute_auto -> approval_gate
            +-> playbooks (runbook RAG) ------------------+-> narrate              (interrupt)      |
                                                                    close <- execute_approved <-----+
   The playbook and memory agents read the vector store (VECTOR_BACKEND=json|mongo); the narrative cites
   runbooks as [kb:<id>]. Joins use ``add_edge([a, b], c)`` so a node runs once, after all its inputs.
   Low-risk actions run immediately, high-risk ones wait on a human via LangGraph ``interrupt()``. The
   checkpointer persists the paused thread, so the approval can arrive hours later from another replica.
"""
from __future__ import annotations

import operator
import time
import uuid
from typing import Annotated, Any, TypedDict

from langgraph.graph import END, START, StateGraph
from langgraph.types import Command, Send, interrupt

from core.audit import AuditLog
from core.checkpoint import get_checkpointer
from core.config import get_settings
from core.telemetry import traced

from .correlation import Incident, correlate, forensics, narrate
from .detectors import DETECTORS, Signal, run_detector
from .generator import TENANT, generate
from .identity_graph import attack_paths, build_identity_graph
from .knowledge import remember_incident, retrieve_playbooks, similar_incidents
from .normalize import normalize_all
from .response import Action, IdentityActionExecutor, plan_containment

BLACKBOARD: dict[str, dict] = {}  # batch_id -> {"events", "directory", "labels"}; Redis/Mongo in prod
audit = AuditLog("a6")


# =========================================================================== #
# 1. Detection graph                                                          #
# =========================================================================== #
class DetectState(TypedDict, total=False):
    batch_id: str
    stats: dict
    signals: Annotated[list[dict], operator.add]
    incidents: list[dict]


@traced("a6.ingest")
def ingest(state: DetectState) -> dict:
    bb = BLACKBOARD[state["batch_id"]]
    events = normalize_all(bb.pop("raw"))
    bb["labels"] = {e.event_id: e.label for e in events if e.label}  # ground truth kept aside for eval
    for e in events:
        e.label = None  # detectors must never see labels
    bb["events"] = events
    return {"stats": {"events": len(events), "sources": sorted({e.source for e in events})}}


def fan_out(state: DetectState) -> list[Send]:
    return [Send("detect", {"batch_id": state["batch_id"], "detector": d}) for d in DETECTORS]


@traced("a6.detect")
def detect(payload: dict) -> dict:
    bb = BLACKBOARD[payload["batch_id"]]
    sigs = run_detector(payload["detector"], bb["events"], bb["directory"])
    return {"signals": [s.model_dump() for s in sigs]}


@traced("a6.correlate")
def correlate_node(state: DetectState) -> dict:
    incs = correlate([Signal.model_validate(s) for s in state.get("signals", [])])
    for inc in incs:
        audit.append("a6.incident", {"incident_id": inc.incident_id, "identity": inc.primary_identity,
                                     "risk": inc.risk_level, "hypothesis": inc.hypothesis})
    return {"incidents": [i.model_dump() for i in incs]}


def build_detection_graph():
    g = StateGraph(DetectState)
    g.add_node("ingest", ingest)
    g.add_node("detect", detect)
    g.add_node("correlate", correlate_node)
    g.add_edge(START, "ingest")
    g.add_conditional_edges("ingest", fan_out, ["detect"])
    g.add_edge("detect", "correlate")
    g.add_edge("correlate", END)
    return g.compile()


# =========================================================================== #
# 2. Response graph                                                           #
# =========================================================================== #
def _merge(a: dict | None, b: dict | None) -> dict:
    return {**(a or {}), **(b or {})}


class ResponseState(TypedDict, total=False):
    batch_id: str
    incident: dict
    attack_paths: list[dict]
    forensics: dict
    playbooks: list[dict]
    similar_incidents: list[dict]
    narrative: str
    actions: list[dict]
    timings: Annotated[dict, _merge]
    started: float


def _inc(state) -> Incident:
    return Incident.model_validate(state["incident"])


@traced("a6.attack_path")
def attack_path_node(state: ResponseState) -> dict:
    bb = BLACKBOARD[state["batch_id"]]
    g = build_identity_graph(bb["directory"], bb["events"])  # graph reflects attacker changes
    inc = _inc(state)
    paths = attack_paths(g, inc.primary_identity)
    for s in inc.signals:  # pivots matter too: who got the role? what can the malicious app reach?
        if s.type == "privilege_escalation" and s.indicators.get("assignee"):
            paths += attack_paths(g, s.indicators["assignee"], top=2)
        if s.indicators.get("app"):
            paths += attack_paths(g, f"sp:{s.indicators['app']}", top=2)
    unique = {tuple(p["path"]): p for p in paths}  # several signals can pivot through the same app
    return {"attack_paths": sorted(unique.values(), key=lambda p: -p["score"])[:5]}


@traced("a6.forensics")
def forensics_node(state: ResponseState) -> dict:
    return {"forensics": forensics(_inc(state), BLACKBOARD[state["batch_id"]]["events"])}


@traced("a6.playbooks")
def playbooks_node(state: ResponseState) -> dict:
    """Knowledge agent: runbooks and technique notes for this incident, from the vector store."""
    return {"playbooks": retrieve_playbooks(_inc(state))}


@traced("a6.similar")
def similar_node(state: ResponseState) -> dict:
    """Memory agent: closed incidents that look like this one (same techniques, IPs, ASNs, apps)."""
    return {"similar_incidents": similar_incidents(_inc(state), state.get("forensics"))}


@traced("a6.narrate")
def narrate_node(state: ResponseState) -> dict:
    return {"narrative": narrate(_inc(state), state.get("playbooks"), state.get("similar_incidents"))}


@traced("a6.plan")
def plan(state: ResponseState) -> dict:
    actions = plan_containment(_inc(state))
    audit.append("a6.plan", {"incident_id": state["incident"]["incident_id"],
                             "actions": [(a.action, a.target, a.risk, a.auto) for a in actions]})
    return {"actions": [a.model_dump() for a in actions]}


def _execute(state: ResponseState, which: str) -> dict:
    ex = IdentityActionExecutor(TENANT)
    out = []
    for a in (Action.model_validate(x) for x in state["actions"]):
        if (which == "auto" and a.auto and a.status == "planned") or (which == "approved" and a.status == "approved"):
            if which == "auto":
                a.approver = "policy:auto"
            a = ex.execute(a)
            audit.append("a6.action", {"incident_id": state["incident"]["incident_id"], "action": a.action,
                                       "target": a.target, "status": a.status, "approver": a.approver or "policy:auto"})
        out.append(a.model_dump())
    return {"actions": out}


@traced("a6.execute_auto")
def execute_auto(state: ResponseState) -> dict:
    out = _execute(state, "auto")
    out["timings"] = {"auto_containment_ms": round((time.time() - state["started"]) * 1000, 1)}
    return out


@traced("a6.approval_gate")
def approval_gate(state: ResponseState) -> dict:
    """Pause for a human on every non-auto action. Code before interrupt() re-runs
    on resume, so it must be side-effect free (it is: pure list building)."""
    actions = [Action.model_validate(a) for a in state["actions"]]
    pending = [a for a in actions if not a.auto and a.status == "planned"]
    if not pending:
        return {}
    decision = interrupt({
        "incident_id": state["incident"]["incident_id"], "hypothesis": state["incident"]["hypothesis"],
        "narrative": state.get("narrative", ""), "attack_paths": state.get("attack_paths", [])[:3],
        "runbooks": [{"id": p["id"], "title": p["title"]} for p in state.get("playbooks", [])],
        "similar_incidents": state.get("similar_incidents", []),
        "pending": [a.model_dump() for a in pending],
        "instructions": "Resume with {'approver': str, 'decisions': {action_id: 'approve'|'reject'}}",
    })
    approver = decision.get("approver", "unknown")
    for a in actions:
        if not a.auto and a.status == "planned":
            verdict = decision.get("decisions", {}).get(a.action_id, "reject")  # silence = reject (fail safe)
            a.status, a.approver = ("approved" if verdict == "approve" else "rejected"), approver
            audit.append("a6.approval", {"incident_id": state["incident"]["incident_id"], "action": a.action,
                                         "decision": a.status, "approver": approver}, actor=approver)
    return {"actions": [a.model_dump() for a in actions]}


@traced("a6.execute_approved")
def execute_approved(state: ResponseState) -> dict:
    return _execute(state, "approved")


def close(state: ResponseState) -> dict:
    executed = [a["action"] for a in state["actions"] if a["status"] in ("executed", "dry_run")]
    audit.append("a6.closed", {"incident_id": state["incident"]["incident_id"], "executed": executed})
    remember_incident(_inc(state), state.get("forensics"), executed)  # incident memory for next time
    return {"timings": {"total_ms": round((time.time() - state["started"]) * 1000, 1)}}


def build_response_graph(checkpointer: Any | None = None):
    g = StateGraph(ResponseState)
    for name, fn in (("attack_path", attack_path_node), ("forensics", forensics_node), ("playbooks", playbooks_node),
                     ("similar", similar_node), ("narrate", narrate_node), ("plan", plan),
                     ("execute_auto", execute_auto), ("approval_gate", approval_gate),
                     ("execute_approved", execute_approved), ("close", close)):
        g.add_node(name, fn)
    for n in ("attack_path", "forensics", "playbooks"):
        g.add_edge(START, n)
    g.add_edge("forensics", "similar")
    g.add_edge(["playbooks", "similar"], "narrate")  # join: narrate runs once, after both
    g.add_edge(["attack_path", "narrate"], "plan")   # join: plan waits for every enrichment agent
    g.add_edge("plan", "execute_auto")
    g.add_edge("execute_auto", "approval_gate")
    g.add_edge("approval_gate", "execute_approved")
    g.add_edge("execute_approved", "close")
    g.add_edge("close", END)
    return g.compile(checkpointer=checkpointer)


_RESP = None


def response_graph():
    global _RESP
    if _RESP is None:
        _RESP = build_response_graph(get_checkpointer())
    return _RESP


# =========================================================================== #
# Entry points                                                                #
# =========================================================================== #
def run_detection(days: int = 14, attacks: bool | str = True, seed: int | None = None) -> dict:
    seed = get_settings().itdr_seed if seed is None else seed
    directory, raw = generate(days=days, seed=seed, attacks=attacks)
    batch_id = uuid.uuid4().hex[:8]
    BLACKBOARD[batch_id] = {"raw": raw, "directory": directory}
    t0 = time.perf_counter()
    out = build_detection_graph().invoke({"batch_id": batch_id})
    return {"batch_id": batch_id, "stats": out["stats"], "incidents": out["incidents"],
            "detection_ms": round((time.perf_counter() - t0) * 1000, 1)}


def start_response(batch_id: str, incident: dict) -> dict:
    cfg = {"configurable": {"thread_id": incident["incident_id"]}}
    return response_graph().invoke({"batch_id": batch_id, "incident": incident, "started": time.time()}, cfg)


def resume_response(incident_id: str, approver: str, decisions: dict[str, str]) -> dict:
    cfg = {"configurable": {"thread_id": incident_id}}
    return response_graph().invoke(Command(resume={"approver": approver, "decisions": decisions}), cfg)


def pending_approvals(incident_id: str) -> list[dict]:
    snap = response_graph().get_state({"configurable": {"thread_id": incident_id}})
    return [i.value for t in snap.tasks for i in (t.interrupts or [])]
