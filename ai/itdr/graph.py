"""itdr/graph.py - the two LangGraph graphs that orchestrate every A6 agent.

Purpose
    Mirror how a security operations centre works:

    1. DETECTION graph (one run per batch / time window)
         START -> ingest -> Send per detector (8 parallel branches) -> correlate -> END
       Detectors share the normalised events through a BLACKBOARD (keyed by batch_id) instead of
       copying thousands of events into every message; each Send carries only {batch_id, detector}.

    2. RESPONSE graph (one durable thread per incident, thread_id = incident_id)

         START -+-> attack_path ------------------------------------------+
                +-> forensics --> similar (incident memory) --+             +-> plan -> execute_auto -> approval_gate
                +-> playbooks (runbook RAG) ------------------+-> narrate --+                          (interrupt)
                                                                    close <- execute_approved <-----------+

       The playbook and memory agents read the vector store (VECTOR_BACKEND=json|mongo); the narrative
       cites runbooks as [kb:<id>]. Joins use add_edge([a, b], c) so a node runs once, after all inputs.
       Low-risk actions run immediately; high-risk ones wait for a human via LangGraph interrupt().
       The checkpointer persists the paused thread, so the approval can arrive hours later from another
       process (CHECKPOINTER=sqlite|mongo).

Outcome
    run_detection(days, attacks, seed) -> {"batch_id", "stats", "incidents": [...], "detection_ms"}
    start_response(batch_id, incident) -> final or paused state of the incident's thread
    pending_approvals(incident_id)     -> the interrupt payload(s) waiting for a human ([] if none)
    resume_response(incident_id, approver, decisions) -> state after the approval gate and close

Used by
    agent_api/registry.py + agent_api/routes.py (HTTP), itdr/evaluate.py, scripts/demo.py, tests/test_itdr.py, tests/test_knowledge.py.

Uses
    langgraph (StateGraph, Send, interrupt, Command), core/audit.py, core/checkpoint.py, core/config.py,
    core/telemetry.py, and every itdr agent module.
"""
from __future__ import annotations  # postponed annotations

import operator  # operator.add = list concatenation reducer for parallel branches
import threading  # compile the response graph once, even when several threads start at the same time
import time  # timings
import uuid  # batch ids
from typing import Annotated, Any, TypedDict  # graph state typing

from langgraph.graph import END, START, StateGraph  # graph builder and its entry/exit markers
from langgraph.types import Command, Send, interrupt  # resume command, fan-out message, human-in-the-loop pause

from core.audit import AuditLog  # hash-chained audit log
from core.checkpoint import get_checkpointer  # durable state for paused threads
from core.config import get_settings  # ITDR_SEED
from core.telemetry import traced  # per-node latency spans

from .correlation import Incident, correlate, forensics, narrate  # correlation, forensics and narrative agents
from .detectors import DETECTORS, Signal, run_detector  # the eight detector agents
from .generator import TENANT, generate  # synthetic telemetry
from .identity_graph import attack_paths, build_identity_graph  # attack-path agent
from .knowledge import remember_incident, retrieve_playbooks, similar_incidents  # vector-store agents
from .normalize import normalize_all  # ingestion agent
from .response import Action, IdentityActionExecutor, plan_containment  # response agent and executor

BLACKBOARD: dict[str, dict] = {}  # batch_id -> {"events", "directory", "labels"}; Redis/MongoDB in production
audit = AuditLog("a6")  # one audit stream for the whole ITDR system


# =========================================================================== #
# 1. Detection graph                                                          #
# =========================================================================== #
class DetectState(TypedDict, total=False):
    """State of one detection run. total=False: keys may be missing until a node sets them."""

    batch_id: str  # which blackboard entry holds the events
    stats: dict  # event count and sources (set by ingest)
    signals: Annotated[list[dict], operator.add]  # reducer: each parallel detector APPENDS its signals
    incidents: list[dict]  # set by correlate


@traced("a6.ingest")
def ingest(state: DetectState) -> dict:
    """Ingestion agent: normalise raw vendor records onto the blackboard and hide the labels."""
    bb = BLACKBOARD[state["batch_id"]]  # this batch's shared data
    events = normalize_all(bb.pop("raw"))  # raw records are not needed after this
    bb["labels"] = {e.event_id: e.label for e in events if e.label}  # ground truth kept aside for eval
    for e in events:  # every normalised event
        e.label = None  # detectors must never see labels
    bb["events"] = events  # detectors read events from here
    return {"stats": {"events": len(events), "sources": sorted({e.source for e in events})}}  # stats for the API response


def fan_out(state: DetectState) -> list[Send]:
    """Conditional edge: one Send per detector -> eight parallel 'detect' branches."""
    # 8 parallel branches, each with a tiny payload
    return [Send("detect", {"batch_id": state["batch_id"], "detector": d}) for d in DETECTORS]


@traced("a6.detect")
def detect(payload: dict) -> dict:
    """One detector agent; the payload is the Send argument, not the full state."""
    bb = BLACKBOARD[payload["batch_id"]]  # shared events of this batch
    sigs = run_detector(payload["detector"], bb["events"], bb["directory"])  # run one detector by name
    return {"signals": [s.model_dump() for s in sigs]}  # appended to state["signals"] by the reducer


@traced("a6.correlate")
def correlate_node(state: DetectState) -> dict:
    """Correlation agent: all signals -> incidents; each incident is audited."""
    # dicts back to Signal objects, then group them
    incs = correlate([Signal.model_validate(s) for s in state.get("signals", [])])
    for inc in incs:  # each new incident
        audit.append("a6.incident", {"incident_id": inc.incident_id, "identity": inc.primary_identity,  # audit: incident created
                                     "risk": inc.risk_level, "hypothesis": inc.hypothesis})
    return {"incidents": [i.model_dump() for i in incs]}  # incidents as dicts (graph state must be serialisable)


def build_detection_graph():
    """Wire the detection graph (no checkpointer: a batch run is short and re-runnable)."""
    g = StateGraph(DetectState)  # graph over DetectState
    g.add_node("ingest", ingest)  # node 1: normalise
    g.add_node("detect", detect)  # node 2: one detector (runs 8 times in parallel)
    g.add_node("correlate", correlate_node)  # node 3: correlate
    g.add_edge(START, "ingest")  # entry point
    g.add_conditional_edges("ingest", fan_out, ["detect"])  # fan-out with Send
    g.add_edge("detect", "correlate")  # correlate runs once, after all detect branches finish
    g.add_edge("correlate", END)  # end of the graph
    return g.compile()  # no checkpointer: batch runs are re-runnable


# =========================================================================== #
# 2. Response graph                                                           #
# =========================================================================== #
def _merge(a: dict | None, b: dict | None) -> dict:
    """Reducer for "timings": merge dicts written by different nodes."""
    return {**(a or {}), **(b or {})}  # later keys overwrite earlier ones


class ResponseState(TypedDict, total=False):
    """State of one incident's response thread (persisted by the checkpointer)."""

    batch_id: str  # blackboard key (events and directory for enrichment)
    incident: dict  # the Incident as a dict
    attack_paths: list[dict]  # set by attack_path
    forensics: dict  # set by forensics
    playbooks: list[dict]  # set by playbooks (vector store)
    similar_incidents: list[dict]  # set by similar (vector store)
    narrative: str  # set by narrate (LLM)
    actions: list[dict]  # set by plan, updated by execute_auto / approval_gate / execute_approved
    timings: Annotated[dict, _merge]  # several nodes add timing entries
    started: float  # wall-clock start time (for containment latency)


def _inc(state) -> Incident:
    """The state's incident as a validated Incident object."""
    return Incident.model_validate(state["incident"])  # validate and convert


@traced("a6.attack_path")
def attack_path_node(state: ResponseState) -> dict:
    """Attack-path agent: what can the compromised identity (and its pivots) reach now?"""
    bb = BLACKBOARD[state["batch_id"]]  # shared events + directory
    g = build_identity_graph(bb["directory"], bb["events"])  # graph reflects attacker changes
    inc = _inc(state)  # the incident being handled
    paths = attack_paths(g, inc.primary_identity)  # paths from the compromised identity
    for s in inc.signals:  # pivots matter too: who got the role? what can the malicious app reach?
        if s.type == "privilege_escalation" and s.indicators.get("assignee"):  # the account that received the role
            paths += attack_paths(g, s.indicators["assignee"], top=2)  # what the attacker's new admin can reach
        if s.indicators.get("app"):  # a malicious or abused app
            paths += attack_paths(g, f"sp:{s.indicators['app']}", top=2)  # what the app can reach
    unique = {tuple(p["path"]): p for p in paths}  # several signals can pivot through the same app
    return {"attack_paths": sorted(unique.values(), key=lambda p: -p["score"])[:5]}  # top five paths, best score first


@traced("a6.forensics")
def forensics_node(state: ResponseState) -> dict:
    """Forensics agent: who else touched the attacker's infrastructure?"""
    # IOC pivots + rarity-ranked related identities
    return {"forensics": forensics(_inc(state), BLACKBOARD[state["batch_id"]]["events"])}


@traced("a6.playbooks")
def playbooks_node(state: ResponseState) -> dict:
    """Knowledge agent: runbooks and technique notes for this incident, from the vector store."""
    return {"playbooks": retrieve_playbooks(_inc(state))}  # runbook chunks from the vector store


@traced("a6.similar")
def similar_node(state: ResponseState) -> dict:
    """Memory agent: closed incidents that look like this one (same techniques, IPs, ASNs, apps)."""
    return {"similar_incidents": similar_incidents(_inc(state), state.get("forensics"))}  # closed incidents that look similar


@traced("a6.narrate")
def narrate_node(state: ResponseState) -> dict:
    """Narrative agent: LLM summary citing runbooks; informational only."""
    return {"narrative": narrate(_inc(state), state.get("playbooks"), state.get("similar_incidents"))}  # LLM summary (guarded)


@traced("a6.plan")
def plan(state: ResponseState) -> dict:
    """Response agent: deterministic, risk-tiered containment plan (audited)."""
    actions = plan_containment(_inc(state))  # deterministic plan
    audit.append("a6.plan", {"incident_id": state["incident"]["incident_id"],  # audit: the full plan
                             "actions": [(a.action, a.target, a.risk, a.auto) for a in actions]})
    return {"actions": [a.model_dump() for a in actions]}  # actions as dicts


def _execute(state: ResponseState, which: str) -> dict:
    """Run the auto actions (which="auto") or the approved ones (which="approved"); audit each one."""
    ex = IdentityActionExecutor(TENANT)  # raises if TENANT is outside ITDR_ACTION_SCOPE
    out = []  # every action, executed or not
    for a in (Action.model_validate(x) for x in state["actions"]):  # each planned action
        # auto pass: auto actions; approved pass: approved ones
        if (which == "auto" and a.auto and a.status == "planned") or (which == "approved" and a.status == "approved"):
            if which == "auto":  # automatic execution
                a.approver = "policy:auto"  # no human involved
            a = ex.execute(a)  # dry run by default
            # audit every executed (or dry-run) action
            audit.append("a6.action", {"incident_id": state["incident"]["incident_id"], "action": a.action,
                                       "target": a.target, "status": a.status, "approver": a.approver or "policy:auto"})
        out.append(a.model_dump())  # every action is returned, executed or not
    return {"actions": out}  # updated actions


@traced("a6.execute_auto")
def execute_auto(state: ResponseState) -> dict:
    """Execute low/medium-risk actions immediately (before any human is involved) and time it."""
    out = _execute(state, "auto")  # run auto actions
    # time from thread start to containment
    out["timings"] = {"auto_containment_ms": round((time.time() - state["started"]) * 1000, 1)}
    return out  # actions + timings


@traced("a6.approval_gate")
def approval_gate(state: ResponseState) -> dict:
    """Pause for a human on every non-auto action.

    Code before interrupt() re-runs on resume, so it must be side-effect free (it is: pure list building).
    """
    actions = [Action.model_validate(a) for a in state["actions"]]  # current actions
    pending = [a for a in actions if not a.auto and a.status == "planned"]  # what needs a human
    if not pending:  # nothing high-risk: continue without pausing
        return {}  # no pause needed
    # interrupt() saves the thread and returns this payload to the caller; on resume it returns the decision
    decision = interrupt({
        "incident_id": state["incident"]["incident_id"], "hypothesis": state["incident"]["hypothesis"],
        "narrative": state.get("narrative", ""), "attack_paths": state.get("attack_paths", [])[:3],
        "runbooks": [{"id": p["id"], "title": p["title"]} for p in state.get("playbooks", [])],
        "similar_incidents": state.get("similar_incidents", []),
        "pending": [a.model_dump() for a in pending],
        "instructions": "Resume with {'approver': str, 'decisions': {action_id: 'approve'|'reject'}}",
    })
    approver = decision.get("approver", "unknown")  # the backend sets it from the caller's token, never the body
    for a in actions:  # apply the human decision
        if not a.auto and a.status == "planned":  # only actions that were waiting
            verdict = decision.get("decisions", {}).get(a.action_id, "reject")  # silence = reject (fail safe)
            a.status, a.approver = ("approved" if verdict == "approve" else "rejected"), approver  # set status and approver
            # audit: who approved or rejected what
            audit.append("a6.approval", {"incident_id": state["incident"]["incident_id"], "action": a.action,
                                         "decision": a.status, "approver": approver}, actor=approver)
    return {"actions": [a.model_dump() for a in actions]}  # updated actions


@traced("a6.execute_approved")
def execute_approved(state: ResponseState) -> dict:
    """Execute the actions a human approved."""
    return _execute(state, "approved")  # run what the human approved


def close(state: ResponseState) -> dict:
    """Close the incident: audit it, remember it in the vector store, record total time."""
    # actions that ran (dry run counts)
    executed = [a["action"] for a in state["actions"] if a["status"] in ("executed", "dry_run")]
    audit.append("a6.closed", {"incident_id": state["incident"]["incident_id"], "executed": executed})  # audit: incident closed
    remember_incident(_inc(state), state.get("forensics"), executed)  # incident memory for next time
    return {"timings": {"total_ms": round((time.time() - state["started"]) * 1000, 1)}}  # total thread time


def build_response_graph(checkpointer: Any | None = None):
    """Wire the response graph; the checkpointer makes interrupt()/resume durable."""
    g = StateGraph(ResponseState)  # graph over ResponseState
    # register every node
    for name, fn in (("attack_path", attack_path_node), ("forensics", forensics_node), ("playbooks", playbooks_node),
                     ("similar", similar_node), ("narrate", narrate_node), ("plan", plan),
                     ("execute_auto", execute_auto), ("approval_gate", approval_gate),
                     ("execute_approved", execute_approved), ("close", close)):
        g.add_node(name, fn)  # node name -> function
    for n in ("attack_path", "forensics", "playbooks"):  # parallel start
        g.add_edge(START, n)  # three enrichment agents start in parallel
    g.add_edge("forensics", "similar")  # memory search uses the forensics indicators
    g.add_edge(["playbooks", "similar"], "narrate")  # join: narrate runs once, after both
    g.add_edge(["attack_path", "narrate"], "plan")   # join: plan waits for every enrichment agent
    g.add_edge("plan", "execute_auto")  # plan, then automatic containment
    g.add_edge("execute_auto", "approval_gate")  # then wait for a human (if needed)
    g.add_edge("approval_gate", "execute_approved")  # then the approved actions
    g.add_edge("execute_approved", "close")  # then close
    g.add_edge("close", END)  # end of the thread
    return g.compile(checkpointer=checkpointer)  # compiled with the checkpointer: threads are persisted


_RESP = None  # compiled response graph (built once per checkpointer)
_RESP_SAVER = None  # the checkpointer _RESP was compiled with
_RESP_LOCK = threading.Lock()  # the agent service's response pool starts several graphs at the same moment


def response_graph():
    """The compiled response graph with the configured checkpointer (recompiled when the checkpointer changed:
    core/bootstrap.py starts a new one when ai/data/checkpoints.sqlite was deleted)."""
    global _RESP, _RESP_SAVER  # module-level cache
    saver = get_checkpointer()  # cached per process: cheap
    if _RESP is None or _RESP_SAVER is not saver:  # first call, or a new checkpointer
        with _RESP_LOCK:  # one compile per checkpointer, not one per thread
            if _RESP is None or _RESP_SAVER is not saver:  # another thread may have compiled it while we waited
                _RESP, _RESP_SAVER = build_response_graph(saver), saver  # compile with this checkpointer
    return _RESP  # reuse


# =========================================================================== #
# Entry points                                                                #
# =========================================================================== #
def run_detection(days: int = 14, attacks: bool | str = True, seed: int | None = None) -> dict:
    """Generate telemetry for `days`, run the detection graph, return incidents (as dicts)."""
    seed = get_settings().itdr_seed if seed is None else seed  # ITDR_SEED unless given
    directory, raw = generate(days=days, seed=seed, attacks=attacks)  # synthetic tenant + raw logs
    batch_id = uuid.uuid4().hex[:8]  # key for this batch on the blackboard
    BLACKBOARD[batch_id] = {"raw": raw, "directory": directory}  # put the batch on the blackboard
    t0 = time.perf_counter()  # start timer
    out = build_detection_graph().invoke({"batch_id": batch_id})  # run the whole detection graph
    return {"batch_id": batch_id, "stats": out["stats"], "incidents": out["incidents"],  # summary for the caller
            "detection_ms": round((time.perf_counter() - t0) * 1000, 1)}


def start_response(batch_id: str, incident: dict) -> dict:
    """Start the incident's response thread; returns when it finishes or pauses at the approval gate."""
    cfg = {"configurable": {"thread_id": incident["incident_id"]}}  # one thread per incident
    # run until done or paused
    return response_graph().invoke({"batch_id": batch_id, "incident": incident, "started": time.time()}, cfg)


def resume_response(incident_id: str, approver: str, decisions: dict[str, str]) -> dict:
    """Resume a paused thread with a human decision (Command(resume=...) is what interrupt() returns)."""
    cfg = {"configurable": {"thread_id": incident_id}}  # same thread as start_response
    # interrupt() inside approval_gate returns this dict
    return response_graph().invoke(Command(resume={"approver": approver, "decisions": decisions}), cfg)


def pending_approvals(incident_id: str) -> list[dict]:
    """Interrupt payloads currently waiting on this incident's thread ([] when nothing is paused)."""
    snap = response_graph().get_state({"configurable": {"thread_id": incident_id}})  # read from the checkpointer
    return [i.value for t in snap.tasks for i in (t.interrupts or [])]  # every interrupt payload of the pending tasks
