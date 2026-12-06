"""scripts/demo.py - end-to-end demo in the terminal (no curl needed; same in PowerShell and bash).

Purpose
    Run the whole system once and print what each agent produced:

        python -m scripts.demo                    # detect, enrich, contain, approve the AiTM incident's high-risk actions
        python -m scripts.demo --decision reject  # reject them instead (silence also rejects)
        python -m scripts.demo --attacks evasive  # the held-out evasive variants

    Uses whatever .env selects: offline, Ollama, OpenAI/Azure/Anthropic, JSON or MongoDB vectors.

Outcome
    For every incident: risk, identity, MITRE techniques, runbooks from the vector store, similar past
    incidents, the top attack path, the narrative, and each action with its status. The AiTM incident's
    high-risk actions are approved (or rejected) through the approval gate. Finally the audit chain is verified.
    Side effects: data/audit/a6.jsonl grows; closed incidents are added to data/vectors/incident_memory.json.

Used by
    You, and tasks.ps1 / Makefile "demo".

Uses
    itdr/graph.py (run_detection, start_response, pending_approvals, resume_response), core/audit.py, core/config.py.
"""
from __future__ import annotations  # postponed annotations

import argparse  # command-line options
import textwrap  # wrap the narrative for the terminal

from core.audit import AuditLog  # verify the hash chain at the end
from core.config import get_settings  # print the active configuration
from itdr.graph import pending_approvals, resume_response, run_detection, start_response  # graph entry points


def wrap(text: str, indent: str = "      ") -> str:
    """Wrap long text to 110 columns with an indent."""
    return textwrap.fill(text, 110, initial_indent=indent, subsequent_indent=indent)  # wrapped, indented text


def main() -> None:  # entry point
    from core.bootstrap import ensure_ready  # recreate data/ + vectors if they were deleted

    ensure_ready()  # the playbook agent reads the knowledge collection
    ap = argparse.ArgumentParser()  # command-line parser
    ap.add_argument("--attacks", default="true", choices=["true", "false", "evasive", "both"])  # which data to generate
    ap.add_argument("--decision", default="approve", choices=["approve", "reject"])  # what the "admin" decides
    a = ap.parse_args()  # parse options
    attacks: bool | str = {"true": True, "false": False}.get(a.attacks, a.attacks)  # "true"/"false" -> bool
    print("Config:", get_settings().describe())  # active backends (no secrets)

    out = run_detection(days=14, attacks=attacks)  # detection graph
    # detection summary
    print(f"\nDetection: {out['stats']['events']} events from {out['stats']['sources']} in {out['detection_ms']} ms, "
          f"{len(out['incidents'])} incidents")
    for inc in out["incidents"]:  # each incident
        r = start_response(out["batch_id"], inc)  # response graph, until done or paused
        print(f"\n[{inc['risk_level'].upper()}] {inc['incident_id']}  {inc['hypothesis']}")  # risk, id, hypothesis
        # who, MITRE, confidence
        print(f"   identity {inc['primary_identity']}   MITRE {', '.join(inc['mitre'])}   confidence {inc['confidence']:.3f}")
        # playbook agent output
        print("   runbooks (vector store):", ", ".join(f"{p['id']} ({p['score']:.2f})" for p in r.get("playbooks", [])) or "none")
        if r.get("similar_incidents"):  # only after earlier runs closed incidents
            # memory agent output
            print("   similar past incidents:", ", ".join(f"{s['incident_id']} ({s['score']:.2f})" for s in r["similar_incidents"]))
        if r.get("attack_paths"):  # attack-path agent output exists
            top = r["attack_paths"][0]  # best-scored path
            print(f"   top attack path: {' -> '.join(top['path'])}")  # path as a chain
        print("   narrative:")  # LLM narrative header
        print(wrap(r["narrative"]))  # narrative text
        for act in r["actions"]:  # planned, auto-executed (dry_run) and pending actions
            print(f"   - {act['action']:<28} {act['target'][:45]:<45} {act['risk']:<6} {act['status']}")  # one line per action
        pend = pending_approvals(inc["incident_id"])  # is the thread paused at the approval gate?
        if pend and "AiTM" in inc["hypothesis"]:  # demo: decide on the AiTM incident only
            decisions = {p["action_id"]: a.decision for p in pend[0]["pending"]}  # same decision for every pending action
            done = resume_response(inc["incident_id"], approver="demo-admin", decisions=decisions)  # resume the paused thread
            print(f"   approval gate -> {a.decision} by demo-admin:")  # what was decided
            for act in done["actions"]:  # final actions
                if act["risk"] == "high":  # only the human-gated ones
                    # status after the decision
                    print(f"   - {act['action']:<28} {act['target'][:45]:<45} {act['status']} ({act['approver']})")
    ok, bad = AuditLog("a6").verify()  # recompute the hash chain
    print(f"\nAudit chain verified: {ok}" + (f" (first bad entry {bad})" if not ok else ""))  # result of the audit verification


if __name__ == "__main__":  # python -m scripts.demo
    main()  # run when executed as a module
