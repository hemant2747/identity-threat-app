"""End-to-end demo in the terminal - no curl needed (works the same in PowerShell and bash).

    python -m scripts.demo                    # detect, enrich, contain, approve the AiTM incident's high-risk actions
    python -m scripts.demo --decision reject  # reject them instead (silence also rejects)
    python -m scripts.demo --attacks evasive  # the held-out evasive variants

Uses whatever .env selects: offline, Ollama, OpenAI/Azure/Anthropic, JSON or MongoDB vectors.
"""
from __future__ import annotations

import argparse
import textwrap

from core.audit import AuditLog
from core.config import get_settings
from itdr.graph import pending_approvals, resume_response, run_detection, start_response


def wrap(text: str, indent: str = "      ") -> str:
    return textwrap.fill(text, 110, initial_indent=indent, subsequent_indent=indent)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--attacks", default="true", choices=["true", "false", "evasive", "both"])
    ap.add_argument("--decision", default="approve", choices=["approve", "reject"])
    a = ap.parse_args()
    attacks: bool | str = {"true": True, "false": False}.get(a.attacks, a.attacks)
    print("Config:", get_settings().describe())

    out = run_detection(days=14, attacks=attacks)
    print(f"\nDetection: {out['stats']['events']} events from {out['stats']['sources']} in {out['detection_ms']} ms, "
          f"{len(out['incidents'])} incidents")
    for inc in out["incidents"]:
        r = start_response(out["batch_id"], inc)
        print(f"\n[{inc['risk_level'].upper()}] {inc['incident_id']}  {inc['hypothesis']}")
        print(f"   identity {inc['primary_identity']}   MITRE {', '.join(inc['mitre'])}   confidence {inc['confidence']:.3f}")
        print("   runbooks (vector store):", ", ".join(f"{p['id']} ({p['score']:.2f})" for p in r.get("playbooks", [])) or "none")
        if r.get("similar_incidents"):
            print("   similar past incidents:", ", ".join(f"{s['incident_id']} ({s['score']:.2f})" for s in r["similar_incidents"]))
        if r.get("attack_paths"):
            top = r["attack_paths"][0]
            print(f"   top attack path: {' -> '.join(top['path'])}")
        print("   narrative:")
        print(wrap(r["narrative"]))
        for act in r["actions"]:
            print(f"   - {act['action']:<28} {act['target'][:45]:<45} {act['risk']:<6} {act['status']}")
        pend = pending_approvals(inc["incident_id"])
        if pend and "AiTM" in inc["hypothesis"]:
            decisions = {p["action_id"]: a.decision for p in pend[0]["pending"]}
            done = resume_response(inc["incident_id"], approver="demo-admin", decisions=decisions)
            print(f"   approval gate -> {a.decision} by demo-admin:")
            for act in done["actions"]:
                if act["risk"] == "high":
                    print(f"   - {act['action']:<28} {act['target'][:45]:<45} {act['status']} ({act['approver']})")
    ok, bad = AuditLog("a6").verify()
    print(f"\nAudit chain verified: {ok}" + (f" (first bad entry {bad})" if not ok else ""))


if __name__ == "__main__":
    main()
