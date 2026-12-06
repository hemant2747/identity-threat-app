"""A6 evaluation: detection quality, correlation quality, false positives, latency.

Ground truth comes from the generator's labels (never shown to detectors).
    per-detector precision/recall   signal is TP if most of its evidence is labelled
    incident-level F1               predicted incident = majority label of its evidence
    clean-background FP rate        30 days with NO attacks -> every incident is a FP
    time-to-first-alert (sim time)  first malicious event -> first signal of the incident
    containment latency (wall)      incident -> low-risk actions executed
    gating correctness              % of high-risk actions that required a human
    runbook retrieval               does the playbook agent put the right runbook in its top k?
Run: python -m itdr.evaluate
"""
from __future__ import annotations

import json
from collections import Counter
from datetime import datetime

import numpy as np

from core.config import get_settings

from .detectors import DETECTORS
from .graph import BLACKBOARD, run_detection, start_response

EXPECTED_RUNBOOK = {  # chain label -> the runbook an analyst would open first
    "INC-1-mfa-fatigue": "rb-password-spray-mfa-fatigue",
    "INC-2-aitm": "rb-aitm-session-theft",
    "INC-3-oauth": "rb-illicit-oauth-consent",
    "INC-4-sp-persistence": "rb-service-principal-persistence",
}

EXPECTED = {
    "INC-1-mfa-fatigue": {"password_spray", "mfa_fatigue"},
    "INC-2-aitm": {"token_reuse", "privilege_escalation", "impossible_travel"},
    "INC-3-oauth": {"oauth_consent", "sp_anomalous_signin"},
    "INC-4-sp-persistence": {"sp_persistence"},
}


def _majority(ids: list[str], labels: dict[str, str]) -> str | None:
    labs = [labels.get(i) for i in ids]
    lab, n = Counter(labs).most_common(1)[0]
    return lab if lab and n * 2 >= len(labs) else None


def evaluate() -> dict:
    run = run_detection(days=14, attacks=True)
    bb = BLACKBOARD[run["batch_id"]]
    labels = bb["labels"]
    events = {e.event_id: e for e in bb["events"]}
    # ---------------------------------------------------------------- per detector
    per_det: dict[str, dict] = {d: {"tp": 0, "fp": 0, "found": set()} for d in DETECTORS}
    for inc in run["incidents"]:
        for s in inc["signals"]:
            lab = _majority(s["evidence"], labels)
            d = per_det[s["type"]]
            if lab:
                d["tp"] += 1
                d["found"].add(lab)
            else:
                d["fp"] += 1
    detectors = {}
    for name, d in per_det.items():
        expected = {c for c, ds in EXPECTED.items() if name in ds}
        tp_fp = d["tp"] + d["fp"]
        detectors[name] = {"precision": round(d["tp"] / tp_fp, 3) if tp_fp else None,
                           "recall": round(len(d["found"] & expected) / len(expected), 3) if expected else None,
                           "signals": tp_fp}
    # ---------------------------------------------------------------- incident F1
    matched, fp, ttd = set(), 0, []
    for inc in run["incidents"]:
        lab = _majority(inc["evidence_events"], labels)
        if lab is None or lab in matched:
            fp += 1
            continue
        matched.add(lab)
        first_bad = min(events[e].ts for e, l in labels.items() if l == lab and e in events)
        first_alert = datetime.fromisoformat(min(s["ts"] for s in inc["signals"]))
        ttd.append((first_alert - first_bad).total_seconds() / 60)
    tp, fn = len(matched), len(EXPECTED) - len(matched)
    prec = tp / (tp + fp) if tp + fp else 0.0
    rec = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * prec * rec / (prec + rec) if prec + rec else 0.0
    # ---------------------------------------------------------------- held-out evasive variants
    eva = run_detection(days=14, attacks="evasive")
    eva_labels = BLACKBOARD[eva["batch_id"]]["labels"]
    eva_chains = sorted(set(eva_labels.values()))
    caught: dict[str, list[str]] = {}
    for inc in eva["incidents"]:
        lab = _majority(inc["evidence_events"], eva_labels)
        if lab:
            caught.setdefault(lab, []).extend(sorted({s["type"] for s in inc["signals"]}))
    evasive = {"chains": len(eva_chains), "detected": len(caught),
               "chain_recall": round(len(caught) / len(eva_chains), 3) if eva_chains else None,
               "caught_by": caught, "missed": [c for c in eva_chains if c not in caught],
               "false_incidents": sum(1 for i in eva["incidents"] if _majority(i["evidence_events"], eva_labels) is None)}
    # ---------------------------------------------------------------- clean background
    clean = run_detection(days=30, attacks=False, seed=get_settings().itdr_seed + 100)
    # ---------------------------------------------------------------- response latency + gating
    lat, high_total, high_gated, rb_hits, rb_top1 = [], 0, 0, {}, 0
    for inc in run["incidents"]:
        r = start_response(run["batch_id"], inc)
        lat.append(r["timings"]["auto_containment_ms"])
        lab = _majority(inc["evidence_events"], labels)
        if lab in EXPECTED_RUNBOOK:
            docs = [p["doc_id"] for p in r.get("playbooks", [])]
            rb_hits[lab] = EXPECTED_RUNBOOK[lab] in docs
            rb_top1 += bool(docs) and docs[0] == EXPECTED_RUNBOOK[lab]
        for a in r["actions"]:
            if a["risk"] == "high":
                high_total += 1
                high_gated += not a["auto"]
    report = {
        "events": run["stats"]["events"], "detection_ms": run["detection_ms"],
        "detectors": detectors,
        "incidents": {"predicted": len(run["incidents"]), "tp": tp, "fp": fp, "fn": fn,
                      "precision": round(prec, 3), "recall": round(rec, 3), "f1": round(f1, 3)},
        "evasive_variants": evasive,
        "clean_background": {"days": 30, "events": clean["stats"]["events"], "incidents": len(clean["incidents"]),
                             "fp_per_day": round(len(clean["incidents"]) / 30, 3),
                             "fp_types": Counter(s["type"] for i in clean["incidents"] for s in i["signals"])},
        "time_to_first_alert_min": {"median": float(np.median(ttd)) if ttd else None, "max": max(ttd) if ttd else None},
        "auto_containment_ms": {"median": float(np.median(lat)) if lat else None},
        "high_risk_actions_gated_pct": round(100 * high_gated / high_total, 1) if high_total else None,
        "runbook_retrieval": {"k": get_settings().retrieval_top_k,
                              "hit_at_k": round(sum(rb_hits.values()) / len(rb_hits), 3) if rb_hits else None,
                              "top1": round(rb_top1 / len(rb_hits), 3) if rb_hits else None, "per_chain": rb_hits},
    }
    out = get_settings().data_dir / "eval"
    out.mkdir(parents=True, exist_ok=True)
    (out / "a6_report.json").write_text(json.dumps(report, indent=2, default=str))
    return report


if __name__ == "__main__":
    print(json.dumps(evaluate(), indent=2, default=str))
