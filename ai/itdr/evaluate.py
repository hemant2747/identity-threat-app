"""itdr/evaluate.py - A6 evaluation: detection quality, false positives, gating, latency, runbook retrieval.

Purpose
    Measure the system against the generator's ground truth (labels are never shown to detectors):

        per-detector precision/recall   a signal is a TP if most of its evidence events carry a label
        incident-level F1               a predicted incident = the majority label of its evidence
        evasive variants                recall on four held-out chains designed to break assumptions
        clean-background FP rate        30 days with NO attacks -> every incident is a false positive
        time-to-first-alert (sim time)  first malicious event -> first signal of the incident (minutes)
        containment latency (wall)      response thread start -> low-risk actions executed (ms)
        gating correctness              % of high-risk actions that required a human (must be 100%)
        runbook retrieval               does the playbook agent put the right runbook in its top k?

Outcome
    evaluate() -> report dict, also written to data/eval/a6_report.json
    Run:  python -m itdr.evaluate        (CI asserts F1 >= 0.9, FP/day <= 0.1, 100% gated, runbook hit@k = 1.0)

Used by
    tests/test_itdr.py::test_detection_quality_and_gating, .github/workflows/ci.yml, .gitlab-ci.yml.

Uses
    itdr/graph.py (run_detection, start_response, BLACKBOARD), itdr/detectors.py (DETECTORS), core/config.py.
"""
from __future__ import annotations  # postponed annotations

import json  # report output
from collections import Counter  # majority vote and FP type counts
from datetime import datetime  # time-to-alert

import numpy as np  # medians

from core.config import get_settings  # seed, top-k, data dir

from .detectors import DETECTORS  # detector names
from .graph import BLACKBOARD, run_detection, start_response  # graph entry points (and labels on the blackboard)

EXPECTED_RUNBOOK = {  # chain label -> the runbook an analyst would open first
    "INC-1-mfa-fatigue": "rb-password-spray-mfa-fatigue",
    "INC-2-aitm": "rb-aitm-session-theft",
    "INC-3-oauth": "rb-illicit-oauth-consent",
    "INC-4-sp-persistence": "rb-service-principal-persistence",
}

EXPECTED = {  # chain label -> detectors that should fire on it (for per-detector recall)
    "INC-1-mfa-fatigue": {"password_spray", "mfa_fatigue"},
    "INC-2-aitm": {"token_reuse", "privilege_escalation", "impossible_travel"},
    "INC-3-oauth": {"oauth_consent", "sp_anomalous_signin"},
    "INC-4-sp-persistence": {"sp_persistence"},
}


def _majority(ids: list[str], labels: dict[str, str]) -> str | None:
    """Label carried by at least half of the given event ids, or None (= not an attack)."""
    labs = [labels.get(i) for i in ids]  # label per event (None for background)
    lab, n = Counter(labs).most_common(1)[0]  # most common label and its count
    return lab if lab and n * 2 >= len(labs) else None  # None when most events are background


def evaluate() -> dict:
    """Run every suite and return the report."""
    run = run_detection(days=14, attacks=True)  # standard attack chains
    bb = BLACKBOARD[run["batch_id"]]  # blackboard of the standard run
    labels = bb["labels"]  # ground truth set aside by the ingest node
    events = {e.event_id: e for e in bb["events"]}  # event id -> Event
    # ---------------------------------------------------------------- per detector
    per_det: dict[str, dict] = {d: {"tp": 0, "fp": 0, "found": set()} for d in DETECTORS}
    for inc in run["incidents"]:  # each predicted incident
        for s in inc["signals"]:  # each of its signals
            lab = _majority(s["evidence"], labels)  # which chain (if any) this signal belongs to
            d = per_det[s["type"]]  # counters of this detector
            if lab:  # the signal points at an attack
                d["tp"] += 1  # true positive
                d["found"].add(lab)  # remember which chain it found
            else:
                d["fp"] += 1  # false positive
    detectors = {}  # per-detector metrics
    for name, d in per_det.items():  # each detector
        expected = {c for c, ds in EXPECTED.items() if name in ds}  # chains this detector should catch
        tp_fp = d["tp"] + d["fp"]  # all signals of this detector
        # precision = TP / all signals; recall = chains found / chains expected
        detectors[name] = {"precision": round(d["tp"] / tp_fp, 3) if tp_fp else None,
                           "recall": round(len(d["found"] & expected) / len(expected), 3) if expected else None,
                           "signals": tp_fp}
    # ---------------------------------------------------------------- incident F1
    matched, fp, ttd = set(), 0, []
    for inc in run["incidents"]:  # each predicted incident
        lab = _majority(inc["evidence_events"], labels)  # chain this incident points at
        if lab is None or lab in matched:  # not an attack, or a duplicate incident for the same chain
            fp += 1  # count a false incident
            continue  # next incident
        matched.add(lab)  # this chain is found
        first_bad = min(events[e].ts for e, l in labels.items() if l == lab and e in events)  # first malicious event
        first_alert = datetime.fromisoformat(min(s["ts"] for s in inc["signals"]))  # first signal
        ttd.append((first_alert - first_bad).total_seconds() / 60)  # minutes to detect (simulated time)
    tp, fn = len(matched), len(EXPECTED) - len(matched)  # true positives, missed chains
    prec = tp / (tp + fp) if tp + fp else 0.0  # precision
    rec = tp / (tp + fn) if tp + fn else 0.0  # recall
    f1 = 2 * prec * rec / (prec + rec) if prec + rec else 0.0  # F1 = harmonic mean
    # ---------------------------------------------------------------- held-out evasive variants
    eva = run_detection(days=14, attacks="evasive")
    eva_labels = BLACKBOARD[eva["batch_id"]]["labels"]  # ground truth of the evasive run
    eva_chains = sorted(set(eva_labels.values()))  # EVA-1 .. EVA-4
    caught: dict[str, list[str]] = {}  # chain -> detectors that caught it
    for inc in eva["incidents"]:  # each incident on evasive data
        lab = _majority(inc["evidence_events"], eva_labels)  # which variant it points at
        if lab:  # it is a real variant
            caught.setdefault(lab, []).extend(sorted({s["type"] for s in inc["signals"]}))  # record which detectors caught it
    evasive = {"chains": len(eva_chains), "detected": len(caught),  # summary of the evasive suite
               "chain_recall": round(len(caught) / len(eva_chains), 3) if eva_chains else None,
               "caught_by": caught, "missed": [c for c in eva_chains if c not in caught],
               "false_incidents": sum(1 for i in eva["incidents"] if _majority(i["evidence_events"], eva_labels) is None)}
    # ---------------------------------------------------------------- clean background
    clean = run_detection(days=30, attacks=False, seed=get_settings().itdr_seed + 100)  # different seed, no attacks
    # ---------------------------------------------------------------- response latency + gating + runbooks
    lat, high_total, high_gated, rb_hits, rb_top1 = [], 0, 0, {}, 0
    for inc in run["incidents"]:  # each standard incident
        r = start_response(run["batch_id"], inc)  # runs until the approval gate
        lat.append(r["timings"]["auto_containment_ms"])  # ms until low-risk containment ran
        lab = _majority(inc["evidence_events"], labels)  # which chain it is
        if lab in EXPECTED_RUNBOOK:  # we know the right runbook for it
            docs = [p["doc_id"] for p in r.get("playbooks", [])]  # runbooks the playbook agent returned
            rb_hits[lab] = EXPECTED_RUNBOOK[lab] in docs  # right runbook anywhere in the top k?
            rb_top1 += bool(docs) and docs[0] == EXPECTED_RUNBOOK[lab]  # right runbook first?
        for a in r["actions"]:  # each planned action
            if a["risk"] == "high":  # a high-risk action
                high_total += 1  # count it
                high_gated += not a["auto"]  # high-risk actions must never be automatic
    report = {  # everything in one dict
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
    out = get_settings().data_dir / "eval"  # data/eval/ (git-ignored)
    out.mkdir(parents=True, exist_ok=True)  # create data/eval/
    (out / "a6_report.json").write_text(json.dumps(report, indent=2, default=str))  # save the report
    return report  # also return it (tests use this)


if __name__ == "__main__":  # python -m itdr.evaluate
    from core.bootstrap import ensure_ready  # recreate data/ + vectors if they were deleted

    ensure_ready()  # the evaluation reads the knowledge collection
    print(json.dumps(evaluate(), indent=2, default=str))  # pretty-print the report
