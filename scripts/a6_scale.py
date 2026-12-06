"""scripts/a6_scale.py - scale and false-positive benchmark.

Purpose
    Generate synthetic tenants of increasing size, time each pipeline stage, and count signals and
    incidents on attack-free (clean) data, where every signal is by definition a false positive.
    This is how the impossible-travel false positives at 2,000 users were found (see itdr/detectors.py).

        python -m scripts.a6_scale                  # 200x14d, 500x30d, 2000x30d, each with and without attacks
        python -m scripts.a6_scale --users 5000 --days 30

Outcome
    JSON list, one row per (size, attacks) run: events, generate/normalize/detect/correlate/forensics times
    in ms, number of signals and incidents, signals per detector, and the slowest detector.

Used by
    You, and tasks.ps1 / Makefile "scale".

Uses
    itdr/generator.py, itdr/normalize.py, itdr/detectors.py, itdr/correlation.py (no LangGraph, no LLM:
    it measures the deterministic pipeline directly).
"""
from __future__ import annotations  # postponed annotations

import argparse  # --users / --days
import json  # output
import time  # timings

from itdr.correlation import Incident, correlate, forensics  # correlation and forensics agents
from itdr.detectors import DETECTORS, run_detector  # detectors
from itdr.generator import generate  # synthetic tenant
from itdr.normalize import normalize_all  # ingestion


def _ms(t0: float) -> float:
    """Milliseconds since t0, rounded to 0.1."""
    return round((time.perf_counter() - t0) * 1000, 1)  # elapsed milliseconds


def run(users: int, days: int, attacks: bool | str) -> dict:
    """Run the pipeline once for a tenant size and return timings and counts."""
    t = time.perf_counter()  # start timer
    directory, raw = generate(days=days, n_users=users, attacks=attacks)  # synthetic logs
    gen_ms = _ms(t)  # generation time
    t = time.perf_counter()  # restart timer
    events = normalize_all(raw)  # vendor records -> Events
    norm_ms = _ms(t)  # normalisation time
    t = time.perf_counter()  # restart timer
    per_detector, signals = {}, []  # per-detector stats, all signals
    for name in DETECTORS:  # run each detector sequentially and time it
        t1 = time.perf_counter()  # per-detector timer
        s = run_detector(name, events, directory)  # run it
        per_detector[name] = {"signals": len(s), "ms": _ms(t1)}  # count and time
        signals += s  # collect signals
    detect_ms = _ms(t)  # all detectors
    t = time.perf_counter()  # restart timer
    incidents = correlate(signals)  # signals -> incidents
    corr_ms = _ms(t)  # correlation time
    t = time.perf_counter()  # restart timer
    for inc in incidents:  # each incident
        forensics(inc if isinstance(inc, Incident) else Incident.model_validate(inc), events)  # pivot on indicators
    fx_ms = _ms(t)  # forensics time
    return {"users": users, "days": days, "attacks": attacks, "events": len(events), "generate_ms": gen_ms,  # one result row
            "normalize_ms": norm_ms, "detect_all_ms": detect_ms, "correlate_ms": corr_ms, "forensics_ms": fx_ms,
            "signals": len(signals), "incidents": len(incidents),
            "signals_by_detector": {k: v["signals"] for k, v in per_detector.items() if v["signals"]},
            "slowest_detector": max(per_detector.items(), key=lambda kv: kv[1]["ms"])[0]}


def main() -> None:  # entry point
    ap = argparse.ArgumentParser()  # command-line parser
    ap.add_argument("--users", type=int)  # a single custom size instead of the default grid
    ap.add_argument("--days", type=int, default=30)  # days of telemetry
    a = ap.parse_args()  # parse options
    grid = [(a.users, a.days)] if a.users else [(200, 14), (500, 30), (2000, 30)]  # one custom size or the default grid
    rows = []  # result rows
    for users, days in grid:  # each size
        rows.append(run(users, days, attacks=True))  # with attacks
        rows.append(run(users, days, attacks=False))  # clean: every signal is a false positive
    print(json.dumps(rows, indent=1))  # print all rows as JSON


if __name__ == "__main__":  # python -m scripts.a6_scale
    main()  # run when executed as a module
