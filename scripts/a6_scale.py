"""A6 scale and false-positive benchmark.

Generates synthetic tenants of increasing size, times each pipeline stage, and
counts signals and incidents on attack-free (clean) data, where every signal
is by definition a false positive.

    python -m scripts.a6_scale                  # 200x14d, 500x30d, 2000x30d
    python -m scripts.a6_scale --users 5000 --days 30
"""
from __future__ import annotations

import argparse
import json
import time

from itdr.correlation import Incident, correlate, forensics
from itdr.detectors import DETECTORS, run_detector
from itdr.generator import generate
from itdr.normalize import normalize_all


def _ms(t0: float) -> float:
    return round((time.perf_counter() - t0) * 1000, 1)


def run(users: int, days: int, attacks: bool | str) -> dict:
    t = time.perf_counter()
    directory, raw = generate(days=days, n_users=users, attacks=attacks)
    gen_ms = _ms(t)
    t = time.perf_counter()
    events = normalize_all(raw)
    norm_ms = _ms(t)
    t = time.perf_counter()
    per_detector, signals = {}, []
    for name in DETECTORS:
        t1 = time.perf_counter()
        s = run_detector(name, events, directory)
        per_detector[name] = {"signals": len(s), "ms": _ms(t1)}
        signals += s
    detect_ms = _ms(t)
    t = time.perf_counter()
    incidents = correlate(signals)
    corr_ms = _ms(t)
    t = time.perf_counter()
    for inc in incidents:
        forensics(inc if isinstance(inc, Incident) else Incident.model_validate(inc), events)
    fx_ms = _ms(t)
    return {"users": users, "days": days, "attacks": attacks, "events": len(events), "generate_ms": gen_ms,
            "normalize_ms": norm_ms, "detect_all_ms": detect_ms, "correlate_ms": corr_ms, "forensics_ms": fx_ms,
            "signals": len(signals), "incidents": len(incidents),
            "signals_by_detector": {k: v["signals"] for k, v in per_detector.items() if v["signals"]},
            "slowest_detector": max(per_detector.items(), key=lambda kv: kv[1]["ms"])[0]}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--users", type=int)
    ap.add_argument("--days", type=int, default=30)
    a = ap.parse_args()
    grid = [(a.users, a.days)] if a.users else [(200, 14), (500, 30), (2000, 30)]
    rows = []
    for users, days in grid:
        rows.append(run(users, days, attacks=True))
        rows.append(run(users, days, attacks=False))  # clean: every signal is a false positive
    print(json.dumps(rows, indent=1))


if __name__ == "__main__":
    main()
