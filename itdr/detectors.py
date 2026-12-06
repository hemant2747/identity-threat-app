"""Anomaly agents - one deterministic detector per identity-attack signal.

Detectors are deliberately *not* LLMs: they run on every event, must be
cheap, explainable and testable, and their thresholds are tuned against the
clean background (false-positive budget). The LLM appears later, where
judgement and narrative matter (correlation hypothesis, analyst summary).

Each detector returns Signals with evidence event IDs and a confidence.
"""
from __future__ import annotations

import math
from collections import defaultdict
from datetime import timedelta

from pydantic import BaseModel, Field

from .normalize import Event

PRIVILEGED_ROLES = {"Global Administrator", "Privileged Role Administrator", "Application Administrator",
                    "Exchange Administrator", "Security Administrator", "Privileged Authentication Administrator"}
HIGH_RISK_SCOPES = {"Mail.Read", "Mail.ReadWrite", "Mail.Send", "Files.Read.All", "Files.ReadWrite.All",
                    "Directory.ReadWrite.All", "offline_access"}
DANGEROUS_APP_ROLES = {"RoleManagement.ReadWrite.Directory", "Directory.ReadWrite.All", "AppRoleAssignment.ReadWrite.All",
                       "Application.ReadWrite.All"}


class Signal(BaseModel):
    type: str
    actor: str
    confidence: float
    ts: str
    evidence: list[str] = Field(default_factory=list)
    indicators: dict = Field(default_factory=dict)  # ip, asn, token, app... used for correlation & forensics
    summary: str = ""


def _q(value, n: int = 40) -> str:
    """Attacker-controlled strings (app names, user agents, SP names) end up in summaries that an LLM
    reads. Clip them and strip characters that could break out of a quoted field."""
    v = " ".join(str(value or "").split()).replace("'", "").replace("`", "")
    return v if len(v) <= n else v[: n - 1] + "~"


def _km(a: Event, b: Event) -> float:
    if None in (a.lat, a.lon, b.lat, b.lon):
        return 0.0
    p1, p2 = math.radians(a.lat), math.radians(b.lat)
    dp, dl = p2 - p1, math.radians(b.lon - a.lon)
    h = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return 6371 * 2 * math.asin(math.sqrt(h))


def impossible_travel(events: list[Event], max_kmh: float = 1000, min_km: float = 500) -> list[Signal]:
    """Flag physically implausible travel between successful sign-ins.

    Lesson from scaling the synthetic org from 200 to 2,000 users: a plain
    "> 900 km/h" rule fires on legitimate long-haul flights (India -> US is
    ~13,000 km in ~13 h, i.e. ~1,000 km/h including time-zone noise). So:
      * flag outright only above 2 x max_kmh (no aircraft does that), or
      * above max_kmh when the session ALSO looks new (different user agent
        or a network the user has not used before).
    """
    last: dict[str, Event] = {}
    seen_asn: dict[str, set] = {}
    out = []
    for e in events:
        if e.event_type != "signin" or e.result != "success" or e.actor.startswith("sp:"):
            continue
        p = last.get(e.actor)
        asns = seen_asn.setdefault(e.actor, set())
        if p is not None:
            km = _km(p, e)
            hours = max((e.ts - p.ts).total_seconds() / 3600, 1 / 60)
            speed = km / hours
            new_context = (e.user_agent != p.user_agent) or (e.asn is not None and e.asn not in asns)
            if km >= min_km and (speed > 2 * max_kmh or (speed > max_kmh and new_context)):
                out.append(Signal(type="impossible_travel", actor=e.actor, ts=e.ts.isoformat(),
                                  confidence=min(0.99, 0.6 + speed / 20000 + (0.1 if new_context else 0)),
                                  evidence=[p.event_id, e.event_id],
                                  indicators={"ip": e.ip, "asn": e.asn, "country": e.country},
                                  summary=f"{km:.0f} km in {hours * 60:.0f} min ({speed:.0f} km/h) {p.country}->{e.country}"
                                          f"{' with new device/network' if new_context else ''}"))
        if e.asn is not None:
            asns.add(e.asn)
        last[e.actor] = e
    return out


def mfa_fatigue(events: list[Event], window_min: int = 15, min_denials: int = 5) -> list[Signal]:
    denials: dict[str, list[Event]] = defaultdict(list)
    out = []
    for e in events:
        if e.mfa_result is None:
            continue
        win = [d for d in denials[e.actor] if e.ts - d.ts <= timedelta(minutes=window_min)]
        if e.mfa_result == "denied":
            win.append(e)
        elif e.mfa_result == "approved" and len(win) >= min_denials:
            out.append(Signal(type="mfa_fatigue", actor=e.actor, ts=e.ts.isoformat(), confidence=min(0.99, 0.7 + 0.03 * len(win)),
                              evidence=[d.event_id for d in win] + [e.event_id], indicators={"ip": e.ip, "asn": e.asn},
                              summary=f"{len(win)} MFA denials in {window_min} min, then approval from {e.country}"))
            win = []
        denials[e.actor] = win
    return out


def password_spray(events: list[Event], window_min: int = 60, min_users: int = 10) -> list[Signal]:
    by_ip: dict[str, list[Event]] = defaultdict(list)
    for e in events:
        if e.event_type == "signin" and e.result == "failure" and e.mfa_result is None and e.ip:
            by_ip[e.ip].append(e)
    out = []
    for ip, evs in by_ip.items():
        evs.sort(key=lambda e: e.ts)
        for i, first in enumerate(evs):
            win = [e for e in evs[i:] if e.ts - first.ts <= timedelta(minutes=window_min)]
            users = {e.actor for e in win}
            if len(users) >= min_users:
                out.append(Signal(type="password_spray", actor=f"ip:{ip}", ts=win[-1].ts.isoformat(),
                                  confidence=min(0.99, 0.6 + 0.01 * len(users)), evidence=[e.event_id for e in win],
                                  indicators={"ip": ip, "asn": win[0].asn, "targets": sorted(users)},
                                  summary=f"{len(users)} accounts failed from {ip} within {window_min} min"))
                break
    return out


def token_reuse(events: list[Event]) -> list[Signal]:
    first_seen: dict[str, Event] = {}
    out = []
    for e in events:
        if e.event_type != "signin" or not e.token_id or e.result != "success":
            continue
        p = first_seen.get(e.token_id)
        if p is None:
            first_seen[e.token_id] = e
            continue
        if p.asn != e.asn and p.user_agent != e.user_agent:
            out.append(Signal(type="token_reuse", actor=e.actor, ts=e.ts.isoformat(), confidence=0.93,
                              evidence=[p.event_id, e.event_id], indicators={"token": e.token_id, "ip": e.ip, "asn": e.asn},
                              summary=f"token replayed from new ASN {e.asn} and UA '{_q(e.user_agent, 30)}' "
                                      f"{(e.ts - p.ts).total_seconds() / 60:.0f} min after issue (AiTM pattern)"))
    return out


def privilege_escalation(events: list[Event], directory: dict) -> list[Signal]:
    admins = {u["upn"] for u in directory["users"] if "IT-Admins" in u["groups"]}
    out = []
    for e in events:
        if e.event_type != "role_assignment":
            continue
        role = e.details.get("Role.DisplayName", "")
        if role not in PRIVILEGED_ROLES:
            continue  # helpdesk grants by IT admins are normal operations
        conf = 0.6 + (0.2 if e.actor not in admins else 0) + (0.15 if role == "Global Administrator" else 0)
        conf += 0.1 if (e.ts.hour < 7 or e.ts.hour > 20) else 0
        out.append(Signal(type="privilege_escalation", actor=e.actor, ts=e.ts.isoformat(), confidence=min(conf, 0.99),
                          evidence=[e.event_id], indicators={"role": role, "assignee": e.target.get("name")},
                          summary=f"{e.actor} assigned '{role}' to {_q(e.target.get('name'))}"))
    return out


def oauth_consent(events: list[Event]) -> list[Signal]:
    out = []
    for e in events:
        if e.event_type != "oauth_consent":
            continue
        scopes = set((e.details.get("ConsentAction.Permissions") or "").split())
        risky = scopes & HIGH_RISK_SCOPES
        verified = str(e.details.get("Publisher.Verified", "false")).lower() == "true"
        if risky and not verified:
            out.append(Signal(type="oauth_consent", actor=e.actor, ts=e.ts.isoformat(), confidence=0.6 + 0.08 * len(risky),
                              evidence=[e.event_id], indicators={"app": e.target.get("name"), "scopes": sorted(risky)},
                              summary=f"consent to unverified app '{_q(e.target.get('name'))}' with {sorted(risky)}"))
    return out


def sp_persistence(events: list[Event], window_h: int = 24) -> list[Signal]:
    created: dict[str, Event] = {}
    creds: dict[str, Event] = {}
    out = []
    for e in events:
        sp = e.target.get("name")
        if e.event_type == "sp_created":
            created[sp] = e
        elif e.event_type == "sp_credential":
            creds[sp] = e
        elif e.event_type == "sp_app_role" and e.details.get("AppRole.Value") in DANGEROUS_APP_ROLES:
            c = created.get(sp)
            if c and e.ts - c.ts <= timedelta(hours=window_h):
                ev = [c.event_id] + ([creds[sp].event_id] if sp in creds else []) + [e.event_id]
                out.append(Signal(type="sp_persistence", actor=e.actor, ts=e.ts.isoformat(), confidence=0.95, evidence=ev,
                                  indicators={"app": sp, "app_role": e.details.get("AppRole.Value")},
                                  summary=f"new SP '{_q(sp)}' got a secret and {e.details.get('AppRole.Value')} within {window_h}h"))
    return out


def sp_anomalous_signin(events: list[Event], home_countries: set[str]) -> list[Signal]:
    """Service principal signing in from outside the org's footprint (post-consent abuse)."""
    out, seen = [], set()
    for e in events:
        if e.actor.startswith("sp:") and e.event_type == "signin" and e.country not in home_countries and e.actor not in seen:
            seen.add(e.actor)
            out.append(Signal(type="sp_anomalous_signin", actor=e.actor, ts=e.ts.isoformat(), confidence=0.8, evidence=[e.event_id],
                              indicators={"app": e.actor[3:], "ip": e.ip, "asn": e.asn}, summary=f"sp:{_q(e.actor[3:])} signed in from {e.country}"))
    return out


DETECTORS = ["impossible_travel", "mfa_fatigue", "password_spray", "token_reuse", "privilege_escalation",
             "oauth_consent", "sp_persistence", "sp_anomalous_signin"]


def run_detector(name: str, events: list[Event], directory: dict) -> list[Signal]:
    if name == "privilege_escalation":
        return privilege_escalation(events, directory)
    if name == "sp_anomalous_signin":
        from .generator import CITIES

        return sp_anomalous_signin(events, {c[0] for c in CITIES.values()})
    return globals()[name](events)
