"""itdr/detectors.py - anomaly agents: one deterministic detector per identity-attack signal.

Purpose
    Detectors are deliberately NOT LLMs: they run on every event, must be cheap, explainable and
    unit-testable, and their thresholds are tuned against the clean background (a false-positive budget
    of at most 0.1 false incidents per day). The LLM appears later, only for the analyst narrative.

    The eight detectors and the attack step each one catches:
        impossible_travel     sign-ins too far apart for the time between them (with a new device/network)
        mfa_fatigue           several denied MFA pushes followed by an approval (push bombing)
        password_spray        failures across many accounts from one IP within an hour
        token_reuse           the same session token used from a new ASN and user agent (AiTM replay)
        privilege_escalation  a privileged directory role assigned (worse: by a non-admin, Global Admin, off-hours)
        oauth_consent         consent to an unverified app asking for risky scopes
        sp_persistence        new service principal + credential + dangerous app role within 24 h
        sp_anomalous_signin   a service principal signing in from outside the company's countries

Outcome
    run_detector(name, events, directory) -> list[Signal]; each Signal has a type, actor, confidence,
    evidence event ids, indicators (ip, asn, token, app, role, assignee...) and a one-line summary.

Used by
    itdr/graph.py (detect node, one Send per detector), itdr/correlation.py (Signal type),
    itdr/evaluate.py (DETECTORS list), scripts/a6_scale.py, tests/test_itdr.py.

Uses
    itdr/normalize.py (Event), itdr/generator.py (CITIES = the company's home countries).
"""
from __future__ import annotations  # postponed annotations

import math  # great-circle distance
from collections import defaultdict  # per-actor / per-IP buckets
from datetime import timedelta  # time windows

from pydantic import BaseModel, Field  # Signal model

from .normalize import Event  # the normalised event schema

# Directory roles that grant broad control (assignments of these are suspicious outside change control)
PRIVILEGED_ROLES = {"Global Administrator", "Privileged Role Administrator", "Application Administrator",
                    "Exchange Administrator", "Security Administrator", "Privileged Authentication Administrator"}
# OAuth scopes that give an app access to mail, files or the directory (risky in a consent)
HIGH_RISK_SCOPES = {"Mail.Read", "Mail.ReadWrite", "Mail.Send", "Files.Read.All", "Files.ReadWrite.All",
                    "Directory.ReadWrite.All", "offline_access"}
# Microsoft Graph application permissions that let an app take over the tenant
DANGEROUS_APP_ROLES = {"RoleManagement.ReadWrite.Directory", "Directory.ReadWrite.All", "AppRoleAssignment.ReadWrite.All",
                       "Application.ReadWrite.All"}


class Signal(BaseModel):
    """One detector finding."""

    type: str  # detector name, e.g. "token_reuse"
    actor: str  # who did it: UPN, sp:<app> or ip:<address> for sprays
    confidence: float  # 0..1; combined across signals in correlation
    ts: str  # ISO timestamp of the event that triggered the signal
    evidence: list[str] = Field(default_factory=list)  # event ids that support the finding
    indicators: dict = Field(default_factory=dict)  # ip, asn, token, app, role, assignee... used for correlation & forensics
    summary: str = ""  # one line for humans and the narrative LLM (attacker strings clipped by _q)


def _q(value, n: int = 40) -> str:
    """Clip an attacker-controlled string for use in a summary.

    App names, user agents and SP names end up in summaries that an LLM reads. Collapse whitespace,
    remove quote characters (so the value cannot break out of the quotes around it) and cut to n
    characters, marking the cut with "~". Full values stay in Signal.indicators, which only code reads.
    """
    v = " ".join(str(value or "").split()).replace("'", "").replace("`", "")  # normalise whitespace, strip quotes
    return v if len(v) <= n else v[: n - 1] + "~"  # clip long values


def _km(a: Event, b: Event) -> float:
    """Great-circle (haversine) distance in km between two events' coordinates (0 if unknown)."""
    if None in (a.lat, a.lon, b.lat, b.lon):  # a location is missing
        return 0.0  # unknown distance counts as zero
    p1, p2 = math.radians(a.lat), math.radians(b.lat)  # latitudes in radians
    dp, dl = p2 - p1, math.radians(b.lon - a.lon)  # latitude and longitude differences
    h = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2  # haversine formula
    return 6371 * 2 * math.asin(math.sqrt(h))  # Earth radius 6371 km


def impossible_travel(events: list[Event], max_kmh: float = 1000, min_km: float = 500) -> list[Signal]:
    """Flag physically implausible travel between consecutive successful sign-ins of the same user.

    Lesson from scaling the synthetic org from 200 to 2,000 users: a plain "> 900 km/h" rule fires on
    legitimate long-haul flights (India -> US is ~13,000 km in ~13 h, i.e. ~1,000 km/h including
    time-zone noise). So:
      * flag outright only above 2 x max_kmh (no aircraft does that), or
      * above max_kmh when the session ALSO looks new (different user agent or a network the user
        has not used before).
    """
    last: dict[str, Event] = {}  # actor -> previous successful sign-in
    seen_asn: dict[str, set] = {}  # actor -> networks (ASNs) seen before
    out = []  # signals found
    for e in events:  # events are time-ordered (normalize_all sorts them)
        if e.event_type != "signin" or e.result != "success" or e.actor.startswith("sp:"):  # users' successful sign-ins only
            continue  # skip everything else
        p = last.get(e.actor)  # previous sign-in of this user
        asns = seen_asn.setdefault(e.actor, set())  # networks this user has used so far
        if p is not None:  # not the user's first sign-in
            km = _km(p, e)  # distance between the two locations
            hours = max((e.ts - p.ts).total_seconds() / 3600, 1 / 60)  # elapsed time, at least one minute
            speed = km / hours  # implied travel speed
            new_context = (e.user_agent != p.user_agent) or (e.asn is not None and e.asn not in asns)  # new device or network
            # far enough, and either absurdly fast or fast with a new device/network
            if km >= min_km and (speed > 2 * max_kmh or (speed > max_kmh and new_context)):
                out.append(Signal(type="impossible_travel", actor=e.actor, ts=e.ts.isoformat(),
                                  confidence=min(0.99, 0.6 + speed / 20000 + (0.1 if new_context else 0)),  # faster = surer
                                  evidence=[p.event_id, e.event_id],
                                  indicators={"ip": e.ip, "asn": e.asn, "country": e.country},
                                  summary=f"{km:.0f} km in {hours * 60:.0f} min ({speed:.0f} km/h) {p.country}->{e.country}"
                                          f"{' with new device/network' if new_context else ''}"))
        if e.asn is not None:  # the sign-in had a known network
            asns.add(e.asn)  # remember this network for the user
        last[e.actor] = e  # this sign-in becomes "previous"
    return out  # all impossible-travel signals


def mfa_fatigue(events: list[Event], window_min: int = 15, min_denials: int = 5) -> list[Signal]:
    """At least min_denials denied MFA prompts within window_min minutes, then an approval (push bombing)."""
    denials: dict[str, list[Event]] = defaultdict(list)  # actor -> recent denials
    out = []  # signals found
    for e in events:  # events in time order
        if e.mfa_result is None:  # only MFA outcomes matter here
            continue  # skip non-MFA events
        win = [d for d in denials[e.actor] if e.ts - d.ts <= timedelta(minutes=window_min)]  # denials still in the window
        if e.mfa_result == "denied":  # a denied prompt
            win.append(e)  # one more denial
        elif e.mfa_result == "approved" and len(win) >= min_denials:  # approval after many denials
            # push bombing detected
            out.append(Signal(type="mfa_fatigue", actor=e.actor, ts=e.ts.isoformat(), confidence=min(0.99, 0.7 + 0.03 * len(win)),
                              evidence=[d.event_id for d in win] + [e.event_id], indicators={"ip": e.ip, "asn": e.asn},
                              summary=f"{len(win)} MFA denials in {window_min} min, then approval from {e.country}"))
            win = []  # start counting again
        denials[e.actor] = win  # save the trimmed window for this user
    return out  # all MFA-fatigue signals


def password_spray(events: list[Event], window_min: int = 60, min_users: int = 10) -> list[Signal]:
    """Password failures (without MFA) for at least min_users distinct accounts from one IP within window_min."""
    by_ip: dict[str, list[Event]] = defaultdict(list)  # source IP -> failed sign-ins
    for e in events:  # collect failures per source IP
        if e.event_type == "signin" and e.result == "failure" and e.mfa_result is None and e.ip:  # wrong password, not MFA
            by_ip[e.ip].append(e)  # group by the attacking IP
    out = []  # signals found
    for ip, evs in by_ip.items():  # each source IP
        evs.sort(key=lambda e: e.ts)  # oldest failure first
        for i, first in enumerate(evs):  # slide a window starting at each failure
            # failures within window_min of this one
            win = [e for e in evs[i:] if e.ts - first.ts <= timedelta(minutes=window_min)]
            users = {e.actor for e in win}  # distinct accounts targeted
            if len(users) >= min_users:  # enough different accounts: it is a spray
                # the IP is the actor of a spray
                out.append(Signal(type="password_spray", actor=f"ip:{ip}", ts=win[-1].ts.isoformat(),
                                  confidence=min(0.99, 0.6 + 0.01 * len(users)), evidence=[e.event_id for e in win],
                                  indicators={"ip": ip, "asn": win[0].asn, "targets": sorted(users)},
                                  summary=f"{len(users)} accounts failed from {ip} within {window_min} min"))
                break  # one signal per IP is enough
    return out  # all spray signals


def token_reuse(events: list[Event]) -> list[Signal]:
    """The same session token seen again from a different ASN AND a different user agent (AiTM replay)."""
    first_seen: dict[str, Event] = {}  # token id -> first successful sign-in with it
    out = []  # signals found
    for e in events:  # events in time order
        if e.event_type != "signin" or not e.token_id or e.result != "success":  # only successful sign-ins that carry a token
            continue  # skip everything else
        p = first_seen.get(e.token_id)  # earlier use of the same token
        if p is None:  # first use of this token
            first_seen[e.token_id] = e  # remember the first use
            continue  # nothing to compare yet
        if p.asn != e.asn and p.user_agent != e.user_agent:  # replayed from somewhere else
            out.append(Signal(type="token_reuse", actor=e.actor, ts=e.ts.isoformat(), confidence=0.93,  # AiTM replay detected
                              evidence=[p.event_id, e.event_id], indicators={"token": e.token_id, "ip": e.ip, "asn": e.asn},
                              summary=f"token replayed from new ASN {e.asn} and UA '{_q(e.user_agent, 30)}' "
                                      f"{(e.ts - p.ts).total_seconds() / 60:.0f} min after issue (AiTM pattern)"))
    return out  # all token-reuse signals


def privilege_escalation(events: list[Event], directory: dict) -> list[Signal]:
    """Privileged role assignments; confidence rises for non-admin assigners, Global Admin and off-hours."""
    admins = {u["upn"] for u in directory["users"] if "IT-Admins" in u["groups"]}  # who normally assigns roles
    out = []  # signals found
    for e in events:  # events in time order
        if e.event_type != "role_assignment":  # only role assignments
            continue  # skip everything else
        role = e.details.get("Role.DisplayName", "")  # which role was assigned
        if role not in PRIVILEGED_ROLES:  # not a privileged role
            continue  # helpdesk grants by IT admins are normal operations
        # base + non-admin assigner + Global Admin
        conf = 0.6 + (0.2 if e.actor not in admins else 0) + (0.15 if role == "Global Administrator" else 0)
        conf += 0.1 if (e.ts.hour < 7 or e.ts.hour > 20) else 0  # outside business hours
        # privileged assignment detected
        out.append(Signal(type="privilege_escalation", actor=e.actor, ts=e.ts.isoformat(), confidence=min(conf, 0.99),
                          evidence=[e.event_id], indicators={"role": role, "assignee": e.target.get("name")},
                          summary=f"{e.actor} assigned '{role}' to {_q(e.target.get('name'))}"))
    return out  # all privilege-escalation signals


def oauth_consent(events: list[Event]) -> list[Signal]:
    """Consent to an UNVERIFIED publisher's app that requests at least one high-risk scope."""
    out = []  # signals found
    for e in events:  # events in time order
        if e.event_type != "oauth_consent":  # only OAuth consents
            continue  # skip everything else
        scopes = set((e.details.get("ConsentAction.Permissions") or "").split())  # granted scopes
        risky = scopes & HIGH_RISK_SCOPES  # the dangerous ones
        verified = str(e.details.get("Publisher.Verified", "false")).lower() == "true"  # publisher verified by Microsoft?
        if risky and not verified:  # risky scopes from an unverified publisher
            out.append(Signal(type="oauth_consent", actor=e.actor, ts=e.ts.isoformat(), confidence=0.6 + 0.08 * len(risky),
                              evidence=[e.event_id],
                              indicators={"app": e.target.get("name"), "scopes": sorted(risky)},  # full app name kept here
                              summary=f"consent to unverified app '{_q(e.target.get('name'))}' with {sorted(risky)}"))
    return out  # all consent signals


def sp_persistence(events: list[Event], window_h: int = 24) -> list[Signal]:
    """New service principal, (optional) credential and a dangerous app role within window_h hours."""
    created: dict[str, Event] = {}  # SP name -> creation event
    creds: dict[str, Event] = {}  # SP name -> credential event
    out = []  # signals found
    for e in events:  # events in time order
        sp = e.target.get("name")  # the service principal's name
        if e.event_type == "sp_created":  # step 1: the SP is created
            created[sp] = e  # remember when
        elif e.event_type == "sp_credential":  # step 2: a secret or certificate is added
            creds[sp] = e  # remember it
        # step 3: a dangerous Graph permission is granted
        elif e.event_type == "sp_app_role" and e.details.get("AppRole.Value") in DANGEROUS_APP_ROLES:
            c = created.get(sp)  # when was this SP created?
            if c and e.ts - c.ts <= timedelta(hours=window_h):  # created recently, then given a dangerous role
                # creation, credential (if seen) and role events
                ev = [c.event_id] + ([creds[sp].event_id] if sp in creds else []) + [e.event_id]
                # persistence detected
                out.append(Signal(type="sp_persistence", actor=e.actor, ts=e.ts.isoformat(), confidence=0.95, evidence=ev,
                                  indicators={"app": sp, "app_role": e.details.get("AppRole.Value")},
                                  summary=f"new SP '{_q(sp)}' got a secret and {e.details.get('AppRole.Value')} within {window_h}h"))
    return out  # all SP-persistence signals


def sp_anomalous_signin(events: list[Event], home_countries: set[str]) -> list[Signal]:
    """Service principal signing in from outside the org's footprint (post-consent abuse). One signal per SP."""
    out, seen = [], set()  # signals found, SPs already reported
    for e in events:  # events in time order
        # an SP signing in from a foreign country, first time
        if e.actor.startswith("sp:") and e.event_type == "signin" and e.country not in home_countries and e.actor not in seen:
            seen.add(e.actor)  # report each service principal once
            # anomalous SP sign-in detected
            out.append(Signal(type="sp_anomalous_signin", actor=e.actor, ts=e.ts.isoformat(), confidence=0.8, evidence=[e.event_id],
                              indicators={"app": e.actor[3:], "ip": e.ip, "asn": e.asn},
                              summary=f"sp:{_q(e.actor[3:])} signed in from {e.country}"))
    return out  # all anomalous SP sign-in signals


# The detectors the graph fans out to (one LangGraph Send per name), in a stable order
DETECTORS = ["impossible_travel", "mfa_fatigue", "password_spray", "token_reuse", "privilege_escalation",
             "oauth_consent", "sp_persistence", "sp_anomalous_signin"]


def run_detector(name: str, events: list[Event], directory: dict) -> list[Signal]:
    """Run one detector by name, passing the extra context the few that need it."""
    if name == "privilege_escalation":  # needs the directory
        return privilege_escalation(events, directory)  # needs to know who the admins are
    if name == "sp_anomalous_signin":  # needs the company's countries
        from .generator import CITIES  # the company's home countries (imported here to keep module load light)

        # first element of each CITIES entry is the country code
        return sp_anomalous_signin(events, {c[0] for c in CITIES.values()})
    return globals()[name](events)  # all others take only the events
