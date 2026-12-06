"""itdr/normalize.py - ingestion agent: Entra ID sign-in/audit + Okta System Log -> one Event schema.

Purpose
    Every detector downstream speaks only this schema, so adding a third identity provider (Ping,
    Google Workspace) means writing one mapper here, not touching eight detectors. The fields mirror
    what detectors need: who, when, from where (ip/asn/geo), with what (user agent, token, session),
    what happened (event_type/result/mfa) and to what (target).

Outcome
    normalize(raw_record) -> Event, or None for record types we do not use
    normalize_all(raw_records) -> list[Event] sorted by time

Used by
    itdr/graph.py (ingest node), itdr/detectors.py and itdr/correlation.py (Event type),
    itdr/identity_graph.py (attacker changes), scripts/a6_scale.py, tests/test_itdr.py.

Uses
    pydantic (validation and datetime parsing of vendor timestamps).
"""
from __future__ import annotations  # postponed annotations

from datetime import datetime  # Event.ts type
from typing import Any  # loose dict values

from pydantic import BaseModel, Field  # validated data model


class Event(BaseModel):
    """One normalised identity event."""

    event_id: str  # vendor record id (Entra "id", Okta "uuid")
    ts: datetime  # when it happened (pydantic parses the vendor ISO strings)
    source: str  # entra_signin | entra_audit | okta
    actor: str  # UPN of the user, or sp:<name> for service principals
    event_type: str  # signin | mfa | role_assignment | oauth_consent | sp_created | sp_credential | sp_app_role
    result: str = "success"  # success | failure
    ip: str | None = None  # source IP address
    asn: int | None = None  # autonomous system number of the source network
    country: str | None = None  # two-letter country code
    lat: float | None = None  # latitude (impossible-travel distance)
    lon: float | None = None  # longitude
    user_agent: str | None = None  # browser/client string (attacker-controlled!)
    session_id: str | None = None  # Entra correlationId / Okta externalSessionId
    token_id: str | None = None  # Entra uniqueTokenIdentifier: the same value twice = token replay
    mfa_method: str | None = None  # e.g. "Microsoft Authenticator", "Okta Verify"
    mfa_result: str | None = None  # approved | denied
    target: dict[str, Any] = Field(default_factory=dict)  # {"type": ..., "name": ...} - app, user or service principal
    details: dict[str, Any] = Field(default_factory=dict)  # audit properties, e.g. {"Role.DisplayName": "Global Administrator"}
    label: str | None = None  # ground truth - removed before detection, used by the evaluator only


# Entra audit activity name -> our event_type (other activities are ignored)
_AUDIT_TYPES = {
    "Add member to role": "role_assignment",
    "Consent to application": "oauth_consent",
    "Add service principal": "sp_created",
    "Add service principal credentials": "sp_credential",
    "Add app role assignment to service principal": "sp_app_role",
}


def _props(r: dict) -> dict:
    """Flatten an audit record's modifiedProperties into {displayName: newValue}."""
    tr = (r.get("targetResources") or [{}])[0]  # first target resource (or empty)
    # {'Role.DisplayName': 'Global Administrator', ...}
    return {p["displayName"]: p.get("newValue") for p in tr.get("modifiedProperties", [])}


def normalize(raw: dict) -> Event | None:
    """Map one vendor record onto the Event schema, by its "_kind"."""
    k = raw.get("_kind")  # which vendor shape this is
    if k == "entra_signin":  # Entra ID sign-in record
        auth = (raw.get("authenticationDetails") or [{}])[0]  # first authentication step, if any
        geo = raw["location"]["geoCoordinates"]  # latitude / longitude
        ok = raw["status"]["errorCode"] == 0  # 0 = success
        has_mfa = bool(auth)  # empty details = no interactive authentication (e.g. token replay)
        return Event(  # the normalised sign-in
            event_id=raw["id"], ts=raw["createdDateTime"], source="entra_signin", actor=raw["userPrincipalName"],
            event_type="signin", result="success" if ok else "failure", ip=raw["ipAddress"], asn=raw.get("autonomousSystemNumber"),
            country=raw["location"]["countryOrRegion"], lat=geo["latitude"], lon=geo["longitude"], user_agent=raw.get("userAgent"),
            session_id=raw.get("correlationId"), token_id=raw.get("uniqueTokenIdentifier"),
            mfa_method=auth.get("authenticationMethod") if has_mfa else None,
            mfa_result=("approved" if auth.get("succeeded") else "denied") if has_mfa else None,
            target={"type": "app", "name": raw.get("appDisplayName")}, label=raw.get("_label"),
        )
    if k == "entra_audit":  # Entra ID audit record
        et = _AUDIT_TYPES.get(raw["activityDisplayName"])  # map the activity name
        if et is None:  # an activity no detector needs
            return None  # ignored activity
        tr = (raw.get("targetResources") or [{}])[0]  # first target resource
        return Event(  # the normalised audit event
            event_id=raw["id"], ts=raw["activityDateTime"], source="entra_audit",
            actor=raw["initiatedBy"]["user"]["userPrincipalName"], event_type=et, result=raw.get("result", "success"),
            target={"type": tr.get("type"), "name": tr.get("displayName")}, details=_props(raw), label=raw.get("_label"),
        )
    if k == "okta":  # Okta System Log record
        c = raw["client"]  # client block: IP, user agent, geo
        geo = c["geographicalContext"]  # Okta location block
        is_mfa = "mfa" in raw["eventType"]  # e.g. user.authentication.auth_via_mfa
        res = raw["outcome"]["result"]  # SUCCESS | FAILURE
        return Event(  # the normalised Okta sign-in
            event_id=raw["uuid"], ts=raw["published"], source="okta", actor=raw["actor"]["alternateId"], event_type="signin",
            result="success" if res == "SUCCESS" else "failure", ip=c["ipAddress"], country=geo["country"],
            lat=geo["geolocation"]["lat"], lon=geo["geolocation"]["lon"], user_agent=c["userAgent"]["rawUserAgent"],
            session_id=raw["authenticationContext"]["externalSessionId"], mfa_method="Okta Verify" if is_mfa else None,
            mfa_result=("approved" if res == "SUCCESS" else "denied") if is_mfa else None, label=raw.get("_label"),
        )
    return None  # unknown record kind


def normalize_all(raw: list[dict]) -> list[Event]:
    """Normalise every record, drop the ones we ignore, and sort by time (detectors assume time order)."""
    # only known record kinds, oldest first
    return sorted((e for e in (normalize(r) for r in raw) if e is not None), key=lambda e: e.ts)
