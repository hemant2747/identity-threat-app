"""Ingestion agent: Entra ID sign-in/audit + Okta System Log -> one event schema.

Every detector downstream speaks only this schema, so adding a third identity
provider (Ping, Google Workspace) means writing one mapper, not touching six
detectors. Fields mirror what real detectors need: who, when, from where
(ip/asn/geo), with what (user agent, token, session), what happened
(event_type/result/mfa) and to what (target).
"""
from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field


class Event(BaseModel):
    event_id: str
    ts: datetime
    source: str  # entra_signin | entra_audit | okta
    actor: str  # UPN, or sp:<name> for service principals
    event_type: str  # signin | mfa | role_assignment | oauth_consent | sp_created | sp_credential | sp_app_role
    result: str = "success"
    ip: str | None = None
    asn: int | None = None
    country: str | None = None
    lat: float | None = None
    lon: float | None = None
    user_agent: str | None = None
    session_id: str | None = None
    token_id: str | None = None
    mfa_method: str | None = None
    mfa_result: str | None = None  # approved | denied
    target: dict[str, Any] = Field(default_factory=dict)
    details: dict[str, Any] = Field(default_factory=dict)
    label: str | None = None  # ground truth - removed before detection, used by eval only


_AUDIT_TYPES = {
    "Add member to role": "role_assignment",
    "Consent to application": "oauth_consent",
    "Add service principal": "sp_created",
    "Add service principal credentials": "sp_credential",
    "Add app role assignment to service principal": "sp_app_role",
}


def _props(r: dict) -> dict:
    tr = (r.get("targetResources") or [{}])[0]
    return {p["displayName"]: p.get("newValue") for p in tr.get("modifiedProperties", [])}


def normalize(raw: dict) -> Event | None:
    k = raw.get("_kind")
    if k == "entra_signin":
        auth = (raw.get("authenticationDetails") or [{}])[0]
        geo = raw["location"]["geoCoordinates"]
        ok = raw["status"]["errorCode"] == 0
        has_mfa = bool(auth)
        return Event(
            event_id=raw["id"], ts=raw["createdDateTime"], source="entra_signin", actor=raw["userPrincipalName"],
            event_type="signin", result="success" if ok else "failure", ip=raw["ipAddress"], asn=raw.get("autonomousSystemNumber"),
            country=raw["location"]["countryOrRegion"], lat=geo["latitude"], lon=geo["longitude"], user_agent=raw.get("userAgent"),
            session_id=raw.get("correlationId"), token_id=raw.get("uniqueTokenIdentifier"),
            mfa_method=auth.get("authenticationMethod") if has_mfa else None,
            mfa_result=("approved" if auth.get("succeeded") else "denied") if has_mfa else None,
            target={"type": "app", "name": raw.get("appDisplayName")}, label=raw.get("_label"),
        )
    if k == "entra_audit":
        et = _AUDIT_TYPES.get(raw["activityDisplayName"])
        if et is None:
            return None
        tr = (raw.get("targetResources") or [{}])[0]
        return Event(
            event_id=raw["id"], ts=raw["activityDateTime"], source="entra_audit",
            actor=raw["initiatedBy"]["user"]["userPrincipalName"], event_type=et, result=raw.get("result", "success"),
            target={"type": tr.get("type"), "name": tr.get("displayName")}, details=_props(raw), label=raw.get("_label"),
        )
    if k == "okta":
        c = raw["client"]
        geo = c["geographicalContext"]
        is_mfa = "mfa" in raw["eventType"]
        res = raw["outcome"]["result"]
        return Event(
            event_id=raw["uuid"], ts=raw["published"], source="okta", actor=raw["actor"]["alternateId"], event_type="signin",
            result="success" if res == "SUCCESS" else "failure", ip=c["ipAddress"], country=geo["country"],
            lat=geo["geolocation"]["lat"], lon=geo["geolocation"]["lon"], user_agent=c["userAgent"]["rawUserAgent"],
            session_id=raw["authenticationContext"]["externalSessionId"], mfa_method="Okta Verify" if is_mfa else None,
            mfa_result=("approved" if res == "SUCCESS" else "denied") if is_mfa else None, label=raw.get("_label"),
        )
    return None


def normalize_all(raw: list[dict]) -> list[Event]:
    return sorted((e for e in (normalize(r) for r in raw) if e is not None), key=lambda e: e.ts)
