"""Synthetic Entra ID + Okta telemetry for a ~200-user org, with labelled attack chains.

Why synthetic: real identity logs are sensitive and real attack telemetry is
rare. The standard (and honest) approach is a generator with a *documented
injection methodology*:

  1. Background: N days of realistic behaviour - users sign in from their home
     city/ASN/device on workdays, some travel (plausibly), some fat-finger MFA,
     IT admins do legitimate role assignments, users consent to verified apps.
     The noise is what makes false positives possible - a detector that is
     never tested against noise is untested.
  2. Injection: four attack chains with ground-truth labels on every malicious
     event (``label`` = chain id). Labels are stripped before detection and
     only used by the evaluator.

Output is RAW vendor-shaped records (Entra sign-in / audit, Okta System Log)
so the ingestion agent has real normalisation work to do.
"""
from __future__ import annotations

import random
import uuid
from datetime import datetime, timedelta, timezone

CITIES = {  # city: (country, lat, lon, asn, isp)
    "London": ("GB", 51.507, -0.128, 5089, "Virgin Media"),
    "Hyderabad": ("IN", 17.385, 78.487, 24560, "Airtel"),
    "Zurich": ("CH", 47.377, 8.541, 3303, "Swisscom"),
    "New York": ("US", 40.713, -74.006, 7922, "Comcast"),
    "Berlin": ("DE", 52.520, 13.405, 3320, "Deutsche Telekom"),
    "Singapore": ("SG", 1.352, 103.820, 9506, "Singtel"),
}
ATTACKER = {"ip": "185.220.101.47", "asn": 208294, "isp": "BulletProof Hosting", "country": "RU", "lat": 55.75, "lon": 37.62,
            "ua": "python-requests/2.31 (evilginx-proxy)"}
UAS = ["Mozilla/5.0 (Windows NT 10.0; Win64; x64) Edge/131.0", "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) Safari/605.1",
       "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0", "Microsoft Office/16.0 (Windows NT 10.0)"]
GROUPS = ["Finance-Users", "Eng-Users", "HR-Users", "Helpdesk", "IT-Admins", "Cloud-Ops", "Okta-Federated"]
TENANT = "contoso-test"


def _ip(rng: random.Random, asn: int) -> str:
    return f"{(asn % 200) + 20}.{rng.randint(1, 254)}.{rng.randint(1, 254)}.{rng.randint(1, 254)}"


def make_directory(n_users: int = 200, seed: int = 7) -> dict:
    rng = random.Random(seed)
    users = []
    for i in range(1, n_users + 1):
        city = rng.choice(list(CITIES))
        groups = [rng.choice(GROUPS[:4])]
        if i <= 8:
            groups.append("IT-Admins")
        if 9 <= i <= 14:
            groups.append("Cloud-Ops")
        if i % 4 == 0:
            groups.append("Okta-Federated")
        users.append({"id": f"u{i:03d}", "upn": f"user{i:03d}@contoso.example", "city": city, "groups": sorted(set(groups)),
                      "ua": rng.choice(UAS), "home_ip": _ip(rng, CITIES[city][3]), "okta_id": f"00u{i:05d}"})
    users[0]["upn"] = "ceo@contoso.example"
    return {
        "tenant": TENANT,
        "users": users,
        "group_roles": {  # Entra directory roles / Azure RBAC granted via groups
            "IT-Admins": ["User Administrator", "Helpdesk Administrator"],
            "Cloud-Ops": ["Contributor:prod-sub", "Key Vault Secrets User:kv-prod"],
            "Finance-Users": ["Storage Blob Data Reader:sa-finance"],
            "Helpdesk": ["Helpdesk Administrator"],
        },
        "direct_roles": {"u002": ["Privileged Role Administrator"], "u003": ["Application Administrator"]},
        "role_controls": {  # what a role lets you reach
            "Global Administrator": ["tenant:all", "kv-prod", "sa-finance", "prod-sub", "mailbox:ceo"],
            "Privileged Role Administrator": ["Global Administrator"],
            "Application Administrator": ["app-credentials:all"],
            "User Administrator": ["reset-password:non-admins"],
            "Contributor:prod-sub": ["prod-sub"],
            "Key Vault Secrets User:kv-prod": ["kv-prod"],
            "Storage Blob Data Reader:sa-finance": ["sa-finance"],
            "Exchange Administrator": ["mailbox:ceo"],
        },
        "crown_jewels": {"tenant:all": 10, "kv-prod": 9, "prod-sub": 9, "mailbox:ceo": 8, "sa-finance": 7, "Global Administrator": 10},
        "verified_apps": {"Zoom": ["User.Read", "Calendars.Read"], "Slack": ["User.Read"], "Adobe Sign": ["User.Read", "Files.Read"]},
    }


# --------------------------------------------------------------------------- raw record builders
def entra_signin(ts, upn, ip, asn, city_or_geo, ua, success=True, token=None, mfa=None, label=None, app="Office 365"):
    if isinstance(city_or_geo, str):
        country, lat, lon = CITIES[city_or_geo][:3]
    else:
        country, lat, lon = city_or_geo
    rec = {"_kind": "entra_signin", "id": uuid.uuid4().hex, "createdDateTime": ts.isoformat(), "userPrincipalName": upn,
           "appDisplayName": app, "ipAddress": ip, "autonomousSystemNumber": asn, "userAgent": ua,
           "location": {"countryOrRegion": country, "geoCoordinates": {"latitude": lat, "longitude": lon}},
           "status": {"errorCode": 0 if success else 50126}, "correlationId": uuid.uuid4().hex,
           "uniqueTokenIdentifier": token or uuid.uuid4().hex[:22],
           "authenticationDetails": [mfa] if mfa else [], "_label": label}
    return rec


def entra_audit(ts, activity, initiator, target_type, target_name, props=None, label=None):
    return {"_kind": "entra_audit", "id": uuid.uuid4().hex, "activityDateTime": ts.isoformat(), "activityDisplayName": activity,
            "initiatedBy": {"user": {"userPrincipalName": initiator}},
            "targetResources": [{"type": target_type, "displayName": target_name, "modifiedProperties": props or []}],
            "result": "success", "_label": label}


def okta_event(ts, event_type, user, ip, geo, ua, outcome="SUCCESS", session=None, label=None, reason=None):
    country, lat, lon = geo
    return {"_kind": "okta", "uuid": uuid.uuid4().hex, "published": ts.isoformat(), "eventType": event_type,
            "actor": {"alternateId": user["upn"], "id": user["okta_id"]},
            "client": {"ipAddress": ip, "userAgent": {"rawUserAgent": ua},
                       "geographicalContext": {"country": country, "geolocation": {"lat": lat, "lon": lon}}},
            "outcome": {"result": outcome, "reason": reason},
            "authenticationContext": {"externalSessionId": session or uuid.uuid4().hex[:16]}, "_label": label}


# --------------------------------------------------------------------------- background
def background(d: dict, days: int, start: datetime, seed: int) -> list[dict]:
    rng = random.Random(seed)
    out: list[dict] = []
    for day in range(days):
        date = start + timedelta(days=day)
        if date.weekday() >= 5 and rng.random() < 0.8:
            continue
        for u in d["users"]:
            city = u["city"]
            if rng.random() < 0.01:  # legitimate travel: next sign-in from another city after a plausible gap
                city = rng.choice(list(CITIES))
            for _ in range(rng.randint(1, 3)):
                ts = date.replace(hour=rng.randint(7, 19), minute=rng.randint(0, 59))
                asn = CITIES[city][3]
                ip = u["home_ip"] if city == u["city"] else _ip(rng, asn)
                mfa = {"authenticationMethod": "Microsoft Authenticator", "succeeded": True}
                if "Okta-Federated" in u["groups"]:
                    out.append(okta_event(ts, "user.authentication.auth_via_mfa", u, ip, CITIES[city][:3], u["ua"]))
                else:
                    out.append(entra_signin(ts, u["upn"], ip, asn, city, u["ua"], mfa=mfa))
                if rng.random() < 0.02:  # benign: one denied push (fat finger), then success
                    out.append(entra_signin(ts - timedelta(minutes=1), u["upn"], ip, asn, city, u["ua"], success=False,
                                            mfa={"authenticationMethod": "Microsoft Authenticator", "succeeded": False}))
        # benign admin work: helpdesk role grants during business hours by IT admins
        if rng.random() < 0.3:
            admin = rng.choice(d["users"][:8])
            tgt = rng.choice(d["users"][20:])
            out.append(entra_audit(date.replace(hour=rng.randint(9, 17)), "Add member to role", admin["upn"], "User", tgt["upn"],
                                   [{"displayName": "Role.DisplayName", "newValue": "Helpdesk Administrator"}]))
        if rng.random() < 0.2:  # benign consents to verified apps
            u = rng.choice(d["users"])
            app, scopes = rng.choice(list(d["verified_apps"].items()))
            out.append(entra_audit(date.replace(hour=rng.randint(9, 17)), "Consent to application", u["upn"], "ServicePrincipal", app,
                                   [{"displayName": "ConsentAction.Permissions", "newValue": " ".join(scopes)},
                                    {"displayName": "Publisher.Verified", "newValue": "true"}]))
    return out


# --------------------------------------------------------------------------- attack chains
def inject_attacks(d: dict, day0: datetime, seed: int) -> list[dict]:
    rng = random.Random(seed + 1)
    users = {u["id"]: u for u in d["users"]}
    A = ATTACKER
    geo_a = (A["country"], A["lat"], A["lon"])
    ev: list[dict] = []

    # ---- INC-1: password spray -> MFA fatigue -> account takeover (victim u037)
    lbl, t = "INC-1-mfa-fatigue", day0.replace(hour=2, minute=10)
    for i, u in enumerate(rng.sample(d["users"][15:], 25)):
        ev.append(entra_signin(t + timedelta(seconds=40 * i), u["upn"], A["ip"], A["asn"], geo_a, A["ua"], success=False, label=lbl))
    victim = users["u037"]
    t2 = t + timedelta(minutes=25)
    for i in range(9):  # push bombing
        ev.append(entra_signin(t2 + timedelta(minutes=i), victim["upn"], A["ip"], A["asn"], geo_a, A["ua"], success=False,
                               mfa={"authenticationMethod": "Microsoft Authenticator", "succeeded": False}, label=lbl))
    ev.append(entra_signin(t2 + timedelta(minutes=10), victim["upn"], A["ip"], A["asn"], geo_a, A["ua"], success=True,
                           mfa={"authenticationMethod": "Microsoft Authenticator", "succeeded": True}, label=lbl))

    # ---- INC-2: AiTM token theft -> privilege escalation (victim u002 holds Privileged Role Administrator)
    lbl, t = "INC-2-aitm", day0.replace(hour=10, minute=5) + timedelta(days=2)
    v = users["u002"]
    token = "tok-" + uuid.uuid4().hex[:18]
    ev.append(entra_signin(t, v["upn"], v["home_ip"], CITIES[v["city"]][3], v["city"], v["ua"], token=token,
                           mfa={"authenticationMethod": "Microsoft Authenticator", "succeeded": True}, label=lbl))
    ev.append(entra_signin(t + timedelta(minutes=18), v["upn"], A["ip"], A["asn"], geo_a, A["ua"], token=token, label=lbl))
    ev.append(entra_audit(t + timedelta(minutes=31), "Add member to role", v["upn"], "User", "user166@contoso.example",
                          [{"displayName": "Role.DisplayName", "newValue": "Global Administrator"}], label=lbl))

    # ---- INC-3: illicit OAuth consent -> mailbox access by the app (victim u054, finance)
    lbl, t = "INC-3-oauth", day0.replace(hour=14, minute=40) + timedelta(days=4)
    v = users["u054"]
    ev.append(entra_audit(t, "Consent to application", v["upn"], "ServicePrincipal", "PDF-Converter-Pro",
                          [{"displayName": "ConsentAction.Permissions", "newValue": "Mail.Read Mail.Send Files.Read.All offline_access"},
                           {"displayName": "Publisher.Verified", "newValue": "false"}], label=lbl))
    for i in range(3):
        ev.append(entra_signin(t + timedelta(minutes=20 + 7 * i), "sp:PDF-Converter-Pro", A["ip"], A["asn"], geo_a, A["ua"],
                               app="Microsoft Graph", label=lbl))

    # ---- INC-4: service principal persistence (attacker using app admin u003)
    lbl, t = "INC-4-sp-persistence", day0.replace(hour=23, minute=15) + timedelta(days=6)
    v = users["u003"]
    ev.append(entra_signin(t - timedelta(minutes=5), v["upn"], A["ip"], A["asn"], geo_a, A["ua"], label=lbl))
    ev.append(entra_audit(t, "Add service principal", v["upn"], "ServicePrincipal", "svc-backup-sync", label=lbl))
    ev.append(entra_audit(t + timedelta(minutes=2), "Add service principal credentials", v["upn"], "ServicePrincipal", "svc-backup-sync",
                          [{"displayName": "KeyDescription", "newValue": "client secret, 2 years"}], label=lbl))
    ev.append(entra_audit(t + timedelta(minutes=4), "Add app role assignment to service principal", v["upn"], "ServicePrincipal",
                          "svc-backup-sync", [{"displayName": "AppRole.Value", "newValue": "RoleManagement.ReadWrite.Directory"}], label=lbl))
    return ev


def inject_evasive(d: dict, day0: datetime, seed: int) -> list[dict]:
    """Held-out variants that deliberately sit just outside the detectors' assumptions.

    A detector suite that scores 1.0 on the chains it was designed against
    proves little; these variants measure how brittle the thresholds are.
    """
    rng = random.Random(seed + 2)
    users = {u["id"]: u for u in d["users"]}
    A = ATTACKER
    geo_a = (A["country"], A["lat"], A["lon"])
    ev: list[dict] = []
    # EVA-1 low-and-slow spray from 3 rotating IPs, victim approves the 2nd push
    lbl, t = "EVA-1-slow-spray", day0.replace(hour=1)
    ips = [f"185.220.102.{i}" for i in (11, 12, 13)]
    for i, u in enumerate(rng.sample(d["users"][15:], 15)):
        ev.append(entra_signin(t + timedelta(minutes=7 * i), u["upn"], ips[i % 3], A["asn"], geo_a, A["ua"], success=False, label=lbl))
    v = users["u061"]
    ev.append(entra_signin(t + timedelta(minutes=110), v["upn"], ips[0], A["asn"], geo_a, A["ua"], success=False,
                           mfa={"authenticationMethod": "Microsoft Authenticator", "succeeded": False}, label=lbl))
    ev.append(entra_signin(t + timedelta(minutes=112), v["upn"], ips[0], A["asn"], geo_a, A["ua"], success=True,
                           mfa={"authenticationMethod": "Microsoft Authenticator", "succeeded": True}, label=lbl))
    # EVA-2 AiTM replay through a residential proxy in the victim's own city/ASN (only the UA changes)
    lbl, t = "EVA-2-aitm-resi-proxy", day0.replace(hour=11) + timedelta(days=1)
    v = users["u005"]
    tok = "tok-" + uuid.uuid4().hex[:18]
    asn = CITIES[v["city"]][3]
    ev.append(entra_signin(t, v["upn"], v["home_ip"], asn, v["city"], v["ua"], token=tok,
                           mfa={"authenticationMethod": "Microsoft Authenticator", "succeeded": True}, label=lbl))
    ev.append(entra_signin(t + timedelta(minutes=9), v["upn"], _ip(rng, asn), asn, v["city"], "Mozilla/5.0 (X11; Linux x86_64) Firefox/128.0",
                           token=tok, label=lbl))
    ev.append(entra_audit(t + timedelta(minutes=20), "Add member to role", v["upn"], "User", "user171@contoso.example",
                          [{"displayName": "Role.DisplayName", "newValue": "Exchange Administrator"}], label=lbl))
    # EVA-3 consent phishing via a compromised *verified* publisher
    lbl, t = "EVA-3-verified-publisher", day0.replace(hour=15) + timedelta(days=2)
    v = users["u078"]
    ev.append(entra_audit(t, "Consent to application", v["upn"], "ServicePrincipal", "DocuView Cloud",
                          [{"displayName": "ConsentAction.Permissions", "newValue": "Mail.Read offline_access"},
                           {"displayName": "Publisher.Verified", "newValue": "true"}], label=lbl))
    ev.append(entra_signin(t + timedelta(minutes=30), "sp:DocuView Cloud", A["ip"], A["asn"], geo_a, A["ua"], app="Microsoft Graph", label=lbl))
    # EVA-4 SP persistence spread over three days (outside a 24h correlation window)
    lbl, t = "EVA-4-slow-sp", day0.replace(hour=22) + timedelta(days=3)
    v = users["u003"]
    ev.append(entra_audit(t, "Add service principal", v["upn"], "ServicePrincipal", "svc-telemetry-agent", label=lbl))
    ev.append(entra_audit(t + timedelta(days=1), "Add service principal credentials", v["upn"], "ServicePrincipal", "svc-telemetry-agent",
                          [{"displayName": "KeyDescription", "newValue": "certificate"}], label=lbl))
    ev.append(entra_audit(t + timedelta(days=2), "Add app role assignment to service principal", v["upn"], "ServicePrincipal",
                          "svc-telemetry-agent", [{"displayName": "AppRole.Value", "newValue": "Application.ReadWrite.All"}], label=lbl))
    return ev


def generate(days: int = 14, n_users: int = 200, seed: int = 7, attacks: bool | str = True) -> tuple[dict, list[dict]]:
    """attacks: True/"standard" | "evasive" | "both" | False"""
    d = make_directory(n_users, seed)
    start = datetime(2026, 11, 2, tzinfo=timezone.utc)
    raw = background(d, days, start, seed)
    if attacks in (True, "standard", "both"):
        raw += inject_attacks(d, start + timedelta(days=3), seed)
    if attacks in ("evasive", "both"):
        raw += inject_evasive(d, start + timedelta(days=2), seed)
    raw.sort(key=lambda r: r.get("createdDateTime") or r.get("activityDateTime") or r.get("published"))
    return d, raw
