"""itdr/generator.py - synthetic Entra ID + Okta telemetry for a ~200-user company, with labelled attack chains.

Purpose
    Real identity logs are sensitive and real attack telemetry is rare, so the system is developed and
    evaluated on generated data with a documented injection method:

      1. Background: N days of realistic behaviour - users sign in from their home city/ASN/device on
         workdays, some travel (plausibly), some fat-finger MFA, IT admins make legitimate role
         assignments, users consent to verified apps. The noise is what makes false positives possible:
         a detector never tested against noise is untested.
      2. Injection: four attack chains with a ground-truth label on every malicious event
         ("_label" = chain id). Labels are removed before detection and only used by itdr/evaluate.py.
      3. Held-out evasive variants (inject_evasive) that deliberately break detector assumptions.

    Output is RAW vendor-shaped records (Entra sign-in, Entra audit, Okta System Log), so the ingestion
    agent (itdr/normalize.py) has real normalisation work to do.

Outcome
    generate(days=14, n_users=200, seed=7, attacks=True) -> (directory, raw_records)
      directory: users, groups, roles, what each role controls, crown jewels, verified apps
      raw_records: list of dicts sorted by time (about 4,100 records for 14 days / 200 users)

Used by
    itdr/graph.py (run_detection), itdr/detectors.py (TENANT), scripts/a6_scale.py.
    The same seed always produces the same tenant, so evaluation numbers are reproducible
    (only uuid-based record ids differ between runs).
"""
from __future__ import annotations  # postponed annotations

import random  # seeded pseudo-random generator: same seed -> same tenant
import uuid  # unique record ids and tokens
from datetime import datetime, timedelta, timezone  # timestamps

# Where users live: city -> (country code, latitude, longitude, ASN of the home ISP, ISP name)
CITIES = {
    "London": ("GB", 51.507, -0.128, 5089, "Virgin Media"),
    "Hyderabad": ("IN", 17.385, 78.487, 24560, "Airtel"),
    "Zurich": ("CH", 47.377, 8.541, 3303, "Swisscom"),
    "New York": ("US", 40.713, -74.006, 7922, "Comcast"),
    "Berlin": ("DE", 52.520, 13.405, 3320, "Deutsche Telekom"),
    "Singapore": ("SG", 1.352, 103.820, 9506, "Singtel"),
}
# The attacker's infrastructure, reused across all four campaigns (forensics links them through it)
ATTACKER = {"ip": "185.220.101.47", "asn": 208294, "isp": "BulletProof Hosting", "country": "RU", "lat": 55.75, "lon": 37.62,
            "ua": "python-requests/2.31 (evilginx-proxy)"}
# Normal user agents; each user gets one as "their device"
UAS = ["Mozilla/5.0 (Windows NT 10.0; Win64; x64) Edge/131.0", "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) Safari/605.1",
       "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0", "Microsoft Office/16.0 (Windows NT 10.0)"]
# Directory groups; "Okta-Federated" users sign in through Okta instead of Entra ID
GROUPS = ["Finance-Users", "Eng-Users", "HR-Users", "Helpdesk", "IT-Admins", "Cloud-Ops", "Okta-Federated"]
TENANT = "contoso-test"  # tenant name; must equal ITDR_ACTION_SCOPE for the executor to act (itdr/response.py)


def _ip(rng: random.Random, asn: int) -> str:
    """A fake IPv4 address whose first octet depends on the ASN (so each ISP has its own range)."""
    # first octet tied to the ISP, the rest random
    return f"{(asn % 200) + 20}.{rng.randint(1, 254)}.{rng.randint(1, 254)}.{rng.randint(1, 254)}"


def make_directory(n_users: int = 200, seed: int = 7) -> dict:
    """Build users, group memberships, role assignments and what each role can reach."""
    rng = random.Random(seed)  # dedicated generator so the directory is identical for a given seed
    users = []  # user records
    for i in range(1, n_users + 1):  # user001 .. user200
        city = rng.choice(list(CITIES))  # home city
        groups = [rng.choice(GROUPS[:4])]  # one business group (Finance, Eng, HR or Helpdesk)
        if i <= 8:  # first eight users
            groups.append("IT-Admins")  # users 1-8 are IT admins
        if 9 <= i <= 14:  # users 9 to 14
            groups.append("Cloud-Ops")  # users 9-14 run the cloud platform
        if i % 4 == 0:  # every fourth user
            groups.append("Okta-Federated")  # every 4th user authenticates through Okta
        users.append({"id": f"u{i:03d}", "upn": f"user{i:03d}@contoso.example", "city": city, "groups": sorted(set(groups)),
                      "ua": rng.choice(UAS),  # the user's usual device
                      "home_ip": _ip(rng, CITIES[city][3]),  # the user's usual IP
                      "okta_id": f"00u{i:05d}"})  # Okta user id
    users[0]["upn"] = "ceo@contoso.example"  # user 1 is the CEO (a crown-jewel mailbox)
    return {
        "tenant": TENANT,
        "users": users,
        "group_roles": {  # Entra directory roles / Azure RBAC granted through group membership
            "IT-Admins": ["User Administrator", "Helpdesk Administrator"],
            "Cloud-Ops": ["Contributor:prod-sub", "Key Vault Secrets User:kv-prod"],
            "Finance-Users": ["Storage Blob Data Reader:sa-finance"],
            "Helpdesk": ["Helpdesk Administrator"],
        },
        # roles assigned directly to a user (u002 can assign any role; u003 can manage app credentials)
        "direct_roles": {"u002": ["Privileged Role Administrator"], "u003": ["Application Administrator"]},
        "role_controls": {  # what holding a role lets you reach (edges of the identity graph)
            "Global Administrator": ["tenant:all", "kv-prod", "sa-finance", "prod-sub", "mailbox:ceo"],
            "Privileged Role Administrator": ["Global Administrator"],  # can make anyone Global Admin
            "Application Administrator": ["app-credentials:all"],
            "User Administrator": ["reset-password:non-admins"],
            "Contributor:prod-sub": ["prod-sub"],
            "Key Vault Secrets User:kv-prod": ["kv-prod"],
            "Storage Blob Data Reader:sa-finance": ["sa-finance"],
            "Exchange Administrator": ["mailbox:ceo"],
        },
        # value of each crown jewel (used to rank attack paths in itdr/identity_graph.py)
        "crown_jewels": {"tenant:all": 10, "kv-prod": 9, "prod-sub": 9, "mailbox:ceo": 8, "sa-finance": 7, "Global Administrator": 10},
        # apps from verified publishers users may consent to (benign consent noise)
        "verified_apps": {"Zoom": ["User.Read", "Calendars.Read"], "Slack": ["User.Read"], "Adobe Sign": ["User.Read", "Files.Read"]},
    }


# --------------------------------------------------------------------------- raw record builders
def entra_signin(ts, upn, ip, asn, city_or_geo, ua, success=True, token=None, mfa=None, label=None, app="Office 365"):
    """One Entra ID sign-in log record, shaped like the Microsoft Graph signIns resource (simplified)."""
    if isinstance(city_or_geo, str):  # a city name: look up country and coordinates
        country, lat, lon = CITIES[city_or_geo][:3]  # country, lat, lon of the city
    else:  # an explicit (country, lat, lon) tuple, e.g. the attacker's location
        country, lat, lon = city_or_geo  # explicit location tuple
    rec = {"_kind": "entra_signin",  # which mapper itdr/normalize.py must use
           "id": uuid.uuid4().hex, "createdDateTime": ts.isoformat(), "userPrincipalName": upn,
           "appDisplayName": app, "ipAddress": ip, "autonomousSystemNumber": asn, "userAgent": ua,
           "location": {"countryOrRegion": country, "geoCoordinates": {"latitude": lat, "longitude": lon}},
           "status": {"errorCode": 0 if success else 50126},  # 50126 = invalid username or password
           "correlationId": uuid.uuid4().hex,  # becomes the session id
           "uniqueTokenIdentifier": token or uuid.uuid4().hex[:22],  # same value in two sign-ins = token replay
           "authenticationDetails": [mfa] if mfa else [],  # empty when a token was presented (no authentication)
           "_label": label}  # ground truth (None for background); stripped before detection
    return rec  # the raw sign-in record


def entra_audit(ts, activity, initiator, target_type, target_name, props=None, label=None):
    """One Entra ID directory audit record (role assignments, consents, service principals)."""
    return {"_kind": "entra_audit", "id": uuid.uuid4().hex, "activityDateTime": ts.isoformat(), "activityDisplayName": activity,
            "initiatedBy": {"user": {"userPrincipalName": initiator}},  # who did it
            "targetResources": [{"type": target_type, "displayName": target_name,
                                 "modifiedProperties": props or []}],  # what changed (role name, scopes, ...)
            "result": "success", "_label": label}


def okta_event(ts, event_type, user, ip, geo, ua, outcome="SUCCESS", session=None, label=None, reason=None):
    """One Okta System Log event (a different vendor shape for the same kind of sign-in)."""
    country, lat, lon = geo  # location parts
    # Okta System Log shape
    return {"_kind": "okta", "uuid": uuid.uuid4().hex, "published": ts.isoformat(), "eventType": event_type,
            "actor": {"alternateId": user["upn"], "id": user["okta_id"]},
            "client": {"ipAddress": ip, "userAgent": {"rawUserAgent": ua},
                       "geographicalContext": {"country": country, "geolocation": {"lat": lat, "lon": lon}}},
            "outcome": {"result": outcome, "reason": reason},
            "authenticationContext": {"externalSessionId": session or uuid.uuid4().hex[:16]}, "_label": label}


# --------------------------------------------------------------------------- background
def background(d: dict, days: int, start: datetime, seed: int) -> list[dict]:
    """Benign activity: workday sign-ins, occasional travel and MFA mistakes, admin work, app consents."""
    rng = random.Random(seed)  # seeded: the same background every run
    out: list[dict] = []  # background records
    for day in range(days):  # each day of the window
        date = start + timedelta(days=day)  # this day's date
        if date.weekday() >= 5 and rng.random() < 0.8:  # most weekends are quiet
            continue  # skip the quiet weekend day
        for u in d["users"]:  # each user
            city = u["city"]  # home city by default
            if rng.random() < 0.01:  # legitimate travel: next sign-in from another city after a plausible gap
                city = rng.choice(list(CITIES))  # a different city today
            for _ in range(rng.randint(1, 3)):  # 1-3 sign-ins per user per day
                ts = date.replace(hour=rng.randint(7, 19), minute=rng.randint(0, 59))  # office hours
                asn = CITIES[city][3]  # ISP of the city
                ip = u["home_ip"] if city == u["city"] else _ip(rng, asn)  # home IP, or a local IP when travelling
                mfa = {"authenticationMethod": "Microsoft Authenticator", "succeeded": True}  # successful MFA step
                if "Okta-Federated" in u["groups"]:  # Okta users produce Okta events
                    # Okta-federated user: Okta event
                    out.append(okta_event(ts, "user.authentication.auth_via_mfa", u, ip, CITIES[city][:3], u["ua"]))
                else:
                    out.append(entra_signin(ts, u["upn"], ip, asn, city, u["ua"], mfa=mfa))  # Entra user: Entra sign-in
                if rng.random() < 0.02:  # benign: one denied push (fat finger), then success
                    # the mistaken denial one minute earlier
                    out.append(entra_signin(ts - timedelta(minutes=1), u["upn"], ip, asn, city, u["ua"], success=False,
                                            mfa={"authenticationMethod": "Microsoft Authenticator", "succeeded": False}))
        # benign admin work: helpdesk role grants during business hours by IT admins
        if rng.random() < 0.3:
            admin = rng.choice(d["users"][:8])  # one of the IT admins
            tgt = rng.choice(d["users"][20:])  # an ordinary user
            # admin grants Helpdesk Administrator (benign)
            out.append(entra_audit(date.replace(hour=rng.randint(9, 17)), "Add member to role", admin["upn"], "User", tgt["upn"],
                                   [{"displayName": "Role.DisplayName", "newValue": "Helpdesk Administrator"}]))
        if rng.random() < 0.2:  # benign consents to verified apps
            u = rng.choice(d["users"])  # a random user
            app, scopes = rng.choice(list(d["verified_apps"].items()))  # a verified app and its scopes
            # benign consent record
            out.append(entra_audit(date.replace(hour=rng.randint(9, 17)), "Consent to application", u["upn"], "ServicePrincipal", app,
                                   [{"displayName": "ConsentAction.Permissions", "newValue": " ".join(scopes)},
                                    {"displayName": "Publisher.Verified", "newValue": "true"}]))
    return out  # all background records


# --------------------------------------------------------------------------- attack chains
def inject_attacks(d: dict, day0: datetime, seed: int) -> list[dict]:
    """The four standard attack chains, every event labelled with its chain id."""
    rng = random.Random(seed + 1)  # separate generator so attacks do not shift the background
    users = {u["id"]: u for u in d["users"]}  # id -> user
    A = ATTACKER  # short alias
    geo_a = (A["country"], A["lat"], A["lon"])  # attacker location
    ev: list[dict] = []  # attack records

    # ---- INC-1: password spray -> MFA fatigue -> account takeover (victim u037)
    lbl, t = "INC-1-mfa-fatigue", day0.replace(hour=2, minute=10)  # 02:10, outside office hours
    for i, u in enumerate(rng.sample(d["users"][15:], 25)):  # 25 accounts, one failed password each, 40 s apart
        # one failed password per sprayed account
        ev.append(entra_signin(t + timedelta(seconds=40 * i), u["upn"], A["ip"], A["asn"], geo_a, A["ua"], success=False, label=lbl))
    victim = users["u037"]  # the account that falls
    t2 = t + timedelta(minutes=25)  # MFA bombing starts 25 minutes later
    for i in range(9):  # push bombing: 9 denied MFA prompts, one per minute
        # a denied push
        ev.append(entra_signin(t2 + timedelta(minutes=i), victim["upn"], A["ip"], A["asn"], geo_a, A["ua"], success=False,
                               mfa={"authenticationMethod": "Microsoft Authenticator", "succeeded": False}, label=lbl))
    # the tired user approves the 10th prompt: successful sign-in from the attacker's network
    ev.append(entra_signin(t2 + timedelta(minutes=10), victim["upn"], A["ip"], A["asn"], geo_a, A["ua"], success=True,
                           mfa={"authenticationMethod": "Microsoft Authenticator", "succeeded": True}, label=lbl))

    # ---- INC-2: AiTM token theft -> privilege escalation (victim u002 holds Privileged Role Administrator)
    lbl, t = "INC-2-aitm", day0.replace(hour=10, minute=5) + timedelta(days=2)
    v = users["u002"]  # victim with Privileged Role Administrator
    token = "tok-" + uuid.uuid4().hex[:18]  # the session token the phishing proxy steals
    # 10:05 the real user signs in (through the proxy) from home and completes MFA
    ev.append(entra_signin(t, v["upn"], v["home_ip"], CITIES[v["city"]][3], v["city"], v["ua"], token=token,
                           mfa={"authenticationMethod": "Microsoft Authenticator", "succeeded": True}, label=lbl))
    # 10:23 the attacker replays the same token from their infrastructure (no MFA step)
    ev.append(entra_signin(t + timedelta(minutes=18), v["upn"], A["ip"], A["asn"], geo_a, A["ua"], token=token, label=lbl))
    # 10:36 with the stolen session the attacker makes another account Global Administrator
    ev.append(entra_audit(t + timedelta(minutes=31), "Add member to role", v["upn"], "User", "user166@contoso.example",
                          [{"displayName": "Role.DisplayName", "newValue": "Global Administrator"}], label=lbl))

    # ---- INC-3: illicit OAuth consent -> mailbox access by the app (victim u054, finance)
    lbl, t = "INC-3-oauth", day0.replace(hour=14, minute=40) + timedelta(days=4)
    v = users["u054"]  # finance user who consents
    # the user consents to an unverified app asking for mail and file access
    ev.append(entra_audit(t, "Consent to application", v["upn"], "ServicePrincipal", "PDF-Converter-Pro",
                          [{"displayName": "ConsentAction.Permissions", "newValue": "Mail.Read Mail.Send Files.Read.All offline_access"},
                           {"displayName": "Publisher.Verified", "newValue": "false"}], label=lbl))
    for i in range(3):  # the app's service principal then signs in three times from the attacker's network
        # app signs in to Microsoft Graph from the attacker's network
        ev.append(entra_signin(t + timedelta(minutes=20 + 7 * i), "sp:PDF-Converter-Pro", A["ip"], A["asn"], geo_a, A["ua"],
                               app="Microsoft Graph", label=lbl))

    # ---- INC-4: service principal persistence (attacker using app admin u003)
    lbl, t = "INC-4-sp-persistence", day0.replace(hour=23, minute=15) + timedelta(days=6)
    v = users["u003"]  # the Application Administrator account
    ev.append(entra_signin(t - timedelta(minutes=5), v["upn"], A["ip"], A["asn"], geo_a, A["ua"], label=lbl))  # attacker logs in
    ev.append(entra_audit(t, "Add service principal", v["upn"], "ServicePrincipal", "svc-backup-sync", label=lbl))  # new app
    ev.append(entra_audit(t + timedelta(minutes=2), "Add service principal credentials", v["upn"], "ServicePrincipal", "svc-backup-sync",
                          # long-lived secret
                          [{"displayName": "KeyDescription", "newValue": "client secret, 2 years"}], label=lbl))
    ev.append(entra_audit(t + timedelta(minutes=4), "Add app role assignment to service principal", v["upn"], "ServicePrincipal",
                          "svc-backup-sync", [{"displayName": "AppRole.Value", "newValue": "RoleManagement.ReadWrite.Directory"}],
                          label=lbl))  # a permission that is effectively a path to Global Administrator
    return ev  # all labelled attack records


def inject_evasive(d: dict, day0: datetime, seed: int) -> list[dict]:
    """Held-out variants that deliberately sit just outside the detectors' assumptions.

    A detector suite that scores 1.0 on the chains it was designed against proves little; these
    variants measure how brittle the thresholds are (itdr/evaluate.py reports recall on them).
    """
    rng = random.Random(seed + 2)  # its own generator
    users = {u["id"]: u for u in d["users"]}  # id -> user
    A = ATTACKER  # attacker infrastructure
    geo_a = (A["country"], A["lat"], A["lon"])  # attacker location
    ev: list[dict] = []  # evasive records
    # EVA-1 low-and-slow spray from 3 rotating IPs, victim approves the 2nd push (beats per-IP/60-min counting)
    lbl, t = "EVA-1-slow-spray", day0.replace(hour=1)
    ips = [f"185.220.102.{i}" for i in (11, 12, 13)]  # three addresses in the attacker's ASN
    for i, u in enumerate(rng.sample(d["users"][15:], 15)):  # 15 failures, 7 minutes apart
        # a failure every 7 minutes, IP rotating
        ev.append(entra_signin(t + timedelta(minutes=7 * i), u["upn"], ips[i % 3], A["asn"], geo_a, A["ua"], success=False, label=lbl))
    v = users["u061"]  # the account that falls
    ev.append(entra_signin(t + timedelta(minutes=110), v["upn"], ips[0], A["asn"], geo_a, A["ua"], success=False,
                           mfa={"authenticationMethod": "Microsoft Authenticator", "succeeded": False}, label=lbl))  # one denial
    ev.append(entra_signin(t + timedelta(minutes=112), v["upn"], ips[0], A["asn"], geo_a, A["ua"], success=True,
                           # then approval
                           mfa={"authenticationMethod": "Microsoft Authenticator", "succeeded": True}, label=lbl))
    # EVA-2 AiTM replay through a residential proxy in the victim's own city/ASN (only the UA changes)
    lbl, t = "EVA-2-aitm-resi-proxy", day0.replace(hour=11) + timedelta(days=1)
    v = users["u005"]  # the AiTM victim
    tok = "tok-" + uuid.uuid4().hex[:18]  # the stolen token
    asn = CITIES[v["city"]][3]  # same ISP as the victim
    # real sign-in (with MFA) through the proxy
    ev.append(entra_signin(t, v["upn"], v["home_ip"], asn, v["city"], v["ua"], token=tok,
                           mfa={"authenticationMethod": "Microsoft Authenticator", "succeeded": True}, label=lbl))
    ev.append(entra_signin(t + timedelta(minutes=9), v["upn"], _ip(rng, asn), asn, v["city"], "Mozilla/5.0 (X11; Linux x86_64) Firefox/128.0",
                           token=tok, label=lbl))  # replay: same token, same ASN, different browser
    # escalation from the replayed session
    ev.append(entra_audit(t + timedelta(minutes=20), "Add member to role", v["upn"], "User", "user171@contoso.example",
                          [{"displayName": "Role.DisplayName", "newValue": "Exchange Administrator"}], label=lbl))
    # EVA-3 consent phishing via a compromised *verified* publisher (beats "unverified" as the risk key)
    lbl, t = "EVA-3-verified-publisher", day0.replace(hour=15) + timedelta(days=2)
    v = users["u078"]  # the consenting user
    # consent to a VERIFIED publisher's app
    ev.append(entra_audit(t, "Consent to application", v["upn"], "ServicePrincipal", "DocuView Cloud",
                          [{"displayName": "ConsentAction.Permissions", "newValue": "Mail.Read offline_access"},
                           {"displayName": "Publisher.Verified", "newValue": "true"}], label=lbl))
    # the app then signs in from abroad
    ev.append(entra_signin(t + timedelta(minutes=30), "sp:DocuView Cloud", A["ip"], A["asn"], geo_a, A["ua"], app="Microsoft Graph", label=lbl))
    # EVA-4 SP persistence spread over three days (outside a 24h correlation window)
    lbl, t = "EVA-4-slow-sp", day0.replace(hour=22) + timedelta(days=3)
    v = users["u003"]  # the Application Administrator account
    # day 0: create the app
    ev.append(entra_audit(t, "Add service principal", v["upn"], "ServicePrincipal", "svc-telemetry-agent", label=lbl))
    # day 1: add a credential
    ev.append(entra_audit(t + timedelta(days=1), "Add service principal credentials", v["upn"], "ServicePrincipal", "svc-telemetry-agent",
                          [{"displayName": "KeyDescription", "newValue": "certificate"}], label=lbl))
    # day 2: grant a dangerous permission
    ev.append(entra_audit(t + timedelta(days=2), "Add app role assignment to service principal", v["upn"], "ServicePrincipal",
                          "svc-telemetry-agent", [{"displayName": "AppRole.Value", "newValue": "Application.ReadWrite.All"}], label=lbl))
    return ev  # all evasive records


def generate(days: int = 14, n_users: int = 200, seed: int = 7, attacks: bool | str = True) -> tuple[dict, list[dict]]:
    """Build the tenant and its raw logs. attacks: True/"standard" | "evasive" | "both" | False (clean)."""
    d = make_directory(n_users, seed)  # users, roles, crown jewels
    start = datetime(2026, 11, 2, tzinfo=timezone.utc)  # fixed start date (a Monday) for reproducibility
    raw = background(d, days, start, seed)  # benign noise
    if attacks in (True, "standard", "both"):  # standard chains requested
        raw += inject_attacks(d, start + timedelta(days=3), seed)  # the four labelled chains
    if attacks in ("evasive", "both"):  # evasive variants requested
        raw += inject_evasive(d, start + timedelta(days=2), seed)  # the four held-out variants
    # sort all records by their timestamp field (each vendor names it differently)
    raw.sort(key=lambda r: r.get("createdDateTime") or r.get("activityDateTime") or r.get("published"))
    return d, raw  # directory and time-sorted raw logs
