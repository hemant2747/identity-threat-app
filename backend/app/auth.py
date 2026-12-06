"""app/auth.py - authentication: every request becomes a Principal; only admins may detect or approve.

Purpose
    Validate the bearer token on each request and turn it into a Principal (id, tenant, groups, roles).

    AUTH_MODE=dev    HS256 tokens minted by POST /auth/dev-token from data/users.json (only when ENV=local).
                     The frontend's sign-in page lists these users (GET /auth/dev-users).
                     frank and hemant have the "Admin" role, erin is read-only.
    AUTH_MODE=entra  Microsoft Entra ID (Azure AD) access tokens, RS256, validated against the tenant's
                     JWKS keys, audience and issuer. Claims mapping:
                        preferred_username / oid -> principal id
                        tid    -> tenant
                        groups -> groups (GUIDs mapped to names via data/group_map.json if present)
                        roles  -> app roles; "Admin" may run detection and approve containment

    The approver recorded in the agent's audit log always comes from the validated token (app/routes.py puts
    Principal.id into the decision it sends to the agent service), never from the request body.

Outcome
    get_principal  -> FastAPI dependency: Principal or HTTP 401
    require_admin  -> FastAPI dependency: Principal with the Admin role or HTTP 403
    mint_dev_token -> signed dev JWT (HTTP 403 outside ENV=local, 404 for unknown users)
    dev_users      -> [{id, title, roles}] for the sign-in page (HTTP 403 outside ENV=local)

Used by
    app/main.py (/auth/dev-token, /auth/dev-users, /auth/me, /metrics), app/routes.py (every /a6 route).

Uses
    app/config.py (AUTH_MODE, JWT_SECRET, ENTRA_*, USERS_FILE, GROUP_MAP_FILE), PyJWT, FastAPI security helpers.
"""
from __future__ import annotations  # postponed annotations

import json  # read users.json / group_map.json
import time  # token issue / expiry times
from functools import lru_cache  # cache the JWKS client and group map

import jwt  # PyJWT: encode/decode/verify JWTs
from fastapi import Depends, HTTPException, Request, status  # dependency injection, request, HTTP errors
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer  # reads "Authorization: Bearer <token>"
from pydantic import BaseModel, Field  # Principal model

from .bootstrap import ensure_data  # recreate backend/data/ if it was deleted
from .config import get_settings  # auth settings

bearer = HTTPBearer(auto_error=False)  # auto_error=False: we return our own 401 message when the header is missing


class Principal(BaseModel):
    """The authenticated caller, as the agents and the audit log see it."""

    id: str  # user id (dev: users.json key; Entra: preferred_username or object id)
    tenant: str  # tenant id
    groups: list[str] = Field(default_factory=list)  # group names
    roles: list[str] = Field(default_factory=list)  # app roles, e.g. ["Admin"]

    @property
    def is_admin(self) -> bool:
        """Admins may run detection and approve containment."""
        return "Admin" in self.roles  # role from the token


def _dev_users() -> dict:
    """users.json, but only in local dev mode."""
    s = get_settings()  # current configuration
    if s.env != "local" or s.auth_mode != "dev":  # never expose or mint dev identities outside local dev mode
        raise HTTPException(status.HTTP_403_FORBIDDEN, "dev tokens are disabled outside ENV=local")  # refuse
    ensure_data()  # users.json comes back from backend/seed/ if backend/data/ was deleted
    return json.loads(s.users_file.read_text(encoding="utf-8"))  # {"frank": {...}, "erin": {...}}


def dev_users() -> list[dict]:
    """The dev users for the frontend's sign-in page (no secrets: id, title, roles)."""
    # one entry per user
    return [{"id": k, "title": v.get("title", ""), "roles": v.get("roles", [])} for k, v in _dev_users().items()]


def mint_dev_token(user_id: str, ttl_s: int = 3600) -> str:
    """Create a dev token for a user from data/users.json (local development only)."""
    s = get_settings()  # current configuration
    users = _dev_users()  # 403 outside local dev mode
    if user_id not in users:  # user not in users.json
        raise HTTPException(404, "unknown user")  # not found
    u = users[user_id]  # the user's tenant, groups and roles
    now = int(time.time())  # seconds since epoch
    claims = {"sub": user_id, "tid": u["tenant"], "groups": u["groups"], "roles": u.get("roles", []),
              "iat": now, "exp": now + ttl_s,  # issued at / expires (1 hour by default)
              "iss": "a6-itdr-dev"}  # issuer checked on decode
    return jwt.encode(claims, s.jwt_secret, algorithm="HS256")  # signed with JWT_SECRET


@lru_cache(maxsize=1)  # one JWKS client per process; it caches Entra's signing keys
def _jwks_client() -> jwt.PyJWKClient:
    tid = get_settings().entra_tenant_id  # Entra tenant id
    # Entra's public signing keys for this tenant
    return jwt.PyJWKClient(f"https://login.microsoftonline.com/{tid}/discovery/v2.0/keys", cache_keys=True)


@lru_cache(maxsize=1)
def _group_map() -> dict[str, str]:
    """Optional GUID -> group name mapping for Entra group claims (data/group_map.json)."""
    p = get_settings().group_map_file  # optional mapping file
    return json.loads(p.read_text()) if p.exists() else {}  # empty mapping if the file is absent


def _decode(token: str) -> dict:
    """Verify the token's signature and standard claims; return its claims."""
    s = get_settings()  # current configuration
    if s.auth_mode == "dev":  # HS256 with the shared secret
        return jwt.decode(token, s.jwt_secret, algorithms=["HS256"], issuer="a6-itdr-dev")  # verify signature + issuer
    key = _jwks_client().get_signing_key_from_jwt(token).key  # Entra public key matching the token's "kid"
    return jwt.decode(
        token, key, algorithms=["RS256"], audience=s.entra_audience,  # must be issued for THIS API
        issuer=f"https://login.microsoftonline.com/{s.entra_tenant_id}/v2.0",  # by OUR tenant
        options={"require": ["exp", "iat", "aud", "iss"]},  # these claims must be present
    )


def principal_from_claims(c: dict) -> Principal:
    """Map token claims to a Principal (dev and Entra tokens use different claim names)."""
    if get_settings().auth_mode == "dev":  # dev tokens
        return Principal(id=c["sub"], tenant=c["tid"], groups=c.get("groups", []), roles=c.get("roles", []))  # claims map 1:1
    gm = _group_map()  # GUID -> name map
    return Principal(id=c.get("preferred_username") or c["oid"], tenant=c["tid"],  # Entra claims
                     groups=[gm.get(g, g) for g in c.get("groups", [])], roles=c.get("roles", []))


def get_principal(request: Request, creds: HTTPAuthorizationCredentials | None = Depends(bearer)) -> Principal:
    """FastAPI dependency: the authenticated caller, or 401. Also records the user for the access log."""
    if creds is None:  # no Authorization header
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "missing bearer token",  # 401 with a hint for the client
                            headers={"WWW-Authenticate": "Bearer"})
    try:  # token validation may fail
        p = principal_from_claims(_decode(creds.credentials))  # valid token -> Principal
    except jwt.PyJWTError as exc:  # bad signature, expired, wrong audience/issuer...
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, f"invalid token: {exc}") from exc  # 401 with the reason
    request.state.user = p.id  # app/main.py writes it into the access log line (also for 403s)
    return p  # the caller


def require_admin(p: Principal = Depends(get_principal)) -> Principal:
    """FastAPI dependency: the caller must have the Admin role, or 403."""
    if not p.is_admin:  # not an admin
        raise HTTPException(status.HTTP_403_FORBIDDEN, "admin role required")  # 403
    return p  # the admin principal
