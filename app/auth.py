"""Authentication: every request becomes a Principal; only admins may run detection or approve actions.

AUTH_MODE=dev    HS256 tokens minted by /auth/dev-token from data/users.json
                 (only when ENV=local). frank and hemant are admins, erin is read-only.
AUTH_MODE=entra  Microsoft Entra ID (Azure AD) access tokens, RS256, validated
                 against the tenant's JWKS. Claims mapping:
                    oid    -> principal id
                    tid    -> tenant
                    groups -> groups (GUIDs mapped to names via data/group_map.json)
                    roles  -> app roles; "Admin" may run detection and approve containment
The approver recorded in the audit log always comes from the validated token,
never from the request body.
"""
from __future__ import annotations

import json
import time
from functools import lru_cache

import jwt
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, Field

from core.config import get_settings

bearer = HTTPBearer(auto_error=False)


class Principal(BaseModel):
    id: str
    tenant: str
    groups: list[str] = Field(default_factory=list)
    roles: list[str] = Field(default_factory=list)

    @property
    def is_admin(self) -> bool:
        return "Admin" in self.roles


def mint_dev_token(user_id: str, ttl_s: int = 3600) -> str:
    s = get_settings()
    if s.env != "local" or s.auth_mode != "dev":
        raise HTTPException(status.HTTP_403_FORBIDDEN, "dev tokens are disabled outside ENV=local")
    users = json.loads((s.data_dir / "users.json").read_text())
    if user_id not in users:
        raise HTTPException(404, "unknown user")
    u = users[user_id]
    now = int(time.time())
    claims = {"sub": user_id, "tid": u["tenant"], "groups": u["groups"], "roles": u.get("roles", []),
              "iat": now, "exp": now + ttl_s, "iss": "a6-itdr-dev"}
    return jwt.encode(claims, s.jwt_secret, algorithm="HS256")


@lru_cache(maxsize=1)
def _jwks_client() -> jwt.PyJWKClient:
    tid = get_settings().entra_tenant_id
    return jwt.PyJWKClient(f"https://login.microsoftonline.com/{tid}/discovery/v2.0/keys", cache_keys=True)


@lru_cache(maxsize=1)
def _group_map() -> dict[str, str]:
    p = get_settings().data_dir / "group_map.json"
    return json.loads(p.read_text()) if p.exists() else {}


def _decode(token: str) -> dict:
    s = get_settings()
    if s.auth_mode == "dev":
        return jwt.decode(token, s.jwt_secret, algorithms=["HS256"], issuer="a6-itdr-dev")
    key = _jwks_client().get_signing_key_from_jwt(token).key
    return jwt.decode(
        token, key, algorithms=["RS256"], audience=s.entra_audience,
        issuer=f"https://login.microsoftonline.com/{s.entra_tenant_id}/v2.0",
        options={"require": ["exp", "iat", "aud", "iss"]},
    )


def principal_from_claims(c: dict) -> Principal:
    if get_settings().auth_mode == "dev":
        return Principal(id=c["sub"], tenant=c["tid"], groups=c.get("groups", []), roles=c.get("roles", []))
    gm = _group_map()
    return Principal(id=c.get("preferred_username") or c["oid"], tenant=c["tid"],
                     groups=[gm.get(g, g) for g in c.get("groups", [])], roles=c.get("roles", []))


def get_principal(creds: HTTPAuthorizationCredentials | None = Depends(bearer)) -> Principal:
    if creds is None:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "missing bearer token",
                            headers={"WWW-Authenticate": "Bearer"})
    try:
        return principal_from_claims(_decode(creds.credentials))
    except jwt.PyJWTError as exc:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, f"invalid token: {exc}") from exc


def require_admin(p: Principal = Depends(get_principal)) -> Principal:
    if not p.is_admin:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "admin role required")
    return p
