"""Response agent (containment plan), approval policy, and the action executor.

Risk-tiered autonomy is the line between a demo and something you can deploy:

  tier    examples                                       policy
  low     revoke sessions / refresh tokens               auto if confidence >= 0.8
  medium  force password reset, MFA re-registration,     auto if confidence >= 0.9, else human
          block IP in Conditional Access
  high    disable account, revoke OAuth grant, disable   ALWAYS human approval
          service principal, remove role assignment

Revoking sessions is reversible and cheap (the user signs in again); disabling
the CFO's account during quarter close is not. Every action runs through:
scope allow-list -> dry-run switch -> idempotent call -> audit entry.
"""
from __future__ import annotations

import uuid
from datetime import datetime, timezone

from pydantic import BaseModel

from core.config import get_settings

from .correlation import Incident

RISK = {"revoke_sessions": "low", "reset_password": "medium", "require_mfa_reregistration": "medium", "block_ip": "medium",
        "disable_account": "high", "revoke_oauth_grant": "high", "disable_service_principal": "high",
        "remove_role_assignment": "high"}


class Action(BaseModel):
    action_id: str
    action: str
    target: str
    risk: str
    auto: bool
    reason: str
    status: str = "planned"  # planned | pending_approval | approved | rejected | executed | dry_run | failed
    approver: str | None = None
    result: dict | None = None


def plan_containment(inc: Incident) -> list[Action]:
    types = {s.type for s in inc.signals}
    who = inc.primary_identity
    steps: list[tuple[str, str, str]] = []
    if not who.startswith(("sp:", "ip:")):
        steps.append(("revoke_sessions", who, "invalidate stolen/abused sessions and refresh tokens"))
    if types & {"mfa_fatigue", "password_spray", "token_reuse", "impossible_travel"}:
        steps.append(("reset_password", who, "credentials likely known to attacker"))
        steps.append(("require_mfa_reregistration", who, "attacker may have registered a method"))
    for s in inc.signals:
        if s.indicators.get("ip") and s.type in ("password_spray", "mfa_fatigue", "token_reuse"):
            steps.append(("block_ip", s.indicators["ip"], f"attacker infrastructure seen in {s.type}"))
        if s.type == "privilege_escalation":
            steps.append(("remove_role_assignment", f"{s.indicators.get('assignee')}:{s.indicators.get('role')}",
                          "privileged role granted by compromised identity"))
        if s.type == "oauth_consent":
            steps.append(("revoke_oauth_grant", s.indicators["app"], "malicious consent grant"))
        if s.type in ("sp_persistence", "sp_anomalous_signin"):
            steps.append(("disable_service_principal", s.indicators["app"], "attacker-controlled application"))
    if inc.risk_level == "critical" and not who.startswith(("sp:", "ip:")):
        steps.append(("disable_account", who, "critical multi-stage compromise"))
    seen, actions = set(), []
    for a, tgt, why in steps:
        if (a, tgt) in seen:
            continue
        seen.add((a, tgt))
        risk = RISK[a]
        auto = (risk == "low" and inc.confidence >= 0.8) or (risk == "medium" and inc.confidence >= 0.9)
        actions.append(Action(action_id=uuid.uuid4().hex[:8], action=a, target=tgt, risk=risk, auto=auto, reason=why))
    return actions


class IdentityActionExecutor:
    """Executes containment against Entra ID / Okta - or a mock - with guardrails.

    Real endpoints (Microsoft Graph v1.0 / Okta):
      revoke_sessions            POST  /users/{id}/revokeSignInSessions      | DELETE /api/v1/users/{id}/sessions
      disable_account            PATCH /users/{id} {"accountEnabled": false} | POST /api/v1/users/{id}/lifecycle/suspend
      reset_password             PATCH /users/{id} passwordProfile.forceChangePasswordNextSignIn
      revoke_oauth_grant         DELETE /oauth2PermissionGrants/{grant-id}
      disable_service_principal  PATCH /servicePrincipals/{id} {"accountEnabled": false}
      remove_role_assignment     DELETE /roleManagement/directory/roleAssignments/{id}
      block_ip                   PATCH /identity/conditionalAccess/namedLocations/{id}
    The app registration needs only the matching least-privilege permissions
    (User.RevokeSessions.All, User.EnableDisableAccount.All, ...), never
    Directory.ReadWrite.All.
    """

    def __init__(self, tenant: str):
        s = get_settings()
        if tenant != s.itdr_action_scope:
            raise PermissionError(f"tenant {tenant} outside ITDR_ACTION_SCOPE={s.itdr_action_scope}")
        self.tenant, self.dry_run = tenant, s.itdr_dry_run
        self.calls: list[dict] = []

    def execute(self, a: Action) -> Action:
        call = {"action": a.action, "target": a.target, "tenant": self.tenant,
                "ts": datetime.now(timezone.utc).isoformat(), "idempotency_key": a.action_id}
        if self.dry_run:
            a.status, a.result = "dry_run", {"would_call": call}
        else:
            # Real implementation: httpx call with a Graph token from workload identity,
            # retries with backoff on 429/5xx, and idempotency via action_id.
            a.status, a.result = "executed", {"called": call}
        self.calls.append(call)
        return a
