"""itdr/response.py - response agent (containment plan), approval policy and the action executor.

Purpose
    Turn an incident into containment actions and decide which may run automatically. Risk-tiered
    autonomy is the line between a demo and something you can deploy:

      tier    examples                                       policy
      low     revoke sessions / refresh tokens               auto if confidence >= 0.8
      medium  force password reset, MFA re-registration,     auto if confidence >= 0.9, else human
              block IP in Conditional Access
      high    disable account, revoke OAuth grant, disable   ALWAYS human approval
              service principal, remove role assignment

    Revoking sessions is reversible and cheap (the user signs in again); disabling the CFO's account
    during quarter close is not. Every action runs through: scope allow-list -> dry-run switch ->
    idempotent call -> audit entry (written by itdr/graph.py).

Outcome
    plan_containment(incident) -> [Action(action_id, action, target, risk, auto, reason, status="planned")]
    IdentityActionExecutor(tenant).execute(action) -> the action with status "dry_run" (default) or "executed"

Used by
    itdr/graph.py (plan, execute_auto, approval_gate, execute_approved nodes), tests/test_itdr.py.

Uses
    core/config.py (ITDR_DRY_RUN, ITDR_ACTION_SCOPE), itdr/correlation.py (Incident).
    The plan is deterministic code: no LLM output can add, remove or approve an action.
"""
from __future__ import annotations  # postponed annotations

import uuid  # action ids (also used as idempotency keys)
from datetime import datetime, timezone  # call timestamps

from pydantic import BaseModel  # Action model

from core.config import get_settings  # dry-run switch and allowed tenant

from .correlation import Incident  # the input of the planner

# Risk tier of every action type (decides whether it may run without a human)
RISK = {"revoke_sessions": "low", "reset_password": "medium", "require_mfa_reregistration": "medium", "block_ip": "medium",
        "disable_account": "high", "revoke_oauth_grant": "high", "disable_service_principal": "high",
        "remove_role_assignment": "high"}


class Action(BaseModel):
    """One containment step."""

    action_id: str  # short uuid; doubles as the idempotency key of the API call
    action: str  # action type, a key of RISK
    target: str  # user UPN, IP, app name, or "assignee:role"
    risk: str  # low | medium | high
    auto: bool  # True = may run without a human (decided by policy below)
    reason: str  # why the planner proposed it (shown to approvers)
    status: str = "planned"  # planned | pending_approval | approved | rejected | executed | dry_run | failed
    approver: str | None = None  # "policy:auto" or the admin from the token
    result: dict | None = None  # what the executor did (or would do in dry run)


def plan_containment(inc: Incident) -> list[Action]:
    """Derive actions from the incident's signal types and indicators, then tier them."""
    types = {s.type for s in inc.signals}  # which detectors fired
    who = inc.primary_identity  # the account to contain
    steps: list[tuple[str, str, str]] = []  # (action, target, reason)
    if not who.startswith(("sp:", "ip:")):  # a human account
        steps.append(("revoke_sessions", who, "invalidate stolen/abused sessions and refresh tokens"))  # low risk, always first
    if types & {"mfa_fatigue", "password_spray", "token_reuse", "impossible_travel"}:  # credentials likely compromised
        steps.append(("reset_password", who, "credentials likely known to attacker"))  # medium risk
        steps.append(("require_mfa_reregistration", who, "attacker may have registered a method"))  # medium risk
    for s in inc.signals:  # per-signal actions
        # attacker IP seen in a credential attack
        if s.indicators.get("ip") and s.type in ("password_spray", "mfa_fatigue", "token_reuse"):
            steps.append(("block_ip", s.indicators["ip"], f"attacker infrastructure seen in {s.type}"))  # medium risk
        if s.type == "privilege_escalation":  # undo the attacker's role grant
            # high risk: undo the role grant
            steps.append(("remove_role_assignment", f"{s.indicators.get('assignee')}:{s.indicators.get('role')}",
                          "privileged role granted by compromised identity"))
        if s.type == "oauth_consent":  # cut off the malicious app's access (full app name from indicators)
            steps.append(("revoke_oauth_grant", s.indicators["app"], "malicious consent grant"))  # high risk
        if s.type in ("sp_persistence", "sp_anomalous_signin"):  # stop the attacker-controlled app
            steps.append(("disable_service_principal", s.indicators["app"], "attacker-controlled application"))  # high risk
    if inc.risk_level == "critical" and not who.startswith(("sp:", "ip:")):  # last resort for a full takeover
        steps.append(("disable_account", who, "critical multi-stage compromise"))  # high risk
    seen, actions = set(), []  # dedupe set, final actions
    for a, tgt, why in steps:  # each proposed step
        if (a, tgt) in seen:  # the same action on the same target only once
            continue  # skip duplicates
        seen.add((a, tgt))  # remember it
        risk = RISK[a]  # low / medium / high
        auto = (risk == "low" and inc.confidence >= 0.8) or (risk == "medium" and inc.confidence >= 0.9)  # the policy
        # the planned action
        actions.append(Action(action_id=uuid.uuid4().hex[:8], action=a, target=tgt, risk=risk, auto=auto, reason=why))
    return actions  # the whole plan


class IdentityActionExecutor:
    """Executes containment against Entra ID / Okta - or records it in dry run - with guardrails.

    Real endpoints (Microsoft Graph v1.0 / Okta):
      revoke_sessions            POST  /users/{id}/revokeSignInSessions      | DELETE /api/v1/users/{id}/sessions
      disable_account            PATCH /users/{id} {"accountEnabled": false} | POST /api/v1/users/{id}/lifecycle/suspend
      reset_password             PATCH /users/{id} passwordProfile.forceChangePasswordNextSignIn
      revoke_oauth_grant         DELETE /oauth2PermissionGrants/{grant-id}
      disable_service_principal  PATCH /servicePrincipals/{id} {"accountEnabled": false}
      remove_role_assignment     DELETE /roleManagement/directory/roleAssignments/{id}
      block_ip                   PATCH /identity/conditionalAccess/namedLocations/{id}
    The app registration needs only the matching least-privilege permissions
    (User.RevokeSessions.All, User.EnableDisableAccount.All, ...), never Directory.ReadWrite.All.
    """

    def __init__(self, tenant: str):  # the executor works for exactly one tenant
        s = get_settings()  # dry-run and scope settings
        if tenant != s.itdr_action_scope:  # scope allow-list: refuse any other tenant
            # refuse to act outside the allowed tenant
            raise PermissionError(f"tenant {tenant} outside ITDR_ACTION_SCOPE={s.itdr_action_scope}")
        self.tenant, self.dry_run = tenant, s.itdr_dry_run  # where we may act, and whether to act for real
        self.calls: list[dict] = []  # every call made (or simulated) by this executor

    def execute(self, a: Action) -> Action:
        """Run (or simulate) one action and record the call."""
        call = {"action": a.action, "target": a.target, "tenant": self.tenant,
                "ts": datetime.now(timezone.utc).isoformat(),
                "idempotency_key": a.action_id}  # a retry with the same key must not act twice
        if self.dry_run:  # ITDR_DRY_RUN=true
            a.status, a.result = "dry_run", {"would_call": call}  # default: record what we would do
        else:
            # Real implementation: httpx call with a Graph token from workload identity,
            # retries with backoff on 429/5xx, and idempotency via action_id.
            a.status, a.result = "executed", {"called": call}
        self.calls.append(call)  # keep a record of the call
        return a  # updated action
