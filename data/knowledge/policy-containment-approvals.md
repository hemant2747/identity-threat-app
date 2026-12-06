---
id: policy-containment-approvals
title: Policy - Automated containment and human approval
type: policy
techniques: []
signals: [token_reuse, password_spray, mfa_fatigue, privilege_escalation, oauth_consent, sp_persistence, sp_anomalous_signin, impossible_travel]
---
# Automated containment and human approval

## Risk tiers
Low-risk actions run automatically when incident confidence is at least 0.8: revoking sign-in sessions. Medium-risk actions run automatically at confidence 0.9 or higher: password reset, MFA re-registration, blocking an IP. High-risk actions always need an on-call administrator: disabling an account, removing a role assignment, revoking an OAuth grant, disabling a service principal.

## Approval rules
The approver is taken from the authenticated token, never from the request. Any pending action not explicitly approved is rejected: silence never approves. A decision can be made once; a repeated decision is refused. Every plan, action and decision is written to the hash-chained audit log.

## Break-glass accounts and bulk actions
Emergency-access accounts must be excluded from automatic actions and need two approvers, and bulk actions (more than five high-risk actions in an hour) need a second approver. These two rules are the production policy; the executor in this repository does not enforce them yet.

## Dry run
New detectors and policies run in dry run first: the executor records the API call it would make, and analysts compare it with their own decisions before automation is enabled.
