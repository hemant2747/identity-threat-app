---
id: rb-privileged-role-assignment
title: Runbook - Privileged role assignment outside normal process
type: runbook
techniques: [T1098.003]
signals: [privilege_escalation]
severity: high
---
# Privileged role assignment outside normal process

## Recognise
A privileged directory role (Global Administrator, Privileged Role Administrator, Application Administrator) is assigned outside the normal change process: by a non-admin, off-hours, without a PIM activation, or to a newly created account. After an account takeover, attackers often make a second account an administrator so they keep control after the first account is reset.

## Contain
Remove the role assignment and review the assignee's recent activity. Removing a role is a high-risk action and needs human approval, because a wrong removal can break administration during an outage. Revoke sessions for both the assigner and the assignee.

## Investigate
Check how the assigner obtained the right to assign roles, whether the assignee was created recently, and what the assignee did with the role.

## Prevent
Use Privileged Identity Management with just-in-time activation and approval for privileged roles, alert on permanent assignments, and keep break-glass accounts excluded from automation but monitored.
