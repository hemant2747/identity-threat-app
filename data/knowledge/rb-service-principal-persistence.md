---
id: rb-service-principal-persistence
title: Runbook - Service principal persistence
type: runbook
techniques: [T1098.001, T1136.003]
signals: [sp_persistence, sp_anomalous_signin]
severity: critical
---
# Service principal persistence

## Recognise
After gaining admin access, an attacker creates a new application or service principal, adds a client secret or certificate, and grants it powerful Microsoft Graph application permissions such as RoleManagement.ReadWrite.Directory, AppRoleAssignment.ReadWrite.All or Directory.ReadWrite.All. The app keeps access after the human account is cleaned up. Signals: service principal created, credential added and dangerous app role granted within a short window, often by an identity that was itself compromised.

## Contain
Disable the service principal and remove its credentials and app role assignments. RoleManagement.ReadWrite.Directory is effectively a path to Global Administrator, so treat this as a critical incident. Removing roles and disabling apps are high-risk actions and require human approval.

## Investigate
Review everything the service principal did since creation (service principal sign-in logs, directory audit logs). Identify who created it and treat that identity as compromised. Search for other apps with recently added credentials.

## Prevent
Alert on any grant of dangerous application permissions, restrict who can create app registrations, use workload identity federation or managed identities instead of secrets, and review application credentials regularly.
