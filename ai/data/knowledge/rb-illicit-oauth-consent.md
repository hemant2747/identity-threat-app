---
id: rb-illicit-oauth-consent
title: Runbook - Illicit OAuth consent grant
type: runbook
techniques: [T1528, T1114.002]
signals: [oauth_consent, sp_anomalous_signin]
severity: high
---
# Illicit OAuth consent grant

## Recognise
The attacker registers a multi-tenant application with an attractive name (a PDF converter, a calendar helper) and tricks a user into consenting to scopes such as Mail.Read, Files.Read.All and offline_access. The app then reads mail and files with its own tokens; password resets do not cut it off. Signals: a consent to an unverified publisher with risky scopes, followed by the app's service principal signing in from an unusual country or reading large volumes of data.

## Contain
Revoke the OAuth permission grant (delete the oauth2PermissionGrant or app role assignment) and disable the malicious service principal in your tenant. Revoke the consenting user's sessions. These actions are high risk when the app is shared by many users, so they go through the approval gate.

## Investigate
Find every user who consented to the same app, what data the app accessed (mailbox audit, SharePoint and OneDrive audit logs), and whether the app created mailbox rules or forwarded mail.

## Prevent
Restrict user consent to verified publishers and low-risk permissions, require admin consent workflow for everything else, and review app consents regularly.
