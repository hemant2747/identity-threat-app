---
id: tech-t1098-t1528-cloud-persistence
title: MITRE ATT&CK - Cloud account manipulation and application access tokens
type: technique
techniques: [T1098.001, T1098.003, T1528, T1136.003, T1114.002, T1078.004]
signals: [privilege_escalation, sp_persistence, oauth_consent, sp_anomalous_signin]
---
# Cloud persistence techniques

T1098.003 Account Manipulation - Additional Cloud Roles: assigning privileged directory roles to keep or extend access.

T1098.001 Account Manipulation - Additional Cloud Credentials: adding secrets or certificates to applications and service principals.

T1136.003 Create Account - Cloud Account: creating new users or service principals for persistence.

T1528 Steal Application Access Token: obtaining OAuth tokens, often through illicit consent to a malicious application.

T1114.002 Email Collection - Remote Email Collection: reading mail through APIs such as Microsoft Graph with a stolen or consented token.

T1078.004 Valid Accounts - Cloud Accounts: using legitimate credentials, which is why identity signals matter more than malware signals in cloud intrusions.
