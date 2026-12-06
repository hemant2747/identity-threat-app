---
id: rb-aitm-session-theft
title: Runbook - AiTM phishing and session token theft
type: runbook
techniques: [T1557, T1539, T1550.004, T1098.003]
signals: [token_reuse, impossible_travel, privilege_escalation]
severity: critical
---
# AiTM phishing and session token theft

## Recognise
An adversary-in-the-middle (AiTM) phishing kit proxies the real Microsoft or Okta sign-in page. The user completes MFA, the identity provider issues a session cookie or token, and the proxy steals it. The attacker then replays the token from their own infrastructure. In the logs this looks like the same token identifier (Entra `uniqueTokenIdentifier`, Okta `externalSessionId`) used from a new network and user agent shortly after issuance, with no authentication step in the second sign-in. MFA was satisfied, so MFA alone does not stop this attack.

## Contain
Revoke all sign-in sessions and refresh tokens for the user immediately (Microsoft Graph `revokeSignInSessions`, Okta clear user sessions). Reset the password and require MFA re-registration, because the attacker may have registered their own authenticator. Block the attacker IP or ASN with a Conditional Access named location. If the attacker used the session to grant roles or create accounts, remove those changes; that action is high risk and needs human approval. Disable the account only if the attacker keeps regaining access.

## Investigate
Pivot on the attacker IP, ASN, user agent and token across the last 72 hours: other identities touched by the same infrastructure are likely part of the same campaign. Review mailbox rules, OAuth consents, new MFA methods and role assignments made from the stolen session. Find the phishing email or link and purge it from other mailboxes.

## Prevent
Move to phishing-resistant MFA (FIDO2 security keys, passkeys, Windows Hello for Business), require compliant or hybrid-joined devices for sensitive apps, enable token protection where supported, and use Continuous Access Evaluation so revocation takes effect quickly.
