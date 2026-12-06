---
id: rb-password-spray-mfa-fatigue
title: Runbook - Password spray and MFA fatigue
type: runbook
techniques: [T1110.003, T1621]
signals: [password_spray, mfa_fatigue]
severity: high
---
# Password spray and MFA fatigue

## Recognise
A password spray tries one or two common passwords against many accounts from the same IP or ASN, staying under per-account lockout thresholds. When a password works, the attacker triggers repeated MFA push requests until the tired or confused user approves one (MFA fatigue, push bombing). Signals: many failed sign-ins across accounts from one source, then several denied pushes followed by an approved push and a successful sign-in from the attacker network.

## Contain
Revoke the compromised user's sessions, reset the password and require MFA re-registration. Block the spraying IP or ASN. Ask the user directly whether they approved a push they did not initiate. Check every other account the spray touched for successful sign-ins and reset those passwords too.

## Investigate
List all accounts targeted by the spray and their outcomes. Look for new MFA methods, mailbox rules and OAuth consents on the compromised account after the approved push. Check whether the same source appears in other incidents.

## Prevent
Enable number matching and additional context in Microsoft Authenticator (or Okta Verify number challenge), so a push cannot be approved blindly. Ban common and breached passwords, enable smart lockout, and move privileged users to phishing-resistant MFA. Alert on MFA denials followed by an approval.
