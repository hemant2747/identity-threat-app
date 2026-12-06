---
id: tech-t1110-t1621-credential-attacks
title: MITRE ATT&CK - Password spraying and MFA request generation
type: technique
techniques: [T1110.003, T1621]
signals: [password_spray, mfa_fatigue]
---
# T1110.003 and T1621

T1110.003 Brute Force - Password Spraying: one or a few passwords are tried against many accounts to avoid lockouts. Detection: failures across many accounts from one source within a window; aggregate by IP and by ASN, because sprays rotate addresses.

T1621 Multi-Factor Authentication Request Generation: repeated MFA prompts sent to a user who already lost their password, hoping for an accidental approval. Detection: several denied or ignored pushes followed by an approval, especially from a new network.
