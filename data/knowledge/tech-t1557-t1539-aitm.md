---
id: tech-t1557-t1539-aitm
title: MITRE ATT&CK - Adversary-in-the-Middle and web session cookie theft
type: technique
techniques: [T1557, T1539, T1550.004]
signals: [token_reuse]
---
# T1557, T1539 and T1550.004

T1557 Adversary-in-the-Middle: the attacker positions a proxy between the user and a legitimate service. In identity attacks this is usually a reverse-proxy phishing kit that relays the real login page.

T1539 Steal Web Session Cookie: the proxy captures the session cookie issued after the user completes MFA.

T1550.004 Use Alternate Authentication Material - Web Session Cookie: the attacker replays the stolen cookie to access the service without needing the password or MFA again.

Detection: the same session or token identifier used from a different network and user agent shortly after issuance; sign-ins without an authentication step; sign-ins from hosting providers or anonymising networks.
