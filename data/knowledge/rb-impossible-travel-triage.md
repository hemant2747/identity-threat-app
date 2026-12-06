---
id: rb-impossible-travel-triage
title: Runbook - Impossible travel triage
type: runbook
techniques: [T1078.004]
signals: [impossible_travel]
severity: medium
---
# Impossible travel triage

## Recognise
Two successful sign-ins for the same user from locations too far apart for the time between them. On its own this signal is noisy: long-haul flights, VPN exits and mobile networks all produce it. It is strong when the second sign-in also comes from a new device or a network the user has never used, or when the speed is far beyond any aircraft.

## Triage
Check whether the user agent and ASN are known for the user, whether the user is travelling, and whether a second signal (token reuse, MFA anomalies, privilege changes) follows. Treat impossible travel as corroborating evidence rather than a reason to disable an account on its own.

## Contain
If the second session is not the user's, revoke sessions and reset the password. Do not disable the account on impossible travel alone.
