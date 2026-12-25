---
title: "Security Principles"
created: 2026-03-11
updated: 2026-12-24
type: concept
tags: [concept]
---

The properties that security protects, the ways each one gets attacked, and the steps a system takes to decide who may do what. Every finding in a report breaks at least one of these.

## The CIA Triad and Its Opposite

| Property | Means | Attack on it (DAD) | Example |
|----------|-------|--------------------|---------|
| **Confidentiality** | Only the intended people can read the data | **Disclosure** | IDOR that shows another patient's record |
| **Integrity** | Data can't be changed without authorization, and a change can be detected | **Alteration** | Editing the price of an order in transit |
| **Availability** | The system works when it is needed | **Destruction / Denial** | Ransomware, DDoS, a deleted backup |

The three pull against each other. Locking everything down protects confidentiality and hurts availability. How much of each depends on what the system is for.

## Beyond CIA

- **Authenticity** — the data really comes from the source it claims. A valid signature shows this; a familiar sender name does not
- **Nonrepudiation** — the source can't later deny the action. Needs signatures or logs that the user can't edit. Matters for orders, medical records and banking

Donn Parker's **Parkerian Hexad** keeps CIA and authenticity and adds two more:

- **Utility** — the data is still useful. An encrypted disk with a lost key is available, confidential and worthless
- **Possession** — you still control the data. A stolen backup drive is a loss of possession even if nobody has read it yet

## Vulnerability, Threat, Risk

- **Vulnerability** — a weakness
- **Threat** — something that could use that weakness
- **Risk** — how likely that is, and how much it would cost

Scoring and responses are in [[Risk Management]].

## IAAA

Four steps, in order. A failure in one can't be fixed by the next.

| Step | Question | Typical control | Typical failure |
|------|----------|-----------------|-----------------|
| **Identification** | Who do you claim to be? | Username, email, ID number. Must be unique | User enumeration |
| **Authentication** | Can you prove it? | Password, one-time code, passkey | Brute force, stolen credentials, no MFA |
| **Authorization** | What may you do? | Roles and permissions, checked on the server for every request | IDOR, privilege escalation |
| **Accountability** | What did you do? | Logs tied to one user, stored centrally | Shared accounts, editable logs |

## Design Principles

- **Defense in depth** — several layers, so one broken control doesn't mean a breach
- **Least privilege** — each user, service and token gets only the access its job needs
- **Attack surface reduction** — turn off what isn't used
- **Trust but verify** — trust the user, and check the logs continuously
- **Zero trust** — never trust because of location or network. Verify every request, and split the network into small zones (microsegmentation, see [[Security Models]])

![A phishing attack passes the mail filter and the user, and ends at the passkey](../Attachments/figures/defense-in-depth-stolen-password.svg)

## Related Notes

- [[Security Models]] — formal rules built on these properties
- [[Risk Management]]
- [[Auditing]] — accountability on Linux
- [[Authentication Bypass]]
- [[IDOR]]

## References
- Based on: TryHackMe, [*Security Principles*](https://tryhackme.com/room/securityprinciples)
- Related room: TryHackMe, [*Identity and Access Management*](https://tryhackme.com/room/iaaaidm) (IAAA model)
