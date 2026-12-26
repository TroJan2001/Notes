---
title: "Security Principles"
created: 2026-03-11
updated: 2026-12-25
type: concept
tags: [concept]
---

This note covers the properties that information security protects, the attacks against each of them, the four steps of access control, and the design principles that apply them. Every finding in a report affects at least one of these properties.

## The CIA Triad and Its Opposite

| Property | Means | Attack on it (DAD) | Example |
|----------|-------|--------------------|---------|
| **Confidentiality** | Only the intended people can read the data | **Disclosure** | IDOR that shows another patient's record |
| **Integrity** | Data can't be changed without authorization, and a change can be detected | **Alteration** | Editing the price of an order in transit |
| **Availability** | The system works when it is needed | **Destruction / Denial** | Ransomware, DDoS, a deleted backup |

The three properties can conflict: strict access controls protect confidentiality but can reduce availability. The right balance depends on the purpose of the system.

## Beyond CIA

Four more properties cover cases that the triad doesn't:

| Property | Definition | Example |
|----------|------------|---------|
| **Authenticity** | The data comes from the claimed source | A valid signature proves the origin of a purchase order. A familiar name in the From line doesn't |
| **Nonrepudiation** | The source can't later deny an action | A digital signature, or a log that the customer can't edit, proves that the order was placed |
| **Utility** | The data is in a usable form | An old export in a format that no current program reads is intact and confidential but has no utility |
| **Possession** (control) | The owner controls the data and its copies | An encrypted tape lost by a courier: confidentiality may hold, but the organization has lost control of the data |

The **Parkerian Hexad** by Donn Parker consists of the CIA triad plus authenticity, utility and possession.

## Vulnerability, Threat, Risk

- **Vulnerability:** a weakness in a system, process or control
- **Threat:** an actor or event that could exploit it or cause harm
- **Risk:** the likelihood of that event combined with its impact

[[Risk Management]] covers the assessment and the four possible responses.

## IAAA

IAAA describes access control as four consecutive steps. Each step relies on the one before it: authorization and logs are meaningless if the authentication is wrong.

| Step | Purpose | Typical controls | Typical weaknesses |
|------|---------|------------------|--------------------|
| **Identification** | The user claims an identity | Unique username, email address or ID per person | User enumeration on the login page |
| **Authentication** | The system verifies the claim | Password, one-time code, passkey | Guessed or stolen passwords, missing MFA |
| **Authorization** | The system decides which actions and objects are allowed | Roles and permissions, checked on the server for every request | [[IDOR]], privilege escalation |
| **Accountability** | Actions are traceable to one user | Individual accounts, logs stored on a separate host | Shared accounts, logs that the user can edit |

## Design Principles

- **Defense in depth** — several layers, so one broken control doesn't mean a breach
- **Least privilege** — each user, service and token gets only the access its job needs
- **Attack surface reduction** — turn off what isn't used
- **Trust but verify** — authenticated users are trusted, and their activity is logged and reviewed. This requires regular log analysis, normally automated
- **Zero trust** — the network location grants no trust. Every request is authenticated and authorized by user and device, and microsegmentation limits what a stolen credential can reach (see [[Security Models]])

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
