---
title: "Security Models"
created: 2026-11-09
updated: 2026-12-24
type: concept
tags: [concept, security, models, cia, access-control]
---

## Overview

Security models are rule systems that define how data is accessed and protected in an organization. They answer two questions: who can **read** what, and who can **change** what.

## Bell-LaPadula (Confidentiality)

**Goal:** Keep secrets secret — prevent unauthorized reading and data leaking downward.

| Rule | Meaning | Why |
|------|---------|-----|
| No read up (**simple security property**) | Can't read above your clearance | You shouldn't see Top Secret if you're only Secret |
| No write down (**star property**) | Can't write to a lower level | Prevents copying secrets to an unclassified folder |

Created in 1973 for the US military during the Cold War. Confidentiality was the #1 concern — stop spies and leaks.

## Biba (Integrity)

**Goal:** Keep clean data clean — prevent untrusted data from corrupting trusted data.

| Rule | Meaning | Why |
|------|---------|-----|
| No read down | Can't read less trustworthy data | Trusted systems shouldn't pull in garbage |
| No write up | Can't write to a more trustworthy level | Untrusted processes can't modify trusted records |

Created in 1977. The opposite of Bell-LaPadula — instead of protecting secrecy, it protects accuracy.

### Bell-LaPadula vs Biba

| | Can't read... | Can't write... | Protects |
|---|---|---|---|
| **Bell-LaPadula** | UP | DOWN | Confidentiality |
| **Biba** | DOWN | UP | Integrity |

Bell-LaPadula: "don't let secrets leak down."
Biba: "don't let garbage flow up."

![Read and write arrows for a subject on the middle level: Bell-LaPadula forbids read up and write down, Biba forbids read down and write up](../Attachments/figures/bell-lapadula-and-biba.svg)

## Clark-Wilson (Integrity via Processes)

**Goal:** Integrity through controlled access — only approved processes can modify data.

Four components:
- **CDI** (Constrained Data Items) — the protected data (e.g., financial records)
- **TP** (Transformation Procedures) — the only approved operations on that data (e.g., accounting software)
- **IVP** (Integrity Verification Procedures) — check that every CDI is in a valid state (e.g., reconciling the ledger against bank statements)
- **UDI** (Unconstrained Data Items) — unchecked input, such as what a user types. A TP has to validate it before it becomes a CDI

**Separation of duty:** whoever certifies a transaction must not be the one who carries it out.

Created in 1987 for business use. The idea: users never touch data directly — they go through approved software that enforces the rules.

## Microsegmentation

**Goal:** Limit lateral movement on a network by dividing it into tiny zones, down to a single host.

- Traditional networks: one big flat zone — if an attacker gets in, they can reach everything
- Microsegmentation: each machine or group is isolated — compromising one doesn't give access to others

Used in modern cloud and corporate networks. NIST describes it as one way to build a **zero trust architecture**: each resource, or small group of them, sits behind its own gateway that decides on every request.

## Where These Are Used

These aren't code libraries. They're **frameworks** used when designing security architecture:

- **Government/military** → Bell-LaPadula for classified data
- **Banks/hospitals** → Biba and Clark-Wilson for data integrity
- **Cloud/enterprise** → Microsegmentation for network security
- **Certifications** → CISSP names security models such as Biba and Bell-LaPadula (Domain 3, Objective 3.2)

## How It Relates

- [[Security Principles]] — CIA triad is the foundation these models build on
- [[Cryptographic Failures]] — crypto enforces confidentiality and integrity at the data level

## References

- [NIST SP 800-207: Zero Trust Architecture](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-207.pdf)
- [Wikipedia: Clark–Wilson model](https://en.wikipedia.org/wiki/Clark%E2%80%93Wilson_model)
- [Wikipedia: Bell–LaPadula model](https://en.wikipedia.org/wiki/Bell%E2%80%93LaPadula_model)
- [ISC2: CISSP detailed content outline](https://www.isc2.org/-/media/Project/ISC2/Main/Media/documents/domain-refresh/CISSP-Detailed-Content-Outline-with-Weights-2024.pdf)
