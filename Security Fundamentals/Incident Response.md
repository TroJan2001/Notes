---
title: "Incident Response"
created: 2026-11-09
updated: 2026-12-24
type: concept
tags: [concept, security, incident-response, forensics, dfir]
---

## Overview

Incident Response (IR) is the organized approach to handling security breaches and cyberattacks. The goal: detect, contain, and recover as fast as possible while preserving evidence.

## Incident Response Phases

1. **Preparation** — build the team, write playbooks, set up tools before anything happens
2. **Detection & Analysis** — identify that an incident occurred and assess severity
3. **Containment** — stop the bleeding (isolate compromised systems, block attacker access)
4. **Eradication** — remove the threat (malware, backdoors, compromised accounts)
5. **Recovery** — restore systems to normal operation
6. **Lessons Learned** — what happened, what went wrong, how to prevent it next time

## Key Concepts

### First Hours ("Golden Hour")

"Golden hour" is an informal name for the start of a response. The UK NCSC speaks of the *first hours* and lists what to do in them. In short:

1. **Take command** — name who leads, and bring in technical, legal and business people plus an incident response provider
2. **Pick a safe channel** — check that corporate email and chat still work and can be trusted, or move to another channel
3. **Triage** — which critical functions, systems and backups are affected, and is the attacker contained?
4. **Decide on isolation** — disconnecting limits the spread and keeps evidence, powering off risks losing it
5. **Record** — one central log of findings, decisions and reasons
6. **Communicate and report** — inform key stakeholders first, widen it as facts firm up, and check legal reporting deadlines

### Order of Volatility

When collecting evidence from a live system, capture the most fragile data first — it disappears when power is lost:

1. **CPU registers, cache** — gone instantly
2. **Live system state** — routing table, ARP cache, process table, kernel statistics, memory. RAM also holds encryption keys, open files and connections
3. **Temporary file systems** — `/tmp`, `/dev/shm`, swap
4. **Disk** — survives a reboot, image it after the volatile data
5. **Remote logs and monitoring data**
6. **Physical configuration and network topology**
7. **Archives and backups** — collect last

This is the order in RFC 3227. **Rule:** volatile first, then disk image, then everything else. Don't power the machine off before step 2 is done, and don't trust the tools on it: bring your own.

![Evidence from registers to backups, sorted by how fast it disappears](../Attachments/figures/evidence-order-of-volatility.svg)

### Incident Playbooks

Predefined step-by-step procedures for specific incident types. Written **before** an incident so the team doesn't improvise under pressure.

Examples:
- Ransomware playbook
- Phishing playbook
- Data breach playbook
- DDoS playbook
- Insider threat playbook

### DRP vs BCP

| | DRP (Disaster Recovery Plan) | BCP (Business Continuity Plan) |
|---|---|---|
| **Focus** | Technical recovery | Entire business operation |
| **Scope** | Restore systems, servers, data | People, processes, communication, supply chain + DRP |
| **Question** | "How do we get systems back online?" | "How does the business keep running?" |

DRP is a chapter inside the BCP.

## Related

- [[Incident Response Lifecycle]] — NIST Rev 2 and Rev 3, SANS PICERL, case studies
- [[Logs]]
- [[Auditing]]
- [[Security Models]]

## References

- [RFC 3227: Guidelines for Evidence Collection and Archiving](https://datatracker.ietf.org/doc/html/rfc3227)
- [NIST SP 800-61 Rev 3](https://csrc.nist.gov/pubs/sp/800/61/r3/final)
- [NCSC (UK): What to do when cyber attacks disrupt your organisation, immediate activities](https://www.ncsc.gov.uk/collection/what-to-do-when-cyber-attacks-disrupt-your-organisation/recovering/immediate-activities)
