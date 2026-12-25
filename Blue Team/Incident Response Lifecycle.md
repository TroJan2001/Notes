---
title: "Incident Response Lifecycle"
created: 2026-11-17
updated: 2026-12-24
type: concept
tags: [blueteam, ir, nist, sans, concept]
---

Structured frameworks for managing incidents from detection through recovery.

## NIST SP 800-61 Rev 2 — Four Phases (Cyclical)

> NIST withdrew Rev 2 on April 3, 2025 and replaced it with **Rev 3**, which drops the four-phase cycle and maps incident response onto the six CSF 2.0 functions. Govern, Identify and Protect are the preparation layer; Detect, Respond and Recover are the response itself; lessons learned feed back continuously instead of at the end. The four phases below still explain the work well, but cite Rev 3 in a report.

| Phase | What happens |
|-------|-------------|
| **1. Preparation** | Build capability before incidents — policies, tools, training, escalation procedures |
| **2. Detection & Analysis** | Identify incident occurred, determine scope and severity (SIEM, log analysis, triage) |
| **3. Containment, Eradication & Recovery** | Isolate systems → remove attacker's foothold → restore operations with monitoring |
| **4. Post-Incident Activity** | Lessons learned, document timeline, feed improvements back into Preparation |

![Incident response as two loops: detection, analysis and containment repeat until no new affected host turns up, then eradication, recovery and lessons learned feed the next preparation](../Attachments/figures/incident-response-loops.svg)

The cycle loops twice. The large loop is known: Post-Incident Activity → Preparation improvements → better Detection next time. The small one is where the work happens: while you contain and clean one host, you search for the same traces on all others, and each new find sends you back to analysis. Eradicating before that loop is quiet tells the attacker which of their access points you know, and leaves them the rest.

### Containment decisions

| Option | Gains | Costs |
| --- | --- | --- |
| **Isolate through the EDR** | The host stops talking to everything except the console. Memory stays intact | Needs a working sensor. The attacker may notice |
| **Move to a quarantine network** | Works without an agent | Slower, and connections break visibly |
| **Disable the account, reset its password** | Stops reuse on other hosts | Sessions and Kerberos tickets that already exist can go on until they expire |
| **Pull the plug** | Stops encryption or wiping at once | Memory is lost, and with it keys, processes and connections |

Collect in order of volatility: memory and network state first, disk next, logs that already sit on a central server last.

### NIST Definitions

- **Event** — anything you can observe in a system or network: a logon, a mail, a blocked connection
- **Adverse event** — an event that does harm, such as a crash or data read by the wrong person
- **Computer security incident** — in the words of Rev 2, "a violation or imminent threat of violation" of the rules for using systems securely

Not every event is adverse, not every adverse event is an incident.

## SANS PICERL Model

Same process, more granularity — splits NIST phase 3 into three:

| SANS Phase | Maps to NIST |
|-----------|-------------|
| **P**reparation | Preparation |
| **I**dentification | Detection & Analysis |
| **C**ontainment | Containment, Eradication & Recovery |
| **E**radication | Containment, Eradication & Recovery |
| **R**ecovery | Containment, Eradication & Recovery |
| **L**essons Learned | Post-Incident Activity |

The six phases are the structure of the SANS *Incident Handler's Handbook*, which adds a handler's checklist, so it sits close to day-to-day handling. NIST Rev 3 works at the program level: recommendations for building incident response into risk management under CSF 2.0. Neither replaces your own playbooks.

## Case Studies

### Target 2013 — Analysis/Escalation Failure
- FireEye raised urgent alerts from November 30, each time the attackers installed their **exfiltration** malware (Detection worked). The card scraper on the registers was a BlackPOS variant
- The monitoring team in Bangalore passed the alert to the SOC in Minneapolis, and Minneapolis did not act on it (Analysis failed)
- 12 days passed before Target knew it had been breached, and only because the Department of Justice called on December 12
- 40M payment cards, up to 70M customer records, $252M gross cost ($162M after insurance), CEO/CIO resigned
- Lesson: an alert that gets escalated but has no owner is the same as no alert. The FireEye label was only the generic `malware.binary`

### SolarWinds SUNBURST 2020 — Detection Failure
- APT29 backdoored the Orion build pipeline. SolarWinds told the SEC that fewer than 18,000 customers may have installed the affected updates, released March to June 2020
- **9 months** undetected (Detection & Analysis failure)
- Exposed log retention problem: 90-day retention can't reconstruct 9-month intrusion. CISA set 180 days as the minimum for affected networks, and wanted the logs collected somewhere the attacker can't reach from the monitored systems
- Post-incident drove: supply chain verification, longer retention, behavioral detection

## Pentest Relevance

Map engagement findings to IR phases:
- Did their SIEM detect your brute-force? (Detection)
- Did anyone escalate it? (Analysis)
- Did they isolate the compromised host? (Containment)
- Could they reconstruct your full kill chain from logs? (Log retention / Post-Incident)

## Related Notes

- [[SOC Operations]] — the people executing the IR lifecycle
- [[SIEM & Splunk]] — the tool used in Detection & Analysis
- [[Threat Intelligence Frameworks]] — shared language for adversary behavior
- [[Windows Event IDs & Attack Patterns]] — the evidence on Windows hosts
- [[EDR]] — isolation and telemetry during containment

## References

- [NIST SP 800-61 Rev 3: Incident Response Recommendations (April 2025)](https://csrc.nist.gov/pubs/sp/800/61/r3/final)
- [NIST SP 800-61 Rev 2: Computer Security Incident Handling Guide (withdrawn)](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-61r2.pdf)
- [US Senate Commerce Committee: Kill Chain Analysis of the 2013 Target Data Breach](https://www.commerce.senate.gov/services/files/24d3c229-4f2f-405d-b8db-a3a67f183883)
- [TechCrunch: Target knew about the hack for 12 days (Bangalore and Minneapolis)](https://techcrunch.com/2014/03/13/target-knew-about-credit-card-hack-for-12-days-before-reacting/)
- [CISA AA20-352A: SolarWinds compromise](https://us-cert.cisa.gov/ncas/alerts/aa20-352a)
- [RFC 3227: Guidelines for Evidence Collection and Archiving](https://www.rfc-editor.org/rfc/rfc3227.html) (order of volatility)
- [Kral, SANS/GIAC: Incident Handler's Handbook](https://www.giac.org/research-papers/33901)
