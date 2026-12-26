---
title: "Incident Response Lifecycle"
created: 2026-11-17
updated: 2026-12-25
type: concept
tags: [blueteam, ir, nist, sans, concept]
---

An incident response lifecycle divides the handling of a security incident into phases, from preparation to lessons learned. It defines tasks, order and decision rights before an incident occurs. The two most widely used models come from NIST and SANS.

## NIST SP 800-61

> NIST withdrew Rev 2 on April 3, 2025 and replaced it with **Rev 3**, which drops the four-phase cycle and maps incident response onto the six CSF 2.0 functions. Govern, Identify and Protect are the preparation layer; Detect, Respond and Recover are the response itself; lessons learned feed back continuously instead of at the end. The four phases below still explain the work well, but cite Rev 3 in a report.

The four phases of Rev 2:

| Phase | Objective | Typical work |
|-------|-----------|--------------|
| **1. Preparation** | Be able to respond at any time | Policies, contact list and escalation path, log retention, tools, tested backups, training and exercises |
| **2. Detection & Analysis** | Confirm the incident and determine its scope | Validate the alert, find the earliest related event, list the affected hosts and accounts |
| **3. Containment, Eradication & Recovery** | Stop the attacker, remove their access, return to normal operation | Isolate hosts and accounts, remove persistence and close the entry point, restore systems and monitor them closely |
| **4. Post-Incident Activity** | Prevent a repetition | Blameless timeline, root cause, improvements with an owner and a due date |

![Incident response as two loops: detection, analysis and containment repeat until no new affected host turns up, then eradication, recovery and lessons learned feed the next preparation](../Attachments/figures/incident-response-loops.svg)

The process contains two loops. In the large one, the results of phase 4 improve phase 1. The small one runs between analysis and containment: while one host is contained, search all others for the same traces, and return to analysis for each new find. Start eradication only when this search finds no further hosts. Eradicating earlier shows the attacker which access points are known and leaves the others in place.

### Containment decisions

| Option | Gains | Costs |
| --- | --- | --- |
| **Isolate through the EDR** | The host stops talking to everything except the console. Memory stays intact | Needs a working sensor. The attacker may notice |
| **Move to a quarantine network** | Works without an agent | Slower, and connections break visibly |
| **Disable the account, reset its password** | Stops reuse on other hosts | Sessions and Kerberos tickets that already exist can go on until they expire |
| **Cut the power** | Stops encryption or wiping at once | Memory is lost, and with it keys, processes and connections |

Collect in order of volatility: memory and network state first, disk next, logs that already sit on a central server last.

### NIST Definitions

- **Event** — anything you can observe in a system or network: a logon, a mail, a blocked connection
- **Adverse event** — an event that does harm, such as a crash or data read by the wrong person
- **Computer security incident** — in the words of Rev 2, "a violation or imminent threat of violation" of the rules for using systems securely

Not every event is adverse, and not every adverse event is a security incident: a failed disk is an adverse event without a policy violation. The distinction matters because escalation and reporting duties usually begin with the incident.

## SANS PICERL Model

SANS describes the same process in six phases, abbreviated **PICERL**. The main difference from NIST Rev 2 is that phase 3 is split into three:

| SANS phase | NIST Rev 2 phase | Complete when |
|------------|------------------|---------------|
| **P**reparation | 1 | Tools, contacts and playbooks are in place and have been exercised |
| **I**dentification | 2 | The event is confirmed as an incident, and the affected systems are known |
| **C**ontainment | 3 | The attacker can't reach further systems, and evidence has been preserved |
| **E**radication | 3 | Malware, persistence and compromised credentials are removed, and the entry point is closed |
| **R**ecovery | 3 | Systems are back in production and show no new signs of compromise |
| **L**essons Learned | 4 | Improvements are documented and assigned |

The split makes the order explicit. If a host is reinstalled (eradication) before the attacker's other access is cut off (containment), it can be compromised again.

The six phases are the structure of the SANS *Incident Handler's Handbook*, which adds a handler's checklist, so it sits close to day-to-day handling. NIST Rev 3 works at the program level: recommendations for building incident response into risk management under CSF 2.0. Neither replaces your own playbooks.

## Case Studies

### Target (2013): Escalation Failure
- FireEye raised urgent alerts from November 30, each time the attackers installed their **exfiltration** malware, so detection worked. The card scraper on the registers was a BlackPOS variant
- The monitoring team in Bangalore passed the alert to the SOC in Minneapolis, and Minneapolis did not act on it, so analysis and escalation failed
- 12 days passed before Target knew it had been breached, and only because the Department of Justice called on December 12
- 40M payment cards, up to 70M customer records, $252M gross cost ($162M after insurance), CEO/CIO resigned
- The FireEye alert carried only the generic label `malware.binary`
- Lesson: an escalated alert needs an owner who is responsible for the decision

### SolarWinds SUNBURST (2020): Detection Failure
- APT29 backdoored the Orion build pipeline. SolarWinds told the SEC that fewer than 18,000 customers may have installed the affected updates, released March to June 2020
- The compromise stayed undetected for about **nine months**. The update was signed by the vendor and delivered through the normal channel, so signature-based detection had nothing to match
- Organizations with a log retention of 90 days couldn't reconstruct the intrusion, because the entries from spring had been deleted by the time of the disclosure in December. CISA set 180 days as the minimum for affected networks, and wanted the logs collected somewhere the attacker can't reach from the monitored systems
- Lesson: keep logs longer than the expected dwell time, verify the software supply chain, and monitor the **behavior** of trusted software, not only its origin

## Pentest Relevance

A penetration test also measures the client's incident response. Record the exact time (UTC), source and target of every noisy step, and compare them with the defenders' records phase by phase:

| Phase | Question for the defenders | Example of a test step |
|-------|----------------------------|------------------------|
| **Detection** | Did the step raise an alert, and after what time? | Password spraying against the VPN |
| **Analysis** | Who handled the alert, and what was the decision? | The same alert, closed or escalated |
| **Containment** | How long did it take to isolate the host or disable the account? | Shell on `SRV-WEB01` |
| **Post-incident** | Can the complete attack path be reconstructed from the logs? | The whole engagement, two weeks later |

If the attack path can't be reconstructed, the usual causes are missing central log collection or a retention period that is too short.

## Related Notes

- [[SOC Operations]] — the team responsible for detection and analysis
- [[SIEM & Splunk]] — the tool used to search for further affected hosts
- [[Threat Intelligence Frameworks]] — classification of attacker behavior
- [[Windows Event IDs & Attack Patterns]] — the evidence on Windows hosts
- [[EDR]] — isolation and telemetry during containment

## References

- [NIST SP 800-61 Rev 3: Incident Response Recommendations (April 2025)](https://csrc.nist.gov/pubs/sp/800/61/r3/final)
- [NIST SP 800-61 Rev 2: Computer Security Incident Handling Guide (withdrawn)](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-61r2.pdf)
- [US Senate Commerce Committee: Kill Chain Analysis of the 2013 Target Data Breach](https://www.commerce.senate.gov/services/files/24d3c229-4f2f-405d-b8db-a3a67f183883)
- [TechCrunch: Target knew about the hack for 12 days (Bangalore and Minneapolis)](https://techcrunch.com/2014/03/13/target-knew-about-credit-card-hack-for-12-days-before-reacting/)
- [CISA AA20-352A: SolarWinds compromise](https://us-cert.cisa.gov/ncas/alerts/aa20-352a)
- [RFC 3227: Guidelines for Evidence Collection and Archiving](https://www.rfc-editor.org/rfc/rfc3227.html) (order of volatility)
- Based on: TryHackMe, [*The Blue Team Perspective*](https://tryhackme.com/room/theblueteamperspective)
- [Kral, SANS/GIAC: Incident Handler's Handbook](https://www.giac.org/research-papers/33901)
