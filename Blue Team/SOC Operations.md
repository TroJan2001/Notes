---
title: "SOC Operations"
created: 2026-11-17
updated: 2026-12-24
type: concept
tags: [blueteam, soc, concept]
---

How Security Operations Centers are structured and why alerts sometimes fall through the cracks.

## SOC Tier Structure

| Tier | Role | Responsibilities |
|------|------|-----------------|
| **L1: Triage Analyst** | First line of defense | Monitor alert queue, classify alerts, close false positives, escalate real threats |
| **L2: Incident Handler** | Deep-dive investigator | Receives L1 escalations, scopes incidents, coordinates containment, collects evidence |
| **L3: Threat Hunter** | Proactive hunter | Hypothesis-driven hunting, builds detection rules, advanced forensics, tool development |

Escalation always flows **upward**: L1 triages → L2 investigates → L3 hunts. Each tier filters workload for the tier above.

## L1 Analyst Workflow

This cycle repeats dozens/hundreds of times per shift:

1. **Monitor the queue** — review new, unassigned alerts
2. **Triage** — classify: known false positive? Does source IP/event type/target suggest real threat?
3. **Investigate** — correlate with other data sources, check related logs, gather context
4. **Decide** — close as false positive (with documentation) or escalate to L2 (with findings attached)

![Triage path of one alert: is it real, is it expected here, did it succeed, what does it touch. The answers lead to tuning, closing, a ticket or an escalation](../Attachments/figures/soc-alert-triage-path.svg)

### Worked example

> **Alert:** 40 failed logons on `SRV-FILE02` from `192.0.2.44` in three minutes.

| Question | Where to look | Answer |
| --- | --- | --- |
| Did it happen as described? | The raw 4625 events | Yes. Sub Status `0xC000006A`, one account, `svc-scan` |
| Is it expected here? | Asset list, change calendar | `192.0.2.44` is the vulnerability scanner. Its password was changed this morning |
| Did it succeed? | 4624 from the same source after the failures | No |
| What does it touch? | Role of the server, rights of the account | File server, account without admin rights |

Result: a **benign trigger**, closed with a note, and a ticket to update the scanner's password. The rule was right to fire, so it stays. If the third answer had been yes, the same alert would be an incident.

What goes into the ticket decides how fast the next person works: the time in UTC, host, account, source, the query you used, what you ruled out, and the one question that is still open.

### What decides the priority

NIST names three things to weigh, and none of them is the severity label of the alert:

- **Functional impact** — can the business still do its work?
- **Information impact** — was data read, changed or taken?
- **Recoverability** — how much time and effort will it take to get back?

## SOC Performance Metrics

| Metric | Measures | Global Average |
|--------|----------|---------------|
| **MTTD** (Mean Time to Detect) | Time between initial compromise and detection | 181 days (IBM 2025) / 14 days median (Mandiant M-Trends 2026) |
| **MTTR** (Mean Time to Respond) | Time from detection to containment | 60 days (IBM 2025) |

IBM's 2026 report puts the two together at **247 days**, up from 241 in 2025 (the 181 and 60 above) and the first rise after five years of improvement. The IBM and Mandiant numbers are not comparable: IBM reports a mean across the companies it surveys, Mandiant a median across the incidents it investigated. Always give the report and the year.

Lower is better for both. Every extra day of dwell time = more lateral movement, privesc, exfiltration.

## Alert Fatigue

The degradation in analyst attention caused by constant low-quality alerts:

- **63%** of alerts go unaddressed, out of an average of 2,992 a day per organization (Vectra AI, 2026, 1,450 respondents)
- Another 2026 survey (Prophet Security, 250 respondents) found **28%** never investigated, and 60% of teams said a skipped alert later became a real incident
- Both numbers are self-reported in vendor surveys, so use them as a range and not as a fact about one SOC
- Many "false positives" are **benign triggers** — the rule fired correctly on activity that is normal for that company. The fix there is tuning, not a better detector

**Target breach (2013):** FireEye flagged the attackers' exfiltration malware on November 30. Technology worked. Bangalore passed the alert to Minneapolis, and Minneapolis didn't act. Target only learned of the breach 12 days later from the Department of Justice → 40M payment cards stolen, $162M cost after insurance. Full case in [[Incident Response Lifecycle]].

## Pentest Relevance

Understanding SOC operations helps pentesters:
- **Stealth** — know what triggers alerts, operate below detection thresholds
- **Reporting** — map findings to detection gaps the SOC can act on
- **Realistic testing** — understand defender pressures and blind spots

## Related Notes

- [[SIEM & Splunk]] — the tool SOC analysts use to investigate
- [[Windows Event IDs & Attack Patterns]] — what to search for
- [[Incident Response Lifecycle]] — what happens after detection
- [[EDR]] — where many of the alerts come from

## References

- [NIST SP 800-61 Rev 2, section 3.2: Detection and Analysis](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-61r2.pdf) (withdrawn, the prioritization factors)
- [Mandiant: M-Trends 2026](https://cloud.google.com/blog/topics/threat-intelligence/m-trends-2026)
- [Help Net Security: IBM Cost of a Data Breach 2026](https://www.helpnetsecurity.com/2026/07/30/ibm-cost-of-a-data-breach-2026/)
- [Vectra AI: 2026 State of Threat Detection](https://vectra.ai/about/news/new-vectra-ai-research-finds-cyber-resilience-lagging-in-the-ai-era)
- [Alahmadi et al., USENIX Security 2022: 99% False Positives](https://usenix.org/conference/usenixsecurity22/presentation/alahmadi)
- [TechCrunch: Target knew about the hack for 12 days (Bangalore and Minneapolis)](https://techcrunch.com/2014/03/13/target-knew-about-credit-card-hack-for-12-days-before-reacting/)
- [IBM: 2025 Cost of a Data Breach](https://www.ibm.com/think/x-force/2025-cost-of-a-data-breach-navigating-ai) (241 days in total)
- [StationX: Cost of a Data Breach statistics](https://app.stationx.net/articles/cost-of-data-breach-statistics) (IBM's 2025 split, 181 and 60 days)
