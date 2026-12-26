---
title: "SOC Operations"
created: 2026-11-17
updated: 2026-12-25
type: concept
tags: [blueteam, soc, concept]
---

A Security Operations Center (SOC) is the team that monitors an organization's systems, investigates alerts and coordinates the response. This note covers its tier structure, the triage of an alert, the common performance metrics, and alert fatigue.

## SOC Tier Structure

Most SOCs are organized in three tiers. Titles vary, and small teams combine them:

| Tier | Input | Tasks | Output |
|------|-------|-------|--------|
| **L1: Triage** | New alerts in the queue | Validate and classify alerts, document the decision | Alert closed with a reason, or escalated with evidence |
| **L2: Incident handling** | Cases escalated by L1 | Determine the affected hosts, accounts and time frame, secure evidence, coordinate containment | Incident with a known scope, contained |
| **L3: Threat hunting** | A hypothesis instead of an alert, for example "a remote support tool is being abused" | Search for activity that no rule covers, advanced forensics, develop detections and tools | New findings and new detection rules |

Cases move upward, and each tier has more time per case than the one below. Detection rules move downward: a finding from L3 becomes a rule that L1 can handle.

## Alert Triage Workflow

An L1 analyst repeats these steps for every alert:

1. **Assign** the alert to yourself, so that nobody else works on it in parallel.
2. **Verify** it against the raw events. If the event didn't happen as described, it is a **false positive**: close it and correct the rule.
3. **Check the context** in the asset list and the change calendar. If the activity is expected on this system, it is a **benign trigger**: close it and tune the rule.
4. **Determine the outcome.** Search for successful logons, new processes and connections after the event. If the attempt failed, document it and block the source.
5. **Escalate** to L2 if it succeeded or is still in progress, and attach the host, account, time and evidence.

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

A complete ticket contains the time in UTC, host, account, source, the query used, what was ruled out, and the questions that are still open. The next analyst can then continue without repeating the work.

### What decides the priority

NIST names three factors for prioritizing an incident. The severity label of the alert is not one of them:

- **Functional impact** — can the business still do its work?
- **Information impact** — was data read, changed or taken?
- **Recoverability** — how much time and effort will it take to get back?

## SOC Performance Metrics

| Metric | Measures | Global Average |
|--------|----------|---------------|
| **MTTD** (Mean Time to Detect) | Time between initial compromise and detection | 181 days (IBM 2025) / 14 days median (Mandiant M-Trends 2026) |
| **MTTR** (Mean Time to Respond) | Time from detection to containment | 60 days (IBM 2025) |

IBM's 2026 report puts the two together at **247 days**, up from 241 in 2025 (the 181 and 60 above) and the first rise after five years of improvement. The IBM and Mandiant numbers are not comparable: IBM reports a mean across the companies it surveys, Mandiant a median across the incidents it investigated. Always give the report and the year.

Lower is better for both, and they have to be read together: a team can respond to an alert within minutes and still have a poor MTTD if the alert is raised months after the initial compromise. Every additional day gives the attacker time for lateral movement, privilege escalation and data theft.

## Alert Fatigue

**Alert fatigue** is the loss of attention caused by a constant stream of low-quality alerts. Analysts who close the same harmless alert many times a day begin to close it without checking. The remedy is better rules, not more pressure on analysts:

- **63%** of alerts go unaddressed, out of an average of 2,992 a day per organization (Vectra AI, 2026, 1,450 respondents)
- Another 2026 survey (Prophet Security, 250 respondents) found **28%** never investigated, and 60% of teams said a skipped alert later became a real incident
- Both numbers are self-reported in vendor surveys, so use them as a range and not as a fact about one SOC
- Many "false positives" are **benign triggers** — the rule fired correctly on activity that is normal for that company. The fix there is tuning, not a better detector

**Target breach (2013):** FireEye flagged the attackers' exfiltration malware on November 30. The tool worked: the team in Bangalore passed the alert to Minneapolis, and Minneapolis didn't act on it. Target learned of the breach 12 days later from the Department of Justice. 40M payment cards were stolen, and the cost after insurance was $162M. Full case in [[Incident Response Lifecycle]].

## Pentest Relevance

- **Stealth:** know which steps raise alerts, and stay below the detection thresholds. An event can be logged without raising an alert, as with a slow password spray
- **Reporting:** record the exact time, source address and account of each noisy step, so that the SOC can check whether an alert was raised, who handled it and why it was closed
- **Debriefing:** distinguish between activity that was not logged, logged without an alert, and alerted but closed. Each case needs a different fix: log collection, a detection rule, or the triage process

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
- Based on: TryHackMe, [*The Blue Team Perspective*](https://tryhackme.com/room/theblueteamperspective)
- [IBM: 2025 Cost of a Data Breach](https://www.ibm.com/think/x-force/2025-cost-of-a-data-breach-navigating-ai) (241 days in total)
- [StationX: Cost of a Data Breach statistics](https://app.stationx.net/articles/cost-of-data-breach-statistics) (IBM's 2025 split, 181 and 60 days)
