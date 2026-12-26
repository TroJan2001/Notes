---
title: "Threat Intelligence Frameworks"
created: 2026-11-17
updated: 2026-12-25
type: concept
tags: [blueteam, mitre, attack, threat-intel, concept]
---

Threat intelligence frameworks turn reports about attackers into work for defenders. This note covers three: **MITRE ATT&CK** classifies attacker behavior, the **Pyramid of Pain** ranks indicators by their value for detection, and the **Diamond Model** structures the analysis of a single intrusion.

## MITRE ATT&CK Framework

ATT&CK is a knowledge base of attacker behavior observed in real intrusions. A **tactic** is the attacker's goal (Credential Access), a **technique** is the method (Brute Force), and a **sub-technique** is its specific form (Password Guessing). An ID such as T1110.001 gives testers, SOC analysts and vendors an unambiguous reference. See [[Threat Modeling]] for the full 15-tactic Enterprise matrix, Kill Chain mapping, and CTID threat modeling workflow.

### Detection-Focused Mappings

IDs checked against ATT&CK v20.2 (December 2026).

| Attack Pattern | Technique | ID |
|---------------|-----------|-----|
| Brute-force login attempts | Brute Force: Password Guessing | T1110.001 |
| Port/service scanning | Network Service Discovery | T1046 |
| Web directory enumeration | Active Scanning: Wordlist Scanning | T1595.003 |
| Lateral movement via SMB | Remote Services: SMB/Windows Admin Shares | T1021.002 |
| Audit log clearing | Disable or Modify Tools: Clear Windows Event Logs | T1685.005 (was T1070.001 before v19) |
| cmd.exe/PowerShell execution | Command and Scripting Interpreter | T1059 |
| Supply chain compromise | Supply Chain Compromise: Compromise Software Supply Chain | T1195.002 |
| DNS-based C2 | Application Layer Protocol: DNS | T1071.004 |
| Web defacement | Defacement: External Defacement | T1491.002 |

### ATT&CK Navigator

The Navigator is a free web application (`mitre-attack.github.io/attack-navigator`) that displays the matrix in annotated layers. A typical use is a gap analysis: one layer holds the techniques of a relevant threat group, a second one the existing detections, and the combined layer shows what isn't covered.

## Pyramid of Pain

The Pyramid of Pain (David Bianco, 2013) ranks indicator types by the effort an attacker needs to recover when defenders detect and block them. Level 1 is the base of the pyramid, level 6 the top:

| Level | Indicator | Pain | Attacker's response |
|-------|-----------|------|---------------------|
| 1 | **Hash values** | Trivial | Change one byte of the file, often automated for every victim |
| 2 | **IP addresses** | Easy | Use another server or a proxy |
| 3 | **Domain names** | Simple | Register and host another domain, which can take a day or two to become visible everywhere |
| 4 | **Network and host artifacts** (user agent, file path, registry key) | Annoying | Identify the trace that was detected, then change the tool's configuration or code |
| 5 | **Tools** | Challenging | Find or develop a replacement and learn to use it |
| 6 | **TTPs** (tactics, techniques and procedures) | Tough | Change established ways of working |

![Pyramid of Pain as effort: a new hash or IP address costs the attacker minutes, a new domain a purchase, new tools and artifacts days or more, and changed behavior means learning to work differently](../Attachments/figures/pyramid-of-pain-attacker-cost.svg)

**Priority for detection:** hashes and addresses are quick to import and still catch known malware, but they become outdated quickly. Analyst time is better spent on the upper levels, because a rule for a behavior detects every tool that shows it, including new ones.

### SolarWinds Example

SUNBURST contacted subdomains of `avsvmcloud.com` for its first stage of command and control. The same activity can be detected at two levels:

| Level | Detection | Effect on the attacker |
|-------|-----------|------------------------|
| 3, domain name | Block `avsvmcloud.com` | Stops this campaign until another domain is registered |
| 6, TTP | Alert when a network monitoring server resolves long, encoded-looking subdomains of a domain it has not contacted before | Requires a different method of command and control |

### From a Report to a Detection

Threat reports usually end with a long list of hashes and addresses. Work in the opposite order, starting with the behavior:

1. **Behavior first** — pull out what the group did, in ATT&CK terms: "scheduled task that runs a script from `C:\ProgramData`"
2. **Check the data** — do you record it? Event 4698 needs its audit policy. See [[Windows Event IDs & Attack Patterns]]
3. **Search the past** — run it over the logs you have before you turn it into a rule. The result shows both old hits and the noise level
4. **Write the rule, then test it** — carry out the technique on a test host and see if the alert comes
5. **Load the hashes and addresses last**, with an end date. An IP address that was bad in March may belong to somebody else in June

## Diamond Model

The **Diamond Model** describes a single intrusion event by four corners that are always connected: the **adversary**, the **capability** (malware, exploit, technique), the **infrastructure** (domains, addresses, accounts) and the **victim**. Its use is **pivoting**, going from a corner you know to one you don't:

| You have | You ask | You get |
| --- | --- | --- |
| A malware sample on one host | Which domain does it contact? | Infrastructure |
| That domain | Which other machines of ours resolved it? | More victims |
| Its registration and hosting | What else was set up the same way? | More infrastructure |
| The set of victims | What do they have in common? | A hint at the adversary's goal |

ATT&CK says **how** something was done, the Pyramid says **which indicator is worth your time**, and the Diamond says **where to look next**. They answer different questions, so most reports use more than one.

## ATT&CK Versions

ATT&CK IDs change. v19 split Defense Evasion into Stealth and Defense Impairment and gave log clearing a new ID, so an old detection rule or report can point at a revoked technique. Write the ATT&CK version next to the mapping.

## Related Notes

- [[Windows Event IDs & Attack Patterns]] — the Windows events that record many of these techniques
- [[Incident Response Lifecycle]] — the process that uses threat intelligence
- [[SOC Operations]] — the team that turns reports into detections

## References

- [MITRE ATT&CK: v19 update, April 2026](https://attack.mitre.org/resources/updates/updates-april-2026/)
- [MITRE ATT&CK: T1685.005 Clear Windows Event Logs](https://attack.mitre.org/techniques/T1685/005/)
- [Caltagirone, Pendergast, Betz: The Diamond Model of Intrusion Analysis (2013)](https://apps.dtic.mil/sti/pdfs/ADA586960.pdf)
- Based on: TryHackMe, [*The Blue Team Perspective*](https://tryhackme.com/room/theblueteamperspective)
- [David Bianco: The Pyramid of Pain](https://detect-respond.blogspot.com/2013/03/the-pyramid-of-pain.html)
