---
title: "Threat Intelligence Frameworks"
created: 2026-11-17
updated: 2026-12-24
type: concept
tags: [blueteam, mitre, attack, threat-intel, concept]
---

Common language for describing adversary behavior and prioritizing detection investments.

## MITRE ATT&CK Framework

A dictionary for adversary behavior. See [[Threat Modeling]] for the full 15-tactic Enterprise matrix, Kill Chain mapping, and CTID threat modeling workflow.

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
Free web tool at `mitre-attack.github.io/attack-navigator` — interactive grid to visualize detection coverage, threat group TTPs, or incident mapping.

## Pyramid of Pain

Ranks indicators by **operational difficulty** they cause the attacker when blocked (David Bianco, 2013):

| Layer | Indicator Type | Pain Level | Attacker Recovery Time |
|-------|---------------|------------|----------------------|
| 6 (top) | **TTPs** | Tough | Must redesign entire operation |
| 5 | **Tools** | Challenging | Research, a replacement and time to learn it |
| 4 | **Network/Host Artifacts** | Annoying | Must change operational patterns |
| 3 | **Domain Names** | Simple | Register and host a new one, visible after a day or two |
| 2 | **IP Addresses** | Easy | Spin up new cloud server in minutes |
| 1 (bottom) | **Hash Values** | Trivial | Changes with a single byte of the file |

![Pyramid of Pain as effort: a new hash or IP address costs the attacker minutes, a new domain a purchase, new tools and artifacts days or more, and changed behavior means learning to work differently](../Attachments/figures/pyramid-of-pain-attacker-cost.svg)

**Key principle:** prioritize detection by adversary cost. Blocking a hash is cheap and quickly outdated. Detecting a behavior reaches every tool that shows it, and the attacker has to learn another way of working.

### SolarWinds Example
- Blocking C2 domain `avsvmcloud.com` = Layer 3 (Simple) — APT29 registers a new one
- Detecting behavior of software updates making encoded DNS queries to unknown domains = Layer 6 (TTPs) — forces complete C2 redesign

### From a Report to a Detection

A threat report usually ends with a long list of hashes and addresses. Work through it from the other end:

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

- [[Windows Event IDs & Attack Patterns]] — the patterns that map to ATT&CK
- [[Incident Response Lifecycle]] — the process that uses threat intel
- [[SOC Operations]] — the analysts who consume threat intelligence

## References

- [MITRE ATT&CK: v19 update, April 2026](https://attack.mitre.org/resources/updates/updates-april-2026/)
- [MITRE ATT&CK: T1685.005 Clear Windows Event Logs](https://attack.mitre.org/techniques/T1685/005/)
- [Caltagirone, Pendergast, Betz: The Diamond Model of Intrusion Analysis (2013)](https://apps.dtic.mil/sti/pdfs/ADA586960.pdf)
- [David Bianco: The Pyramid of Pain](https://detect-respond.blogspot.com/2013/03/the-pyramid-of-pain.html)
