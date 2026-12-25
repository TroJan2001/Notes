---
title: "EDR"
created: 2026-03-11
updated: 2026-12-24
type: concept
tags: [concept, windows]
---

**Endpoint Detection and Response** (EDR) is security software that records what happens on endpoints, detects suspicious behavior in that record, and lets analysts respond. It assumes some attacks get past prevention, so it keeps enough history to find and reconstruct them.

## How It Works

1. **Collect** — a sensor on the host streams process, network, logon, registry, file, memory and kernel activity
2. **Detect** — rules and behavioral models raise alerts, and related alerts are grouped into one incident
3. **Investigate** — analysts search the stored telemetry. Microsoft Defender for Endpoint, for example, keeps it for six months
4. **Respond** — isolate the host, stop and quarantine a file, run a scan, block an indicator, disable a compromised account

![Where an EDR sensor sees activity on Windows: hooks inside the process, AMSI, kernel callbacks and the file system filter, and ETW. A program that bypasses the hooks is still seen in the kernel](../Attachments/figures/edr-sensor-sources.svg)

## Where the Sensor Looks

On Windows a sensor is usually a user-mode service plus a kernel driver. It combines several sources, because each one alone has a gap:

| Source | What it sees | Its weakness |
| --- | --- | --- |
| **User-mode hooks** | Calls to Windows API functions inside a process, with their arguments | They sit in memory the process itself can change. Restoring the original code, or making the system call directly, avoids them |
| **AMSI** | Script and macro content at the moment it runs, after the script has decoded itself | Covers only programs that call it, such as PowerShell and Office |
| **Kernel callbacks** | Process, thread and image creation, handles opened to other processes, registry changes | Windows offers no callback for some actions, for example when memory that belongs to no file becomes executable |
| **File system minifilter** | File reads, writes and deletes, before they reach the disk. It can block them | Files only |
| **ETW** | Events of Windows components. The Threat Intelligence provider reports suspicious memory operations from the kernel | Arrives after the fact, so it detects more than it prevents |

Two consequences matter most. **Unhooking doesn't make a process invisible**: the kernel still reports that it started, what it loaded and whose handle it opened. And **handle callbacks** let a driver protect [[lsass.exe]]: it can strip the memory-read right from a handle before the caller gets it, so the dump tool opens the process and still can't read it.

## EDR, Antivirus, XDR and SIEM

| | Main question | Data |
| --- | --- | --- |
| **Antivirus** | Is this file or script malicious? | Signatures, reputation and models at the moment of access |
| **EDR** | What happened on this host, and what do we do about it? | Continuous telemetry from the endpoint |
| **XDR** | Do endpoint, identity, mail and cloud tell one story? | EDR plus the vendor's other products |
| **SIEM** | What do all our logs say? | Anything you send it, see [[SIEM & Splunk]] |

Most products bundle the first two. The difference still matters in an incident: a quiet antivirus says that nothing matched, and only the EDR timeline says what ran.

## Worked Example

A user opens a document and a macro starts PowerShell, which downloads a program.

1. The process callback reports `winword.exe` > `powershell.exe`, with the command line
2. AMSI passes the decoded script to the engine
3. The network sensor records the connection, tied to that process
4. The minifilter sees the new `.exe` on disk

None of the four proves an attack. Joined on one process tree they make a single incident, and an analyst can isolate the host while the memory is still there to be read.

## What It Doesn't Do

- It isn't a full audit log. Defender's sensor throttles repeated identical events, so a gap in the telemetry isn't proof that nothing happened
- It only sees hosts that have the sensor. Unmanaged machines are blind spots
- Attackers target it directly: disabling or changing security tools is ATT&CK **T1685**. A sensor that goes quiet is worth an alert
- Safe mode may start without it (**T1688**), which ransomware has used

## In a Pentest

Agree in advance whether the test measures prevention or detection. For detection, note the time of every action and compare it with the alerts afterwards: three columns, *what I did*, *what was recorded*, *what raised an alert*. An action that was recorded but raised no alert needs a rule. One that wasn't recorded at all needs a sensor change, which is the more expensive finding.

## Related Notes

- [[lsass.exe]]
- [[Windows Firewall]]
- [[SIEM & Splunk]]
- [[Windows Event IDs & Attack Patterns]] — what Windows records without an EDR

## References

- [Microsoft Learn: Endpoint detection and response in Defender for Endpoint](https://learn.microsoft.com/en-us/defender-endpoint/overview-endpoint-detection-response)
- [MITRE ATT&CK: T1685 Disable or Modify Tools](https://attack.mitre.org/techniques/T1685/)
- [Elastic: A taxonomy of endpoint security detection bypasses](https://www.elastic.co/blog/edr-bypass-taxonomy)
- [CrowdStrike: Kernel access and security architecture](https://www.crowdstrike.com/en-us/blog/tech-analysis-kernel-access-security-architecture/)
- [Microsoft Learn: How AMSI helps you defend against malware](https://learn.microsoft.com/en-us/windows/win32/amsi/how-amsi-helps)
- [Microsoft Learn: ObRegisterCallbacks](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-obregistercallbacks) and [file system filter drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ifs/about-file-system-filter-drivers)
