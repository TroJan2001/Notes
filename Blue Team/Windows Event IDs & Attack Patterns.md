---
title: "Windows Event IDs & Attack Patterns"
created: 2026-11-17
updated: 2026-12-25
type: reference
tags: [blueteam, windows, detection, reference]
---

This reference lists the Windows events that matter most for detection. For each event it gives the meaning, the audit setting that enables it, the fields that decide, and normal and suspicious patterns. An event ID alone rarely proves an attack: event 4624 records a legitimate logon and a logon with a stolen password in the same way.

## Where the Events Come From

| Log | Written by | On without setup? |
| --- | --- | --- |
| **Security** | [[lsass.exe]], for each audit subcategory that is switched on | Partly. The defaults cover logons and account changes, not processes, tasks or shares |
| **System** | Windows components, such as [[services.exe]] | Yes |
| **Microsoft-Windows-PowerShell/Operational** | PowerShell | The log is there, full script text (4104) needs *Script Block Logging* |
| **Microsoft-Windows-Sysmon/Operational** | Sysmon, a free Sysinternals tool | No. Has to be installed with a configuration |

Before you trust a missing event, check that the host records it at all. Both commands need an elevated prompt:

```cmd
auditpol /get /category:*
wevtutil qe Security /q:"*[System[(EventID=4625)]]" /c:5 /rd:true /f:text
```

The first lists every subcategory with its setting. The second prints the five newest failed logons.

---

## Event Reference

**Default** is Microsoft's default for a client. For the four domain controller events, 4768 to 4776, it's the server default. Policy often changes both, so `auditpol` on the host has the last word.

### Logons and tickets

| Event ID | What it logs | Subcategory and default | Key fields | Points to |
| --- | --- | --- | --- | --- |
| **4624** | Successful logon, on the machine that was logged on to | Logon: success | Logon Type, Source Network Address, Logon ID, Elevated Token | T1078, T1021 |
| **4625** | Failed logon | Logon: failure since Windows 10 1809 | Sub Status, Logon Type, source address | T1110 |
| **4648** | A process used other credentials than its own (`runas`, a scheduled task), on the machine where it ran | Logon: success | Target Server Name, Process Name | T1078, T1550.002 |
| **4672** | The new logon holds sensitive privileges | Special Logon: success | Privileges, Logon ID | T1078 |
| **4768** | Domain controller answered a request for a TGT | Kerberos Authentication Service: success | Pre-Authentication Type, Result Code, Client Address | T1558.004, T1110.003 |
| **4769** | Domain controller answered a request for a service ticket | Kerberos Service Ticket Operations: success | Service Name, Ticket Encryption Type, Account Name | T1558.003 |
| **4771** | Kerberos pre-authentication failed. Code `0x18` is a wrong password | Kerberos Authentication Service: success only, so this failure event is off | Failure Code, Client Address | T1110.003 |
| **4776** | NTLM credentials checked, on the DC for domain accounts | Credential Validation: success, so failed checks are missing | Source Workstation, Error Code. It holds no IP address and no target | T1110.003 |

### Accounts and groups

| Event ID | What it logs | Subcategory and default | Key fields | Points to |
| --- | --- | --- | --- | --- |
| **4720** | Account created | User Account Management: success | New account, Subject | T1136 |
| **4724** | One account tried to reset another account's password. Failures are logged when the new password breaks the policy, not when access was denied | User Account Management: success | Target account, Subject | T1098 |
| **4740** | Account locked out | User Account Management: success | Caller Computer Name, the source of the bad logons | T1110 |
| **4728**, **4732**, **4756** | Member added to a global, local or universal security group. 4728 and 4756 exist for domain groups only | Security Group Management: success | Group Name, Member SID, Subject | T1098.007 |
| **4799** | A program listed the members of a local group | Security Group Management: success | Group Name, Process Name | T1069.001 |

### Execution, services and tasks

| Event ID | What it logs | Subcategory and default | Key fields | Points to |
| --- | --- | --- | --- | --- |
| **4688** | New process | Process Creation: off | New and Creator Process Name, Process Command Line, Token Elevation Type | T1059 |
| **7045** | New service, in the **System** log | Always on | Service File Name, account | T1543.003, T1569.002 |
| **4697** | The same, in the **Security** log | Security System Extension: off | Service File Name, Subject. 7045 has no Logon ID to follow | T1543.003 |
| **4698** | Scheduled task created | Other Object Access Events: off | Task Content, the full XML with command, trigger and account | T1053.005 |
| **4104** | PowerShell script text, in its own log | Script Block Logging: off | ScriptBlockText | T1059.001 |

### Shares and defense impairment

ATT&CK v19 split the old Defense Evasion tactic in two, and these belong to **Defense Impairment** now.

| Event ID | What it logs | Subcategory and default | Key fields | Points to |
| --- | --- | --- | --- | --- |
| **5140** | A share was accessed | File Share: off | Share Name, Source Address. Written once per session, so it doesn't count file reads | T1021.002 |
| **5145** | A file or pipe on a share was accessed | Detailed File Share: off | Relative Target Name, Access Mask | T1021.002 |
| **4719** | Audit policy changed | Logged whatever the policy says | Subcategory, Changes, such as "Success removed" | T1685.001 |
| **1102** | Security log cleared. The event survives the clearing | Always on | Subject | T1685.005 |
| **104** | Another log was cleared (**System** log, source `Microsoft-Windows-Eventlog`), such as PowerShell or Sysmon | Always on | Channel | T1685.005 |

### Turning on 4688 with the command line

Both policies are needed, and the first one alone leaves the `Process Command Line` field empty:

1. Advanced Audit Policy → Detailed Tracking → **Audit Process Creation**
2. Administrative Templates → System → Audit Process Creation → **Include command line in process creation events**

Command lines are stored in clear text, so passwords passed as arguments end up in the Security log. Anyone who can read that log can read them: a finding for a pentester, a reason to restrict access for a defender. The parent process name (`Creator_Process_Name`) was added with Windows 10. Older hosts don't log it, and the parent-child search below returns nothing for them, because `stats ... BY` skips events in which the field is missing.

### Sysmon counterparts

Sysmon adds what the built-in events leave out: hashes, network connections per process, and handles opened to other processes.

| Sysmon | Records | Built-in event | What it adds |
| --- | --- | --- | --- |
| **1** | Process creation | 4688 | File hash, parent command line, a `ProcessGUID` that is never reused |
| **3** | Network connection, off by default | 5156 | Tied to the same `ProcessGUID` |
| **8** | Thread started in another process | None | Injection, T1055 |
| **10** | Process opened by another | 4656 with extra setup | Who opened [[lsass.exe]], T1003.001 |
| **11** | File created or overwritten | 4663 with extra setup | Drops into `Temp` and startup folders |
| **12**, **13**, **14** | Registry key or value changed | 4657 with extra setup, values only | Run keys, T1547.001 |
| **22** | DNS query with the process that asked | None | C2 domains |

---

## Key Fields

### Logon Type (4624 and 4625)

| Type | Name | Typical cause | Reusable credentials in that session |
| --- | --- | --- | --- |
| **2** | Interactive | At the keyboard, or `runas` | Yes |
| **3** | Network | Share access, WinRM, PsExec without `-u` | No, unless delegation is on |
| **4** / **5** | Batch / Service | Scheduled task / service account | Yes |
| **7** | Unlock | Screen unlocked, or RDP back into a session that was still there | |
| **8** | NetworkCleartext | The server receives the password itself: IIS Basic authentication, PowerShell with CredSSP | Yes |
| **9** | NewCredentials | `runas /netonly`. Also what pass-the-hash tools such as mimikatz leave on the source machine, with the logon process `seclogo` | Yes |
| **10** | RemoteInteractive | RDP | Yes |
| **11** | CachedInteractive | Domain account without a reachable domain controller | |

The last column is why administrators should reach servers with type 3 tools: an attacker who already owns the server then usually finds no password or hash of theirs in [[lsass.exe]].

> [!warning] RDP isn't only type 10
> With Network Level Authentication, a good RDP logon is recorded as type 3 first and type 10 a few seconds later. A wrong password normally never gets past the first step, so a brute-force rule that filters on type 10 alone can miss the attack. Include type 3. Reconnecting to a session that still exists is recorded as type 7.

### Sub Status (4625)

| Code | Meaning | Reading |
| --- | --- | --- |
| `0xC0000064` | No such user | Many different names: somebody is guessing user names |
| `0xC000006A` | Right user, wrong password | Many on one account: brute force. A few each on many accounts: password spraying |
| `0xC0000072` | Account disabled | Old credentials being tried |
| `0xC0000234` | Account locked out | The attack, or a phone with an old password |

### Logon ID

One logon gets one Logon ID, and 4624, 4672, 4688 and most Security events repeat it. Filtering on it connects single events into a sequence: who logged on from where, with which rights, and what they started. The ID is only valid on that host and until the next reboot.

### Token Elevation Type (4688)

| Value | Meaning |
| --- | --- |
| `%%1936` | Full token: UAC off, built-in Administrator, or a service |
| `%%1937` | Elevated through UAC |
| `%%1938` | Limited token, the normal case for a user's program |

---

## Domain Logon Across Two Machines

A domain logon is recorded on more than one machine, so a single log is incomplete. For a user who opens a share with Kerberos:

![Which machine logs what when a user opens a file share with Kerberos: 4768 and 4769 on the domain controller, 4624 with type 3 and 5140 on the file server](../Attachments/figures/kerberos-logon-event-trail.svg)

Collect from all domain controllers, because any of them may have answered. With NTLM instead of Kerberos, 4776 takes the place of 4768 and 4769.

---

## Pattern 1: Successful Brute Force

![A brute force in the Security log: a series of 4625 events with wrong passwords from one address, then a 4624 from the same address, then a 4672 with the same Logon ID](../Attachments/figures/brute-force-then-logon.svg)

The failures alone are noise on any host that faces the internet. What makes it an incident is the **4624 after the 4625s from the same source**. Start from that logon, and follow its Logon ID forward.

```spl
index=<index> (EventCode=4625 OR EventCode=4624) Logon_Type IN (3,10)
| stats count(eval(EventCode=4625)) AS failed count(eval(EventCode=4624)) AS ok dc(Account_Name) AS accounts BY Source_Network_Address
| where failed >= 20 AND ok > 0
```

Choose the 20 from your own baseline. In password spraying each account fails only once or twice, so count accounts per source and not failures per account.

## Pattern 2: Suspicious Process Chain

![Process chain from 4688 events: explorer.exe starts winword.exe, which starts powershell.exe, which starts whoami.exe. Each event's Creator Process ID is the New Process ID of the event before](../Attachments/figures/process-chain-4688.svg)

Every link here is a signed Microsoft program, so a file reputation check finds nothing. The parent-child relationship is the suspicious part. Rebuild a chain by matching the **Creator Process ID** of one event to the **New Process ID** of an earlier one on the same host. IDs are reused, so take the latest match before the event, and use Sysmon's `ProcessGUID` where you have it.

---

## Baseline vs Suspicious

| Event ID | Normal | Suspicious |
|----------|--------|-----------|
| **4625** | A few per day, from mistyped passwords, spread over users and hosts | Hundreds from one source within minutes, or one or two each on many accounts. A 4624 from the same source afterwards suggests a successful guess |
| **4672** | Known administrators on their usual machines during working hours. SYSTEM logs it constantly | An account without a known administrative role, or an administrator on an unusual machine or at an unusual time |
| **4688** | The same programs from the same parents, day after day | An Office program, `w3wp.exe` or `services.exe` starting a shell |
| **4698** | Software installers and updaters, tasks in vendor folders | A task directly in the root of the task library, or one that runs from `\Users\Public\`, `\ProgramData\` or `\Temp\` |
| **4720** / **4732** | Created by the provisioning account, with a ticket | By any other account, a new user added to Administrators within minutes, deleted soon after |
| **4769** | AES tickets (`0x11`, `0x12`), a few services per user | One user asking for many services in a short time, or for RC4 (`0x17`). See [[Kerberos Authentication Attacks in Active Directory]] |
| **7045** | Follows software updates and rollouts, often on many machines at once | On a single machine outside a change window, a random name, image path in `\Temp\` or `\ADMIN$\`, or a service command with `-nop`, `-w hidden` or a PowerShell download |
| **1102** | Very rare: documented maintenance, reinstallation, log agent rollouts, golden image builds | Any occurrence that none of these explains |
| **HTTP 404** (web server log, not a Windows event) | Occasional, from outdated links and missing icons | Thousands of different paths from one client, often with a scanner's User-Agent |

## Attack Detection SPL Queries

IPS alerts on a FortiGate firewall: sources by number of alerts and distinct signatures:

```spl
index=<index> sourcetype=fgt_utm subtype=ips
| stats count dc(attack) AS signatures values(dstip) AS targets BY srcip | sort -count
```

Web directory enumeration on IIS: distinct missing pages per client:

```spl
index=<index> sourcetype=iis sc_status=404
| stats count dc(cs_uri_stem) AS pages BY c_ip | where pages > 100 | sort -pages
```

Service installations in chronological order:

```spl
index=<index> sourcetype=WinEventLog:System EventCode=7045
| table _time, host, Service_Name, Service_File_Name | sort _time
```

Rare services: programs installed on the fewest hosts first:

```spl
index=<index> sourcetype=WinEventLog:System EventCode=7045
| stats dc(host) AS host_count values(host) AS hosts min(_time) AS first BY Service_File_Name, Service_Name
| sort host_count | convert ctime(first)
```

Cleared logs: 1102 for the Security log, 104 for the others:

```spl
(index=<index> sourcetype=WinEventLog:Security EventCode=1102)
OR (index=<index> sourcetype=WinEventLog:System EventCode=104)
```

Rare parent-child process pairs:

```spl
index=<index> sourcetype=WinEventLog:Security EventCode=4688
| stats count values(host) AS hosts BY Creator_Process_Name, New_Process_Name | where count < 5 | sort count
```

Local logs can be cleared, so forward them to a central server with as little delay as possible (MITRE mitigation M1029, Remote Data Storage). The events from before a 1102 are then still available on the central server.

## Common Mistakes

- **Reading "no events" as "nothing happened"** — first prove that the subcategory is on, and that the log wasn't cleared or overwritten in the meantime
- **Turning everything on** — share, handle and filtering platform events are high volume and push out the logons you need. Enable them where you have a question they answer
- **Mixing old and new policy** — the basic audit policy can overwrite the advanced one. Windows logs 4719 when that happens
- **Alerting on 4672 alone** — every SYSTEM logon produces it, so filter the built-in service accounts out first

## Related Notes

- [[SIEM & Splunk]] — Splunk basics and detection thresholds
- [[SOC Operations]] — how alerts are triaged and escalated
- [[Threat Intelligence Frameworks]] — ATT&CK mapping and the value of indicators
- [[EDR]] — the telemetry beyond the Windows logs
- [[Windows Tokens]] — what 4672 and the elevation types describe
- [[Kerberos Authentication Flow]]

## References

- [Microsoft Learn: Audit policy recommendations](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/audit-policy-recommendations), [Policy CSP Audit](https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-audit) and [Advanced security audit policy settings](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2012-r2-and-2012/dn319064(v=ws.11)) (defaults, client and server)
- [CIS benchmark check on Tenable: Kerberos Service Ticket Operations, default on a domain controller](https://tenable.com/audits/items/CIS_MS_Windows_Server_2008_v3.2.0_DC_L1.audit:0f2dfa447d4f9c69d7024fb63c072604)
- [Microsoft Learn: Event 4624](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4624), [4625](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4625), [4688](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4688), [4769](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4769) and [Audit Security Group Management](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-security-group-management). The other Security events have a page in the same place
- [Microsoft Learn: Administrative tools and logon types](https://learn.microsoft.com/en-us/windows-server/identity/securing-privileged-access/reference-tools-logon-types)
- [Microsoft Learn: Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)
- [Microsoft: Command line process auditing](https://learn.microsoft.com/windows-server/identity/ad-ds/manage/component-updates/command-line-process-auditing)
- [Microsoft Learn: about_Logging, script block logging](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_logging?view=powershell-5.1)
- [TechNet Wiki: RDP with NLA, session host event logs](https://learn.microsoft.com/en-us/archive/technet-wiki/37854.rdp-direct-connection-with-nla-rds-session-host-event-logs)
- [MITRE ATT&CK: T1685.005 Clear Windows Event Logs](https://attack.mitre.org/techniques/T1685/005/)
- Based on: TryHackMe, [*The Blue Team Perspective*](https://tryhackme.com/room/theblueteamperspective)
- [Sigma: Pass the Hash Activity 2](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/security/account_management/win_security_pass_the_hash_2.yml)
- [Sigma: Eventlog Cleared (Event ID 104)](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/system/microsoft_windows_eventlog/win_system_eventlog_cleared.yml)
- [Sigma: Suspicious Service Installation (Event ID 7045)](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/system/service_control_manager/win_system_service_install_susp.yml)
