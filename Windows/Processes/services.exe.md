---
title: "services.exe"
created: 2026-03-11
updated: 2026-12-24
type: concept
tags: [concept, processes, windows]
---

**services.exe** is the **Service Control Manager** (SCM). It starts auto-start services and drivers at boot, starts the rest on demand, tracks their state, and passes control requests (stop, pause) to them.

**([[wininit.exe]] > services.exe)**

The SCM keeps its database in the registry, one subkey per service or driver, under `HKLM\SYSTEM\CurrentControlSet\Services`. Query it with `sc.exe`:

```cmd
sc query state= all
sc qc <service>
```

![The registry key of a service: Start, ImagePath and ObjectName tell services.exe what to run, when, and under which account.](../../Attachments/figures/service-registry-key.svg)

### Last Known Good

Windows treats a boot as successful once the first user has logged on. At that point it saves a copy of the control set and stores its number in `HKLM\SYSTEM\Select\LastKnownGood`. If a critical auto-start service later fails to start, the SCM reboots with that copy.

**The feature is off by default since Windows 8**, so on a current machine don't count on a second control set, in recovery or as evidence. It comes back with `Enabled = 1` under `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Configuration Manager\LastKnownGood` and a `BackupCount` value in the key above it.

![With the feature on, Windows saves a copy of the service configuration after a good boot. If a critical service later fails to start, services.exe restarts with that copy.](../../Attachments/figures/last-known-good.svg)

### Start types

| Type | Started by | When |
| --- | --- | --- |
| **boot**, **system** | Boot loader or kernel | Drivers only, before services.exe is up |
| **auto** | SCM | At every boot, with or without a logon |
| **delayed-auto** | SCM | Shortly after the other automatic services |
| **demand** | SCM | When a user, a program or another service asks for it |
| **disabled** | Nobody | Has to be changed to another type first |

### Remote control, and what it leaves behind

The SCM is also an RPC server, so services on another machine can be managed with the same commands: `sc \\<host> query`. That is what makes it a lateral movement tool. PsExec and its relatives copy a program to the target, register it as a service, start it and remove it again (ATT&CK **T1569.002**). Look for:

- **7045** in the System log, or **4697** in the Security log: a new service, with its file path and account
- A shell, or an executable with a random name, as a direct child of services.exe

### Common children

services.exe is the parent of every service process, including [[svchost.exe]], `spoolsv.exe` ([[Windows Print Spooler Service|Print Spooler]]), `msmpeng.exe` (Microsoft Defender Antivirus) and `dllhost.exe`.

### Normal State

| Field | Expected |
| --- | --- |
| **Image Path** | `%SystemRoot%\System32\services.exe` |
| **Parent Process** | [[wininit.exe]] |
| **Number of Instances** | One |
| **User Account** | Local System |
| **Start Time** | Within seconds of boot |

![services.exe in the start-up tree: child of wininit.exe, parent of svchost.exe.](../../Attachments/figures/boot-tree-services.svg)

### What is unusual?

- A parent other than wininit.exe
- An image path outside `C:\Windows\System32`
- A name that is almost right
- More than one instance
- An account other than SYSTEM

## Related Notes

- [[svchost.exe]]
- [[Windows Services]] — abusing weak service configuration for privilege escalation
- [[Windows Event IDs & Attack Patterns]] — events 7045 and 4697 in detail

## References

- [Microsoft Learn: Service Control Manager](https://learn.microsoft.com/en-us/windows/win32/services/service-control-manager)
- [Microsoft Learn: Automatically Starting Services](https://learn.microsoft.com/en-us/windows/win32/services/automatically-starting-services)
- [Winaero: restoring Last Known Good in Windows 8.1](https://winaero.com/how-to-restore-the-last-known-good-configuration-feature-in-windows-8-1)
- [Microsoft Learn: sc.exe config](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/sc-config)
- [MITRE ATT&CK: T1569.002 Service Execution](https://attack.mitre.org/techniques/T1569/002/)
- [SANS DFIR: Hunt Evil poster (Lee, Pilkington)](https://share.ialab.dsu.edu/CAE_Workshops/2019/Incident%20Response/Supplementary%20Material/SANS_Poster_2018_Hunt_Evil_FINAL.pdf)
- Based on: TryHackMe, [*Core Windows Processes*](https://tryhackme.com/room/btwindowsinternals)
