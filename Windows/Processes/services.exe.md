---
title: "services.exe"
created: 2026-03-11
updated: 2026-12-25
type: concept
tags: [concept, processes, windows]
---

**services.exe** is the **Service Control Manager** (SCM). It starts auto-start services and drivers at boot, starts the rest on demand, tracks their state, and passes control requests (stop, pause) to them.

The SCM keeps its database in the registry, one subkey per service or driver, under `HKLM\SYSTEM\CurrentControlSet\Services`. Query it with `sc.exe`:

```cmd
sc query state= all
sc qc <service>
```

![The registry key of a service: Start, ImagePath and ObjectName tell services.exe what to run, when, and under which account.](../../Attachments/figures/service-registry-key.svg)

### Baseline and Anomalies

| Attribute | Expected | Investigate if |
| --- | --- | --- |
| **Parent** | [[wininit.exe]] | Any other parent |
| **Image path** | `%SystemRoot%\System32\services.exe` | Another folder, or a look-alike name |
| **Account** | Local System | Any other account |
| **Session and instances** | One, in Session 0 | There is a second instance |
| **Start time** | Within seconds of boot | It started later |
| **Children** | Service processes, mostly [[svchost.exe]] | A shell, or an executable with a random name |

![services.exe in the start-up tree: child of wininit.exe, parent of svchost.exe.](../../Attachments/figures/boot-tree-services.svg)

### Last Known Good

Windows treats a boot as successful once the first user has logged on. At that point it saves a copy of the control set and stores its number in `HKLM\SYSTEM\Select\LastKnownGood`. If a critical auto-start service later fails to start, the SCM reboots with that copy.

**The feature is off by default since Windows 8**, so a current machine may have no second control set, either for recovery or as evidence. To enable it, set `Enabled = 1` under `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Configuration Manager\LastKnownGood` and add a `BackupCount` value in the key above it.

![With the feature on, Windows saves a copy of the service configuration after a good boot. If a critical service later fails to start, services.exe restarts with that copy.](../../Attachments/figures/last-known-good.svg)

### Start Types

| Type | Started by | When |
| --- | --- | --- |
| **boot**, **system** | Boot loader or kernel | Drivers only, before services.exe is up |
| **auto** | SCM | At every boot, with or without a logon |
| **delayed-auto** | SCM | Shortly after the other automatic services |
| **demand** | SCM | When a user, a program or another service asks for it |
| **disabled** | Not started | Only after the start type is changed |

### Remote Service Control

The SCM is also an RPC server, so services on another machine can be managed with the same commands: `sc \\<host> query`. Attackers use this for lateral movement. PsExec and similar tools copy a program to the target, register it as a service, start it and remove it afterwards (ATT&CK **T1569.002**). Look for:

- **7045** in the System log, or **4697** in the Security log: a new service, with its file path and account
- A shell, or an executable with a random name, as a direct child of services.exe

### Common Child Processes

Every service process is a child of services.exe. A service implemented as a DLL runs inside [[svchost.exe]], the most common child. A service with its own program appears under the name of that program:

| Child | Service | Image path |
| --- | --- | --- |
| `spoolsv.exe` | [[Windows Print Spooler Service\|Print Spooler]] | `%SystemRoot%\System32` |
| `SearchIndexer.exe` | Windows Search | `%SystemRoot%\System32` |
| `TrustedInstaller.exe` | Windows Modules Installer | `%SystemRoot%\servicing` |
| `MsMpEng.exe` | Microsoft Defender Antivirus | A version folder under `%ProgramData%\Microsoft\Windows Defender\Platform` |
| `dllhost.exe` | COM+ System Application | `%SystemRoot%\System32` |

Other `dllhost.exe` processes are normally COM surrogates. They are started by the svchost.exe of the `DcomLaunch` group, not by services.exe.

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
