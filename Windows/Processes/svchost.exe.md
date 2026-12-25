---
title: "svchost.exe"
created: 2026-03-11
updated: 2026-12-24
type: concept
tags: [concept, processes, windows]
---

**svchost.exe**, the **Service Host**, runs Windows services that are implemented as DLLs. A DLL can't run by itself, so the [[services.exe|Service Control Manager]] starts svchost.exe and has it load the service's DLL.

**([[wininit.exe]] > [[services.exe]] > svchost.exe)**

### Finding the real service

The DLL is named in the `ServiceDLL` value under the service's `Parameters` subkey:

```
HKLM\SYSTEM\CurrentControlSet\Services\<service>\Parameters
```

For the service `DcomLaunch`, that value is `rpcss.dll`:

![From the command line svchost.exe -k DcomLaunch to the service key, its Parameters subkey, and the DLL named in ServiceDll.](../../Attachments/figures/svchost-service-dll.svg)

Two ways to get there on a live system. In System Informer (formerly Process Hacker), right-click the process, open **Services**, and choose **Go to service**: the service's properties show the binary path and the service DLL. From PowerShell:

```powershell
Get-CimInstance Win32_Service | Where-Object ProcessId -eq <PID> | Select-Object Name, PathName
Get-ItemProperty HKLM:\SYSTEM\CurrentControlSet\Services\DcomLaunch\Parameters | Select-Object ServiceDll
```

### The -k parameter

A real svchost.exe is always started with `-k <group>`. The group names a set of services that may share one process, which saves memory. Services in one group can share a process, and each still has its own DLL: `LSM`, in the same group as `DcomLaunch`, loads `lsm.dll`.

![Up to 3.5 GB of memory several services share one svchost.exe. Above that, each gets its own.](../../Attachments/figures/svchost-shared-or-split.svg)

Current clients rarely share. Since **Windows 10 1703**, a desktop edition splits the groups as soon as the machine has **over 3.5 GB of RAM**, and most services get a svchost.exe of their own. Expect roughly 67 to 74 instances then, against 17 to 21 when grouped. Some pairs stay together on purpose, for example the two that make up the firewall (Base Filtering Engine and Windows Firewall).

### Why attackers copy it

Dozens of instances make one more easy to miss.

- **Masquerading** — malware named `svchost.exe` in another folder, or misspelled as `scvhost.exe` (ATT&CK T1036.005)
- **Malicious service** — a new or changed service whose `ServiceDLL` points at the attacker's DLL. The process is then the genuine svchost.exe, so check the DLL path and signature, not only the EXE

### Normal State

| Field | Expected |
| --- | --- |
| **Image Path** | `%SystemRoot%\System32\svchost.exe` |
| **Parent Process** | [[services.exe]] |
| **Number of Instances** | Many |
| **User Account** | SYSTEM, Network Service or Local Service; since Windows 10 some run as the logged-on user |
| **Start Time** | Usually within seconds of boot; others start later, on demand |

![svchost.exe in the start-up tree: many instances, all children of services.exe.](../../Attachments/figures/boot-tree-svchost.svg)

### What is unusual?

- A parent other than services.exe
- An image path outside `C:\Windows\System32`
- A name that is almost right
- No `-k` parameter
- A `ServiceDLL` in a user-writable folder, or with no valid signature

## Related Notes

- [[services.exe]]
- [[Windows Services]]

## References

- [Microsoft Learn: Changes to Service Host grouping in Windows 10](https://learn.microsoft.com/en-us/windows/application-management/svchost-service-refactoring)
- [MITRE ATT&CK: T1036.005 Match Legitimate Resource Name or Location](https://attack.mitre.org/techniques/T1036/005/)
- [SANS DFIR: Hunt Evil poster (Lee, Pilkington)](https://share.ialab.dsu.edu/CAE_Workshops/2019/Incident%20Response/Supplementary%20Material/SANS_Poster_2018_Hunt_Evil_FINAL.pdf)
- Based on: TryHackMe, [*Core Windows Processes*](https://tryhackme.com/room/btwindowsinternals)
