---
title: "svchost.exe"
created: 2026-03-11
updated: 2026-12-25
type: concept
tags: [concept, processes, windows]
---

**svchost.exe**, the **Service Host**, runs Windows services that are implemented as DLLs. A DLL can't run by itself, so the [[services.exe|Service Control Manager]] starts svchost.exe and has it load the service's DLL.

### Baseline and Anomalies

| Attribute | Expected | Investigate if |
| --- | --- | --- |
| **Parent** | [[services.exe]], itself a child of [[wininit.exe]] | Any other parent |
| **Image path** | `%SystemRoot%\System32\svchost.exe` | Another folder, or a look-alike name such as `svhost.exe` |
| **Account** | SYSTEM, Network Service or Local Service. Since Windows 10 some run as the logged-on user | The account doesn't match the one configured for its services |
| **Instances** | Many, often dozens on a current client | Not an indicator by itself |
| **Start time** | Mostly within seconds of boot, others later on demand | Not an indicator by itself |
| **Command line** | `-k <group>` | `-k` is missing |
| **Service DLL** | Protected folder, valid signature | Users can write to the folder, or the signature is missing or invalid |

![svchost.exe in the start-up tree: many instances, all children of services.exe.](../../Attachments/figures/boot-tree-svchost.svg)

### Finding the Hosted Service

The process name doesn't identify the service. Each hosted service has a `Parameters` subkey in the registry, and its `ServiceDLL` value holds the path of the DLL:

```
HKLM\SYSTEM\CurrentControlSet\Services\<service>\Parameters
```

For the service `DcomLaunch`, the DLL is `rpcss.dll`:

![From the command line svchost.exe -k DcomLaunch to the service key, its Parameters subkey, and the DLL named in ServiceDll.](../../Attachments/figures/svchost-service-dll.svg)

On a live system, System Informer (formerly Process Hacker) shows the same information: right-click the process, open **Services**, and choose **Go to service**. The properties of the service list the binary path and the service DLL. From PowerShell:

```powershell
Get-CimInstance Win32_Service | Where-Object ProcessId -eq <PID> | Select-Object Name, PathName
Get-ItemProperty HKLM:\SYSTEM\CurrentControlSet\Services\DcomLaunch\Parameters | Select-Object ServiceDll
```

### The -k Parameter

The `-k` parameter names a service group, as in `svchost.exe -k DcomLaunch`. Every genuine svchost.exe has it. Windows may load all services of a group into one process to save memory. The DLLs stay separate: `Power` is in the `DcomLaunch` group too, but its code is in `umpo.dll`.

![Up to 3.5 GB of memory several services share one svchost.exe. Above that, each gets its own.](../../Attachments/figures/svchost-shared-or-split.svg)

Current clients rarely share processes. Since **Windows 10 1703**, a desktop edition splits the groups as soon as the machine has **over 3.5 GB of RAM**, and most services get a svchost.exe of their own. Expect roughly 67 to 74 instances then, against 17 to 21 when grouped. Some pairs stay together on purpose, for example the two that make up the firewall (Base Filtering Engine and Windows Firewall).

### Abuse by Attackers

An extra instance doesn't stand out in a list of dozens, so the number of processes is no evidence. The two common techniques leave different traces:

| | Malicious service DLL | Masquerading (ATT&CK **T1036.005**) |
| --- | --- | --- |
| **Method** | A service is created or modified so that `ServiceDLL` points to the attacker's DLL | Another program runs under this name or a similar one |
| **Process image** | The genuine svchost.exe | Not svchost.exe |
| **Path and parent** | Correct | At least one is usually wrong |
| **`-k` parameter** | Present | Often missing |
| **Check** | Path and signature of the DLL | Path and signature of the executable |

## Related Notes

- [[services.exe]]
- [[Windows Services]]

## References

- [Microsoft Learn: Changes to Service Host grouping in Windows 10](https://learn.microsoft.com/en-us/windows/application-management/svchost-service-refactoring)
- [MITRE ATT&CK: T1036.005 Match Legitimate Resource Name or Location](https://attack.mitre.org/techniques/T1036/005/)
- [SANS DFIR: Hunt Evil poster (Lee, Pilkington)](https://share.ialab.dsu.edu/CAE_Workshops/2019/Incident%20Response/Supplementary%20Material/SANS_Poster_2018_Hunt_Evil_FINAL.pdf)
- Based on: TryHackMe, [*Core Windows Processes*](https://tryhackme.com/room/btwindowsinternals)
