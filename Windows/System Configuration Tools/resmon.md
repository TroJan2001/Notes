---
title: "resmon"
created: 2026-03-11
updated: 2026-12-24
type: concept
tags: [concept, sysadmin, windows]
---

**Resource Monitor** (`resmon`) shows live CPU, memory, disk and network use, per process. It goes deeper than Task Manager: you can see which files, handles, modules and connections a process is using.

```cmd
resmon
```

**Overview** summarizes the four areas, and each has its own tab:

| Tab | What it answers |
| --- | --- |
| **CPU** | Which processes and services are busy, and which handles and modules they hold |
| **Memory** | How much each process commits, and how physical memory is divided |
| **Disk** | Which process is reading or writing which file |
| **Network** | Which process owns each connection and listening port |

Useful things it can do:

- **Filter** — tick a process and the other sections show only its activity
- **Find a lock** — search the open handles for a file name to see which process holds it
- **Act on a process** — end or suspend it, or start and stop a service

## Triage Example

An alert says a workstation keeps connecting to `203.0.113.40` on port 443. From the graphical side:

1. **Network** tab, **TCP Connections**: sort by remote address and read the process name and PID
2. Tick that process. The **CPU** tab now shows its modules, which is where a DLL loaded from `AppData` or `Temp` stands out
3. **Disk** tab: see which files it writes while you watch

![From an alert about an address to the owning process on the Network tab, then its modules and files on the CPU and Disk tabs.](../../Attachments/figures/resmon-connection-triage.svg)

The same first step from PowerShell, which also works in a remote session:

```powershell
Get-NetTCPConnection -RemoteAddress 203.0.113.40 |
    Select-Object LocalPort, RemotePort, State, OwningProcess,
        @{n='Process';e={(Get-Process -Id $_.OwningProcess).Path}}
```

## Limits

- **No history** — it shows the present moment. A process that ended a second ago is gone. For the past you need logged events, such as 4688 or Sysmon 1 and 3. See [[Windows Event IDs & Attack Patterns]]
- **No signatures or hashes** — it won't tell you if a file is signed. `Get-AuthenticodeSignature <path>` does
- **Trends** — for a value over hours, use Performance Monitor (`perfmon`) and a data collector set

## Related Notes

- [[compmgmt]]
- [[msinfo32]]
- [[cmd]]

## References

- [Microsoft Learn: Use Resource Monitor to review current resource usage](https://learn.microsoft.com/en-us/training/modules/monitor-windows-server-performance/3-use-resource-monitor-to-review-current-resource-usage)
- [Microsoft Learn: Get-NetTCPConnection](https://learn.microsoft.com/en-us/powershell/module/nettcpip/get-nettcpconnection)
- Based on: TryHackMe, [*Windows Fundamentals 2*](https://tryhackme.com/room/windowsfundamentals2x0x)
