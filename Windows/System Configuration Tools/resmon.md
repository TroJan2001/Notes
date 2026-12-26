---
title: "resmon"
created: 2026-03-11
updated: 2026-12-25
type: concept
tags: [concept, sysadmin, windows]
---

**Resource Monitor** (`resmon`) traces activity to its source. For each running process it lists the files being read and written, the loaded modules, and the network connections, all updated live. Task Manager shows mainly the totals.

```cmd
resmon
```

The **Overview** tab is a summary. The other tabs hold the details:

| Tab | Shows |
| --- | --- |
| **CPU** | Processor use by process and service, with the handles and modules of the selected process |
| **Memory** | Memory committed by each process, and the use of physical memory |
| **Disk** | Files being read and written, by process |
| **Network** | Connections and listening ports, by process |

Useful functions:

| Task | How |
| --- | --- |
| Find the process that locks a file | **CPU** tab: enter part of the file name in the **Search Handles** box |
| Follow one process on all tabs | Select its check box. The filter stays active when you change tabs |
| Suspend or end a process | Right-click the process |
| Start, stop or restart a service | Right-click the service on the **CPU** tab |

## Triage Example

An alert says a workstation keeps connecting to `203.0.113.40` on port 443. In Resource Monitor:

1. **Network** tab, **TCP Connections**: sort by remote address and read the process name and PID
2. Tick that process. The **CPU** tab now shows its modules. Look for a DLL loaded from `AppData` or `Temp`
3. **Disk** tab: see which files it writes while you watch

![From an alert about an address to the owning process on the Network tab, then its modules and files on the CPU and Disk tabs.](../../Attachments/figures/resmon-connection-triage.svg)

The same first step from PowerShell, which also works in a remote session:

```powershell
Get-NetTCPConnection -RemoteAddress 203.0.113.40 |
    Select-Object LocalPort, RemotePort, State, OwningProcess,
        @{n='Process';e={(Get-Process -Id $_.OwningProcess).Path}}
```

## Limitations

- **No history**: it shows only current activity, and a process that has ended disappears. For past activity use logged events, such as 4688 or Sysmon 1 and 3. See [[Windows Event IDs & Attack Patterns]]
- **No signatures or hashes**: it doesn't show whether a file is signed. Use `Get-AuthenticodeSignature <path>`
- **Trends**: for a value over hours, use Performance Monitor (`perfmon`) and a data collector set

## Related Notes

- [[compmgmt]]
- [[msinfo32]]
- [[cmd]]

## References

- [Microsoft Learn: Use Resource Monitor to review current resource usage](https://learn.microsoft.com/en-us/training/modules/monitor-windows-server-performance/3-use-resource-monitor-to-review-current-resource-usage)
- [Microsoft Learn: Get-NetTCPConnection](https://learn.microsoft.com/en-us/powershell/module/nettcpip/get-nettcpconnection)
- Based on: TryHackMe, [*Windows Fundamentals 2*](https://tryhackme.com/room/windowsfundamentals2x0x)
