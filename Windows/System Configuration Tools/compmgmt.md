---
title: "compmgmt"
created: 2026-03-11
updated: 2026-12-24
type: concept
tags: [concept, sysadmin, windows]
---

**Computer Management** (`compmgmt.msc`) collects the main Windows administration tools in one console, under three groups: **System Tools**, **Storage**, and **Services and Applications**.

![Computer Management groups its tools under System Tools, Storage, and Services and Applications.](../../Attachments/figures/computer-management-map.svg)

| Tool | Run it alone | Use |
| --- | --- | --- |
| **Task Scheduler** | `taskschd.msc` | Run programs on a schedule or an event |
| **Event Viewer** | `eventvwr.msc` | Read the event logs |
| **Shared Folders** | `fsmgmt.msc` | Shares, connected users, open files |
| **Local Users and Groups** | `lusrmgr.msc` | See [[Local User and Group Management]] |
| **Performance** | `perfmon` | Performance counters, live or from a log |
| **Device Manager** | `devmgmt.msc` | Hardware and drivers |
| **Disk Management** | `diskmgmt.msc` | Partitions, volumes and drive letters |
| **Services** | `services.msc` | Start, stop and configure services |
| **WMI Control** | `wmimgmt.msc` | Settings and permissions of the WMI service |

## Event Viewer

Three panes: the log tree on the left, the events or a summary in the middle, and actions on the right.

The logs to know are under **Windows Logs**: Application, Security and System. **Applications and Services Logs** has one log per component, such as PowerShell or Windows Defender.

![A failed logon becomes event 4625 in the Security log, which is the file Security.evtx. Event Viewer, Get-WinEvent and wevtutil read the same file.](../../Attachments/figures/event-log-path.svg)

The classic API knows five event types:

| Type | Written when |
| --- | --- |
| **Error** | Something failed in a way that matters, such as a service that didn't load |
| **Warning** | Nothing is broken yet, but it may be soon, such as a disk that is filling up |
| **Information** | Something worked, such as a driver that loaded |
| **Success Audit** | An audited access succeeded, such as a logon |
| **Failure Audit** | An audited access failed, such as a logon with a wrong password |

They belong to the logging API used before Windows Vista. Newer events use levels (Critical, Error, Warning, Information, Verbose), while audit success and failure remain in the Security log.

## Shared Folders

- **Shares** — every share, including the hidden defaults that end in `$`: `C$` for the drive, `ADMIN$` for the Windows folder, and `IPC$` for [[From Shares to Pipes, SMB as a Transport for MSRPC|named pipes]]
- **Sessions** — users connected to this machine's shares now
- **Open Files** — files those users have open

## Disk Management

- Set up a new drive
- Extend or shrink a partition
- Assign or change a drive letter

## WMI and WMIC

**Windows Management Instrumentation** (WMI) lets scripts and tools query and manage Windows, locally or remotely. See [[Management & Discovery]].

**WMIC**, its old command line client, was deprecated in Windows 10 21H1. It has been removed from all supported Windows 11 releases: from 24H2 and 25H2 in the August 2026 update, and from 26H1 in September 2026, no longer even as an optional feature. WMI itself isn't affected. Use PowerShell:

```powershell
# wmic path win32_process get Name
Get-CimInstance Win32_Process | Select-Object Name
```

## Security Relevance

- **Task Scheduler** and **Services** are both persistence and privilege escalation points. See [[Scheduled Tasks & Installer Abuse]] and [[Windows Services]]
- **Sessions** and **Open Files** show who is connected to a file server during an incident
- **Event Viewer** holds the evidence, so a cleared Security log is itself a finding

## Related Notes

- [[Local User and Group Management]]
- [[Management & Discovery]]
- [[services.exe]]

## References

- [Microsoft Support: WMIC removal from Windows (KB5067470)](https://support.microsoft.com/en-us/kb/5067470)
- [Microsoft Learn: Event Types](https://learn.microsoft.com/en-us/windows/win32/eventlog/event-types)
- [ghacks: Windows .msc files overview](https://www.ghacks.net/2017/06/10/windows-msc-files-overview)
- [Microsoft Learn: Eventlog Key](https://learn.microsoft.com/en-us/windows/win32/eventlog/eventlog-key)
- Based on: TryHackMe, [*Windows Fundamentals 2*](https://tryhackme.com/room/windowsfundamentals2x0x)
