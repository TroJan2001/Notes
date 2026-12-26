---
title: "compmgmt"
created: 2026-03-11
updated: 2026-12-25
type: concept
tags: [concept, sysadmin, windows]
---

**Computer Management** (`compmgmt.msc`) combines the main Windows administration tools in one console. Each tool can also be opened directly:

![Computer Management groups its tools under System Tools, Storage, and Services and Applications.](../../Attachments/figures/computer-management-map.svg)

| Tool | Direct command | Use |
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

Selecting a log in the tree lists its events. The **Actions** pane holds the commands to filter, export and clear the log. The main logs are:

| Log | Records |
| --- | --- |
| **Windows Logs > Security** | Logons, account changes and other audited actions |
| **Windows Logs > System** | Events from Windows components, drivers and services |
| **Windows Logs > Application** | Events from programs |
| **Applications and Services Logs** | One log per component, such as PowerShell or Windows Defender |

![A failed logon becomes event 4625 in the Security log, which is the file Security.evtx. Event Viewer, Get-WinEvent and wevtutil read the same file.](../../Attachments/figures/event-log-path.svg)

The classic event logging API defines five event types:

| Type | Meaning | Example |
| --- | --- | --- |
| **Failure Audit** | An audited action was refused | **4625**, a failed logon |
| **Success Audit** | An audited action was permitted | **4624**, a logon |
| **Error** | A function or service is not working | **7031**, a service ended unexpectedly |
| **Warning** | A problem that did not stop the component | **1014**, a DNS name could not be resolved in time |
| **Information** | A normal event, recorded for reference | **7045**, a new service was installed |

They belong to the logging API used before Windows Vista. Newer events use levels (Critical, Error, Warning, Information, Verbose), while audit success and failure remain in the Security log.

## Shared Folders

| View | Lists | Command line |
| --- | --- | --- |
| **Open Files** | Files in use over the network, and the user who opened each one | `openfiles /query` |
| **Sessions** | Connected users and computers, with connection and idle time | `net session` |
| **Shares** | Shared folders, hidden ones included | `net share` |

The name of a hidden share ends in `$`. Windows creates these by default:

| Share | Gives access to |
| --- | --- |
| `C$` | The root of the drive. Every fixed drive has one |
| `ADMIN$` | The Windows folder |
| `IPC$` | [[From Shares to Pipes, SMB as a Transport for MSRPC\|Named pipes]] |

## Disk Management

| Command | Use | Limitation |
| --- | --- | --- |
| **Shrink Volume** | Frees space at the end of a volume, for example for a second partition | Stops at the first file that Windows can't move |
| **Extend Volume** | Adds free space to a volume | On a basic disk, the unallocated space must follow the volume directly |
| **Change Drive Letter and Paths** | Assigns, changes or removes a letter, or mounts the volume in a folder | Programs that use the old path stop working |
| **Initialize Disk**, then **New Simple Volume** | Makes a new disk usable, with GPT or MBR as partition style | Only for an empty disk. A disk that suddenly appears as not initialized may be damaged and still hold data |

Disk Management also shows what File Explorer doesn't: partitions without a drive letter, such as the EFI and recovery partitions, and unallocated space.

## WMI and WMIC

**Windows Management Instrumentation** (WMI) is the management interface of Windows. Programs and scripts query it through classes. `Win32_Process`, for example, returns the running processes, and its `Create` method starts a new one. The same calls work against another computer, see [[Management & Discovery]].

**WMIC**, its old command line client, was deprecated in Windows 10 21H1. It has been removed from all supported Windows 11 releases: from 24H2 and 25H2 in the August 2026 update, and from 26H1 in September 2026. It is no longer available as an optional feature either. WMI itself isn't affected. Use PowerShell instead:

```powershell
# wmic path win32_process get Name
Get-CimInstance Win32_Process | Select-Object Name
```

## Security Relevance

- **Task Scheduler** and **Services** are both persistence and privilege escalation points. See [[Scheduled Tasks & Installer Abuse]] and [[Windows Services]]
- **Sessions** and **Open Files** show who is connected to a file server during an incident
- **Event Viewer** holds the evidence, so a cleared Security log (event **1102**) is itself a finding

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
