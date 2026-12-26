---
title: "System"
created: 2026-03-11
updated: 2026-12-25
type: concept
tags: [concept, processes, windows]
---

**System** is the process that owns the threads of the Windows kernel and of most drivers. It has no executable of its own, and its PID is always **4**.

Its threads are created by `ntoskrnl.exe` and by loaded drivers. Microsoft Press describes it as "the home for a special kind of thread that runs only in kernel mode" (*Windows Internals*, 6th Edition). This has three practical consequences:

- **No program to inspect**: the code comes from the kernel or a driver that is already loaded, so there is no command line, and no file on disk that belongs to this process
- **No user memory**: what the threads allocate comes from the kernel pools. A leak in a driver shows up as growing pool usage, not as a growing process
- **Many drivers, one PID**: the process list doesn't show which driver is responsible for the activity. When System uses a lot of CPU, check the start addresses of its threads to identify the driver. A driver can also create its threads in another process

### Baseline and Anomalies

| Attribute | Expected | Investigate if |
| --- | --- | --- |
| **PID** | Always 4 | Any other PID |
| **Parent** | None in Process Explorer, System Idle Process (0) in System Informer | Any other parent |
| **Image path** | N/A in Process Explorer, `C:\Windows\system32\ntoskrnl.exe` in System Informer | Any other file |
| **Account** | Local System | Any other account |
| **Session and instances** | One, in Session 0 | A second instance, or one in a user session |
| **Start time** | At boot | Any later time |

Tools differ on the parent and the path because the process has no image file. System Informer is the current name of Process Hacker.

![System, PID 4, at the root of the start-up tree. It starts smss.exe, which leads to every other process shown.](../../Attachments/figures/boot-tree-system.svg)

### PID 4 in netstat

A listening port that belongs to PID 4 was opened by a driver, not by a user-mode program. Port 80 is a common case: `HTTP.sys` receives web requests in the kernel for IIS and other services, so `netstat -ano` lists System as the owner. To identify the service, list the registered URLs and the processes that serve them:

```cmd
netsh http show servicestate
```

## Related Notes

- [[smss.exe]] — a child of System
- [[LPC and ALPC in Windows]] — how user-mode processes talk to each other and to the kernel

## References

- [Microsoft Press blog: Excerpt from Windows Internals, 6th Edition](https://learn.microsoft.com/en-us/archive/blogs/microsoft_press/christophe-nasarre-excerpt-2-from-windows-internals-6e)
- [SANS DFIR: Hunt Evil poster (Lee, Pilkington)](https://share.ialab.dsu.edu/CAE_Workshops/2019/Incident%20Response/Supplementary%20Material/SANS_Poster_2018_Hunt_Evil_FINAL.pdf)
- [System Informer: project repository](https://github.com/winsiderss/systeminformer)
- [Microsoft Learn: Tuning IIS 10.0](https://learn.microsoft.com/en-us/windows-server/administration/performance-tuning/role/web-server/tuning-iis-10) (HTTP.sys in the kernel)
- [Microsoft Learn: netsh http show servicestate](https://learn.microsoft.com/en-us/windows/win32/http/show-servicestate)
- Based on: TryHackMe, [*Core Windows Processes*](https://tryhackme.com/room/btwindowsinternals)
