---
title: "System"
created: 2026-03-11
updated: 2026-12-24
type: concept
tags: [concept, processes, windows]
---

**System** is the process that owns the kernel's own threads. It has no executable of its own, and unlike every other process its PID is fixed: it is always **4**.

Threads created by `ntoskrnl.exe` and by most drivers live here. Microsoft Press describes it as "the home for a special kind of thread that runs only in kernel mode" (*Windows Internals*, 6th Edition). In practice that means:

- **No program to inspect** — the code comes from the kernel or a driver that is already loaded, so there is no command line, and no file on disk that belongs to this process
- **No user memory** — what the threads allocate comes from the kernel pools. A leak in a driver shows up as growing pool usage, not as a growing process
- **Shared house** — threads of many drivers sit under the same PID. When System uses a lot of CPU, look at the thread's start address to find the driver behind it. A driver may also place its thread in another process

### Normal State

Tools describe System differently because there is no real image file behind it. Know what yours shows before calling something odd.

| Field | Process Explorer | Process Hacker |
| --- | --- | --- |
| **Image Path** | N/A | `C:\Windows\system32\ntoskrnl.exe` (the kernel image) |
| **Parent Process** | None | System Idle Process (0) |
| **Number of Instances** | One | One |
| **User Account** | Local System | Local System |
| **Start Time** | At boot | At boot |

Process Hacker is developed today as **System Informer**.

![System, PID 4, at the root of the start-up tree. It starts smss.exe, which leads to every other process shown.](../../Attachments/figures/boot-tree-system.svg)

### PID 4 in netstat

A listening port that belongs to PID 4 was opened by a driver, not by a program you can find on disk. Port 80 is the usual surprise: `HTTP.sys` receives web requests in the kernel for IIS and other services, so `netstat -ano` names System as the owner. To see which service is really behind it, list the registered URLs and the processes that serve them:

```cmd
netsh http show servicestate
```

### What is unusual?

- A parent other than System Idle Process (0)
- More than one instance
- A PID other than 4
- Running outside Session 0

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
