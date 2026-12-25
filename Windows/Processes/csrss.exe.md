---
title: "csrss.exe"
created: 2026-03-11
updated: 2026-12-24
type: concept
tags: [concept, processes, windows]
---

**csrss.exe**, the **Client Server Runtime Process**, is the part of the Windows subsystem that runs in user mode. Its kernel-mode half is `win32k.sys`, which csrss.exe loads when it initializes. One instance runs in every session, and Windows cannot run without it: ending it stops the machine with bug check `0xEF` (CRITICAL_PROCESS_DIED).

What it handles:

- **Processes and threads** — the subsystem's bookkeeping when they are created and end
- **Windows API support** — makes parts of the API available to other processes
- **Drive letters** — `DefineDosDevice`, the API that defines a drive letter, is carried out by an RPC call to the csrss.exe of the session
- **Shutdown** — `ExitWindowsEx` sends its request to csrss.exe, which passes it to [[winlogon.exe]] and then goes through the processes of the session

The code for this sits in three DLLs that csrss.exe loads: `basesrv.dll` tracks processes and threads, `winsrv.dll` serves windows and consoles, and `csrsrv.dll` holds the common parts.

### Why conhost.exe exists

Until Windows Vista, csrss.exe also handled the messages of every console window. A process running as SYSTEM was therefore reading input from ordinary users' programs, which invited **shatter attacks**: window messages crafted to run code in the more privileged process. Windows 7 and Server 2008 R2 moved the job to `conhost.exe`, which runs with the rights of the console program it serves. So a `conhost.exe` next to each `cmd.exe` is normal, and it should run as the same user.

### Normal State

| Field | Expected |
| --- | --- |
| **Image Path** | `%SystemRoot%\System32\csrss.exe` |
| **Parent Process** | None shown. The [[smss.exe]] copy that started it is gone by then |
| **Number of Instances** | Two or more, one per session |
| **User Account** | Local System |
| **Start Time** | Within seconds of boot for Sessions 0 and 1; later for new sessions |

![csrss.exe in the start-up tree: one in session 0 and one in session 1, each started by a copy of smss.exe that has exited.](../../Attachments/figures/boot-tree-csrss.svg)

### What is unusual?

- A parent process that is still running
- An image path outside `C:\Windows\System32`
- A name that is almost right (`cssrs.exe`, `csrsss.exe`)
- An account other than SYSTEM

## Related Notes

- [[smss.exe]]
- [[winlogon.exe]]

## References

- [Microsoft Press Store: Troubleshooting Windows Startup and Shutdown Problems](https://www.microsoftpressstore.com/articles/article.aspx?p=2201310)
- [SANS DFIR: Hunt Evil poster (Lee, Pilkington)](https://share.ialab.dsu.edu/CAE_Workshops/2019/Incident%20Response/Supplementary%20Material/SANS_Poster_2018_Hunt_Evil_FINAL.pdf)
- [MITRE ATT&CK: T1036.005 Match Legitimate Resource Name or Location](https://attack.mitre.org/techniques/T1036/005/)
- [Microsoft, Ask the Performance Team: Console Host in Windows 7](https://techcommunity.microsoft.com/blog/askperf/windows-7--windows-server-2008-r2-console-host/374219)
- [Microsoft Learn: Bug check 0xEF CRITICAL_PROCESS_DIED](https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/bug-check-0xef--critical-process-died)
- Based on: TryHackMe, [*Core Windows Processes*](https://tryhackme.com/room/btwindowsinternals)
- [j00ru: Windows CSRSS write up, the basics](https://j00ru.vexillium.org/2010/07/windows-csrss-write-up-the-basics/) (server DLLs)
- [Google Project Zero: DefineDosDevice and CSRSS](https://projectzero.google/2018/08/windows-exploitation-tricks-exploiting.html)
- [Windows Internals, 6th edition: Shutdown](https://www.oreilly.com/library/view/windows-internals-sixth/9780735677265/ch06s03.html)
