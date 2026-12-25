---
title: "smss.exe"
created: 2026-03-11
updated: 2026-12-24
type: concept
tags: [concept, processes, windows]
---

**smss.exe**, the **Session Manager Subsystem**, is started by the kernel during boot, before the Windows subsystem is running. It creates sessions: for each new one, the master instance launches a copy of itself, that copy starts the session's processes, then exits.

| Session | Started by the smss.exe copy |
| --- | --- |
| **Session 0** (services) | [[csrss.exe]] and [[wininit.exe]] |
| **Session 1 and later** (users) | [[csrss.exe]] and [[winlogon.exe]] |

Because Win32 isn't available yet, it uses the kernel's native API.

### What it does before the first session

Its instructions come from `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager`, roughly in this order:

| Value or subkey | What smss.exe does with it |
| --- | --- |
| `BootExecute` | Runs the listed native programs, normally only the disk check (Autochk) |
| `PendingFileRenameOperations` | Renames and deletes files that were in use, which is how an update replaces a locked file at reboot |
| `Memory Management\PagingFiles` | Creates the paging files |
| `Environment` | Sets the system environment variables |
| `KnownDLLs` | Maps the listed system DLLs once, so programs take them from there and don't search for them on disk |
| `SubSystems` | Starts what the `Required` value lists, the Windows subsystem ([[csrss.exe]]) among it |

It also loads the SAM, SECURITY and SOFTWARE hives from `C:\Windows\System32\config`.

### Persistence check

Programs in `BootExecute` run before any user-mode security product has started, which makes the value attractive for persistence (ATT&CK **T1547.001**). It has one expected content:

```cmd
reg query "HKLM\SYSTEM\CurrentControlSet\Control\Session Manager" /v BootExecute
```

```
    BootExecute    REG_MULTI_SZ    autocheck autochk *
```

Anything more in there needs an explanation. The same goes for new entries in `SetupExecute`, `S0InitialCommand` and `KnownDLLs`.

### Normal State

| Field | Expected |
| --- | --- |
| **Image Path** | `%SystemRoot%\System32\smss.exe` |
| **Parent Process** | [[System]] (4) |
| **Number of Instances** | One master, plus a short-lived copy per new session |
| **User Account** | Local System |
| **Start Time** | Within seconds of boot for the master |

![smss.exe in the start-up tree. The master copy starts one copy of itself per session, and each copy starts the session's processes and exits.](../../Attachments/figures/boot-tree-smss.svg)

### What is unusual?

- A parent other than System (4)
- An image path outside `C:\Windows\System32`
- More than one instance that stays running (the per-session copies exit)
- An account other than SYSTEM
- Unexpected entries under the `Subsystems` registry key

## Related Notes

- [[csrss.exe]]
- [[wininit.exe]]
- [[winlogon.exe]]

## References

- [Microsoft Press Store: Troubleshooting Windows Startup and Shutdown Problems](https://www.microsoftpressstore.com/articles/article.aspx?p=2201310)
- [MITRE ATT&CK: T1547.001 Registry Run Keys / Startup Folder](https://attack.mitre.org/techniques/T1547/001/) (covers `BootExecute`)
- [Sigma: Session Manager autorun keys](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/registry/registry_set/registry_set_asep_reg_keys_modification_session_manager.yml)
- [SANS DFIR: Hunt Evil poster (Lee, Pilkington)](https://share.ialab.dsu.edu/CAE_Workshops/2019/Incident%20Response/Supplementary%20Material/SANS_Poster_2018_Hunt_Evil_FINAL.pdf)
- Based on: TryHackMe, [*Core Windows Processes*](https://tryhackme.com/room/btwindowsinternals)
