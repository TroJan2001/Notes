---
title: "smss.exe"
created: 2026-03-11
updated: 2026-12-25
type: concept
tags: [concept, processes, windows]
---

**smss.exe**, the **Session Manager Subsystem**, is the first user-mode process. The kernel starts it during boot, and this master instance runs until shutdown. For every new session it launches a copy of itself. The copy starts the processes of that session, then exits:

| Session | Processes started by the copy |
| --- | --- |
| **Session 0** (services) | [[csrss.exe]] and [[wininit.exe]] |
| **Session 1 and later** (users) | [[csrss.exe]] and [[winlogon.exe]] |

smss.exe runs before the Windows subsystem is available, so it uses only the native API of the kernel.

### Baseline and Anomalies

| Attribute | Expected | Investigate if |
| --- | --- | --- |
| **Parent** | [[System]] (4) for the master, the master for each copy | Any other parent |
| **Image path** | `%SystemRoot%\System32\smss.exe` | Another folder, or a look-alike name |
| **Account** | Local System | Any other account |
| **Session and instances** | One master in Session 0, plus a short-lived copy while a session is created | A second instance keeps running |
| **Start time** | Within seconds of boot for the master, at session creation for a copy | No new session explains a later start |

![smss.exe in the start-up tree. The master copy starts one copy of itself per session, and each copy starts the session's processes and exits.](../../Attachments/figures/boot-tree-smss.svg)

### Startup Tasks

Before it creates the first session, smss.exe processes these entries under `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager`, in roughly this order:

| Value or subkey | What smss.exe does with it |
| --- | --- |
| `BootExecute` | Runs the listed native programs, normally only the disk check (Autochk) |
| `PendingFileRenameOperations` | Renames and deletes files that were in use, which is how an update replaces a locked file at reboot |
| `Memory Management\PagingFiles` | Creates the paging files |
| `Environment` | Sets the system environment variables |
| `KnownDLLs` | Maps the listed system DLLs once, so programs take them from there and don't search for them on disk |
| `SubSystems` | Starts what the `Required` value lists, the Windows subsystem ([[csrss.exe]]) among it |

It also loads the SAM, SECURITY and SOFTWARE hives from `C:\Windows\System32\config`.

### Persistence Check

Programs in `BootExecute` run before any user-mode security product has started, which makes the value attractive for persistence (ATT&CK **T1547.001**). Query it with:

```cmd
reg query "HKLM\SYSTEM\CurrentControlSet\Control\Session Manager" /v BootExecute
```

```
    BootExecute    REG_MULTI_SZ    autocheck autochk *
```

This is the default value. Investigate any other entry, and compare `SetupExecute`, `S0InitialCommand`, `KnownDLLs` and `SubSystems` with a clean machine. The programs listed in the `Required` value of `SubSystems` are started at every boot.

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
