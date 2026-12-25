---
title: "explorer.exe"
created: 2026-03-11
updated: 2026-12-24
type: concept
tags: [concept, processes, windows]
---

**explorer.exe**, **Windows Explorer**, is the shell a user works in. It draws the desktop and the taskbar, opens the Start menu and is the file manager at the same time.

It starts at logon. [[winlogon.exe]] runs userinit.exe, userinit.exe launches the program in `HKLM\Software\Microsoft\Windows NT\CurrentVersion\Winlogon\Shell`, which is explorer.exe by default, and then userinit.exe exits. That is why explorer.exe normally shows no parent.

Most programs the user opens become children of explorer.exe, so a long list below it is normal.

### Token and children

- **Token** — explorer.exe holds the user's standard token, and whatever it starts inherits that token. For an administrator with UAC on, this is the filtered token at medium integrity, so a normal double-click never gives an administrator process. A child at high integrity was elevated on the way
- **Second instance** — a folder option opens windows in separate processes, so two copies under one user isn't proof of anything

How the chain below explorer.exe usually reads:

| Chain | Reading |
| --- | --- |
| `explorer.exe` > `winword.exe` | The user opened a document |
| `winword.exe` > `powershell.exe` | Office started a shell. Hard to explain in normal office work, so it's a standard alert |
| `explorer.exe` > `powershell.exe` | The user opened a shell, or pasted a command into the Run box because a fake error page told them to (ATT&CK **T1204.004**, "ClickFix"). Read the command line |

A parent can also be forged. `CreateProcess` lets the caller name another process as parent (**T1134.004**), and explorer.exe is a popular choice because nothing looks odd below it. Compare the parent with the logon session and the time, not only the name.

### Normal State

| Field | Expected |
| --- | --- |
| **Image Path** | `%SystemRoot%\explorer.exe` (not `System32`) |
| **Parent Process** | None shown. It was userinit.exe, which ends right after starting the shell |
| **Number of Instances** | At least one for each user at a desktop, RDP included |
| **User Account** | The logged-on user |
| **Start Time** | At the user's logon to a desktop |

![explorer.exe in the start-up tree: started by userinit.exe, which has exited, in the user session.](../../Attachments/figures/boot-tree-explorer.svg)

### What is unusual?

- A parent process that is still running
- An image path other than `C:\Windows\explorer.exe`, `System32` included
- An account you don't recognize
- A name that is almost right
- Outbound TCP/IP connections

## Related Notes

- [[winlogon.exe]]
- [[Windows Tokens]]
- [[Windows Event IDs & Attack Patterns]] — event 4688, which records these chains

## References

- [SANS DFIR: Hunt Evil poster (Lee, Pilkington)](https://share.ialab.dsu.edu/CAE_Workshops/2019/Incident%20Response/Supplementary%20Material/SANS_Poster_2018_Hunt_Evil_FINAL.pdf)
- [MITRE ATT&CK: T1547.004 Winlogon Helper DLL](https://attack.mitre.org/techniques/T1547/004)
- [MITRE ATT&CK: T1134.004 Parent PID Spoofing](https://attack.mitre.org/techniques/T1134/004/)
- [Microsoft Learn: How User Account Control works](https://learn.microsoft.com/en-us/windows-server/security/user-account-control/how-user-account-control-works)
- [Sigma: Suspicious Microsoft Office Child Process](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_office_susp_child_processes.yml)
- Based on: TryHackMe, [*Core Windows Processes*](https://tryhackme.com/room/btwindowsinternals)
