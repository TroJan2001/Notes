---
title: "explorer.exe"
created: 2026-03-11
updated: 2026-12-25
type: concept
tags: [concept, processes, windows]
---

**explorer.exe**, **Windows Explorer**, is the graphical shell of Windows. It provides the desktop, the taskbar, the Start menu and the file manager.

It is the last step of the logon sequence described in [[winlogon.exe]]. userinit.exe reads the `Shell` value under `HKLM\Software\Microsoft\Windows NT\CurrentVersion\Winlogon`, starts the program named there (explorer.exe by default) and exits. Process tools therefore show no parent.

Most desktop programs opened from the desktop or the Start menu become children of explorer.exe, so many child processes are normal. UWP apps are an exception: Windows activates them through COM, and they appear below a [[svchost.exe]] instead.

### Baseline and Anomalies

| Attribute | Expected | Investigate if |
| --- | --- | --- |
| **Parent** | None shown, because userinit.exe has exited | A running parent is listed |
| **Image path** | `%SystemRoot%\explorer.exe`, not `System32` | Any other folder, or a look-alike name |
| **Account** | The user logged on to that session | The account has no active logon, or isn't a known user |
| **Session and instances** | At least one for each user at a desktop, RDP included | It runs in a session that has no desktop user |
| **Start time** | At the user's logon to the desktop | No logon matches the time |
| **Network** | Few connections of its own | A TCP connection to an external address, which can indicate injected code |

![explorer.exe in the start-up tree: started by userinit.exe, which has exited, in the user session.](../../Attachments/figures/boot-tree-explorer.svg)

### Token and Child Processes

- **Token**: explorer.exe holds the user's standard token, and whatever it starts inherits that token. For an administrator with UAC on, this is the filtered token at medium integrity, so a program started by double-click doesn't run with administrator rights. A child at high integrity was elevated when it started
- **Second instance**: a folder option opens windows in separate processes, so two instances for one user are not suspicious by themselves

Common process chains and what they indicate:

| Chain | Interpretation |
| --- | --- |
| `explorer.exe` > `winword.exe` | The user opened a document |
| `winword.exe` > `powershell.exe` | Office started a shell. This is rare in normal office work and a standard detection rule |
| `explorer.exe` > `powershell.exe` | The user opened a shell, or pasted a command into the Run box as instructed by a fake error page (ATT&CK **T1204.004**, "ClickFix"). Check the command line |

A parent can also be forged. `CreateProcess` lets the caller name another process as parent (**T1134.004**), and explorer.exe is a common choice because almost any program is plausible below it. Compare the logon session and the start time as well as the parent's name.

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
