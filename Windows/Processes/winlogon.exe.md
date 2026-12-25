---
title: "winlogon.exe"
created: 2026-03-11
updated: 2026-12-24
type: concept
tags: [concept, processes, windows]
---

**winlogon.exe**, **Windows Logon**, runs interactive logon and logoff. It handles the **Secure Attention Sequence** (SAS): Winlogon watches for `Ctrl+Alt+Del` and switches to its own secure desktop when it is pressed.

What happens after a successful logon:

1. Winlogon loads the user's profile. `NTUSER.DAT` becomes `HKEY_CURRENT_USER`.
2. It runs the program in the `Userinit` value, `C:\Windows\system32\userinit.exe` by default.
3. userinit.exe starts the shell named in the `Shell` value, normally [[explorer.exe]], then exits.

Both values live in `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon`:

![From Ctrl+Alt+Del to the desktop: winlogon.exe, LogonUI.exe, lsass.exe, then userinit.exe from the Userinit value and explorer.exe from the Shell value.](../../Attachments/figures/winlogon-logon-chain.svg)

> [!warning] Persistence
> Anything added to `Userinit` or `Shell` runs at every logon. This is ATT&CK **T1547.004**. Check the same key under `HKCU` too, where it applies to a single user.

[[smss.exe]] starts winlogon.exe together with [[csrss.exe]] in Session 1 and in every later user session.

### Normal State

| Field | Expected |
| --- | --- |
| **Image Path** | `%SystemRoot%\System32\winlogon.exe` |
| **Parent Process** | None shown. The [[smss.exe]] copy that started it is gone by then |
| **Number of Instances** | One per user session |
| **User Account** | Local System |
| **Start Time** | Within seconds of boot for Session 1; later instances come with new sessions, such as RDP or Fast User Switching |

![winlogon.exe in the start-up tree: one per user session, none in session 0.](../../Attachments/figures/boot-tree-winlogon.svg)

### What is unusual?

- A parent process that is still running
- An image path outside `C:\Windows\System32`
- A name that is almost right
- An account other than SYSTEM
- A `Shell` value other than `explorer.exe`, or extra programs in `Userinit`

## Related Notes

- [[smss.exe]]
- [[explorer.exe]]
- [[RDP]]

## References

- [Microsoft Learn: Responsibilities of Winlogon](https://learn.microsoft.com/en-us/windows/win32/secauthn/responsibilities-of-winlogon)
- [MITRE ATT&CK: T1547.004 Winlogon Helper DLL](https://attack.mitre.org/techniques/T1547/004)
- [SANS DFIR: Hunt Evil poster (Lee, Pilkington)](https://share.ialab.dsu.edu/CAE_Workshops/2019/Incident%20Response/Supplementary%20Material/SANS_Poster_2018_Hunt_Evil_FINAL.pdf)
- Based on: TryHackMe, [*Core Windows Processes*](https://tryhackme.com/room/btwindowsinternals)
