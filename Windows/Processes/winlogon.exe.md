---
title: "winlogon.exe"
created: 2026-03-11
updated: 2026-12-25
type: concept
tags: [concept, processes, windows]
---

**winlogon.exe**, **Windows Logon**, manages interactive logon and logoff. It also handles `Ctrl+Alt+Del`, the **Secure Attention Sequence** (SAS).

### Baseline and Anomalies

| Attribute | Expected | Investigate if |
| --- | --- | --- |
| **Parent** | None shown. The [[smss.exe]] copy that started it, together with [[csrss.exe]], has exited | A running parent is listed |
| **Image path** | `%SystemRoot%\System32\winlogon.exe` | Another folder, or a look-alike name |
| **Account** | Local System | Any other account, including the logged-on user |
| **Session and instances** | One per user session, from Session 1 up | One runs in Session 0 |
| **Start time** | Within seconds of boot for Session 1, at session creation for later ones such as RDP or Fast User Switching | No session was created at that time |
| **Registry values** | The defaults of `Userinit` and `Shell`, below | `Shell` names another program, or `Userinit` lists an additional one |

![winlogon.exe in the start-up tree: one per user session, none in session 0.](../../Attachments/figures/boot-tree-winlogon.svg)

### Logon Sequence

1. The user presses `Ctrl+Alt+Del`, where the configuration requires it, and winlogon.exe switches to the secure desktop.
2. `LogonUI.exe` collects the password, PIN or other credential.
3. [[lsass.exe]] checks the logon. If it succeeds, winlogon.exe loads the user's profile, and the file `NTUSER.DAT` becomes `HKEY_CURRENT_USER`.
4. winlogon.exe starts the program in the `Userinit` value.
5. `userinit.exe` starts the program in the `Shell` value, then exits.

Both values are under `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon`:

| Value | Default | Started by |
| --- | --- | --- |
| `Userinit` | `C:\Windows\system32\userinit.exe,` (the trailing comma is normal) | winlogon.exe |
| `Shell` | [[explorer.exe]] | userinit.exe |

![From Ctrl+Alt+Del to the desktop: winlogon.exe, LogonUI.exe, lsass.exe, then userinit.exe from the Userinit value and explorer.exe from the Shell value.](../../Attachments/figures/winlogon-logon-chain.svg)

> [!warning] Persistence
> Anything added to `Userinit` or `Shell` runs at every logon. This is ATT&CK **T1547.004**. Check the same key under `HKCU` too, where it applies to a single user.

## Related Notes

- [[smss.exe]]
- [[explorer.exe]]
- [[RDP]]

## References

- [Microsoft Learn: Responsibilities of Winlogon](https://learn.microsoft.com/en-us/windows/win32/secauthn/responsibilities-of-winlogon)
- [MITRE ATT&CK: T1547.004 Winlogon Helper DLL](https://attack.mitre.org/techniques/T1547/004)
- [SANS DFIR: Hunt Evil poster (Lee, Pilkington)](https://share.ialab.dsu.edu/CAE_Workshops/2019/Incident%20Response/Supplementary%20Material/SANS_Poster_2018_Hunt_Evil_FINAL.pdf)
- Based on: TryHackMe, [*Core Windows Processes*](https://tryhackme.com/room/btwindowsinternals)
