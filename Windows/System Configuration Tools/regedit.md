---
title: "regedit"
created: 2026-03-11
updated: 2026-12-25
type: concept
tags: [concept, sysadmin, windows]
---

**regedit** (Registry Editor) is the built-in editor for the **Windows Registry**, a tree of keys and named values in which Windows, its drivers and many programs store their settings. Many values are read throughout operation, not only at startup.

> [!warning]
> Changes take effect immediately and there is no undo. Export the key first (**File > Export**).

## Root Keys

| Key | Short name | Holds |
| --- | --- | --- |
| **HKEY_LOCAL_MACHINE** | HKLM | Settings for the computer, for all users |
| **HKEY_CURRENT_USER** | HKCU | Settings for the logged-on user. A view of that user's key in HKU |
| **HKEY_USERS** | HKU | All user profiles loaded right now |
| **HKEY_CLASSES_ROOT** | HKCR | File associations and COM classes, merged from HKLM and HKCU `Software\Classes` |
| **HKEY_CURRENT_CONFIG** | HKCC | The hardware profile used at startup |

## Hives on Disk

A **hive** is a part of the registry that is stored in its own file:

![Which registry key is stored in which file, and what a tester finds there.](../../Attachments/figures/registry-hives-files.svg)

- **System hives** (SAM, SECURITY, SOFTWARE, SYSTEM, DEFAULT) are in `%SystemRoot%\System32\config`
- **User hives** are the `NTUSER.DAT` file in each user's profile, loaded as HKCU at logon. On current Windows that is `C:\Users\<username>\NTUSER.DAT`. The `%SystemRoot%\Profiles` path in older documentation is from Windows NT 4.0

## Command Line

```cmd
reg query HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run
reg export HKLM\SOFTWARE\MyApp backup.reg
```

```powershell
Get-ItemProperty HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run
```

## Security Relevance

| Location | Why it matters |
| --- | --- |
| `HKLM\SAM`, `HKLM\SECURITY`, `HKLM\SYSTEM` | Local password hashes and LSA secrets. See [[Abusing Windows Privileges]] |
| `...\CurrentVersion\Run` and `RunOnce` (HKLM and HKCU) | Programs started at logon. Common persistence, ATT&CK **T1547.001** |
| `HKLM\SYSTEM\CurrentControlSet\Services` | Service definitions. See [[Windows Services]] |
| `...\Windows NT\CurrentVersion\Winlogon` | Logon shell and auto-logon credentials. See [[winlogon.exe]] |

## Related Notes

- [[winlogon.exe]]
- [[Windows Services]]
- [[Passwords Usual Spots]]

## References

- [Microsoft Learn: Windows registry information for advanced users](https://learn.microsoft.com/en-us/troubleshoot/windows-server/performance/windows-registry-advanced-users)
- [Microsoft Learn: Registry Hives](https://learn.microsoft.com/en-us/windows/win32/sysinfo/registry-hives)
- [Microsoft Learn: About User Profiles](https://learn.microsoft.com/en-us/windows/win32/shell/about-user-profiles)
- [MITRE ATT&CK: T1547.001 Registry Run Keys / Startup Folder](https://attack.mitre.org/techniques/T1547/001/)
- Based on: TryHackMe, [*Windows Fundamentals 2*](https://tryhackme.com/room/windowsfundamentals2x0x)
