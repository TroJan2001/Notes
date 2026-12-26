---
title: "Passwords Usual Spots"
created: 2026-03-11
updated: 2026-12-25
type: technique
tags: [privesc, technique, windows]
---

Windows and installed applications store credentials in well-known locations. Check them before trying an exploit: reading a file or registry key is fast, generates little noise and doesn't affect stability, and a single reused password can be enough to escalate.

| Location | Quick check |
|----------|-------------|
| Automatic logon | `reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v DefaultPassword` |
| PuTTY sessions | `reg query HKCU\Software\SimonTatham\PuTTY\Sessions /f "Proxy" /s` |
| PowerShell history | `type %userprofile%\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadline\ConsoleHost_history.txt` |
| IIS configuration | `findstr /si connectionString C:\inetpub\*.config` |
| Answer files | `dir /s /b C:\*unattend.xml C:\*sysprep.inf C:\*sysprep.xml 2>nul` |
| Credential Manager | `cmdkey /list` |

---

## Winlogon AutoLogon

Automatic logon is common on kiosks and lab machines. When it is configured through the registry, the password is stored in clear text in a key that every authenticated user can read. The exception is Sysinternals Autologon, which stores it as an LSA secret instead.

```cmd
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v DefaultUserName
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v DefaultPassword
```

---

## PuTTY Proxy Credentials

A saved PuTTY session can include the login for a **proxy**, and the registry holds it in clear text. The SSH password itself is never saved. Search all sessions of the current user:

```cmd
reg query HKEY_CURRENT_USER\Software\SimonTatham\PuTTY\Sessions\ /f "Proxy" /s
```

The relevant values are `ProxyUsername` and `ProxyPassword`. PuTTY creates the `SimonTatham` key itself, so the path is the same on every system.

Other programs that remember logins keep them in stores of their own, for example VNC servers, [[FTP]] clients, browsers and email clients. Identify the installed programs, then look up the storage location of each.

---

## PowerShell History

PSReadLine writes the commands typed in interactive sessions to a file. It skips lines containing `password`, `asplaintext`, `token`, `apikey` or `secret`, but a password passed any other way, as in `net user bob Summer2026! /add`, is saved. From cmd:

```cmd
type %userprofile%\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadline\ConsoleHost_history.txt
```

From PowerShell, which also finds a history file that was moved:

```powershell
Get-Content (Get-PSReadLineOption).HistorySavePath
```

With admin rights, read every user's file, not only your own:

```powershell
Get-Content C:\Users\*\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt
```

---

## IIS Configuration (web.config)

ASP.NET applications on IIS often store database credentials as connection strings in `web.config`. Each site has its own file, and a global one applies to the .NET installation:

```
C:\inetpub\wwwroot\web.config
C:\Windows\Microsoft.NET\Framework64\v4.0.30319\Config\web.config
```

Extract the connection strings:

```cmd
type C:\inetpub\wwwroot\web.config | findstr /i connectionString
```

Search every site at once:

```cmd
findstr /si connectionString C:\inetpub\*.config
```

---

## Unattended Installations

An **answer file** provides the settings for an unattended Windows installation and can include the password of the local administrator. The file may remain on disk after deployment:

```
C:\Unattend.xml
C:\Windows\Panther\Unattend.xml
C:\Windows\Panther\Unattend\Unattend.xml
C:\Windows\system32\sysprep.inf
C:\Windows\system32\sysprep\sysprep.xml
```

Relevant section:

```xml
<Credentials>
    <Username>Administrator</Username>
    <Domain>corp.local</Domain>
    <Password>Harbor-Slate-27</Password>
</Credentials>
```

Setup removes sensitive values from its cached copy in `Panther` as it finishes each stage, so that copy is often already clean. Copies left elsewhere, such as in the root of `C:` or in `Sysprep`, aren't.

---

## Saved Windows Credentials

Windows Credential Manager can hold credentials that the user saved for other accounts or servers. List the entries of the current user:

```cmd
cmdkey /list
```

Each entry names a target and a user. `runas /savecred` starts a program as that user with the stored password, which is never displayed:

```cmd
runas /savecred /user:<username> cmd.exe
```

---

## Mitigation

- Delete answer files after deployment, as Microsoft's setup guide requires, and manage local administrator passwords with **Windows LAPS**, so a leaked one works on a single host only
- Don't pass secrets on the command line. Use `Get-Credential` or a vault
- Encrypt `connectionStrings` in `web.config`, or use a managed service account and drop the password altogether
- Block `/savecred` with the policy *Network access: Do not allow storage of passwords and credentials for network authentication*

---

## Related Notes

- [[Windows Automated Enumeration Tools]] — WinPEAS checks all of these
- [[Abusing Windows Privileges]]
- [[Credential Extraction & Abuse]]
- [[Windows LAPS]] — one local administrator password per computer

## References

- [Microsoft Learn: Windows Setup Automation Overview](https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/windows-setup-automation-overview)
- [Microsoft Learn: about_PSReadLine](https://learn.microsoft.com/en-us/powershell/module/psreadline/about/about_psreadline)
- [Microsoft Learn: Turn on automatic logon](https://learn.microsoft.com/en-us/troubleshoot/windows-server/user-profiles-and-logon/turn-on-automatic-logon)
- [PuTTY User Manual: proxy username and password](https://documentation.help/PuTTY/config-proxy-auth.html)
- Based on: TryHackMe, [*Windows Privilege Escalation*](https://tryhackme.com/room/windowsprivesc20)
