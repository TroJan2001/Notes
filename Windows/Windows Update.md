---
title: "Windows Update"
created: 2026-03-11
updated: 2026-12-25
type: concept
tags: [concept, windows]
---

**Windows Update** is the built-in patch management component of Windows. Its client checks for updates at Microsoft, or at an internal update server, then downloads and installs them. It distributes security fixes, new Windows versions, updates for other Microsoft products, and Microsoft Defender detection updates. During a test, the patch level of a host shows which known vulnerabilities still apply to it.

## Release Schedule

| Update | When | Notes |
| --- | --- | --- |
| **Monthly security update** | Second Tuesday of the month | "Patch Tuesday". Cumulative |
| **Optional preview** | Fourth week of the month | Non-security fixes, before they reach the next monthly update |
| **Out-of-band** | As needed | For urgent fixes. Cumulative |
| **Feature update** | Once a year, second half | New Windows version, such as 25H2 |

![Two months of Windows updates: the monthly security update on the second Tuesday, the optional preview in the fourth week, whose fixes arrive in the next monthly security update, and an out-of-band fix between them](../Attachments/figures/windows-update-monthly-cycle.svg)

Because updates are cumulative, the latest one contains the earlier fixes. A host's build number therefore says more about its patch level than a list of old KBs.

**Hotpatching** reduces the number of restarts on enrolled machines: one regular update with a restart per quarter, and security-only updates without a restart in the two months between.

## Determining the Patch Level

`winver` shows the full build, and so does the registry:

```powershell
$v = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
'{0} {1}.{2}' -f $v.DisplayVersion, $v.CurrentBuildNumber, $v.UBR
```

For example, build `26100.6905` on Windows Server 2025 is the out-of-band update of October 24, 2025. The number after the dot (UBR, update build revision) is the patch level. Compare it with the newest build on Microsoft's release page for that version to see how far behind the host is.

## Useful Commands

Open Windows Update on Windows 10 and 11 from Run or cmd:

```cmd
start ms-settings:windowsupdate
```

On Windows 8.1 and earlier it is a Control Panel item:

```cmd
control /name Microsoft.WindowsUpdate
```

Check installed updates and the build:

```powershell
Get-HotFix | Sort-Object InstalledOn -Descending
```

```cmd
systeminfo
```

`systeminfo` output is also what WES-NG uses to list missing patches. See [[Windows Automated Enumeration Tools]].

`Get-HotFix` reads the `Win32_QuickFixEngineering` class, which lists operating system updates only. An empty or short list doesn't prove that an update is missing. Check the build instead.

### Update Failures

The System log has the result under the source `WindowsUpdateClient`: event **19** for an update that installed, **20** for one that failed, with the error code. For details, turn the trace files into a readable log on the desktop:

```powershell
Get-WindowsUpdateLog
```

## WSUS

Companies often use **Windows Server Update Services** (WSUS), an internal server that approves and hands out updates. Clients learn its address from policy:

```cmd
reg query HKLM\Software\Policies\Microsoft\Windows\WindowsUpdate /v WUServer
reg query HKLM\Software\Policies\Microsoft\Windows\WindowsUpdate\AU /v UseWUServer
```

Two issues to check:

- **`http://` in `WUServer`, with `UseWUServer` set to 1**: the update metadata is transferred without protection. An attacker on the network path can modify it and make the client run a program as SYSTEM. The program must be signed by Microsoft, so public tools deliver PsExec with a command. The fix is HTTPS on port 8531 for the metadata. Port 8530 stays in use for the update files themselves
- **An unpatched WSUS server**: CVE-2025-59287 is remote code execution in its reporting web services, fixed out-of-band in October 2025

WSUS is deprecated. It stays supported on the servers that have it, but Windows Server 2028 removes the role, so plan a replacement.

## Common Mistakes

- **Treating "installed" as "active"**: many fixes need the restart, because a file in use is replaced during the next boot. See [[smss.exe]]
- **Overlooking third-party software**: browsers, drivers and other vendors' software need their own process. See [[Abusing vulnerable software]]
- **Overlooking unsupported versions**: they receive no regular security updates, even though Windows Update still runs. Home and Pro releases get 24 months, Enterprise and Education 36

## Related Notes

- [[Windows Automated Enumeration Tools]]
- [[Abusing vulnerable software]]

## References

- [Microsoft Learn: Update release cycle for Windows clients](https://learn.microsoft.com/en-us/windows/deployment/update/release-cycle)
- [Microsoft Learn: ms-settings URIs](https://learn.microsoft.com/en-us/windows/apps/develop/launch/launch-settings-app)
- [Microsoft Learn: Canonical Names of Control Panel Items](https://learn.microsoft.com/en-us/windows/win32/shell/controlpanel-canonical-names)
- [Microsoft Learn: Get-WindowsUpdateLog](https://learn.microsoft.com/en-us/powershell/module/windowsupdate/get-windowsupdatelog?view=windowsserver2025-ps)
- [Microsoft Learn: Configure WSUS (TLS and ports)](https://learn.microsoft.com/en-us/windows-server/administration/windows-server-update-services/deploy/2-configure-wsus)
- [Microsoft Learn: Features removed or no longer developed in Windows Server](https://learn.microsoft.com/en-us/windows-server/get-started/removed-deprecated-features-windows-server)
- [Microsoft Support: KB5070893, WSUS update for CVE-2025-59287](https://support.microsoft.com/help/5070893)
- [Microsoft Learn: Deploy Windows updates as Win32 apps](https://learn.microsoft.com/en-us/intune/app-management/deployment/deploy-win32-update-package) (CurrentBuildNumber and UBR)
- [GoSecure: PyWSUS](https://github.com/GoSecure/pywsus) (conditions for the HTTP attack)
- Based on: TryHackMe, [*Windows Fundamentals 3*](https://tryhackme.com/room/windowsfundamentals3xzx)
