---
title: "msinfo32"
created: 2026-03-11
updated: 2026-12-24
type: concept
tags: [concept, sysadmin, windows]
---

**msinfo32** (System Information) collects the machine's hardware, components and software environment in one read-only view. It is a fast way to document a host.

| Section | What it shows |
| --- | --- |
| **System Summary** | Overview of the operating system and hardware |
| **Hardware Resources** | Interrupts, DMA channels and memory addresses assigned to devices. Mostly for driver problems |
| **Components** | Installed devices, such as display, input, storage and network |
| **Software Environment** | Drivers, services, running tasks, startup programs, **Environment Variables** and **Network Connections** |

## Command Line

It can save a report without opening the window, and read another computer:

```cmd
msinfo32 /report C:\Temp\report.txt
msinfo32 /nfo C:\Temp\report.nfo
msinfo32 /computer <computername>
```

## What to Read First

**System Summary** answers several security questions about a host without any extra tool:

| Line | Good value | What it tells you |
| --- | --- | --- |
| **BIOS Mode** | `UEFI` | `Legacy` rules out Secure Boot |
| **Secure Boot State** | `On` | Boot code is checked against trusted signatures |
| **Virtualization-based security Services Running** | Includes `Credential Guard` | NTLM hashes and Kerberos TGTs are isolated from [[lsass.exe]] |

This view is also the check Microsoft recommends for Credential Guard, instead of looking for `lsaiso.exe` in Task Manager.

For incident response, the value of `/report` is in comparison. Save one from a clean build and a new one from the suspect host, then compare drivers, services and startup programs:

```powershell
Compare-Object (Get-Content clean.txt) (Get-Content suspect.txt)
```

It isn't stealthy and it isn't fast, because it collects everything before it writes the file. For one fact, `systeminfo` or a single CIM query is quicker.

## Environment Variables

Besides **Software Environment > Environment Variables**, you can reach them from:

- `Control Panel > System and Security > System > Advanced system settings > Environment Variables`
- `Settings > System > About > Advanced system settings > Environment Variables`
- cmd: `set`
- PowerShell: `Get-ChildItem Env:`

`%windir%` and `%SystemRoot%` both point to the Windows folder, usually `C:\Windows`. Paths written with them keep working when Windows is installed elsewhere.

## Related Notes

- [[msconfig]]
- [[cmd]]
- [[TPM & BitLocker]]

## References

- [Microsoft Learn: msinfo32](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/msinfo32)
- [Microsoft Learn: Configure Credential Guard](https://learn.microsoft.com/en-us/windows/security/identity-protection/credential-guard/configure)
- [Microsoft Learn: BitLocker with Intune, known issues](https://learn.microsoft.com/en-us/troubleshoot/windows-client/windows-security/enforcing-bitlocker-policies-by-using-intune-known-issues) (BIOS Mode and Secure Boot State)
- Based on: TryHackMe, [*Windows Fundamentals 2*](https://tryhackme.com/room/windowsfundamentals2x0x)
