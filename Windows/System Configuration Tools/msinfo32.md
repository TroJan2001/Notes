---
title: "msinfo32"
created: 2026-03-11
updated: 2026-12-25
type: concept
tags: [concept, sysadmin, windows]
---

**msinfo32** (System Information) is a read-only inventory of a computer: its devices, its loaded drivers and services, and its boot configuration. Because it changes nothing, it is a safe way to document a host.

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

## Security Checks

**System Summary** shows several security settings without any additional tool:

| Line | Expected value | Meaning |
| --- | --- | --- |
| **BIOS Mode** | `UEFI` | `Legacy` rules out Secure Boot |
| **Secure Boot State** | `On` | Boot code is checked against trusted signatures |
| **Virtualization-based security Services Running** | Includes `Credential Guard` | NTLM hashes and Kerberos TGTs are isolated from [[lsass.exe]] |

This view is also the check Microsoft recommends for Credential Guard, instead of looking for `lsaiso.exe` in Task Manager.

During incident response, use `/report` for a comparison. Save a report from a clean build and one from the suspect host, then compare drivers, services and startup programs:

```powershell
Compare-Object (Get-Content clean.txt) (Get-Content suspect.txt)
```

A report takes time, because msinfo32 collects everything before it writes the file. For a single value, `systeminfo` or a CIM query is faster.

## Environment Variables

msinfo32 displays them under **Software Environment** but can't change them. Other ways to view and edit them:

| Task | Command or location |
| --- | --- |
| List all variables in cmd | `set` |
| List all variables in PowerShell | `Get-ChildItem Env:` |
| Set a variable for the current user, for new processes | `setx NAME "value"` |
| Set a system variable | `setx NAME "value" /M`, from an elevated prompt |
| Open the editor directly | `SystemPropertiesAdvanced`, then **Environment Variables** |
| Open the editor from Settings | **System > About > Advanced system settings > Environment Variables** |

`setx` cuts values after 1,024 characters, so don't use it to extend a long `PATH`.

Up to Windows 10 2004, the **System** page of the Control Panel has the same link. Since 20H2 that page opens Settings instead.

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
