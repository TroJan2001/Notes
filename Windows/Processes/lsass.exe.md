---
title: "lsass.exe"
created: 2026-03-11
updated: 2026-12-24
type: concept
tags: [concept, processes, windows]
---

**lsass.exe**, the **Local Security Authority Subsystem Service**, enforces security policy on a Windows host. It verifies logons, handles password changes, creates [[Windows Tokens|access tokens]] and writes to the Security event log.

It works through authentication packages (NTLM, Kerberos and others) configured under `HKLM\System\CurrentControlSet\Control\Lsa`:

![lsass.exe checks a local account with NTLM against the SAM and a domain account with Kerberos against a domain controller, then creates the access token.](../../Attachments/figures/lsass-logon-check.svg)

### Why attackers want it

Credentials of logged-on users stay in lsass.exe memory. With administrator or SYSTEM rights, an attacker can read them and move to other hosts. This is ATT&CK **T1003.001**.

- **Dumping tools** — mimikatz, ProcDump, Task Manager, or the built-in `comsvcs.dll` called through `rundll32.exe`
- **Malicious packages** — a DLL added to `Lsa\Security Packages` is loaded into lsass.exe at boot and sees credentials as they are used
- **Masquerading** — malware named `lsass.exe` in another folder, or with a near-identical name

### Protections

| Protection | What it does | On by default |
| --- | --- | --- |
| **LSA protection** (`RunAsPPL`) | Runs lsass.exe as a protected process, so ordinary admin tools can't read its memory | New, enterprise-joined installs of Windows 11 22H2 and later that support HVCI |
| **Credential Guard** | Moves NTLM hashes and Kerberos TGTs into the isolated lsaiso.exe | Domain-joined Windows 11 22H2 and later (Enterprise, Education) and Windows Server 2025, except DCs |

Confirm LSA protection from the System log: Wininit event **12** is written when lsass.exe starts protected, and it names the protection level (4). In the CodeIntegrity log, events **3033** and **3063** show plug-ins that were refused.

### Normal State

| Field | Expected |
| --- | --- |
| **Image Path** | `%SystemRoot%\System32\lsass.exe` |
| **Parent Process** | [[wininit.exe]] |
| **Number of Instances** | One |
| **User Account** | Local System |
| **Start Time** | Within seconds of boot |

![lsass.exe in the start-up tree: child of wininit.exe in session 0, with no children.](../../Attachments/figures/boot-tree-lsass.svg)

### What is unusual?

- A parent other than wininit.exe
- An image path outside `C:\Windows\System32`
- A name that is almost right
- More than one instance
- An account other than SYSTEM
- Child processes
- Another process opening a full-access handle to it, followed by a new dump file

## Related Notes

- [[Credential Extraction & Abuse]]
- [[Windows Tokens]]
- [[NTLM (NT LAN Manager)]]
- [[wininit.exe]]
- [[Windows Event IDs & Attack Patterns]]

## References

- [Microsoft Learn: Configure added LSA protection](https://learn.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/configuring-additional-lsa-protection)
- [Microsoft Learn: Credential Guard overview](https://learn.microsoft.com/en-us/windows/security/identity-protection/credential-guard/)
- [MITRE ATT&CK: T1003.001 LSASS Memory](https://attack.mitre.org/techniques/T1003/001/)
- [SANS DFIR: Hunt Evil poster (Lee, Pilkington)](https://share.ialab.dsu.edu/CAE_Workshops/2019/Incident%20Response/Supplementary%20Material/SANS_Poster_2018_Hunt_Evil_FINAL.pdf)
- Based on: TryHackMe, [*Core Windows Processes*](https://tryhackme.com/room/btwindowsinternals)
