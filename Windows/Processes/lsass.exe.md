---
title: "lsass.exe"
created: 2026-03-11
updated: 2026-12-25
type: concept
tags: [concept, processes, windows]
---

**lsass.exe**, the **Local Security Authority Subsystem Service**, is the user-mode process of the Local Security Authority (LSA). It authenticates every logon to the host and issues the [[Windows Tokens|access token]] on which later permission checks rely. It also manages the local security policy, such as password rules and user rights, and generates the audit events of the Security log.

The credential check is performed by authentication packages, DLLs that implement NTLM, Kerberos and other protocols. They are registered under `HKLM\System\CurrentControlSet\Control\Lsa`:

![lsass.exe checks a local account with NTLM against the SAM and a domain account with Kerberos against a domain controller, then creates the access token.](../../Attachments/figures/lsass-logon-check.svg)

### Baseline and Anomalies

| Attribute | Expected | Investigate if |
| --- | --- | --- |
| **Parent** | [[wininit.exe]] | Any other parent |
| **Image path** | `%SystemRoot%\System32\lsass.exe` | Another folder, or a look-alike name such as `lsasss.exe` |
| **Account** | Local System | Any other account |
| **Session and instances** | One, in Session 0 | There is a second instance |
| **Start time** | Within seconds of boot | It started later |
| **Children** | Normally none | It has a child process |

Credential dumping doesn't change any of these values. Its signs are another process that opens a handle to lsass.exe with the right to read its memory (Sysmon event **10**), and a new dump file.

![lsass.exe in the start-up tree: child of wininit.exe in session 0, with no children.](../../Attachments/figures/boot-tree-lsass.svg)

### Attacks on lsass.exe

lsass.exe keeps credentials of logged-on users in memory. An attacker with administrator or SYSTEM rights can read them and use them on other hosts (ATT&CK **T1003.001**).

- **Dumping tools**: mimikatz, ProcDump, Task Manager, or the built-in `comsvcs.dll` called through `rundll32.exe`
- **Malicious packages**: a DLL added to `Lsa\Security Packages` is loaded into lsass.exe at boot and sees credentials as they are used
- **Masquerading**: malware that uses this name from another folder, or a similar name, to blend in with system processes (ATT&CK **T1036.005**)

### Protections

| Protection | What it does | On by default |
| --- | --- | --- |
| **LSA protection** (`RunAsPPL`) | Runs lsass.exe as a protected process, so ordinary admin tools can't read its memory | New, enterprise-joined installs of Windows 11 22H2 and later that support HVCI |
| **Credential Guard** | Moves NTLM hashes and Kerberos TGTs into the isolated lsaiso.exe | Domain-joined Windows 11 22H2 and later (Enterprise, Education) and Windows Server 2025, except DCs |

Confirm LSA protection from the System log: Wininit event **12** is written when lsass.exe starts protected, and it names the protection level (4). In the CodeIntegrity log, events **3033** and **3063** show plug-ins that were refused.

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
