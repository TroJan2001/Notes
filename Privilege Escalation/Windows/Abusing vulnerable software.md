---
title: "Abusing Vulnerable Software"
created: 2026-03-11
updated: 2026-12-25
type: technique
tags: [privesc, technique, windows]
---

Outdated software can contain known vulnerabilities, such as buffer overflows, race conditions or logic errors, even on a host that is configured correctly. Windows Update doesn't cover most third-party programs, so they often stay unpatched. If a vulnerable program runs with higher privileges, a public exploit for it can lead to privilege escalation.

---

## Enumeration

List installed software and versions:

```powershell
# Reads the uninstall keys, works on every version
Get-ItemProperty HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*, HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\* |
    Select-Object DisplayName, DisplayVersion, Publisher
```

```cmd
:: Older hosts only: WMIC is gone from Windows 11 24H2 and later since the August 2026 updates
wmic product get name,version,vendor
```

`wmic product` reads the `Win32_Product` class, which has two problems: it lists only programs installed by Windows Installer (MSI), and the query itself makes Windows check and possibly repair every one of them, which is slow and leaves events in the Application log. The registry keys avoid both.

Programs can be missing from either list, so also check:
- Listening ports that might belong to third-party software (`netstat -ano`)
- Per-user installs (`HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*`)
- Program Files directories (`dir "C:\Program Files"` and `dir "C:\Program Files (x86)"`)
- All services, running or not (`sc query state= all`)
- Start menu and desktop shortcuts, for portable programs without an installer

---

## Research

Once you have software names and versions, search for known exploits:

```bash
searchsploit <software> <version>
```

Also check:
- **Google:** `<software> <version> privilege escalation CVE`
- **GitHub:** `CVE-YYYY-XXXXX` repos with PoC code
- **Exploit-DB:** searchable online database
- **Packet Storm:** alternative exploit archive

Automated tools like WinPEAS will flag some known vulnerable versions during their scan.

---

## Methodology

Evaluate an exploit before running it on a client system:

1. **Enumerate:** identify software, versions, and what runs as a privileged user
2. **Research:** find CVEs and public exploits for those versions
3. **Evaluate:** read the exploit code and check whether it has to be compiled, whether it matches the target architecture (x86 or x64), whether it can crash the system, and which conditions it needs, such as a service restart
4. **Exploit:** transfer to target, compile if needed, execute
5. **Verify:** confirm escalation with `whoami /all`, and try accessing restricted resources

---

## Local Services Running as SYSTEM

Many applications consist of a user interface that runs with the user's rights and a service that runs as SYSTEM for tasks such as installing updates. The two communicate over a local interface, such as an RPC or TCP port on localhost.

The service has to authenticate and authorize every request. If it doesn't, any local user can send requests to it directly:

- A service that starts programs on request can be made to run an attacker's program as SYSTEM.
- A path check that allows only certain directories may be bypassed with path traversal (`..\`).

To find such a service:
1. Find the listening port (`netstat -ano`)
2. Identify the process (`tasklist /FI "PID eq <pid>"`)
3. Research that software version for CVEs
4. Use or adapt the published PoC

---

## Related Notes

- [[Windows Automated Enumeration Tools]] — WinPEAS flags known vulnerable software
- [[Windows Services]] — services running vulnerable binaries
- [[Methodology]] — how to choose what to exploit, and in which order

## References

- [Microsoft Support: WMIC removal from Windows (KB5067470)](https://support.microsoft.com/en-us/kb/5067470)
- [Microsoft Learn: Win32_Product class](https://learn.microsoft.com/en-us/previous-versions/windows/desktop/msiprov/win32-product)
- Based on: TryHackMe, [*Windows Privilege Escalation*](https://tryhackme.com/room/windowsprivesc20)
